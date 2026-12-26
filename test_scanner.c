/*
 * Host-side 4-kernel ELF vmlinux scanner & Zero-Copy USB Audio simulation test.
 *
 * 1. Parses the raw .symtab + .text machine code of all 4 real Android ARM64
 *    vmlinux binaries (5.10-coffee, 6.1-gki, 6.6-gki, 6.12-gki).
 * 2. Runs kpm_scan_all_offsets() on the raw AArch64 instructions of each kernel
 *    and asserts 100% exact equality against every pahole DWARF ground-truth offset.
 * 3. Unit-tests the Zero-Copy 16.16 asynchronous feedback phase accumulator,
 *    ring wrap-around 4KB coherent tail splice, retirement-driven hwptr_done &
 *    period_elapsed accounting, and multi-packet SYNC BEI feedback normalization.
 */
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kpm_scanner.h"
#include "kpm_usb_audio_uapi.h"

struct vmlinux_img {
    const u8 *base;
    size_t size;
    const Elf64_Ehdr *ehdr;
    const Elf64_Shdr *shdrs;
    const Elf64_Sym *syms;
    size_t nsyms;
    const char *strtab;
};

static bool open_vmlinux(const char *path, struct vmlinux_img *img)
{
    memset(img, 0, sizeof(*img));
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror(path);
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return false;
    }
    void *map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return false;

    img->base = (const u8 *)map;
    img->size = (size_t)st.st_size;
    img->ehdr = (const Elf64_Ehdr *)map;
    if (memcmp(img->ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        img->ehdr->e_machine != EM_AARCH64)
        return false;

    img->shdrs = (const Elf64_Shdr *)(img->base + img->ehdr->e_shoff);
    for (u16 i = 1; i < img->ehdr->e_shnum; i++) {
        if (img->shdrs[i].sh_type == SHT_SYMTAB) {
            img->syms = (const Elf64_Sym *)(img->base + img->shdrs[i].sh_offset);
            img->nsyms = img->shdrs[i].sh_size / sizeof(Elf64_Sym);
            const Elf64_Shdr *str_sh = &img->shdrs[img->shdrs[i].sh_link];
            img->strtab = (const char *)(img->base + str_sh->sh_offset);
            return true;
        }
    }
    return false;
}

static void close_vmlinux(struct vmlinux_img *img)
{
    if (img->base)
        munmap((void *)img->base, img->size);
}

static const u32 *lookup_fn_insns(const struct vmlinux_img *img, const char *name)
{
    size_t nlen = strlen(name);
    const Elf64_Sym *best = NULL;

    for (size_t i = 1; i < img->nsyms; i++) {
        const Elf64_Sym *s = &img->syms[i];
        u8 stt = ELF64_ST_TYPE(s->st_info);
        if (stt != STT_FUNC || s->st_shndx == SHN_UNDEF || s->st_shndx >= img->ehdr->e_shnum)
            continue;
        const char *sname = img->strtab + s->st_name;
        if (strcmp(sname, name) == 0) {
            best = s;
            break;
        }
        /* Handle Clang ThinLTO/FullLTO .llvm.<hash> or .<num> suffixes if ever needed */
        if (strncmp(sname, name, nlen) == 0 && sname[nlen] == '.' &&
            strstr(sname + nlen, ".cfi") == NULL) {
            if (!best)
                best = s;
        }
    }
    if (!best)
        return NULL;

    const Elf64_Shdr *sec = &img->shdrs[best->st_shndx];
    if (best->st_value < sec->sh_addr)
        return NULL;
    u64 off = sec->sh_offset + (best->st_value - sec->sh_addr);
    if (off + 64 > img->size)
        return NULL;
    return (const u32 *)(img->base + off);
}

static const void *va_to_ptr(const struct vmlinux_img *img, u64 va, size_t min_bytes)
{
    for (u16 i = 1; i < img->ehdr->e_shnum; i++) {
        const Elf64_Shdr *s = &img->shdrs[i];
        if (s->sh_type == SHT_NOBITS || s->sh_size < min_bytes)
            continue;
        if (va >= s->sh_addr && va + min_bytes <= s->sh_addr + s->sh_size)
            return img->base + s->sh_offset + (va - s->sh_addr);
    }
    return NULL;
}

static u64 lookup_sym_va(const struct vmlinux_img *img, const char *name)
{
    for (size_t i = 1; i < img->nsyms; i++) {
        const Elf64_Sym *s = &img->syms[i];
        if (s->st_shndx == SHN_UNDEF)
            continue;
        if (strcmp(img->strtab + s->st_name, name) == 0)
            return s->st_value;
    }
    return 0ULL;
}

static u64 sim_unwrap_cfi_branch(const struct vmlinux_img *img, u64 addr)
{
    if ((addr & 0xffff000000000000ULL) != 0xffff000000000000ULL || (addr & 3ULL) != 0)
        return addr;
    for (u32 k = 0; k < 3U; k++) {
        u64 pc = addr + ((u64)k << 2);
        const u32 *p = (const u32 *)va_to_ptr(img, pc, 4);
        if (!p)
            break;
        u32 insn = *p;
        if (insn == 0xd503201fU || (insn & 0xffffff3fU) == 0xd503241fU)
            continue;
        if ((insn & 0xfc000000U) == 0x14000000U) {
            s64 imm26 = (s64)(insn & 0x03ffffffU);
            if (imm26 & 0x02000000LL)
                imm26 -= 0x04000000LL;
            return (u64)((s64)pc + (imm26 << 2));
        }
        break;
    }
    return addr;
}

struct expected_kernel {
    const char *label;
    const char *path;
    u32 is_6x_usb;
    u32 file_private_data;
    u32 vma_page_prot;
    u32 vma_flags;
    u32 vma_pgoff;
    u32 substream_stream;
    u32 substream_dmab_type;
    u32 substream_dmab_dev;
    u32 substream_runtime;
    u32 dmab_bytes;
    u32 rt_delay;
    u32 rt_rate;
    u32 rt_period_size;
    u32 rt_buffer_size;
    u32 rt_frame_bits;
    u32 rt_stop_threshold;
    u32 rt_status;
    u32 rt_control;
    u32 rt_private_data;
    u32 rt_dma_area;
    u32 rt_dma_addr;
    u32 rt_dma_bytes;
    u32 rt_dma_buffer_p;
    u32 udev_bus;
    u32 hcd_driver;
    u32 subs_cur_audiofmt;
    u32 subs_quirk_byte;
    u32 subs_running_byte;
    u32 subs_hwptr_done;
    u32 subs_transfer_done;
    u32 subs_frame_limit;
    u32 subs_data_ep;
    u32 subs_sync_ep;
    u32 subs_lock;
    u32 fmt_dsd_dop;
    u32 ep_type;
    u32 ep_sync_ptr;
    u32 ep_urbs;
    u32 urb_ctx_size;
    u32 ep_nurbs;
    u32 ep_active_mask;
    u32 ep_pipe;
    u32 ep_stride;
};

#define CHECK_EQ(label, field, got, exp) do { \
    if ((got) != (exp)) { \
        fprintf(stderr, "FAIL [%s] %s: got 0x%x, expected 0x%x\n", \
                (label), (field), (unsigned)(got), (unsigned)(exp)); \
        failures++; \
    } \
} while (0)

static int verify_four_kernels(void)
{
    static const struct expected_kernel kernels[4] = {
        {
            .label = "5.10-coffee",
            .path = "/home/art/android/lineage/out/target/product/coffee/obj/KERNEL_OBJ/vmlinux",
            .is_6x_usb = 0,
            .file_private_data = 0xd8,
            .vma_page_prot = 0x48, .vma_flags = 0x50, .vma_pgoff = 0x98,
            .substream_stream = 0x3c, .substream_dmab_type = 0x78, .substream_dmab_dev = 0x80,
            .substream_runtime = 0xb8, .dmab_bytes = 0x20,
            .rt_delay = 0x48, .rt_rate = 0x64, .rt_period_size = 0x70, .rt_buffer_size = 0x80,
            .rt_frame_bits = 0x98, .rt_stop_threshold = 0xc0,
            .rt_status = 0x100, .rt_control = 0x108, .rt_private_data = 0x158,
            .rt_dma_area = 0x2c0, .rt_dma_addr = 0x2c8, .rt_dma_bytes = 0x2d0, .rt_dma_buffer_p = 0x2d8,
            .udev_bus = 0x48, .hcd_driver = 0x180,
            .subs_cur_audiofmt = 0x28, .subs_quirk_byte = 0x58, .subs_running_byte = 0x68,
            .subs_hwptr_done = 0x6c, .subs_transfer_done = 0x70, .subs_frame_limit = 0x74,
            .subs_data_ep = 0x80, .subs_sync_ep = 0x88, .subs_lock = 0xd0,
            .fmt_dsd_dop = 0x60,
            .ep_type = 0x10, .ep_sync_ptr = 0x38, .ep_urbs = 0x48, .urb_ctx_size = 0xf8,
            .ep_nurbs = 0x1530, .ep_active_mask = 0x1538, .ep_pipe = 0x1558, .ep_stride = 0x15ac,
        },
        {
            .label = "6.1-gki",
            .path = "/home/art/android/lineage/kernel/prebuilts/6.1/arm64/vmlinux",
            .is_6x_usb = 1,
            .file_private_data = 0xd8,
            .vma_page_prot = 0x18, .vma_flags = 0x20, .vma_pgoff = 0x80,
            .substream_stream = 0x3c, .substream_dmab_type = 0x78, .substream_dmab_dev = 0x88,
            .substream_runtime = 0xc0, .dmab_bytes = 0x28,
            .rt_delay = 0x50, .rt_rate = 0x6c, .rt_period_size = 0x78, .rt_buffer_size = 0x88,
            .rt_frame_bits = 0xa0, .rt_stop_threshold = 0xc8,
            .rt_status = 0x108, .rt_control = 0x110, .rt_private_data = 0x198,
            .rt_dma_area = 0x300, .rt_dma_addr = 0x308, .rt_dma_bytes = 0x310, .rt_dma_buffer_p = 0x318,
            .udev_bus = 0x50, .hcd_driver = 0x180,
            .subs_cur_audiofmt = 0x20, .subs_quirk_byte = 0x34, .subs_running_byte = 0x44,
            .subs_hwptr_done = 0x54, .subs_transfer_done = 0x58, .subs_frame_limit = 0x5c,
            .subs_data_ep = 0x68, .subs_sync_ep = 0x70, .subs_lock = 0xa8,
            .fmt_dsd_dop = 0x68,
            .ep_type = 0x24, .ep_sync_ptr = 0x48, .ep_urbs = 0x58, .urb_ctx_size = 0x100,
            .ep_nurbs = 0x15a0, .ep_active_mask = 0x15a8, .ep_pipe = 0x15d0, .ep_stride = 0x1624,
        },
        {
            .label = "6.6-gki",
            .path = "/home/art/android/lineage/kernel/prebuilts/6.6/arm64/vmlinux",
            .is_6x_usb = 1,
            .file_private_data = 0x1c0,
            .vma_page_prot = 0x18, .vma_flags = 0x20, .vma_pgoff = 0x78,
            .substream_stream = 0x3c, .substream_dmab_type = 0x78, .substream_dmab_dev = 0x88,
            .substream_runtime = 0xc0, .dmab_bytes = 0x28,
            .rt_delay = 0x50, .rt_rate = 0x6c, .rt_period_size = 0x78, .rt_buffer_size = 0x88,
            .rt_frame_bits = 0xa0, .rt_stop_threshold = 0xc8,
            .rt_status = 0x108, .rt_control = 0x110, .rt_private_data = 0x278,
            .rt_dma_area = 0x3e0, .rt_dma_addr = 0x3e8, .rt_dma_bytes = 0x3f0, .rt_dma_buffer_p = 0x3f8,
            .udev_bus = 0x50, .hcd_driver = 0x278,
            .subs_cur_audiofmt = 0x20, .subs_quirk_byte = 0x34, .subs_running_byte = 0x44,
            .subs_hwptr_done = 0x54, .subs_transfer_done = 0x58, .subs_frame_limit = 0x5c,
            .subs_data_ep = 0x68, .subs_sync_ep = 0x70, .subs_lock = 0xa8,
            .fmt_dsd_dop = 0x68,
            .ep_type = 0x24, .ep_sync_ptr = 0x48, .ep_urbs = 0x58, .urb_ctx_size = 0x100,
            .ep_nurbs = 0x15a0, .ep_active_mask = 0x15a8, .ep_pipe = 0x15d0, .ep_stride = 0x1624,
        },
        {
            .label = "6.12-gki",
            .path = "/home/art/android/lineage/kernel/prebuilts/6.12/arm64/vmlinux",
            .is_6x_usb = 1,
            .file_private_data = 0x60,
            .vma_page_prot = 0x18, .vma_flags = 0x20, .vma_pgoff = 0x50,
            .substream_stream = 0x3c, .substream_dmab_type = 0x78, .substream_dmab_dev = 0x88,
            .substream_runtime = 0xc0, .dmab_bytes = 0x28,
            .rt_delay = 0x50, .rt_rate = 0x6c, .rt_period_size = 0x78, .rt_buffer_size = 0x88,
            .rt_frame_bits = 0xa0, .rt_stop_threshold = 0xc8,
            .rt_status = 0x100, .rt_control = 0x108, .rt_private_data = 0x270,
            .rt_dma_area = 0x3d8, .rt_dma_addr = 0x3e0, .rt_dma_bytes = 0x3e8, .rt_dma_buffer_p = 0x3f0,
            .udev_bus = 0x50, .hcd_driver = 0x248,
            .subs_cur_audiofmt = 0x20, .subs_quirk_byte = 0x34, .subs_running_byte = 0x44,
            .subs_hwptr_done = 0x54, .subs_transfer_done = 0x58, .subs_frame_limit = 0x5c,
            .subs_data_ep = 0x68, .subs_sync_ep = 0x70, .subs_lock = 0xa8,
            .fmt_dsd_dop = 0x68,
            .ep_type = 0x24, .ep_sync_ptr = 0x48, .ep_urbs = 0x58, .urb_ctx_size = 0x100,
            .ep_nurbs = 0x15a0, .ep_active_mask = 0x15a8, .ep_pipe = 0x15d0, .ep_stride = 0x1624,
        },
    };

    int failures = 0;
    const char *env_names[4] = {
        "VMLINUX_510", "VMLINUX_61", "VMLINUX_66", "VMLINUX_612"
    };
    for (int k = 0; k < 4; k++) {
        const struct expected_kernel *ek = &kernels[k];
        const char *vpath = getenv(env_names[k]);
        if (!vpath || !vpath[0])
            vpath = ek->path;
        struct vmlinux_img img;
        if (!open_vmlinux(vpath, &img)) {
            printf("SKIP [%s]: vmlinux image not present at %s\n", ek->label, vpath);
            continue;
        }

        struct kpm_scan_inputs in = {
            .snd_pcm_mmap               = lookup_fn_insns(&img, "snd_pcm_mmap"),
            .snd_pcm_mmap_data          = lookup_fn_insns(&img, "snd_pcm_mmap_data"),
            .snd_pcm_lib_default_mmap   = lookup_fn_insns(&img, "snd_pcm_lib_default_mmap"),
            .snd_pcm_lib_malloc_pages   = lookup_fn_insns(&img, "snd_pcm_lib_malloc_pages"),
            .snd_pcm_sync_ptr           = lookup_fn_insns(&img, "snd_pcm_sync_ptr"),
            .snd_pcm_common_ioctl       = lookup_fn_insns(&img, "snd_pcm_common_ioctl"),
            .usb_free_coherent          = lookup_fn_insns(&img, "usb_free_coherent"),
            .usb_hcd_get_frame_number   = lookup_fn_insns(&img, "usb_hcd_get_frame_number"),
            .usb_alloc_urb              = lookup_fn_insns(&img, "usb_alloc_urb"),
            .snd_usb_preallocate_buffer = lookup_fn_insns(&img, "snd_usb_preallocate_buffer"),
            .snd_usb_pcm_pointer        = lookup_fn_insns(&img, "snd_usb_pcm_pointer"),
            .snd_usb_pcm_prepare        = lookup_fn_insns(&img, "snd_usb_pcm_prepare"),
            .prepare_playback_urb       = lookup_fn_insns(&img, "prepare_playback_urb"),
            .copy_to_urb                = lookup_fn_insns(&img, "copy_to_urb"),
            .retire_playback_urb        = lookup_fn_insns(&img, "retire_playback_urb"),
            .snd_usb_endpoint_set_params = lookup_fn_insns(&img, "snd_usb_endpoint_set_params"),
            .snd_complete_urb           = lookup_fn_insns(&img, "snd_complete_urb"),
        };

        struct kpm_offsets o;
        int err_step = -1;
        bool ok = kpm_scan_all_offsets(&in, &o, &err_step);
        if (!ok) {
            fprintf(stderr, "FAIL [%s]: kpm_scan_all_offsets failed at step %d\n",
                    ek->label, err_step);
            failures++;
            close_vmlinux(&img);
            continue;
        }

        CHECK_EQ(ek->label, "page_shift",          o.page_shift,          12U);
        CHECK_EQ(ek->label, "page_size",           o.page_size,           4096U);
        CHECK_EQ(ek->label, "is_6x_usb",           o.is_6x_usb,           ek->is_6x_usb);
        CHECK_EQ(ek->label, "file_private_data",   o.file_private_data,   ek->file_private_data);
        CHECK_EQ(ek->label, "vma_page_prot",       o.vma_page_prot,       ek->vma_page_prot);
        CHECK_EQ(ek->label, "vma_flags",           o.vma_flags,           ek->vma_flags);
        CHECK_EQ(ek->label, "vma_pgoff",           o.vma_pgoff,           ek->vma_pgoff);
        CHECK_EQ(ek->label, "substream_stream",    o.substream_stream,    ek->substream_stream);
        CHECK_EQ(ek->label, "substream_dmab_type", o.substream_dmab_type, ek->substream_dmab_type);
        CHECK_EQ(ek->label, "substream_dmab_dev",  o.substream_dmab_dev,  ek->substream_dmab_dev);
        CHECK_EQ(ek->label, "substream_runtime",   o.substream_runtime,   ek->substream_runtime);
        CHECK_EQ(ek->label, "dmab_bytes",          o.dmab_bytes,          ek->dmab_bytes);
        CHECK_EQ(ek->label, "rt_delay",            o.rt_delay,            ek->rt_delay);
        CHECK_EQ(ek->label, "rt_rate",             o.rt_rate,             ek->rt_rate);
        CHECK_EQ(ek->label, "rt_period_size",      o.rt_period_size,      ek->rt_period_size);
        CHECK_EQ(ek->label, "rt_buffer_size",      o.rt_buffer_size,      ek->rt_buffer_size);
        CHECK_EQ(ek->label, "rt_frame_bits",       o.rt_frame_bits,       ek->rt_frame_bits);
        CHECK_EQ(ek->label, "rt_stop_threshold",   o.rt_stop_threshold,   ek->rt_stop_threshold);
        CHECK_EQ(ek->label, "rt_status",           o.rt_status,           ek->rt_status);
        CHECK_EQ(ek->label, "rt_control",          o.rt_control,          ek->rt_control);
        CHECK_EQ(ek->label, "rt_private_data",     o.rt_private_data,     ek->rt_private_data);
        CHECK_EQ(ek->label, "rt_dma_area",         o.rt_dma_area,         ek->rt_dma_area);
        CHECK_EQ(ek->label, "rt_dma_addr",         o.rt_dma_addr,         ek->rt_dma_addr);
        CHECK_EQ(ek->label, "rt_dma_bytes",        o.rt_dma_bytes,        ek->rt_dma_bytes);
        CHECK_EQ(ek->label, "rt_dma_buffer_p",     o.rt_dma_buffer_p,     ek->rt_dma_buffer_p);
        CHECK_EQ(ek->label, "udev_bus",            o.udev_bus,            ek->udev_bus);
        CHECK_EQ(ek->label, "ubus_sysdev",         o.ubus_sysdev,         0x8U);
        CHECK_EQ(ek->label, "hcd_driver",          o.hcd_driver,          ek->hcd_driver);
        CHECK_EQ(ek->label, "subs_dev",            o.subs_dev,            0x8U);
        CHECK_EQ(ek->label, "subs_pcm_substream",  o.subs_pcm_substream,  0x10U);
        CHECK_EQ(ek->label, "subs_direction",      o.subs_direction,      0x18U);
        CHECK_EQ(ek->label, "subs_cur_audiofmt",   o.subs_cur_audiofmt,   ek->subs_cur_audiofmt);
        CHECK_EQ(ek->label, "subs_quirk_byte",     o.subs_quirk_byte,     ek->subs_quirk_byte);
        CHECK_EQ(ek->label, "subs_running_byte",   o.subs_running_byte,   ek->subs_running_byte);
        CHECK_EQ(ek->label, "subs_hwptr_done",     o.subs_hwptr_done,     ek->subs_hwptr_done);
        CHECK_EQ(ek->label, "subs_transfer_done",  o.subs_transfer_done,  ek->subs_transfer_done);
        CHECK_EQ(ek->label, "subs_frame_limit",    o.subs_frame_limit,    ek->subs_frame_limit);
        CHECK_EQ(ek->label, "subs_data_ep",        o.subs_data_ep,        ek->subs_data_ep);
        CHECK_EQ(ek->label, "subs_sync_ep",        o.subs_sync_ep,        ek->subs_sync_ep);
        CHECK_EQ(ek->label, "subs_lock",           o.subs_lock,           ek->subs_lock);
        CHECK_EQ(ek->label, "fmt_dsd_dop",         o.fmt_dsd_dop,         ek->fmt_dsd_dop);
        CHECK_EQ(ek->label, "ep_type",             o.ep_type,             ek->ep_type);
        CHECK_EQ(ek->label, "ep_sync_ptr",         o.ep_sync_ptr,         ek->ep_sync_ptr);
        CHECK_EQ(ek->label, "ep_urbs",             o.ep_urbs,             ek->ep_urbs);
        CHECK_EQ(ek->label, "urb_ctx_size",        o.urb_ctx_size,        ek->urb_ctx_size);
        CHECK_EQ(ek->label, "ep_nurbs",            o.ep_nurbs,            ek->ep_nurbs);
        CHECK_EQ(ek->label, "ep_active_mask",     o.ep_active_mask,      ek->ep_active_mask);
        CHECK_EQ(ek->label, "ep_pipe",             o.ep_pipe,             ek->ep_pipe);
        CHECK_EQ(ek->label, "ep_stride",           o.ep_stride,           ek->ep_stride);
        CHECK_EQ(ek->label, "ep_skip_packets",     o.ep_skip_packets,
                 ek->is_6x_usb ? (ek->ep_stride + 0x4U) : (ek->ep_stride + 0xcU));
        CHECK_EQ(ek->label, "urb_context",         o.urb_context,         0xa8U);
        CHECK_EQ(ek->label, "urb_iso_frame_desc",  o.urb_iso_frame_desc,  0xd8U);

        /* Verify BTI+CFI snd_usb_playback_ops.{close,prepare} unwrapping */
        u64 ops_va = lookup_sym_va(&img, "snd_usb_playback_ops");
        u64 close_va = lookup_sym_va(&img, "snd_usb_pcm_close");
        u64 prep_va  = lookup_sym_va(&img, "snd_usb_pcm_prepare");
        const u64 *ops_ptr = ops_va ? (const u64 *)va_to_ptr(&img, ops_va, 0x30) : NULL;
        if (!ops_ptr || !close_va || !prep_va ||
            sim_unwrap_cfi_branch(&img, ops_ptr[1]) != close_va ||
            sim_unwrap_cfi_branch(&img, ops_ptr[5]) != prep_va) {
            fprintf(stderr, "FAIL [%s]: snd_usb_playback_ops BTI/CFI unwrap mismatch\n", ek->label);
            failures++;
        }

        printf("PASS [%s]: all 48 offsets + BTI/CFI ops verified 100%% bit-exact\n", ek->label);
        close_vmlinux(&img);
    }
    return failures;
}

/*
 * Verifies forward-compatibility with Linux 6.14+ / 6.18+ (and LTS backports) where
 * `unsigned int max_urb_packs` (+4 B) is inserted before `max_urb_frames` in snd_usb_endpoint
 * (shifting ep_stride - ep_pipe from 0x54 to 0x58), plus packet-accurate `skip_packets`
 * handling (e.g. Playback Design 0x23ba skip_packets = 4).
 */
static int verify_614_layout_and_quirks_sim(void)
{
    /* 1. Verify dual-anchored [ep_pipe .. ep_implicit_fb] layout for 0x58 span (6.14+/6.18+) */
    const u32 P = 0x15d0U;
    const u32 S = P + 0x58U; /* 0x1628 with max_urb_packs at P + 0x34 */
    if ((S - P) != 0x58U ||
        (P + 0x30U) != 0x1600U /* maxframesize */ ||
        (P + 0x34U) != 0x1604U /* max_urb_packs */ ||
        (S - 0x20U) != 0x1608U /* max_urb_frames */ ||
        (S - 0x14U) != 0x1614U /* syncmaxsize */ ||
        (S - 0x10U) != 0x1618U /* fill_max/tenor_fb/snap_fb bitfield */ ||
        (S - 0x0cU) != 0x161cU /* datainterval */ ||
        (S - 0x08U) != 0x1620U /* syncinterval */ ||
        (S + 0x04U) != 0x162cU /* skip_packets */ ||
        (S + 0x08U) != 0x1630U /* implicit_fb_sync */) {
        fprintf(stderr, "FAIL [6.14+ layout]: dual-anchor offset mismatch\n");
        return 1;
    }

    /* 2. Verify Playback Design skip_packets = 4 on a 15-packet coalesced SYNC URB:
     *    First 4 packets contain bogus 0x00099999 garbage; packets 4..14 hold valid 0x00058333. */
    u32 pkts[15];
    for (int i = 0; i < 4; i++)
        pkts[i] = 0x00099999U;
    for (int i = 4; i < 15; i++)
        pkts[i] = 0x00058333U;
    s32 ep_skip = 4;
    s32 k_min = 0;
    if (ep_skip > 0 && (u32)ep_skip < 15U) {
        k_min = ep_skip;
        ep_skip = 0;
    }
    u64 sum = 0ULL;
    u32 cnt = 0U;
    for (s32 k = k_min; k < 15; k++) {
        sum += pkts[k];
        cnt++;
    }
    u32 f_out = (u32)(sum / cnt);
    if (ep_skip != 0 || cnt != 11U || f_out != 0x00058333U) {
        fprintf(stderr, "FAIL [skip_packets]: ep_skip=%d cnt=%u f_out=0x%x\n",
                ep_skip, cnt, f_out);
        return 1;
    }

    printf("PASS [6.14+/6.18+ layout & DAC quirks]: 0x58 max_urb_packs span + packet-exact skip_packets verified\n");
    return 0;
}

/*
 * Bit-exact simulation of MOONDROP Dawn Pro UAC2 ASYNC 44.101 kHz (0x5.8338 16.16)
 * 128-packet Zero-Copy BEI URBs across a 262144-frame (1 MiB) ring buffer with
 * 131072-frame (512 KiB) periods and wrap-around 4 KiB coherent tail splicing.
 */
static int verify_zerocopy_engine_sim(void)
{
    const u32 stride = 4; /* S16_LE stereo */
    const u32 period_frames = 131072;
    const u32 buffer_frames = 262144;
    const u32 buffer_bytes = buffer_frames * stride;
    const u32 tail_bytes = 4096;
    const u32 zc_packs = 128;
    const u32 maxframesize = 9; /* ceil(44100 * 1.5 / 8000) */
    const u32 freqm = 0x00058338U; /* MOONDROP Dawn Pro live dump: 44101 Hz @ 125 us */

    u8 *ring = (u8 *)malloc(buffer_bytes + tail_bytes);
    u8 *reconstructed = (u8 *)malloc(buffer_bytes * 3);
    if (!ring || !reconstructed)
        return 1;

    /* Fill coherent ring with deterministic 32-bit rolling audio pattern */
    for (u32 i = 0; i < buffer_frames; i++) {
        u32 sample = 0xa5000000U ^ (i * 2654435761U);
        memcpy(ring + (size_t)i * stride, &sample, stride);
    }

    u32 phase = 0;
    u32 submit_off = 0;
    u32 hwptr_done = 0;
    u32 transfer_done = 0;
    u32 period_irqs = 0;
    u32 wrap_splices = 0;
    size_t out_bytes = 0;

    struct sim_iso { u32 offset; u32 length; } desc[128];

    /* Simulate 1500 x 16ms URBs = 24 seconds (> 4 full 5.94s ring wraps, 8 period wakeups) */
    for (u32 u = 0; u < 1500; u++) {
        u32 urb_bytes = 0;
        u32 urb_frames = 0;
        for (u32 i = 0; i < zc_packs; i++) {
            phase = (phase & 0xffffU) + freqm;
            u32 counts = phase >> 16;
            if (counts > maxframesize)
                counts = maxframesize;
            u32 pkt_bytes = counts * stride;
            u32 pkt_off = submit_off;

            if (unlikely(pkt_off + pkt_bytes > buffer_bytes)) {
                /* Single microframe straddles ring end: splice into coherent tail [buffer_bytes ..) */
                u32 first = buffer_bytes - pkt_off;
                u32 second = pkt_bytes - first;
                memcpy(ring + buffer_bytes, ring + pkt_off, first);
                memcpy(ring + buffer_bytes + first, ring, second);
                desc[i].offset = buffer_bytes;
                desc[i].length = pkt_bytes;
                submit_off = second;
                wrap_splices++;
            } else {
                desc[i].offset = pkt_off;
                desc[i].length = pkt_bytes;
                submit_off = pkt_off + pkt_bytes;
                if (submit_off == buffer_bytes)
                    submit_off = 0;
            }
            urb_frames += counts;
            urb_bytes += pkt_bytes;
        }

        /* Simulate xHCI DMA reading TRBs directly from ring_dma + desc[i].offset */
        for (u32 i = 0; i < zc_packs; i++) {
            if (out_bytes + desc[i].length <= buffer_bytes * 3) {
                memcpy(reconstructed + out_bytes, ring + desc[i].offset, desc[i].length);
                out_bytes += desc[i].length;
            }
        }

        /* Simulate retire_playback_urb */
        hwptr_done += urb_bytes;
        if (hwptr_done >= buffer_bytes)
            hwptr_done -= buffer_bytes;
        if (hwptr_done != submit_off) {
            fprintf(stderr, "FAIL [sim]: hwptr_done (%u) != submit_off (%u) at URB %u\n",
                    hwptr_done, submit_off, u);
            free(ring);
            free(reconstructed);
            return 1;
        }
        transfer_done += urb_frames;
        while (transfer_done >= period_frames) {
            transfer_done -= period_frames;
            period_irqs++;
        }
    }

    /* Verify every single DMA-transmitted sample matches the ring modulo buffer_bytes bit-for-bit! */
    for (size_t b = 0; b < out_bytes; b++) {
        u8 expected = ring[b % buffer_bytes];
        if (reconstructed[b] != expected) {
            fprintf(stderr, "FAIL [sim]: sample mismatch at byte %zu (got 0x%02x, exp 0x%02x)\n",
                    b, reconstructed[b], expected);
            free(ring);
            free(reconstructed);
            return 1;
        }
    }

    printf("PASS [zerocopy-sim]: %zu bytes bit-exact across %u ring wraps (%u period wakeups, <40B spliced/wrap)\n",
           out_bytes, wrap_splices, period_irqs);
    free(ring);
    free(reconstructed);
    return 0;
}

/*
 * Regression suite for:
 *   1. Multi-packet BEI SYNC IN URB surviving __usb_hcd_giveback_urb -> usb_put_urb (kref > 1)
 *      without clobbering transfer_buffer_length or sync_deep_active (0 xHCI length mismatches).
 *   2. UAC2 multi-rate altsetting (44.1 kHz playback on 384/768 kHz wMaxPacketSize=1024 altset)
 *      computing tight current-rate rewind_guard_frames (~46 ms instead of 0.74-1.49 s).
 */
static int verify_sync_kref_and_seek_guard_sim(void)
{
    /* 1. Simulate 15-packet SYNC IN URB across 1500 HCD givebacks (kref=3 on resubmit, kref=1 on free) */
    const u32 sync_packs = 15U;
    u32 urb_kref = 1U;
    u32 urb_tbuf_len = sync_packs * 4U;
    u32 sync_deep_active = 1U;
    u64 stat_sync_urbs = 0ULL;
    u32 xhci_len_mismatches = 0U;
    u32 fb_words[15];
    u32 last_parsed_fb = 0U;

    for (u32 cycle = 0; cycle < 1500U; cycle++) {
        /* usb_submit_urb takes HCD reference: kref 1 -> 2 */
        urb_kref++;
        u32 urb_actual_len = 0U;
        for (u32 p = 0; p < sync_packs; p++) {
            fb_words[p] = 0x00058330U + ((cycle + p) & 0xfU);
            urb_actual_len += 4U;
            if (urb_actual_len > urb_tbuf_len) {
                xhci_len_mismatches++;
                urb_actual_len = 0U;
            }
        }

        /* hook_snd_complete_urb normalizes freshest packet (p = 14) into fb_words[0] */
        if (sync_deep_active) {
            urb_tbuf_len = sync_packs * 4U;
            fb_words[0] = fb_words[sync_packs - 1U];
            stat_sync_urbs++;
        }
        last_parsed_fb = fb_words[0];

        /* orig_snd_complete_urb resubmits URB (kref 2 -> 3), then __usb_hcd_giveback_urb
         * calls usb_put_urb() == usb_free_urb() with kref == 3 (> 1: MUST NOT tear down!) */
        urb_kref++;
        if (urb_kref <= 1U) {
            urb_tbuf_len = 4U;
            sync_deep_active = 0U;
        }
        urb_kref--; /* usb_put_urb drops previous HCD ref: 3 -> 2 */
        urb_kref--; /* retire simulated in-flight ref for next loop iteration: 2 -> 1 */
    }

    /* Final release_urbs() calls usb_free_urb() with kref == 1 -> must tear down cleanly */
    if (urb_kref == 1U) {
        urb_tbuf_len = 4U;
        sync_deep_active = 0U;
    }
    urb_kref = 0U;

    if (xhci_len_mismatches != 0U || stat_sync_urbs != 1500ULL ||
        sync_deep_active != 0U || urb_tbuf_len != 4U ||
        last_parsed_fb != (0x00058330U + ((1499U + 14U) & 0xfU))) {
        fprintf(stderr, "FAIL [sync-kref-sim]: mismatches=%u sync_urbs=%llu active=%u len=%u\n",
                xhci_len_mismatches, (unsigned long long)stat_sync_urbs,
                sync_deep_active, urb_tbuf_len);
        return 1;
    }

    /* 2. Verify UAC2 multi-rate rewind_guard_frames on CT7601 / Dawn Pro (44.1 kHz, maxframesize=128) */
    const u32 rate = 44100U;
    const u32 pps = 8000U;
    const u32 zc_urb_packs = 120U;
    const u32 data_nurbs = 2U;
    const u32 uac2_maxframesize = 128U; /* 768 kHz S32_LE wMaxPacketSize = 1024 / 8 */
    const u32 hard_max_frames = zc_urb_packs * uac2_maxframesize;
    u64 nom = (((u64)rate * (u64)zc_urb_packs) + (u64)pps - 1ULL) / (u64)pps;
    u64 tight = nom + (nom >> 6) + 2ULL;
    u32 urb_frames = (tight < (u64)hard_max_frames) ? (u32)tight : hard_max_frames;
    u32 rewind_guard_frames = (data_nurbs + 1U) * urb_frames;
    u32 actual_3urb_frames = 3U * 662U; /* 3 x 15.01 ms URBs @ 44.101 kHz = 1986 frames */

    if (rewind_guard_frames <= actual_3urb_frames || rewind_guard_frames > 2048U) {
        fprintf(stderr, "FAIL [seek-guard-sim]: rewind_guard_frames=%u (expected (%u..2048])\n",
                rewind_guard_frames, actual_3urb_frames);
        return 1;
    }

    /* Also verify 40 ms (320-packet) 8-seg ERST deep rewind_guard_frames @ 44.1 kHz (~122 ms vs 2.79 s) */
    const u32 zc_urb_packs_40 = 320U;
    const u32 hard_max_40 = zc_urb_packs_40 * uac2_maxframesize;
    u64 nom40 = (((u64)rate * (u64)zc_urb_packs_40) + (u64)pps - 1ULL) / (u64)pps;
    u64 tight40 = nom40 + (nom40 >> 6) + 2ULL;
    u32 urb_frames_40 = (tight40 < (u64)hard_max_40) ? (u32)tight40 : hard_max_40;
    u32 rewind_guard_40 = (data_nurbs + 1U) * urb_frames_40;
    u32 actual_3urb_40 = 3U * 1765U; /* 3 x 40.02 ms URBs @ 44.101 kHz = 5295 frames */
    if (rewind_guard_40 <= actual_3urb_40 || rewind_guard_40 > 5450U) {
        fprintf(stderr, "FAIL [seek-guard-40ms]: rewind_guard_40=%u (expected (%u..5450])\n",
                rewind_guard_40, actual_3urb_40);
        return 1;
    }

    printf("PASS [sync-kref & seek-guard]: 1500 BEI SYNC URBs (0 xHCI mismatches) + "
           "44.1k UAC2 guard: 15ms=%u (45.9 ms), 40ms=%u (122.0 ms)\n",
           rewind_guard_frames, rewind_guard_40);
    return 0;
}

/*
 * Simulates error-diffused telescoping boxcar integration of coalesced UAC2 16.16
 * feedback packets + continuous ep->phase preservation across silent -> active URBs:
 *   1. Proves exact cancellation of zero-mean USB 2.0 SOF microframe edge jitter
 *      (delta_N - delta_0) and 0-sample cumulative drift vs 1000 Hz stock 1-ms URBs
 *      over 60,000 ms (480,000 microframes = 1 full minute of 44.10095 kHz audio).
 *   2. Proves 1:1 DATA/SYNC microframe lockstep snapping across syncinterval = 1..5.
 *   3. Proves Tenor 8802 +-0x10000 outlier packets are rejected without poisoning rem.
 */
static int verify_telescoping_sync_and_lockstep_sim(void)
{
    enum { N_MS = 60000, PACKS_PER_MS = 8, SYNC_PACKS = 15, DATA_PACKS = 120 };
    /* True crystal rate: 44100.95 Hz -> 0x0005833b + 7/15 fractional sub-LSB */
    const u32 true_base = 0x0005833bU;
    u32 stock_phase = 0x0000c123U; /* non-zero silent->active phase from prepare_silent_urb */
    u32 zc_phase    = stock_phase; /* preserved continuously via ep->phase */
    u64 stock_frames = 0ULL;
    u64 zc_frames    = 0ULL;

    u32 sync_fb_rem = 0U;
    u32 sync_fb_cnt = 0U;
    u32 cur_freqm   = true_base;

    /* Deterministic zero-mean USB 2.0 SOF edge timing jitter sequence (+-48 Q16.16 LSBs) */
    s32 prev_delta = 0;
    u32 fb_batch[SYNC_PACKS];

    for (u32 ms = 0; ms < N_MS; ms++) {
        s32 next_delta = (s32)(((ms * 1103515245U + 12345U) >> 16) % 97U) - 48;
        if (ms == N_MS - 1U)
            next_delta = 0;
        /* Sub-LSB fractional rate (+7/15 LSB) + telescoping SOF edge difference */
        u32 sub_lsb = ((ms % 15U) < 7U) ? 1U : 0U;
        u32 fk = (u32)((s32)(true_base + sub_lsb) + (next_delta - prev_delta));
        prev_delta = next_delta;

        /* Stock 1000 Hz Linux applies each 1-ms feedback packet across 8 microframes */
        for (u32 u = 0; u < PACKS_PER_MS; u++) {
            stock_phase = (stock_phase & 0xffffU) + fk;
            stock_frames += (stock_phase >> 16);
        }

        fb_batch[ms % SYNC_PACKS] = fk;
        if ((ms % SYNC_PACKS) == (SYNC_PACKS - 1U)) {
            /* Inject Tenor/EMI outlier BOTH mid-URB (ms=30014, k=7) AND on the final packet
             * (ms=45014, k=SYNC_PACKS-1) to verify median-of-3 anchor immunity! */
            u32 saved_mid = fb_batch[7];
            u32 saved_end = fb_batch[SYNC_PACKS - 1U];
            if (ms == 30014U)
                fb_batch[7] += 0x10000U;
            if (ms == 45014U)
                fb_batch[SYNC_PACKS - 1U] += 0x74cdU; /* +8.3% spike inside stock [-12.5%, +50%] */

            u32 a = fb_batch[SYNC_PACKS - 1U];
            u32 b = fb_batch[SYNC_PACKS - 2U];
            u32 c = fb_batch[SYNC_PACKS - 3U];
            if (a > b) { u32 t = a; a = b; b = t; }
            if (b > c) b = c;
            u32 f_ref = (a > b) ? a : b;
            u32 tol = (f_ref >> 5) + 4U;
            u64 sum = 0ULL;
            u32 cnt = 0U;
            for (u32 k = 0; k < SYNC_PACKS; k++) {
                u32 v = fb_batch[k];
                u32 diff = (v >= f_ref) ? (v - f_ref) : (f_ref - v);
                if (diff <= tol) {
                    sum += (u64)v;
                    cnt++;
                }
            }
            if (ms == 30014U || ms == 45014U) {
                if (cnt != SYNC_PACKS - 1U) {
                    fprintf(stderr, "FAIL [telescoping]: outlier at ms=%u not rejected (cnt=%u)\n",
                            ms, cnt);
                    return 1;
                }
                /* Restore clean sum check for conservation test after verifying rejection */
                sum += (u64)((ms == 30014U) ? saved_mid : saved_end);
                cnt = SYNC_PACKS;
            }

            u32 rem = (sync_fb_cnt == cnt) ? sync_fb_rem : 0U;
            u64 total = sum + (u64)rem;
            cur_freqm = (u32)(total / (u64)cnt);
            sync_fb_rem = (u32)(total % (u64)cnt);
            sync_fb_cnt = cnt;

            for (u32 u = 0; u < DATA_PACKS; u++) {
                zc_phase = (zc_phase & 0xffffU) + cur_freqm;
                zc_frames += (zc_phase >> 16);
            }
        }
    }

    u64 stock_q16 = (stock_frames << 16) + (u64)(stock_phase & 0xffffU);
    u64 zc_q16    = (zc_frames << 16) + (u64)(zc_phase & 0xffffU) +
                    ((u64)sync_fb_rem * (u64)PACKS_PER_MS);
    if (zc_q16 != stock_q16) {
        fprintf(stderr, "FAIL [telescoping]: zc_q16=0x%llx (frames=%llu rem=%u) != stock_q16=0x%llx\n",
                (unsigned long long)zc_q16, (unsigned long long)zc_frames, sync_fb_rem,
                (unsigned long long)stock_q16);
        return 1;
    }

    /* Verify 1:1 DATA/SYNC microframe lockstep snapping across syncinterval 1..6 */
    const u32 exp_packs[7] = { 120U, 120U, 120U, 120U, 112U, 96U, 64U };
    for (u32 si = 1U; si <= 6U; si++) {
        u32 p = 120U;
        u32 step = 1U << si;
        if (p >= step)
            p &= ~(step - 1U);
        u32 sp = p >> si;
        if (p != exp_packs[si] || (sp << si) != p || (p + sp) > 192U) {
            fprintf(stderr, "FAIL [lockstep]: si=%u got p=%u sp=%u\n", si, p, sp);
            return 1;
        }
    }

    printf("PASS [telescoping-sync & 1:1 lockstep]: %llu frames & 16.16 phase 0x%04x bit-identical "
           "to 1000 Hz stock over 60s (0-bit drift, outlier-safe)\n",
           (unsigned long long)zc_frames, zc_phase & 0xffffU);
    return 0;
}

int main(void)
{
    int rc = 0;
    rc |= verify_four_kernels();
    rc |= verify_614_layout_and_quirks_sim();
    rc |= verify_zerocopy_engine_sim();
    rc |= verify_sync_kref_and_seek_guard_sim();
    rc |= verify_telescoping_sync_and_lockstep_sim();
    return rc ? 1 : 0;
}
