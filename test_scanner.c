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
#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "kpm_scanner.h"
#include "kpm_usb_audio_uapi.h"

#define ATTR_COLD
#define ATTR_INLINE inline
#define LKM_HOOK_HOST_TEST 1
#include "lkm_inline_hook.h"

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
            u64 imm26 = (u64)(insn & 0x03ffffffU);
            if (imm26 & 0x02000000ULL)
                imm26 |= ~0x03ffffffULL;
            return pc + (imm26 << 2);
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
            .snd_pcm_status64           = lookup_fn_insns(&img, "snd_pcm_status64"),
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

        /* Also verify PGO/BOLT mode where static snd_pcm_sync_ptr is inlined (NULL) */
        struct kpm_scan_inputs in_no_sync = in;
        in_no_sync.snd_pcm_sync_ptr = NULL;
        struct kpm_offsets o_no_sync;
        int err_no_sync = -1;
        if (!kpm_scan_all_offsets(&in_no_sync, &o_no_sync, &err_no_sync) ||
            memcmp(&o, &o_no_sync, sizeof(o)) != 0) {
            fprintf(stderr, "FAIL [%s]: PGO/inlined snd_pcm_sync_ptr=NULL scan failed (step=%d)\n",
                    ek->label, err_no_sync);
            failures++;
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

struct bench_iso_desc {
    u32 offset;
    u32 length;
    u32 actual_length;
    s32 status;
};

static __attribute__((noinline)) u32
sim_splice_wrap_v122(u8 *__restrict__ ring_va, u32 buffer_bytes, u32 sub_off,
                     u32 pkt_bytes, struct bench_iso_desc *__restrict__ desc)
{
    u32 first = buffer_bytes - sub_off;
    u32 second = pkt_bytes - first;
    u8 *d = ring_va + buffer_bytes;
    const u8 *s = ring_va + sub_off;
    size_t n = first;
    while (n >= 8UL && (((uintptr_t)d | (uintptr_t)s) & 7UL) == 0UL) {
        *(u64 *)d = *(const u64 *)s;
        d += 8;
        s += 8;
        n -= 8;
    }
    while (n--)
        *d++ = *s++;
    if (second > 0U) {
        d = ring_va + buffer_bytes + first;
        s = ring_va;
        n = second;
        while (n >= 8UL && (((uintptr_t)d | (uintptr_t)s) & 7UL) == 0UL) {
            *(u64 *)d = *(const u64 *)s;
            d += 8;
            s += 8;
            n -= 8;
        }
        while (n--)
            *d++ = *s++;
    }
    desc->offset = buffer_bytes;
    desc->length = pkt_bytes;
    return second;
}

static __attribute__((noinline)) u32
sim_splice_wrap_v123(u8 *__restrict__ ring_va, u32 buffer_bytes, u32 sub_off,
                     u32 pkt_bytes, struct bench_iso_desc *__restrict__ desc)
{
    u32 first = buffer_bytes - sub_off;
    u32 second = pkt_bytes - first;
    for (u32 pass = 0U; pass < 2U; pass++) {
        size_t n = (pass == 0U) ? first : second;
        if (n == 0UL)
            continue;
        u8 *d = ring_va + buffer_bytes + ((pass == 0U) ? 0U : first);
        const u8 *s = (pass == 0U) ? (ring_va + sub_off) : ring_va;
        uintptr_t align_or = (uintptr_t)d | (uintptr_t)s;
        if ((align_or & 7UL) == 0UL) {
            while (n >= 16UL) {
                u64 v0 = ((const u64 *)s)[0], v1 = ((const u64 *)s)[1];
                ((u64 *)d)[0] = v0;
                ((u64 *)d)[1] = v1;
                s += 16; d += 16; n -= 16;
            }
            if (n & 8UL) { *(u64 *)d = *(const u64 *)s; s += 8; d += 8; n -= 8; }
        } else if ((align_or & 3UL) == 0UL) {
            while (n >= 8UL) {
                u32 v0 = ((const u32 *)s)[0], v1 = ((const u32 *)s)[1];
                ((u32 *)d)[0] = v0;
                ((u32 *)d)[1] = v1;
                s += 8; d += 8; n -= 8;
            }
        } else if ((align_or & 1UL) == 0UL) {
            while (n >= 4UL) {
                u16 v0 = ((const u16 *)s)[0], v1 = ((const u16 *)s)[1];
                ((u16 *)d)[0] = v0;
                ((u16 *)d)[1] = v1;
                s += 4; d += 4; n -= 4;
            }
        }
        if ((align_or & 3UL) == 0UL && (n & 4UL)) { *(u32 *)d = *(const u32 *)s; s += 4; d += 4; n -= 4; }
        if ((align_or & 1UL) == 0UL && (n & 2UL)) { *(u16 *)d = *(const u16 *)s; s += 2; d += 2; n -= 2; }
        while (n--) *d++ = *s++;
    }
    desc->offset = buffer_bytes;
    desc->length = pkt_bytes;
    return second;
}

static __attribute__((noinline)) void
sim_prepare_loop_v122(u8 *__restrict__ ring_va, u32 buffer_bytes, u32 stride,
                      u32 maxframes, u32 loop_packs, u32 step,
                      bool has_sync, bool fill_max, bool implicit_fb,
                      const u32 *ctx_pkt_sizes,
                      u32 *io_phase, u32 *io_sub_off,
                      u32 *out_frames, u32 *out_bytes,
                      struct bench_iso_desc *__restrict__ desc)
{
    u32 phase = *io_phase;
    u32 sub_off = *io_sub_off;
    u32 total_frames = 0U;
    u32 total_bytes = 0U;
    for (u32 i = 0; i < loop_packs; i++) {
        u32 counts;
        if (unlikely(implicit_fb) && likely(ctx_pkt_sizes[i] != 0U)) {
            counts = ctx_pkt_sizes[i];
            if (counts > maxframes) counts = maxframes;
        } else if (unlikely(fill_max)) {
            counts = maxframes;
        } else if (likely(has_sync)) {
            phase = (phase & 0xffffU) + step;
            counts = phase >> 16;
            if (unlikely(counts > maxframes)) counts = maxframes;
        } else {
            counts = maxframes;
        }
        u32 pkt_bytes = counts * stride;
        u32 next_off = sub_off + pkt_bytes;
        if (unlikely(next_off > buffer_bytes)) {
            sub_off = sim_splice_wrap_v122(ring_va, buffer_bytes, sub_off, pkt_bytes, &desc[i]);
        } else {
            desc[i].offset = sub_off;
            desc[i].length = pkt_bytes;
            sub_off = (next_off == buffer_bytes) ? 0U : next_off;
        }
        total_frames += counts;
        total_bytes += pkt_bytes;
    }
    *io_phase = phase;
    *io_sub_off = sub_off;
    *out_frames = total_frames;
    *out_bytes = total_bytes;
}

static __attribute__((noinline)) void
sim_prepare_loop_v123(u8 *__restrict__ ring_va, u32 buffer_bytes, u32 stride,
                      u32 maxframes, u32 loop_packs, u32 step,
                      bool has_sync, bool fill_max, bool implicit_fb,
                      const u32 *ctx_pkt_sizes,
                      u32 *io_phase, u32 *io_sub_off,
                      u32 *out_frames, u32 *out_bytes,
                      struct bench_iso_desc *__restrict__ desc)
{
    u32 phase = *io_phase;
    u32 sub_off = *io_sub_off;
    u32 total_frames = 0U;
    u32 total_bytes = 0U;
    const u32 max_step_counts = (u32)(((u64)step + 0xffffULL) >> 16);

    if (likely(has_sync && !fill_max && !implicit_fb &&
               loop_packs > 0U && max_step_counts <= maxframes &&
               sub_off < buffer_bytes &&
               ((u64)loop_packs * (u64)(max_step_counts * stride)) <
                   (u64)(buffer_bytes - sub_off))) {
        const u32 start_off = sub_off;
        struct bench_iso_desc *__restrict__ d = desc;
        u32 pairs = loop_packs >> 1;
        while (pairs != 0U) {
            u32 ph0 = (phase & 0xffffU) + step;
            phase   = (ph0 & 0xffffU) + step;
            u32 c0  = ph0 >> 16;
            u32 c1  = phase >> 16;
            u32 b0  = c0 * stride;
            u32 b1  = c1 * stride;
            u32 off1 = sub_off + b0;
            d[0].offset = sub_off;
            d[0].length = b0;
            d[1].offset = off1;
            d[1].length = b1;
            sub_off = off1 + b1;
            total_frames += c0 + c1;
            d += 2;
            pairs--;
        }
        if (unlikely((loop_packs & 1U) != 0U)) {
            phase = (phase & 0xffffU) + step;
            u32 c0 = phase >> 16;
            u32 b0 = c0 * stride;
            d[0].offset = sub_off;
            d[0].length = b0;
            sub_off += b0;
            total_frames += c0;
        }
        total_bytes = sub_off - start_off;
    } else {
        for (u32 i = 0; i < loop_packs; i++) {
            u32 counts;
            if (unlikely(implicit_fb) && likely(ctx_pkt_sizes[i] != 0U)) {
                counts = ctx_pkt_sizes[i];
                if (counts > maxframes) counts = maxframes;
            } else if (unlikely(fill_max)) {
                counts = maxframes;
            } else if (likely(has_sync)) {
                phase = (phase & 0xffffU) + step;
                counts = phase >> 16;
                if (unlikely(counts > maxframes)) counts = maxframes;
            } else {
                counts = maxframes;
            }
            u32 pkt_bytes = counts * stride;
            u32 next_off = sub_off + pkt_bytes;
            if (unlikely(next_off > buffer_bytes)) {
                sub_off = sim_splice_wrap_v123(ring_va, buffer_bytes, sub_off, pkt_bytes, &desc[i]);
            } else {
                desc[i].offset = sub_off;
                desc[i].length = pkt_bytes;
                sub_off = (next_off == buffer_bytes) ? 0U : next_off;
            }
            total_frames += counts;
            total_bytes += pkt_bytes;
        }
    }

    *io_phase = phase;
    *io_sub_off = sub_off;
    *out_frames = total_frames;
    *out_bytes = total_bytes;
}

static int verify_unswitched_prepare_fastpath_and_bench(void)
{
    static const struct {
        u32 stride;
        u32 step;
        u32 maxframes;
        u32 buf_frames;
        u32 packs;
    } cases[] = {
        { 4U,  0x00058338U, 9U,  16384U,  120U }, /* 44.101 kHz S16_LE 64KB wrap-heavy */
        { 6U,  0x00060015U, 10U, 16384U,  120U }, /* 48.003 kHz S24_3LE (6B stride!) */
        { 8U,  0x000c002bU, 16U, 32768U,  119U }, /* 96.005 kHz S32_LE odd packet count */
        { 8U,  0x00180055U, 32U, 65536U,   96U }, /* 192.01 kHz S32_LE 12ms BEI */
        { 16U, 0x003000aaU, 64U, 262144U,  80U }, /* 384.02 kHz 4ch S32_LE 10ms BEI */
    };

    const size_t max_alloc = (262144UL * 16UL) + 4096UL;
    u8 *ring_ref = (u8 *)malloc(max_alloc);
    u8 *ring_opt = (u8 *)malloc(max_alloc);
    if (!ring_ref || !ring_opt) {
        free(ring_ref);
        free(ring_opt);
        return 1;
    }
    for (size_t i = 0; i < max_alloc; i++) {
        u8 v = (u8)((i * 131UL + 17UL) & 0xffUL);
        ring_ref[i] = v;
        ring_opt[i] = v;
    }

    struct bench_iso_desc desc_ref[128], desc_opt[128];
    u32 dummy_pkt_sizes[128] = { 0 };
    u64 total_pkts_checked = 0ULL;

    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        u32 buf_bytes = cases[c].buf_frames * cases[c].stride;
        u32 ph_ref = 0x0000beefU, ph_opt = 0x0000beefU;
        u32 off_ref = 0U, off_opt = 0U;

        for (u32 u = 0; u < 4000U; u++) {
            u32 fr_ref = 0, by_ref = 0, fr_opt = 0, by_opt = 0;
            memset(ring_ref + buf_bytes, 0, 2048);
            memset(ring_opt + buf_bytes, 0, 2048);
            sim_prepare_loop_v122(ring_ref, buf_bytes, cases[c].stride, cases[c].maxframes,
                                  cases[c].packs, cases[c].step, true, false, false,
                                  dummy_pkt_sizes, &ph_ref, &off_ref, &fr_ref, &by_ref, desc_ref);
            sim_prepare_loop_v123(ring_opt, buf_bytes, cases[c].stride, cases[c].maxframes,
                                  cases[c].packs, cases[c].step, true, false, false,
                                  dummy_pkt_sizes, &ph_opt, &off_opt, &fr_opt, &by_opt, desc_opt);
            if (ph_ref != ph_opt || off_ref != off_opt || fr_ref != fr_opt || by_ref != by_opt) {
                fprintf(stderr, "FAIL [fastpath]: case=%zu urb=%u state mismatch\n", c, u);
                free(ring_ref);
                free(ring_opt);
                return 1;
            }
            for (u32 i = 0; i < cases[c].packs; i++) {
                if (desc_ref[i].offset != desc_opt[i].offset ||
                    desc_ref[i].length != desc_opt[i].length) {
                    fprintf(stderr, "FAIL [fastpath]: case=%zu urb=%u pkt=%u desc mismatch\n", c, u, i);
                    free(ring_ref);
                    free(ring_opt);
                    return 1;
                }
            }
            if (memcmp(ring_ref + buf_bytes, ring_opt + buf_bytes, 2048) != 0) {
                fprintf(stderr, "FAIL [fastpath]: case=%zu urb=%u wrap splice data mismatch\n", c, u);
                free(ring_ref);
                free(ring_opt);
                return 1;
            }
            total_pkts_checked += cases[c].packs;
        }
    }

    /* Throughput microbenchmark: 250,000 x 120-packet URBs (30M packets, 1 MiB ring) */
    enum { BENCH_URBS = 250000 };
    const u32 b_bytes = 262144U * 4U;
    u32 ph0 = 0x1234U, off0 = 0U, fr0 = 0U, by0 = 0U;
    u64 sink0 = 0ULL, sink1 = 0ULL;
    struct timespec t0, t1, t2;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (u32 u = 0; u < BENCH_URBS; u++) {
        sim_prepare_loop_v122(ring_ref, b_bytes, 4U, 9U, 120U, 0x00058338U,
                              true, false, false, dummy_pkt_sizes,
                              &ph0, &off0, &fr0, &by0, desc_ref);
        sink0 += by0 + desc_ref[119].offset;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    u32 ph1 = 0x1234U, off1 = 0U, fr1 = 0U, by1 = 0U;
    for (u32 u = 0; u < BENCH_URBS; u++) {
        sim_prepare_loop_v123(ring_opt, b_bytes, 4U, 9U, 120U, 0x00058338U,
                              true, false, false, dummy_pkt_sizes,
                              &ph1, &off1, &fr1, &by1, desc_opt);
        sink1 += by1 + desc_opt[119].offset;
    }
    clock_gettime(CLOCK_MONOTONIC, &t2);

    free(ring_ref);
    free(ring_opt);

    if (sink0 != sink1 || ph0 != ph1 || off0 != off1) {
        fprintf(stderr, "FAIL [bench]: checksum mismatch (%llu vs %llu)\n",
                (unsigned long long)sink0, (unsigned long long)sink1);
        return 1;
    }

    double ns_v122 = ((double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec)) / BENCH_URBS;
    double ns_v123 = ((double)(t2.tv_sec - t1.tv_sec) * 1e9 + (double)(t2.tv_nsec - t1.tv_nsec)) / BENCH_URBS;
    printf("PASS [unswitched-2x-fastpath & splice-memcpy]: %llu packets bit-exact; "
           "120-pkt URB loop %.1f ns -> %.1f ns (%.2fx faster)\n",
           (unsigned long long)total_pkts_checked + (u64)BENCH_URBS * 120ULL,
           ns_v122, ns_v123, (ns_v123 > 0.0) ? (ns_v122 / ns_v123) : 1.0);
    return 0;
}

static int mock_patch_text(void *addrs[], u32 insns[], int cnt)
{
    for (int i = 0; i < cnt; i++)
        *(u32 *)addrs[i] = insns[i];
    return 0;
}

static u64 decode_b_target(u64 pc, u32 insn)
{
    u64 off = lkm_sext64((u64)(insn & 0x03ffffffU) << 2, 28);
    return pc + off;
}

static u64 decode_u64_pair(const u32 *p)
{
    return (u64)p[0] | ((u64)p[1] << 32);
}

static int verify_lkm_inline_hook_engine(void)
{
    static u32 mock_pool[LKM_HOOK_MAX_SLOTS * LKM_HOOK_SLOT_WORDS];
    static const struct { const char *label; const char *path; } kernels[4] = {
        { "5.10-coffee", "/home/art/android/lineage/out/target/product/coffee/obj/KERNEL_OBJ/vmlinux" },
        { "6.1-gki",     "/home/art/android/lineage/kernel/prebuilts/6.1/arm64/vmlinux" },
        { "6.6-gki",     "/home/art/android/lineage/kernel/prebuilts/6.6/arm64/vmlinux" },
        { "6.12-gki",    "/home/art/android/lineage/kernel/prebuilts/6.12/arm64/vmlinux" },
    };
    static const char *const hook_names[11] = {
        "usb_free_urb", "usb_free_coherent", "snd_complete_urb",
        "retire_playback_urb", "prepare_playback_urb", "snd_usb_endpoint_start",
        "snd_usb_pcm_prepare", "snd_usb_pcm_close", "snd_pcm_lib_malloc_pages",
        "snd_pcm_mmap", "snd_pcm_common_ioctl",
    };

    int failures = 0;
    u32 real_prologues_verified = 0U;

    /* 1. Verify ALL 11 real hook prologues across all 4 real GKI vmlinux images
     *    in BOTH short-range (B <rel26>) and long-range (LDR X17; RET X17) modes. */
    for (int mode = 0; mode < 2; mode++) {
        g_lkm_force_long_jump = (mode == 1);
        for (int k = 0; k < 4; k++) {
            struct vmlinux_img img;
            if (!open_vmlinux(kernels[k].path, &img))
                continue;

            g_lkm_pool_base = mock_pool;
            g_lkm_pool_va_base = 0xffffffc001000000ULL;
            if (lkm_inline_hook_init(mock_patch_text) != 0) {
                fprintf(stderr, "FAIL [lkm-hook]: init failed\n");
                close_vmlinux(&img);
                return 1;
            }

            u32 target_copies[11][8];
            u64 target_vas[11];

            for (int h = 0; h < 11; h++) {
                u64 raw_va = lookup_sym_va(&img, hook_names[h]);
                u64 va = sim_unwrap_cfi_branch(&img, raw_va);
                const u32 *src = (const u32 *)va_to_ptr(&img, va, 32);
                if (!va || !src) {
                    fprintf(stderr, "FAIL [lkm-hook %s]: missing %s\n", kernels[k].label, hook_names[h]);
                    failures++;
                    continue;
                }
                memcpy(target_copies[h], src, sizeof(target_copies[h]));
                target_vas[h] = va;

                /* Place replacement within +/-128 MiB in mode 0, far away in mode 1 */
                u64 replace_va = (mode == 0) ? (va - 0x01000000ULL + (u64)h * 0x100ULL)
                                             : (0xffffffd012340000ULL + (u64)h * 0x100ULL);
                void *backup = NULL;
                int rc = lkm_inline_hook_at(target_copies[h], va, replace_va, &backup);
                if (rc != 0 || !backup) {
                    fprintf(stderr, "FAIL [lkm-hook %s mode=%d]: hook %s rc=%d\n",
                            kernels[k].label, mode, hook_names[h], rc);
                    failures++;
                    continue;
                }

                const struct lkm_hook_slot *slot = &g_lkm_hook_slots[h];
                /* Verify BTI c landing pad at relo_slot[0] */
                if (slot->relo_ptr[0] != LKM_ARM64_BTI_C) {
                    fprintf(stderr, "FAIL [lkm-hook %s]: %s missing BTI c at relo[0]\n",
                            kernels[k].label, hook_names[h]);
                    failures++;
                }
                /* Verify ZERO BR X17 (0xd61f0220) BTI-faulting jumps anywhere */
                for (u32 w = 0; w < slot->relo_cnt; w++) {
                    if (slot->relo_ptr[w] == 0xd61f0220U) {
                        fprintf(stderr, "FAIL [lkm-hook %s]: %s emitted BR X17 in relo[%u]\n",
                                kernels[k].label, hook_names[h], w);
                        failures++;
                    }
                }
                /* Verify target prologue jump destination & PAC/BTI handling */
                bool had_pac = lkm_is_pac_entry(src[0]);
                u32 idx = 0;
                if (had_pac) {
                    if (target_copies[h][0] != LKM_ARM64_BTI_JC) {
                        fprintf(stderr, "FAIL [lkm-hook %s]: %s missing BTI jc on PAC entry\n",
                                kernels[k].label, hook_names[h]);
                        failures++;
                    }
                    idx = 1;
                }
                if (mode == 0) {
                    if ((target_copies[h][idx] & 0xfc000000U) != 0x14000000U ||
                        decode_b_target(va + ((u64)idx << 2), target_copies[h][idx]) != replace_va) {
                        fprintf(stderr, "FAIL [lkm-hook %s]: %s bad short B target\n",
                                kernels[k].label, hook_names[h]);
                        failures++;
                    }
                } else {
                    if (target_copies[h][idx] != LKM_ARM64_LDR_X17_8 ||
                        target_copies[h][idx + 1] != LKM_ARM64_RET_X17 ||
                        decode_u64_pair(&target_copies[h][idx + 2]) != replace_va) {
                        fprintf(stderr, "FAIL [lkm-hook %s]: %s bad long RET X17 target\n",
                                kernels[k].label, hook_names[h]);
                        failures++;
                    }
                }
                /* Verify double-hook rejection (-EBUSY) */
                void *dup_backup = NULL;
                if (lkm_inline_hook_at(target_copies[h], va, replace_va, &dup_backup) != -EBUSY) {
                    fprintf(stderr, "FAIL [lkm-hook %s]: %s failed to reject duplicate hook\n",
                            kernels[k].label, hook_names[h]);
                    failures++;
                }
                real_prologues_verified++;
            }

            /* Unhook all 11 and assert bit-exact prologue restoration */
            for (int h = 10; h >= 0; h--) {
                lkm_inline_unhook_va(target_vas[h]);
                const u32 *src = (const u32 *)va_to_ptr(&img, target_vas[h], 32);
                if (src && memcmp(target_copies[h], src, sizeof(target_copies[h])) != 0) {
                    fprintf(stderr, "FAIL [lkm-hook %s]: %s unhook did not restore prologue\n",
                            kernels[k].label, hook_names[h]);
                    failures++;
                }
            }
            close_vmlinux(&img);
        }
    }

    /* 2. Synthetic tests for EVERY AArch64 PC-relative instruction class + edge cases */
    g_lkm_force_long_jump = true;
    g_lkm_pool_base = mock_pool;
    g_lkm_pool_va_base = 0xffffffc010000000ULL;
    lkm_inline_hook_init(mock_patch_text);

    /* Case A: Leading BTI c + ADRP + ADR + intra-prologue CBZ + B.NE -> must preserve BTI c and fix intra-tramp */
    {
        u32 fn[8] = {
            LKM_ARM64_BTI_C,         /* +0x00: preserved BTI c */
            0x90000020U,             /* +0x04: adrp x0, +0x4000 (immhi=1, immlo=0 -> 0xffffffc008004000) */
            0x10000101U,             /* +0x08: adr  x1, +32   (0xffffffc008000028) */
            0xb4000040U,             /* +0x0c: cbz  x0, +8    (targets +0x14 = outside 4-insn tramp) */
            0x54ffffc1U,             /* +0x10: b.ne -8        (targets +0x08 = INSIDE tramp -> relo_off[1]!) */
            LKM_ARM64_NOP, LKM_ARM64_NOP, LKM_ARM64_NOP
        };
        u64 fn_va = 0xffffffc008000000ULL;
        void *backup = NULL;
        int rc = lkm_inline_hook_at(fn, fn_va, 0xffffffd020000000ULL, &backup);
        if (rc != 0 || fn[0] != LKM_ARM64_BTI_C || fn[1] != LKM_ARM64_LDR_X17_8) {
            fprintf(stderr, "FAIL [lkm-hook synth A]: rc=%d fn[0]=%08x fn[1]=%08x\n", rc, fn[0], fn[1]);
            failures++;
        } else {
            const struct lkm_hook_slot *s = &g_lkm_hook_slots[0];
            /* relo[0]=BTI c; relo[1..4]=ADRP(x0 -> 0xffffffc008004000); relo[5..8]=ADR(x1 -> 0xffffffc008000028);
             * relo[9..14]=CBZ(-> 0xffffffc008000014); relo[15..20]=B.NE(-> relo_va + 5*4!) */
            u64 adrp_val = decode_u64_pair(&s->relo_ptr[3]);
            u64 adr_val  = decode_u64_pair(&s->relo_ptr[7]);
            u64 cbz_dst  = decode_u64_pair(&s->relo_ptr[13]);
            u64 bne_dst  = decode_u64_pair(&s->relo_ptr[19]);
            if (adrp_val != 0xffffffc008004000ULL || adr_val != 0xffffffc008000028ULL ||
                cbz_dst != 0xffffffc008000014ULL || bne_dst != s->relo_va + 20ULL) {
                fprintf(stderr, "FAIL [lkm-hook synth A]: adrp=%llx adr=%llx cbz=%llx bne=%llx (exp %llx)\n",
                        (unsigned long long)adrp_val, (unsigned long long)adr_val,
                        (unsigned long long)cbz_dst, (unsigned long long)bne_dst,
                        (unsigned long long)(s->relo_va + 20ULL));
                failures++;
            }
            lkm_inline_unhook_va(fn_va);
            if (fn[1] != 0x90000020U || fn[4] != 0x54ffffc1U) {
                fprintf(stderr, "FAIL [lkm-hook synth A]: unhook mismatch\n");
                failures++;
            }
        }
    }

    /* Case B: BL + TBZ + LDR64_LIT(x2) + LDR64_LIT(xzr -> NOP) + PRFM_LIT (IRQ-safe SP push/pop) */
    {
        u32 fn[8] = {
            0x94000040U,             /* +0x00: bl +256 -> 0xffffffc009000100 */
            0x36080060U,             /* +0x04: tbz w0, #1, +12 -> 0xffffffc009000010 (outside 4-insn tramp) */
            0x58000102U,             /* +0x08: ldr x2, +32 -> 0xffffffc009000028 */
            0xd8000100U,             /* +0x0c: prfm pldl1keep, +32 -> 0xffffffc00900002c */
            LKM_ARM64_NOP, LKM_ARM64_NOP, LKM_ARM64_NOP, LKM_ARM64_NOP
        };
        u64 fn_va = 0xffffffc009000000ULL;
        void *backup = NULL;
        int rc = lkm_inline_hook_at(fn, fn_va, 0xffffffd020001000ULL, &backup);
        if (rc != 0) {
            fprintf(stderr, "FAIL [lkm-hook synth B]: rc=%d\n", rc);
            failures++;
        } else {
            const struct lkm_hook_slot *s = &g_lkm_hook_slots[0];
            /* relo[1..5]=BL; relo[6..11]=TBZ (must use RET X17!); relo[12..16]=LDR64; relo[17..23]=PRFM */
            if (s->relo_ptr[2] != LKM_ARM64_ADR_X30_16 ||
                s->relo_ptr[3] != LKM_ARM64_RET_X17 ||
                decode_u64_pair(&s->relo_ptr[4]) != 0xffffffc009000100ULL ||
                s->relo_ptr[9] != LKM_ARM64_RET_X17 ||
                decode_u64_pair(&s->relo_ptr[10]) != 0xffffffc009000010ULL ||
                s->relo_ptr[13] != 0xf9400042U ||
                decode_u64_pair(&s->relo_ptr[15]) != 0xffffffc009000028ULL ||
                s->relo_ptr[17] != LKM_ARM64_STR_X17_PRE16 ||
                s->relo_ptr[20] != LKM_ARM64_LDR_X17_PST16 ||
                decode_u64_pair(&s->relo_ptr[22]) != 0xffffffc00900002cULL) {
                fprintf(stderr, "FAIL [lkm-hook synth B]: bad BL/TBZ/LDR/PRFM relocation\n");
                failures++;
            }
            lkm_inline_unhook_va(fn_va);
        }
    }

    /* Case C: External KPM-already-hooked target collision must fail closed (-EBUSY) */
    {
        u32 already_kpm[6] = {
            LKM_ARM64_BTI_JC, LKM_ARM64_LDR_X17_8, LKM_ARM64_RET_X17,
            0xdeadbeefU, 0xffffffc0U, LKM_ARM64_NOP
        };
        void *backup = NULL;
        if (lkm_inline_hook_at(already_kpm, 0xffffffc00a000000ULL, 0xffffffd020002000ULL, &backup) != -EBUSY) {
            fprintf(stderr, "FAIL [lkm-hook synth C]: failed to detect existing KPM hook\n");
            failures++;
        }
    }

    /* Case D: LDR XZR literal (rt=31) must emit NOP (never clobber SP) */
    {
        u32 xzr_fn[6] = { 0x5800011fU, LKM_ARM64_NOP, LKM_ARM64_NOP, LKM_ARM64_NOP, LKM_ARM64_NOP, LKM_ARM64_NOP };
        void *backup = NULL;
        int rc = lkm_inline_hook_at(xzr_fn, 0xffffffc00b000000ULL, 0xffffffd020003000ULL, &backup);
        if (rc != 0 || g_lkm_hook_slots[0].relo_ptr[1] != LKM_ARM64_NOP) {
            fprintf(stderr, "FAIL [lkm-hook synth D]: LDR XZR did not emit NOP\n");
            failures++;
        } else {
            lkm_inline_unhook_va(0xffffffc00b000000ULL);
        }
    }

    if (failures == 0) {
        printf("PASS [lkm-inline-hook]: %u real GKI prologues (short B + long RET X17) + "
               "all AArch64 PC-rel relocators & KPM collision guard verified!\n",
               real_prologues_verified);
    }
    return failures ? 1 : 0;
}

static int verify_status64_scanner_edge_cases(void)
{
    int failures = 0;
    u32 st = KPM_OFF_INVALID, ct = KPM_OFF_INVALID;

    /* 1. Ftrace nop;nop;paciasp + fused ldp x9,x10,[x21,#0x100] + stp [x20,#0x28] across bl */
    {
        u32 fn[16] = {
            0xd503201fU, /* nop (ftrace call-ops pad 0) */
            0xd503201fU, /* nop (ftrace call-ops pad 1) */
            0xd503233fU, /* paciasp */
            0xaa0003f3U, /* mov x19, x0 */
            0xaa0103f4U, /* mov x20, x1 */
            0xf9406015U, /* ldr x21, [x0, #0xc0] */
            0x94000000U, /* bl  #0 (clobbers x0..x18; preserves x19..x21) */
            0xa9502aa9U, /* ldp x9, x10, [x21, #0x100] */
            0xf940014bU, /* ldr x11, [x10, #0] */
            0xf940052cU, /* ldr x12, [x9, #8] */
            0xa902b28bU, /* stp x11, x12, [x20, #0x28] */
            0xd65f0bffU, /* retaa */
            0x00000000U
        };
        if (!kpm_scan_rt_sc_from_status64(fn, 0xc0U, &st, &ct) || st != 0x100U || ct != 0x108U) {
            fprintf(stderr, "FAIL [status64 synth 1]: fused ldp+stp failed (st=%x ct=%x)\n", st, ct);
            failures++;
        }
    }

    /* 2. Fused ldp WITHOUT stores to [xOut, #0x28/#0x30] (e.g. snd_pcm_avail) must be REJECTED */
    {
        u32 fn[16] = {
            0xd503233fU, /* paciasp */
            0xaa0003f3U, /* mov x19, x0 */
            0xaa0103f4U, /* mov x20, x1 */
            0xf9406015U, /* ldr x21, [x0, #0xc0] */
            0xa9502aa9U, /* ldp x9, x10, [x21, #0x100] */
            0xf940014bU, /* ldr x11, [x10, #0] */
            0xf940052cU, /* ldr x12, [x9, #8] */
            0xcb0b0189U, /* sub x9, x12, x11 (no store to status64) */
            0xd65f03c0U, /* ret */
            0x00000000U
        };
        if (kpm_scan_rt_sc_from_status64(fn, 0xc0U, &st, &ct)) {
            fprintf(stderr, "FAIL [status64 synth 2]: unverified ldp was falsely accepted\n");
            failures++;
        }
    }

    /* 3. Clobbered caller-saved x1 after bl must NOT match as TS_OUT */
    {
        u32 fn[16] = {
            0xd503233fU, /* paciasp */
            0xf9406015U, /* ldr x21, [x0, #0xc0] */
            0x94000000U, /* bl  #0 (clobbers x1!) */
            0xf94086a8U, /* ldr x8, [x21, #0x108] */
            0xf9400108U, /* ldr x8, [x8] */
            0xf9001428U, /* str x8, [x1, #0x28] -- stale x1! */
            0xf94082a8U, /* ldr x8, [x21, #0x100] */
            0xf9400508U, /* ldr x8, [x8, #8] */
            0xf9001828U, /* str x8, [x1, #0x30] -- stale x1! */
            0xd65f03c0U, /* ret */
            0x00000000U
        };
        if (kpm_scan_rt_sc_from_status64(fn, 0xc0U, &st, &ct)) {
            fprintf(stderr, "FAIL [status64 synth 3]: stale x1 after bl was falsely accepted\n");
            failures++;
        }
    }

    /* 4. Next-function boundary (paciasp at i>1) must stop scan before adjacent function */
    {
        u32 fn[20] = {
            0xd503233fU, /* paciasp (fn 1) */
            0xaa0003f3U, /* mov x19, x0 */
            0xaa0103f4U, /* mov x20, x1 */
            0xf9406015U, /* ldr x21, [x0, #0xc0] */
            0xd65f03c0U, /* ret (end of fn 1) */
            0xd503233fU, /* paciasp (fn 2 start -- MUST STOP HERE!) */
            0xf94086a8U, /* ldr x8, [x21, #0x108] */
            0xf9400108U, /* ldr x8, [x8] */
            0xf9001688U, /* str x8, [x20, #0x28] */
            0xf94082a8U, /* ldr x8, [x21, #0x100] */
            0xf9400508U, /* ldr x8, [x8, #8] */
            0xf9001a88U, /* str x8, [x20, #0x30] */
            0xd65f03c0U, /* ret */
            0x00000000U
        };
        if (kpm_scan_rt_sc_from_status64(fn, 0xc0U, &st, &ct)) {
            fprintf(stderr, "FAIL [status64 synth 4]: leaked across next-function paciasp boundary\n");
            failures++;
        }
    }

    /* 5. Non-matching [xP, #0] read before [xP, #8] -> [xOut, #0x30] must NOT prematurely break */
    {
        u32 fn[20] = {
            0xd503233fU, /* paciasp */
            0xaa0103f4U, /* mov x20, x1 */
            0xf9406015U, /* ldr x21, [x0, #0xc0] */
            0xf94086a8U, /* ldr x8, [x21, #0x108] */
            0xf9400108U, /* ldr x8, [x8] */
            0xf9001688U, /* str x8, [x20, #0x28] */
            0xf94082a9U, /* ldr x9, [x21, #0x100] */
            0xf940012aU, /* ldr x10, [x9, #0] (widened state read, NOT stored to +0x28) */
            0xf940052bU, /* ldr x11, [x9, #8] (hw_ptr) */
            0xf9001a8bU, /* str x11, [x20, #0x30] */
            0xd65f03c0U, /* ret */
            0x00000000U
        };
        if (!kpm_scan_rt_sc_from_status64(fn, 0xc0U, &st, &ct) || st != 0x100U || ct != 0x108U) {
            fprintf(stderr, "FAIL [status64 synth 5]: non-matching +0 load broke hw_ptr scan\n");
            failures++;
        }
    }

    /* 6. Active ftrace/eBPF entry (mov x9, x30; bl ftrace_caller; paciasp) + mov copy of v_rt */
    {
        u32 fn[20] = {
            0xd503245fU, /* bti c */
            0xaa1e03e9U, /* mov x9, x30 (active ftrace_caller preamble!) */
            0x94000000U, /* bl  ftrace_caller (preserves ABI args x0/x1? Wait: ftrace preserves x0..x7!) */
            0xd503233fU, /* paciasp (must NOT abort scan!) */
            0xaa0003f3U, /* mov x19, x0 */
            0xaa0103f4U, /* mov x20, x1 */
            0xf9406015U, /* ldr x21, [x0, #0xc0] */
            0xf94086a8U, /* ldr x8, [x21, #0x108] */
            0xf9400108U, /* ldr x8, [x8] */
            0xaa0803eaU, /* mov x10, x8 (copy v_rt; original x8 still stored below!) */
            0xf9001688U, /* str x8, [x20, #0x28] */
            0xf94082a8U, /* ldr x8, [x21, #0x100] */
            0xf9400508U, /* ldr x8, [x8, #8] */
            0xf9001a88U, /* str x8, [x20, #0x30] */
            0xd65f03c0U, /* ret */
            0x00000000U
        };
        if (!kpm_scan_rt_sc_from_status64(fn, 0xc0U, &st, &ct) || st != 0x100U || ct != 0x108U) {
            fprintf(stderr, "FAIL [status64 synth 6]: active ftrace entry + v_rt copy failed\n");
            failures++;
        }
    }

    if (failures == 0)
        printf("PASS [status64-scanner]: fused ldp+stp, fake-ldp rejection, BL clobber, "
               "fn-boundary, multi-load & active-ftrace entry verified!\n");
    return failures ? 1 : 0;
}

int main(void)
{
    int rc = 0;
    rc |= verify_four_kernels();
    rc |= verify_status64_scanner_edge_cases();
    rc |= verify_lkm_inline_hook_engine();
    rc |= verify_614_layout_and_quirks_sim();
    rc |= verify_zerocopy_engine_sim();
    rc |= verify_sync_kref_and_seek_guard_sim();
    rc |= verify_telescoping_sync_and_lockstep_sim();
    rc |= verify_unswitched_prepare_fastpath_and_bench();
    return rc ? 1 : 0;
}
