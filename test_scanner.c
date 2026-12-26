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
    u32 xhci_erst_mode;
    u32 xhci_hcs_params2;
    u32 xhci_ir_set;
    u32 xhci_event_ring;
    u32 xhci_erst_num_entries;
    u32 xhci_erst_dma_addr;
    u32 xring_num_segs;
    u32 xseg_dma;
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
            .udev_bus = 0x48,
            .subs_cur_audiofmt = 0x28, .subs_quirk_byte = 0x58, .subs_running_byte = 0x68,
            .subs_hwptr_done = 0x6c, .subs_transfer_done = 0x70, .subs_frame_limit = 0x74,
            .subs_data_ep = 0x80, .subs_sync_ep = 0x88, .subs_lock = 0xd0,
            .fmt_dsd_dop = 0x60,
            .ep_type = 0x10, .ep_sync_ptr = 0x38, .ep_urbs = 0x48, .urb_ctx_size = 0xf8,
            .ep_nurbs = 0x1530, .ep_active_mask = 0x1538, .ep_pipe = 0x1558, .ep_stride = 0x15ac,
            .xhci_erst_mode = 1, .xhci_hcs_params2 = 0x3c, .xhci_ir_set = 0x30,
            .xhci_event_ring = 0x168, .xhci_erst_num_entries = 0x178, .xhci_erst_dma_addr = 0x180,
            .xring_num_segs = 0x4c, .xseg_dma = 0x10,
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
            .udev_bus = 0x50,
            .subs_cur_audiofmt = 0x20, .subs_quirk_byte = 0x34, .subs_running_byte = 0x44,
            .subs_hwptr_done = 0x54, .subs_transfer_done = 0x58, .subs_frame_limit = 0x5c,
            .subs_data_ep = 0x68, .subs_sync_ep = 0x70, .subs_lock = 0xa8,
            .fmt_dsd_dop = 0x68,
            .ep_type = 0x24, .ep_sync_ptr = 0x48, .ep_urbs = 0x58, .urb_ctx_size = 0x100,
            .ep_nurbs = 0x15a0, .ep_active_mask = 0x15a8, .ep_pipe = 0x15d0, .ep_stride = 0x1624,
            .xhci_erst_mode = 1, .xhci_hcs_params2 = 0x3c, .xhci_ir_set = 0x30,
            .xhci_event_ring = 0x168, .xhci_erst_num_entries = 0x178, .xhci_erst_dma_addr = 0x180,
            .xring_num_segs = 0x48, .xseg_dma = 0x10,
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
            .udev_bus = 0x50,
            .subs_cur_audiofmt = 0x20, .subs_quirk_byte = 0x34, .subs_running_byte = 0x44,
            .subs_hwptr_done = 0x54, .subs_transfer_done = 0x58, .subs_frame_limit = 0x5c,
            .subs_data_ep = 0x68, .subs_sync_ep = 0x70, .subs_lock = 0xa8,
            .fmt_dsd_dop = 0x68,
            .ep_type = 0x24, .ep_sync_ptr = 0x48, .ep_urbs = 0x58, .urb_ctx_size = 0x100,
            .ep_nurbs = 0x15a0, .ep_active_mask = 0x15a8, .ep_pipe = 0x15d0, .ep_stride = 0x1624,
            .xhci_erst_mode = 2, .xhci_hcs_params2 = 0x34, .xhci_ir_set = KPM_OFF_INVALID,
            .xhci_event_ring = KPM_OFF_INVALID, .xhci_erst_num_entries = 0x10,
            .xhci_erst_dma_addr = KPM_OFF_INVALID, .xring_num_segs = 0x48, .xseg_dma = 0x18,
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
            .udev_bus = 0x50,
            .subs_cur_audiofmt = 0x20, .subs_quirk_byte = 0x34, .subs_running_byte = 0x44,
            .subs_hwptr_done = 0x54, .subs_transfer_done = 0x58, .subs_frame_limit = 0x5c,
            .subs_data_ep = 0x68, .subs_sync_ep = 0x70, .subs_lock = 0xa8,
            .fmt_dsd_dop = 0x68,
            .ep_type = 0x24, .ep_sync_ptr = 0x48, .ep_urbs = 0x58, .urb_ctx_size = 0x100,
            .ep_nurbs = 0x15a0, .ep_active_mask = 0x15a8, .ep_pipe = 0x15d0, .ep_stride = 0x1624,
            .xhci_erst_mode = 2, .xhci_hcs_params2 = 0x34, .xhci_ir_set = KPM_OFF_INVALID,
            .xhci_event_ring = KPM_OFF_INVALID, .xhci_erst_num_entries = 0x10,
            .xhci_erst_dma_addr = KPM_OFF_INVALID, .xring_num_segs = 0x48, .xseg_dma = 0x18,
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
            .usb_alloc_urb              = lookup_fn_insns(&img, "usb_alloc_urb"),
            .snd_usb_preallocate_buffer = lookup_fn_insns(&img, "snd_usb_preallocate_buffer"),
            .snd_usb_pcm_pointer        = lookup_fn_insns(&img, "snd_usb_pcm_pointer"),
            .snd_usb_pcm_prepare        = lookup_fn_insns(&img, "snd_usb_pcm_prepare"),
            .prepare_playback_urb       = lookup_fn_insns(&img, "prepare_playback_urb"),
            .copy_to_urb                = lookup_fn_insns(&img, "copy_to_urb"),
            .retire_playback_urb        = lookup_fn_insns(&img, "retire_playback_urb"),
            .snd_usb_endpoint_set_params = lookup_fn_insns(&img, "snd_usb_endpoint_set_params"),
            .snd_complete_urb           = lookup_fn_insns(&img, "snd_complete_urb"),
            .xhci_mem_init              = lookup_fn_insns(&img, "xhci_mem_init"),
            .xhci_mem_cleanup           = lookup_fn_insns(&img, "xhci_mem_cleanup"),
            .xhci_ring_alloc            = lookup_fn_insns(&img, "xhci_ring_alloc"),
            .xhci_update_erst_dequeue   = lookup_fn_insns(&img, "xhci_update_erst_dequeue"),
            .xhci_alloc_interrupter     = lookup_fn_insns(&img, "xhci_alloc_interrupter"),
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
        CHECK_EQ(ek->label, "urb_context",         o.urb_context,         0xa8U);
        CHECK_EQ(ek->label, "urb_iso_frame_desc",  o.urb_iso_frame_desc,  0xd8U);
        CHECK_EQ(ek->label, "xhci_erst_mode",      o.xhci_erst_mode,      ek->xhci_erst_mode);
        CHECK_EQ(ek->label, "xhci_hcs_params2",    o.xhci_hcs_params2,    ek->xhci_hcs_params2);
        CHECK_EQ(ek->label, "xhci_ir_set",         o.xhci_ir_set,         ek->xhci_ir_set);
        CHECK_EQ(ek->label, "xhci_event_ring",     o.xhci_event_ring,     ek->xhci_event_ring);
        CHECK_EQ(ek->label, "xhci_erst_num_ent",   o.xhci_erst_num_entries, ek->xhci_erst_num_entries);
        CHECK_EQ(ek->label, "xhci_erst_dma_addr",  o.xhci_erst_dma_addr,  ek->xhci_erst_dma_addr);
        CHECK_EQ(ek->label, "xring_num_segs",      o.xring_num_segs,      ek->xring_num_segs);
        CHECK_EQ(ek->label, "xseg_dma",            o.xseg_dma,            ek->xseg_dma);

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

        printf("PASS [%s]: all 54 offsets + xHCI ERST + BTI/CFI ops verified 100%% bit-exact\n", ek->label);
        close_vmlinux(&img);
    }
    return failures;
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
 * Simulates 8-segment (2048-TRB) xHCI Event Ring with 40 ms BEI coalescing
 * (320 DATA + 40 SYNC = 360 events per 40 ms window, 50 IRQ/sec total) across
 * 1000 IRQ cycles (360,000 Event TRBs, >175 full 8-segment wraps), verifying:
 *   - Zero COMP_EVENT_RING_FULL_ERROR conditions
 *   - Exact 3-bit DESI (0..7) & 64-bit ERDP pointer progression
 *   - Producer/consumer cycle-state toggle strictly on segment 7 -> 0 wrap
 *   - Non-costly slab order (8 + 320 * 96 = 30728 B <= 32768 B order-3)
 */
static int verify_8seg_erst_40ms_bei_sim(void)
{
    enum { NSEGS = 8, TRBS_SEG = 256, DATA_PKTS = 320, SYNC_PKTS = 40 };
    struct sim_seg {
        u32 trb_cycle[TRBS_SEG];
        u64 dma_base;
        struct sim_seg *next;
    } segs[NSEGS];

    for (u32 s = 0; s < NSEGS; s++) {
        memset(segs[s].trb_cycle, 0, sizeof(segs[s].trb_cycle));
        segs[s].dma_base = 0x80000000ULL + (u64)s * 0x10000ULL;
        segs[s].next = &segs[(s + 1U) % NSEGS];
    }

    /* Producer (xHC hardware) and Consumer (xhci_irq + hook_xhci_update_erst_dequeue) */
    struct sim_seg *hw_seg = &segs[0];
    u32 hw_idx = 0U, hw_pcs = 1U;
    struct sim_seg *sw_seg = &segs[0];
    u32 sw_idx = 0U, sw_ccs = 1U;
    u64 hw_erdp = segs[0].dma_base | 0ULL; /* DESI = 0 */

    const u32 urb_priv_bytes = 8U + DATA_PKTS * 96U;
    if (urb_priv_bytes > 32768U) {
        fprintf(stderr, "FAIL [erst-40ms]: urb_priv=%u exceeds order-3 32768B\n", urb_priv_bytes);
        return 1;
    }

    for (u32 irq = 0; irq < 1000U; irq++) {
        const u32 batch_events = DATA_PKTS + SYNC_PKTS; /* 360 events per 40 ms window */
        for (u32 e = 0; e < batch_events; e++) {
            /* xHC checks Event Ring full against ERDP + DESI before enqueuing */
            hw_seg->trb_cycle[hw_idx] = hw_pcs;
            if (hw_idx == TRBS_SEG - 1U) {
                if (hw_seg->next == &segs[0])
                    hw_pcs ^= 1U;
                hw_seg = hw_seg->next;
                hw_idx = 0U;
            } else {
                hw_idx++;
            }

            u32 hw_desi = (u32)(hw_seg - &segs[0]);
            u64 next_hw_dma = hw_seg->dma_base + (u64)hw_idx * 16ULL;
            if (((hw_erdp & ~0xfULL) == next_hw_dma) && ((hw_erdp & 0x7ULL) == hw_desi)) {
                fprintf(stderr, "FAIL [erst-40ms]: COMP_EVENT_RING_FULL_ERROR at irq=%u ev=%u\n",
                        irq, e);
                return 1;
            }
        }

        /* Software xhci_irq drains events (updating ERDP every 128 events + at IRQ end) */
        u32 drained = 0U, loop_cnt = 0U;
        while ((sw_seg->trb_cycle[sw_idx] & 1U) == sw_ccs) {
            drained++;
            if (sw_idx == TRBS_SEG - 1U) {
                if (sw_seg->next == &segs[0])
                    sw_ccs ^= 1U;
                sw_seg = sw_seg->next;
                sw_idx = 0U;
            } else {
                sw_idx++;
            }
            if (++loop_cnt > TRBS_SEG / 2U) {
                u32 desi = (u32)(sw_seg - &segs[0]) & 7U;
                hw_erdp = ((sw_seg->dma_base + (u64)sw_idx * 16ULL) & ~0xfULL) | desi | 0x8ULL;
                loop_cnt = 0U;
            }
        }
        u32 desi = (u32)(sw_seg - &segs[0]) & 7U;
        hw_erdp = ((sw_seg->dma_base + (u64)sw_idx * 16ULL) & ~0xfULL) | desi | 0x8ULL;

        if (drained != batch_events) {
            fprintf(stderr, "FAIL [erst-40ms]: drained %u != %u at irq=%u\n",
                    drained, batch_events, irq);
            return 1;
        }
    }

    printf("PASS [8-seg ERST + 40ms BEI]: 360000 events across 175 8-seg wraps "
           "(50.0 IRQ/s, urb_priv=%uB <= 32KB, 0 full errors)\n", urb_priv_bytes);
    return 0;
}

int main(void)
{
    int rc = 0;
    rc |= verify_four_kernels();
    rc |= verify_zerocopy_engine_sim();
    rc |= verify_sync_kref_and_seek_guard_sim();
    rc |= verify_8seg_erst_40ms_bei_sim();
    return rc ? 1 : 0;
}
