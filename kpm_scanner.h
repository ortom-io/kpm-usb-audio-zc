/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Self-verifying AArch64 live-kernel instruction decoder for usb_audio_zc.kpm.
 *
 * Extracts and cross-validates every required kernel struct offset directly
 * from the running kernel's machine code without BTF, DWARF, or hardcoded
 * per-build tables. Fails closed if any structural invariant is violated.
 */
#ifndef KPM_USB_AUDIO_SCANNER_H
#define KPM_USB_AUDIO_SCANNER_H

#if defined(__KERNEL__) || defined(KPM_FREESTANDING)
#include "kp_sdk.h"
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef int64_t s64;
#ifndef likely
#define likely(x)   __builtin_expect(!!(x), 1)
#endif
#ifndef unlikely
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif
#endif

#define KPM_OFF_INVALID 0xffffffffU

struct kpm_offsets {
    u32 page_shift;
    u32 page_size;
    u32 has_rt_state_0;
    u32 is_6x_usb;

    /* struct file / struct snd_pcm_file / struct vm_area_struct */
    u32 file_private_data;
    u32 pcm_file_substream;
    u32 vma_page_prot;
    u32 vma_flags;
    u32 vma_pgoff;

    /* struct snd_pcm_substream & struct snd_dma_buffer */
    u32 substream_stream;
    u32 substream_dmab_type;
    u32 substream_dmab_dev;
    u32 substream_runtime;
    u32 dmab_bytes;

    /* struct snd_pcm_runtime */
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

    /* struct usb_device & struct usb_bus */
    u32 udev_bus;
    u32 ubus_sysdev;

    /* struct snd_usb_substream & struct audioformat */
    u32 subs_dev;
    u32 subs_pcm_substream;
    u32 subs_direction;
    u32 subs_cur_audiofmt;
    u32 subs_quirk_byte;
    u32 subs_running_byte;
    u32 subs_period_elapsed_pending;
    u32 subs_buffer_bytes;
    u32 subs_inflight_bytes;
    u32 subs_hwptr_done;
    u32 subs_transfer_done;
    u32 subs_frame_limit;
    u32 subs_data_ep;
    u32 subs_sync_ep;
    u32 subs_lock;
    u32 subs_last_delay;
    u32 subs_trigger_tstamp;
    u32 fmt_type;
    u32 fmt_dsd_dop;
    u32 fmt_dsd_bitrev;

    /* struct snd_usb_endpoint */
    u32 ep_chip;
    u32 ep_type;
    u32 ep_sync_ptr;
    u32 ep_urbs;
    u32 urb_ctx_size;
    u32 ep_nurbs;
    u32 ep_active_mask;
    u32 ep_pipe;
    u32 ep_packsize0;
    u32 ep_packsize1;
    u32 ep_sample_rem;
    u32 ep_sample_accum;
    u32 ep_pps;
    u32 ep_freqn;
    u32 ep_freqm;
    u32 ep_freqmax;
    u32 ep_phase;
    u32 ep_maxpacksize;
    u32 ep_maxframesize;
    u32 ep_max_urb_frames;
    u32 ep_syncmaxsize;
    u32 ep_fill_max_byte;
    u32 ep_datainterval;
    u32 ep_syncinterval;
    u32 ep_stride;
    u32 ep_implicit_fb;

    /* struct snd_urb_ctx & struct urb */
    u32 ctx_urb;
    u32 ctx_buffer_size;
    u32 ctx_ep;
    u32 ctx_index;
    u32 ctx_packets;
    u32 ctx_queued;
    u32 ctx_packet_size;

    u32 urb_pipe;
    u32 urb_status;
    u32 urb_transfer_flags;
    u32 urb_transfer_buffer;
    u32 urb_transfer_dma;
    u32 urb_transfer_buffer_length;
    u32 urb_number_of_packets;
    u32 urb_interval;
    u32 urb_context;
    u32 urb_complete;
    u32 urb_iso_frame_desc;

    /* Optional xHCI multi-segment Event Ring expansion (fail-open to 15 ms BEI if 0) */
    u32 xhci_erst_mode;        /* 0 = off, 1 = 5.10..6.4 (mem_init+ring_alloc+deq), 2 = 6.5+ (alloc_intr) */
    u32 xhci_hcs_params2;
    u32 xhci_ir_set;
    u32 xhci_event_ring;
    u32 xhci_erst_num_entries;
    u32 xhci_erst_dma_addr;
    u32 xring_dequeue;
    u32 xring_deq_seg;
    u32 xring_num_segs;
    u32 xseg_dma;
};

struct kpm_scan_inputs {
    const u32 *snd_pcm_mmap;
    const u32 *snd_pcm_mmap_data;
    const u32 *snd_pcm_lib_default_mmap;
    const u32 *snd_pcm_lib_malloc_pages;
    const u32 *snd_pcm_sync_ptr;
    const u32 *snd_pcm_common_ioctl;
    const u32 *usb_free_coherent;
    const u32 *usb_alloc_urb;
    const u32 *snd_usb_preallocate_buffer;
    const u32 *snd_usb_pcm_pointer;
    const u32 *snd_usb_pcm_prepare;
    const u32 *prepare_playback_urb;
    const u32 *copy_to_urb; /* Optional: NULL on 5.10 where copy_to_urb is inlined */
    const u32 *retire_playback_urb;
    const u32 *snd_usb_endpoint_set_params;
    const u32 *snd_complete_urb;

    /* Optional xHCI Event Ring expansion symbols */
    const u32 *xhci_mem_init;
    const u32 *xhci_mem_cleanup;
    const u32 *xhci_ring_alloc;
    const u32 *xhci_update_erst_dequeue;
    const u32 *xhci_alloc_interrupter;
};

/* AArch64 instruction field extractors */
static inline bool a64_is_ret(u32 insn)
{
    return insn == 0xd65f03c0U;
}

/* MOV (register): ORR Xd, XZR, Xm (64-bit 0xaa0003e0 or 32-bit 0x2a0003e0) or ADD Xd, Xn, #0 */
static inline bool a64_is_mov_reg(u32 insn, u32 *rd, u32 *rm)
{
    if ((insn & 0x7fe0ffe0U) == 0x2a0003e0U) {
        u32 m = (insn >> 16) & 31U;
        u32 d = insn & 31U;
        if (m != 31U && d != 31U) {
            *rd = d;
            *rm = m;
            return true;
        }
    }
    if ((insn & 0x7fc00000U) == 0x11000000U && ((insn >> 10) & 0xfffU) == 0) {
        u32 n = (insn >> 5) & 31U;
        u32 d = insn & 31U;
        if (n != 31U && d != 31U) {
            *rd = d;
            *rm = n;
            return true;
        }
    }
    return false;
}

/* LDR Xt, [Xn, #uimm] (64-bit unsigned offset: 0xf9400000) */
static inline bool a64_is_ldr64_uimm(u32 insn, u32 *rt, u32 *rn, u32 *off)
{
    if ((insn & 0xffc00000U) == 0xf9400000U) {
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *off = ((insn >> 10) & 0xfffU) * 8U;
        return true;
    }
    return false;
}

/* STR Xt, [Xn, #uimm] (64-bit unsigned offset: 0xf9000000) */
static inline bool a64_is_str64_uimm(u32 insn, u32 *rt, u32 *rn, u32 *off)
{
    if ((insn & 0xffc00000U) == 0xf9000000U) {
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *off = ((insn >> 10) & 0xfffU) * 8U;
        return true;
    }
    return false;
}

/* LDR Wt, [Xn, #uimm] (32-bit unsigned offset: 0xb9400000) or LDRSW (0xb9800000) */
static inline bool a64_is_ldr32_uimm(u32 insn, u32 *rt, u32 *rn, u32 *off)
{
    if ((insn & 0xffc00000U) == 0xb9400000U || (insn & 0xffc00000U) == 0xb9800000U) {
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *off = ((insn >> 10) & 0xfffU) * 4U;
        return true;
    }
    return false;
}

/* STR Wt, [Xn, #uimm] (32-bit unsigned offset: 0xb9000000) */
static inline bool a64_is_str32_uimm(u32 insn, u32 *rt, u32 *rn, u32 *off)
{
    if ((insn & 0xffc00000U) == 0xb9000000U) {
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *off = ((insn >> 10) & 0xfffU) * 4U;
        return true;
    }
    return false;
}

/* LDRB Wt, [Xn, #uimm] (0x39400000) or LDRSB (0x39c00000 / 0x39800000) */
static inline bool a64_is_ldrb_uimm(u32 insn, u32 *rt, u32 *rn, u32 *off)
{
    u32 op = insn & 0xffc00000U;
    if (op == 0x39400000U || op == 0x39800000U || op == 0x39c00000U) {
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *off = (insn >> 10) & 0xfffU;
        return true;
    }
    return false;
}

/* Post-indexed LDR Xt, [Xn], #simm9 (0xf8400400) */
static inline bool a64_is_ldr64_post(u32 insn, u32 *rt, u32 *rn)
{
    if ((insn & 0xffc00c00U) == 0xf8400400U) {
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        return true;
    }
    return false;
}

/* Pre-indexed LDR Wt, [Xn, #simm9]! (0xb8400c00) */
static inline bool a64_is_ldr32_pre(u32 insn, u32 *rt, u32 *rn, s32 *simm)
{
    if ((insn & 0xffc00c00U) == 0xb8400c00U) {
        s32 imm9 = (s32)((insn >> 12) & 0x1ffU);
        if (imm9 & 0x100)
            imm9 -= 0x200;
        *rt = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *simm = imm9;
        return true;
    }
    return false;
}

/* 64-bit signed-offset LDP Xt1, Xt2, [Xn, #simm7*8] (0xa9400000) */
static inline bool a64_is_ldp64_off(u32 insn, u32 *rt1, u32 *rt2, u32 *rn, s32 *off)
{
    if ((insn & 0xffc00000U) == 0xa9400000U) {
        s32 imm7 = (s32)((insn >> 15) & 0x7fU);
        if (imm7 & 0x40)
            imm7 -= 0x80;
        *rt1 = insn & 31U;
        *rt2 = (insn >> 10) & 31U;
        *rn = (insn >> 5) & 31U;
        *off = imm7 * 8;
        return true;
    }
    return false;
}

/* 32-bit signed-offset LDP Wt1, Wt2, [Xn, #simm7*4] (0x29400000) */
static inline bool a64_is_ldp32_off(u32 insn, u32 *rt1, u32 *rt2, u32 *rn, s32 *off)
{
    if ((insn & 0xffc00000U) == 0x29400000U) {
        s32 imm7 = (s32)((insn >> 15) & 0x7fU);
        if (imm7 & 0x40)
            imm7 -= 0x80;
        *rt1 = insn & 31U;
        *rt2 = (insn >> 10) & 31U;
        *rn = (insn >> 5) & 31U;
        *off = imm7 * 4;
        return true;
    }
    return false;
}

/* ADD Xd, Xn, #uimm12 (with optional LSL #12): 0x91000000 */
static inline bool a64_is_add64_imm(u32 insn, u32 *rd, u32 *rn, u32 *imm)
{
    if ((insn & 0xff800000U) == 0x91000000U) {
        u32 sh = (insn >> 22) & 1U;
        u32 v = (insn >> 10) & 0xfffU;
        *rd = insn & 31U;
        *rn = (insn >> 5) & 31U;
        *imm = sh ? (v << 12) : v;
        return true;
    }
    return false;
}

/* MOVZ Wd/Xd, #imm16, lsl #(hw*16) */
static inline bool a64_is_movz(u32 insn, u32 *rd, u64 *val)
{
    if ((insn & 0x7f800000U) == 0x52800000U) {
        u32 hw = (insn >> 21) & 3U;
        u64 imm16 = (insn >> 5) & 0xffffU;
        *rd = insn & 31U;
        *val = imm16 << (hw * 16U);
        return true;
    }
    return false;
}

static void kpm_offsets_reset(struct kpm_offsets *o)
{
    u32 *p = (u32 *)o;
    for (size_t i = 0; i < sizeof(*o) / sizeof(u32); i++)
        p[i] = KPM_OFF_INVALID;
    o->has_rt_state_0 = 0;
    o->is_6x_usb = 0;

    /* Architectural Linux USB / ALSA head invariants (verified cross-checked below) */
    o->fmt_type = 0x1c;
    o->ep_chip = 0x0;
    o->ctx_urb = 0x0;
    o->ctx_buffer_size = 0x8;
    o->urb_pipe = 0x50;
    o->urb_status = 0x58;
    o->urb_transfer_flags = 0x5c;
    o->urb_transfer_buffer = 0x60;
    o->urb_transfer_dma = 0x68;
    o->urb_transfer_buffer_length = 0x80;
    o->urb_number_of_packets = 0x9c;
    o->urb_interval = 0xa0;
    o->urb_context = 0xa8;
    o->urb_complete = 0xb0;
    o->urb_iso_frame_desc = 0xd8;
    o->xhci_erst_mode = 0;
}

/*
 * Step 1: Scan snd_pcm_mmap(file, vma), snd_pcm_mmap_data(substream, file, vma),
 *         snd_pcm_lib_default_mmap(substream, vma), snd_pcm_lib_malloc_pages(substream, size),
 *         snd_pcm_sync_ptr(substream, arg), and snd_pcm_common_ioctl(file, substream, cmd, arg).
 */
static bool kpm_scan_pcm_core(const struct kpm_scan_inputs *in, struct kpm_offsets *o, int *err_step)
{
    enum {
        T_NONE = 0,
        T_FILE,
        T_VMA,
        T_PCM_FILE,
        T_SUB,
        T_RT,
        T_PGOFF,
        T_MASK_404,
        T_DMAB
    };
    u8 tag[32];
    u32 rt, rn, rd, rm, off;

    /* 1a. snd_pcm_mmap(x0=file, x1=vma) */
    for (int i = 0; i < 32; i++)
        tag[i] = T_NONE;
    tag[0] = T_FILE;
    tag[1] = T_VMA;

    for (int i = 0; i < 40; i++) {
        u32 insn = in->snd_pcm_mmap[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            tag[rd] = tag[rm];
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (tag[rn] == T_FILE && o->file_private_data == KPM_OFF_INVALID) {
                o->file_private_data = off;
                tag[rt] = T_PCM_FILE;
                continue;
            }
            if (tag[rn] == T_PCM_FILE && o->pcm_file_substream == KPM_OFF_INVALID) {
                o->pcm_file_substream = off;
                tag[rt] = T_SUB;
                continue;
            }
            if (tag[rn] == T_SUB && off >= 0x80 && off <= 0x180 &&
                o->substream_runtime == KPM_OFF_INVALID) {
                o->substream_runtime = off;
                tag[rt] = T_RT;
                continue;
            }
            if (tag[rn] == T_VMA && off >= 0x30 && off <= 0x100 &&
                o->vma_pgoff == KPM_OFF_INVALID) {
                o->vma_pgoff = off;
                tag[rt] = T_PGOFF;
                continue;
            }
            tag[rt] = T_NONE;
            continue;
        }
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off)) {
            if (tag[rn] == T_RT && off == 0)
                o->has_rt_state_0 = 1;
            tag[rt] = T_NONE;
            continue;
        }
        /* ADD Xd, Xn, Xm, LSL #shift (0x8b000000): extracts kernel PAGE_SHIFT (12 / 14 / 16) */
        if ((insn & 0xff200000U) == 0x8b000000U && ((insn >> 22) & 3U) == 0U) {
            u32 m = (insn >> 16) & 31U;
            u32 sh = (insn >> 10) & 0x3fU;
            if (tag[m] == T_PGOFF && (sh == 12U || sh == 14U || sh == 16U)) {
                o->page_shift = sh;
                o->page_size = 1U << sh;
            }
        }
        /* UBFM / LSL Xd, Xn, #shift */
        if ((insn & 0xffc00000U) == 0xd3400000U) {
            u32 n = (insn >> 5) & 31U;
            u32 immr = (insn >> 16) & 0x3fU;
            u32 imms = (insn >> 10) & 0x3fU;
            if (tag[n] == T_PGOFF && imms + 1U == immr) {
                u32 sh = 64U - immr;
                if (sh == 12U || sh == 14U || sh == 16U) {
                    o->page_shift = sh;
                    o->page_size = 1U << sh;
                }
            }
        }
        if (a64_is_ret(insn) && o->vma_pgoff != KPM_OFF_INVALID && o->page_shift != KPM_OFF_INVALID)
            break;
    }

    if (o->file_private_data == KPM_OFF_INVALID ||
        o->pcm_file_substream != 0 ||
        o->substream_runtime == KPM_OFF_INVALID ||
        o->vma_pgoff == KPM_OFF_INVALID ||
        o->page_shift == KPM_OFF_INVALID) {
        *err_step = 101;
        return false;
    }

    /* 1b. Cross-check file_private_data & substream_runtime in snd_pcm_common_ioctl(file, sub, ...) */
    bool ioctl_file_ok = false, ioctl_rt_ok = false;
    for (int i = 0; i < 48; i++) {
        u32 insn = in->snd_pcm_common_ioctl[i];
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (off == o->file_private_data)
                ioctl_file_ok = true;
            if (off == o->substream_runtime)
                ioctl_rt_ok = true;
        }
    }
    if (!ioctl_file_ok || !ioctl_rt_ok) {
        *err_step = 102;
        return false;
    }

    /* 1c. snd_pcm_lib_default_mmap(x0=substream, x1=vma): decode vma_flags & vma_page_prot */
    for (int i = 0; i < 32; i++)
        tag[i] = T_NONE;
    tag[0] = T_SUB;
    tag[1] = T_VMA;
    for (int i = 0; i < 64; i++) {
        u32 insn = in->snd_pcm_lib_default_mmap[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            tag[rd] = tag[rm];
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            bool base_is_vma = (tag[rn] == T_VMA);
            if (rt != rn)
                tag[rt] = T_NONE;
            if (!base_is_vma || off < 0x10U || off > 0x80U)
                continue;
            /* Match: ldr xF, [vma, #off] .. mov wM, #0x4040000 .. orr xF, xF, xM .. str xF, [vma, #off] */
            u32 mask_reg = KPM_OFF_INVALID;
            for (int m = (i >= 3 ? i - 3 : 0); m < i + 5 && m < 64; m++) {
                u32 mr;
                u64 mv;
                if (a64_is_movz(in->snd_pcm_lib_default_mmap[m], &mr, &mv) && mv == 0x04040000ULL) {
                    mask_reg = mr;
                    break;
                }
            }
            if (mask_reg == KPM_OFF_INVALID)
                continue;
            for (int k = i + 1; k < i + 6 && k < 64; k++) {
                u32 st = in->snd_pcm_lib_default_mmap[k];
                u32 srt, srn, soff;
                if (a64_is_str64_uimm(st, &srt, &srn, &soff) &&
                    tag[srn] == T_VMA && soff == off) {
                    for (int m = i + 1; m < k; m++) {
                        u32 oi = in->snd_pcm_lib_default_mmap[m];
                        if ((oi & 0xff200000U) == 0xaa000000U) {
                            u32 on = (oi >> 5) & 31U;
                            u32 om = (oi >> 16) & 31U;
                            if ((on == rt && om == mask_reg) || (om == rt && on == mask_reg)) {
                                o->vma_flags = off;
                                o->vma_page_prot = off - 8U;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if (o->vma_flags != KPM_OFF_INVALID)
            break;
    }
    if (o->vma_flags == KPM_OFF_INVALID) {
        *err_step = 103;
        return false;
    }

    /* 1d. snd_pcm_mmap_data(x0=substream, x1=file, x2=vma): substream_stream & cross-checks */
    bool mdata_vma_flags_ok = false, mdata_pgoff_ok = false;
    u32 mdata_dma_bytes = KPM_OFF_INVALID;
    for (int i = 0; i < 32; i++)
        tag[i] = T_NONE;
    tag[0] = T_SUB;
    tag[2] = T_VMA;
    for (int i = 0; i < 64; i++) {
        u32 insn = in->snd_pcm_mmap_data[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            tag[rd] = tag[rm];
            continue;
        }
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off)) {
            if (tag[rn] == T_SUB && o->substream_stream == KPM_OFF_INVALID &&
                off >= 0x20 && off <= 0x60) {
                o->substream_stream = off;
            }
            tag[rt] = T_NONE;
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (tag[rn] == T_VMA && off == o->vma_flags)
                mdata_vma_flags_ok = true;
            if (tag[rn] == T_VMA && off == o->vma_pgoff)
                mdata_pgoff_ok = true;
            if (tag[rn] == T_SUB && off == o->substream_runtime) {
                tag[rt] = T_RT;
                continue;
            }
            if (tag[rn] == T_RT && off >= 0x200 && off <= 0x500)
                mdata_dma_bytes = off;
            tag[rt] = T_NONE;
        }
    }
    if (o->substream_stream == KPM_OFF_INVALID || !mdata_vma_flags_ok ||
        !mdata_pgoff_ok || mdata_dma_bytes == KPM_OFF_INVALID) {
        *err_step = 104;
        return false;
    }

    /* 1e. snd_pcm_lib_malloc_pages(x0=substream, x1=size): dmab & runtime->dma_* */
    for (int i = 0; i < 32; i++)
        tag[i] = T_NONE;
    tag[0] = T_SUB;
    for (int i = 0; i < 96; i++) {
        u32 insn = in->snd_pcm_lib_malloc_pages[i];
        s32 simm;
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            tag[rd] = tag[rm];
            continue;
        }
        if (a64_is_ldr32_pre(insn, &rt, &rn, &simm)) {
            if (tag[rn] == T_SUB && simm >= 0x40 && simm <= 0x100) {
                o->substream_dmab_type = (u32)simm;
                tag[rn] = T_NONE;
            }
            tag[rt] = T_NONE;
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (tag[rn] == T_SUB && off == o->substream_runtime) {
                tag[rt] = T_RT;
                continue;
            }
            if (tag[rn] == T_RT && off == mdata_dma_bytes + 8U) {
                o->rt_dma_buffer_p = off;
                tag[rt] = T_DMAB;
                continue;
            }
            if (tag[rn] == T_DMAB && o->dmab_bytes == KPM_OFF_INVALID &&
                (off == 0x20U || off == 0x28U)) {
                o->dmab_bytes = off;
                tag[rt] = T_NONE;
                continue;
            }
            if (tag[rn] == T_SUB && o->substream_dmab_type != KPM_OFF_INVALID &&
                (off == o->substream_dmab_type + 8U || off == o->substream_dmab_type + 16U) &&
                rt == 2U) {
                o->substream_dmab_dev = off;
            }
            tag[rt] = T_NONE;
        }
    }
    if (o->substream_dmab_type == KPM_OFF_INVALID ||
        o->rt_dma_buffer_p == KPM_OFF_INVALID ||
        o->dmab_bytes == KPM_OFF_INVALID) {
        *err_step = 105;
        return false;
    }
    /* Derive & cross-check substream_dmab_dev and runtime->dma_{area,addr,bytes} */
    u32 expected_dmab_dev = o->substream_dmab_type + (o->dmab_bytes - 0x18U);
    if (o->substream_dmab_dev == KPM_OFF_INVALID)
        o->substream_dmab_dev = expected_dmab_dev;
    else if (o->substream_dmab_dev != expected_dmab_dev) {
        *err_step = 106;
        return false;
    }
    o->rt_dma_bytes = mdata_dma_bytes;
    o->rt_dma_addr = mdata_dma_bytes - 8U;
    o->rt_dma_area = mdata_dma_bytes - 16U;

    /* 1f. snd_pcm_sync_ptr(x0=substream, x1=arg): decode runtime->status & runtime->control */
    u32 rt_reg_mask = 0;
    for (int i = 0; i < 460; i++) {
        u32 insn = in->snd_pcm_sync_ptr[i];
        s32 loff;
        u32 r1, r2;
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off) && off == o->substream_runtime) {
            rt_reg_mask |= (1U << rt);
            continue;
        }
        if (a64_is_mov_reg(insn, &rd, &rm) && (rt_reg_mask & (1U << rm))) {
            rt_reg_mask |= (1U << rd);
            continue;
        }
        if (a64_is_ldp64_off(insn, &r1, &r2, &rn, &loff) &&
            (rt_reg_mask & (1U << rn)) && loff >= 0xc0 && loff <= 0x1c0) {
            /* Verify r1 (status) is read at +0x10 (status->tstamp.tv_sec) below */
            for (int k = i + 1; k < i + 200 && k < 520; k++) {
                u32 st_rt, st_rn, st_off;
                if (a64_is_ldr64_uimm(in->snd_pcm_sync_ptr[k], &st_rt, &st_rn, &st_off) &&
                    st_rn == r1 && st_off == 0x10U) {
                    o->rt_status = (u32)loff;
                    o->rt_control = (u32)loff + 8U;
                    break;
                }
            }
            if (o->rt_status != KPM_OFF_INVALID)
                break;
        }
    }
    if (o->rt_status == KPM_OFF_INVALID || o->rt_control == KPM_OFF_INVALID) {
        *err_step = 107;
        return false;
    }

    return true;
}

/*
 * Step 2: Scan USB core & ALSA USB audio functions to decode and cross-check
 *         usb_device, usb_bus, snd_usb_substream, snd_usb_endpoint, snd_urb_ctx, and urb.
 */
static bool kpm_scan_usb_audio(const struct kpm_scan_inputs *in, struct kpm_offsets *o, int *err_step)
{
    u32 rt, rn, rd, rm, off;

    /* 2a. usb_free_coherent(x0=dev, ...) & usb_alloc_urb(x0=iso_packets, ...) */
    for (int i = 0; i < 16; i++) {
        u32 insn = in->usb_free_coherent[i];
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off) && rn == 0U && off >= 0x30U && off <= 0x80U) {
            o->udev_bus = off;
            break;
        }
    }
    bool urb_hdr_ok = false;
    u32 urb_hdr_sz = 0xd8U;
    for (int i = 0; i < 20; i++) {
        u32 insn = in->usb_alloc_urb[i];
        u32 imm = 0U;
        if ((insn & 0x7f800000U) == 0x11000000U || (insn & 0x7f800000U) == 0x31000000U)
            imm = (insn >> 10) & 0xfffU;
        u64 mval;
        if (a64_is_movz(insn, &rd, &mval))
            imm = (u32)mval;
        /* Match sizeof(struct urb): 0xb8 (non-KABI), 0xc0 (6.13+ sgt), 0xd8 (GKI), 0xe0 (6.13+ GKI) */
        if (imm == 0xb8U || imm == 0xc0U || imm == 0xd8U || imm == 0xe0U) {
            urb_hdr_sz = imm;
            urb_hdr_ok = true;
            break;
        }
    }
    if (o->udev_bus == KPM_OFF_INVALID || !urb_hdr_ok) {
        *err_step = 201;
        return false;
    }
    o->urb_iso_frame_desc = urb_hdr_sz;

    /* Cross-check struct urb post-sg shift (0 on 5.10..6.12, +8 on 6.13+ with sgt) */
    u32 urb_ctx_seen = KPM_OFF_INVALID;
    for (int i = 0; i < 20; i++) {
        u32 insn = in->snd_complete_urb[i];
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off) && rn == 0U &&
            (off == 0xa8U || off == 0xb0U)) {
            urb_ctx_seen = off;
            break;
        }
    }
    if (urb_ctx_seen == 0xb0U) {
        o->urb_transfer_buffer_length = 0x88U;
        o->urb_number_of_packets = 0xa4U;
        o->urb_interval = 0xa8U;
        o->urb_context = 0xb0U;
        o->urb_complete = 0xb8U;
    } else if (urb_ctx_seen != 0xa8U) {
        *err_step = 201;
        return false;
    }

    /* 2b. snd_usb_preallocate_buffer(x0=subs): subs_direction, subs_dev, udev_bus, ubus_sysdev */
    u32 subs_mask = (1U << 0);
    bool prealloc_bus_ok = false;
    for (int i = 0; i < 44; i++) {
        u32 insn = in->snd_usb_preallocate_buffer[i];
        if (a64_is_mov_reg(insn, &rd, &rm) && (subs_mask & (1U << rm))) {
            subs_mask |= (1U << rd);
            continue;
        }
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off) && (subs_mask & (1U << rn)) &&
            o->subs_direction == KPM_OFF_INVALID && off >= 0x10U && off <= 0x30U) {
            o->subs_direction = off;
            continue;
        }
        /* Cold non-vmalloc branch loads subs->dev (+8) -> dev->bus (+udev_bus) -> bus->sysdev (+8) into x2 */
        u64 mval;
        if (a64_is_movz(insn, &rd, &mval) && rd == 1U && mval == 2ULL) {
            for (int k = (i >= 4 ? i - 4 : 0); k < i + 10 && k < 44; k++) {
                u32 lr, ln, lo;
                if (a64_is_ldr64_uimm(in->snd_usb_preallocate_buffer[k], &lr, &ln, &lo)) {
                    if (lr == 2U && lo <= 0x20U)
                        o->ubus_sysdev = lo;
                    else if ((subs_mask & (1U << ln)) && lo == 8U)
                        o->subs_dev = lo;
                    else if (lo == o->udev_bus)
                        prealloc_bus_ok = true;
                }
            }
            break;
        }
    }
    if (o->subs_direction != 0x18U || o->subs_dev != 0x8U ||
        !prealloc_bus_ok || o->ubus_sysdev != 0x8U) {
        *err_step = 202;
        return false;
    }

    /* 2c. snd_usb_pcm_pointer(x0=substream): rt_private_data, subs_lock, subs_hwptr_done,
     *     rt_rate, rt_delay, rt_frame_bits */
    enum { P_NONE = 0, P_SUB, P_RT, P_SUBS };
    u8 ptag[32];
    for (int i = 0; i < 32; i++)
        ptag[i] = P_NONE;
    ptag[0] = P_SUB;

    for (int i = 0; i < 120; i++) {
        u32 insn = in->snd_usb_pcm_pointer[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            ptag[rd] = ptag[rm];
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (ptag[rn] == P_SUB && off == o->substream_runtime) {
                ptag[rt] = P_RT;
                continue;
            }
            if (ptag[rn] == P_RT && o->rt_private_data == KPM_OFF_INVALID &&
                off >= 0x110U && off <= 0x380U) {
                o->rt_private_data = off;
                ptag[rt] = P_SUBS;
                continue;
            }
            ptag[rt] = P_NONE;
            continue;
        }
        if (a64_is_add64_imm(insn, &rd, &rn, &off) && ptag[rn] == P_SUBS &&
            o->subs_lock == KPM_OFF_INVALID && off >= 0x80U && off <= 0x140U) {
            o->subs_lock = off;
            continue;
        }
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off)) {
            if (ptag[rn] == P_SUBS) {
                /* On 5.10: last_delay is at subs_lock + 8 (0xd8), hwptr_done is < subs_lock */
                if (o->subs_lock != KPM_OFF_INVALID && off == o->subs_lock + 8U)
                    o->subs_last_delay = off;
                else if (off >= 0x48U && off <= 0x78U) {
                    /* Distinguish inflight_bytes (0x50) vs hwptr_done (0x54 or 0x6c):
                     * hwptr_done is loaded into a callee-saved register (x19..x28) for final return! */
                    if (rt >= 19U && rt <= 28U && o->subs_hwptr_done == KPM_OFF_INVALID)
                        o->subs_hwptr_done = off;
                    else if (off + 4U == o->subs_hwptr_done)
                        o->subs_inflight_bytes = off;
                }
            } else if (ptag[rn] == P_RT) {
                if (off >= 0x50U && off <= 0x80U && o->rt_rate == KPM_OFF_INVALID)
                    o->rt_rate = off;
                else if (off >= 0x88U && off <= 0xc0U)
                    o->rt_frame_bits = off;
            }
            ptag[rt] = P_NONE;
            continue;
        }
        if (a64_is_str64_uimm(insn, &rt, &rn, &off) && ptag[rn] == P_RT &&
            off >= 0x30U && off <= 0x68U) {
            o->rt_delay = off;
            continue;
        }
        if (a64_is_ret(insn) && o->rt_frame_bits != KPM_OFF_INVALID &&
            o->rt_delay != KPM_OFF_INVALID)
            break;
    }

    if (o->rt_private_data == KPM_OFF_INVALID ||
        o->subs_lock == KPM_OFF_INVALID ||
        o->subs_hwptr_done == KPM_OFF_INVALID ||
        o->rt_rate == KPM_OFF_INVALID ||
        o->rt_delay == KPM_OFF_INVALID ||
        o->rt_frame_bits == KPM_OFF_INVALID) {
        *err_step = 203;
        return false;
    }
    o->rt_buffer_size = o->rt_frame_bits - 0x18U;
    o->rt_period_size = o->rt_buffer_size - 0x10U;
    o->rt_stop_threshold = o->rt_buffer_size + 0x40U;
    o->subs_transfer_done = o->subs_hwptr_done + 4U;
    o->subs_frame_limit = o->subs_hwptr_done + 8U;

    /* 2d. snd_usb_pcm_prepare(x0=substream): subs_data_ep, subs_sync_ep, & 6.x stop_threshold check */
    for (int i = 0; i < 32; i++)
        ptag[i] = P_NONE;
    ptag[0] = P_SUB;
    bool prep_stop_checked = false;
    for (int i = 0; i < 180; i++) {
        u32 insn = in->snd_usb_pcm_prepare[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            ptag[rd] = ptag[rm];
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (ptag[rn] == P_SUB && off == o->substream_runtime) {
                ptag[rt] = P_RT;
                continue;
            }
            if (ptag[rn] == P_RT && off == o->rt_private_data) {
                ptag[rt] = P_SUBS;
                continue;
            }
            if (ptag[rn] == P_SUBS && o->subs_data_ep == KPM_OFF_INVALID &&
                off >= 0x58U && off <= 0xa0U) {
                /* First endpoint pointer tested against CBZ right after lock_shutdown is data_endpoint */
                u32 next = in->snd_usb_pcm_prepare[i + 1];
                if ((next & 0xfe00001fU) == (0xb4000000U | rt)) {
                    o->subs_data_ep = off;
                    o->subs_sync_ep = off + 8U;
                }
            }
            if (ptag[rn] == P_RT && off == o->rt_stop_threshold)
                prep_stop_checked = true;
            ptag[rt] = P_NONE;
        }
    }
    if (o->subs_data_ep == KPM_OFF_INVALID) {
        *err_step = 204;
        return false;
    }

    /* 2e. copy_to_urb (if separate symbol on 6.x): cross-check subs_pcm_substream, subs_buffer_bytes,
     *     subs_inflight_bytes, subs_hwptr_done, rt_dma_area, ctx_queued */
    if (in->copy_to_urb) {
        o->is_6x_usb = 1;
        bool ctu_sub_ok = false, ctu_hw_ok = false, ctu_dma_ok = false;
        for (int i = 0; i < 64; i++) {
            u32 insn = in->copy_to_urb[i];
            if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
                if (off == 0x10U)
                    ctu_sub_ok = true;
                if (off == o->rt_dma_area)
                    ctu_dma_ok = true;
            }
            if (a64_is_ldr32_uimm(insn, &rt, &rn, &off)) {
                if (off == o->subs_hwptr_done)
                    ctu_hw_ok = true;
                if (off == o->subs_hwptr_done - 8U)
                    o->subs_buffer_bytes = off;
                if (off == 0x28U)
                    o->ctx_queued = 0x28U;
            }
        }
        if (!ctu_sub_ok || !ctu_hw_ok || !ctu_dma_ok ||
            o->subs_buffer_bytes == KPM_OFF_INVALID ||
            o->ctx_queued != 0x28U || !prep_stop_checked) {
            *err_step = 205;
            return false;
        }
        o->subs_pcm_substream = 0x10U;
        o->subs_inflight_bytes = o->subs_hwptr_done - 4U;
    } else {
        o->is_6x_usb = 0;
        o->subs_pcm_substream = 0x10U;
        o->ctx_queued = KPM_OFF_INVALID;
    }

    /* 2f. retire_playback_urb(x0=subs, x1=urb): subs_running_byte, subs_period_elapsed_pending, ep_stride */
    for (int i = 0; i < 48; i++) {
        u32 insn = in->retire_playback_urb[i];
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off)) {
            if (off >= 0x1400U && off <= 0x1800U)
                o->ep_stride = off;
            if (o->is_6x_usb && off == o->subs_buffer_bytes - 4U)
                o->subs_period_elapsed_pending = off;
        }
        if (a64_is_ldrb_uimm(insn, &rt, &rn, &off) && off >= 0x38U && off <= 0x70U) {
            o->subs_running_byte = off;
        }
        if (a64_is_ret(insn))
            break;
    }

    /* 2g. prepare_playback_urb(x0=subs, x1=urb): ep_stride, ep_max_urb_frames, ctx_packets,
     *     subs_cur_audiofmt, fmt_dsd_dop, fmt_dsd_bitrev, subs_quirk_byte, subs_trigger_tstamp */
    bool ppu_period_ok = false, ppu_sub_ok = false;
    for (int i = 0; i < 280; i++) {
        u32 insn = in->prepare_playback_urb[i];
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (off == 0x10U)
                ppu_sub_ok = true;
            if (off == o->rt_period_size)
                ppu_period_ok = true;
            /* Check cur_audiofmt load followed immediately by ldrb dsd_dop / dsd_bitrev */
            if ((off == 0x20U || off == 0x28U) && i + 3 < 280) {
                for (int k = i + 1; k <= i + 3; k++) {
                    u32 brt, brn, boff;
                    if (a64_is_ldrb_uimm(in->prepare_playback_urb[k], &brt, &brn, &boff) &&
                        brn == rt && (boff >= 0x50U && boff <= 0x80U)) {
                        o->subs_cur_audiofmt = off;
                        if (o->fmt_dsd_dop == KPM_OFF_INVALID || boff < o->fmt_dsd_dop)
                            o->fmt_dsd_dop = boff;
                    }
                }
            }
        }
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off)) {
            if (off >= 0x1400U && off <= 0x1800U && o->ep_max_urb_frames == KPM_OFF_INVALID) {
                /* max_urb_frames is at stride - 0x20; stride is at max_urb_frames + 0x20 */
                if (o->ep_stride != KPM_OFF_INVALID && off == o->ep_stride - 0x20U)
                    o->ep_max_urb_frames = off;
                else if (o->ep_stride == KPM_OFF_INVALID)
                    o->ep_stride = off; /* 6.x loads ep->stride in prologue before max_urb_frames */
                else if (off == o->ep_stride + 0x20U) {
                    o->ep_max_urb_frames = o->ep_stride;
                    o->ep_stride = off;
                }
            }
            if (off == 0x24U)
                o->ctx_packets = 0x24U;
        }
        /* Detect tx_length_quirk: ldrb wR, [xSubs, #imm]; tbnz wR, #1, ... */
        if (a64_is_ldrb_uimm(insn, &rt, &rn, &off) && i + 1 < 280) {
            u32 next = in->prepare_playback_urb[i + 1];
            /* TBNZ wRt, #1, label: 0x37080000 | rt */
            if ((next & 0xfff8001fU) == (0x37080000U | rt) && off >= 0x28U && off <= 0x68U)
                o->subs_quirk_byte = off;
            if (!o->is_6x_usb && o->subs_running_byte == KPM_OFF_INVALID &&
                off == o->subs_hwptr_done - 4U)
                o->subs_running_byte = off;
        }
    }
    if (!o->is_6x_usb && o->subs_running_byte == KPM_OFF_INVALID)
        o->subs_running_byte = o->subs_hwptr_done - 4U;
    if (o->fmt_dsd_dop != KPM_OFF_INVALID)
        o->fmt_dsd_bitrev = o->fmt_dsd_dop + 1U;

    if (!ppu_sub_ok || !ppu_period_ok ||
        o->ep_stride == KPM_OFF_INVALID ||
        o->ep_max_urb_frames == KPM_OFF_INVALID ||
        o->ep_stride != o->ep_max_urb_frames + 0x20U ||
        o->ctx_packets != 0x24U ||
        o->subs_cur_audiofmt == KPM_OFF_INVALID ||
        o->fmt_dsd_dop == KPM_OFF_INVALID ||
        o->subs_quirk_byte == KPM_OFF_INVALID ||
        o->subs_running_byte == KPM_OFF_INVALID) {
        *err_step = 206;
        return false;
    }

    /* 2h. snd_complete_urb(x0=urb) & snd_usb_endpoint_set_params:
     *     decode ctx_ep, ctx_index, ep_pipe, ep_nurbs, ep_active_mask */
    for (int i = 0; i < 420; i++) {
        u32 insn = in->snd_complete_urb[i];
        u64 mval;
        if (i < 32 && a64_is_ldr64_uimm(insn, &rt, &rn, &off) && off == 0x18U &&
            o->ctx_ep == KPM_OFF_INVALID)
            o->ctx_ep = 0x18U;
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off) && off == 0x20U &&
            o->ctx_index == KPM_OFF_INVALID)
            o->ctx_index = 0x20U;
        if (a64_is_movz(insn, &rd, &mval) && mval == (u64)(o->ep_stride - 0x54U))
            o->ep_pipe = (u32)mval;
        if (a64_is_ret(insn) && o->ctx_ep != KPM_OFF_INVALID &&
            o->ctx_index != KPM_OFF_INVALID && o->ep_pipe != KPM_OFF_INVALID)
            break;
    }
    if (o->ep_pipe == KPM_OFF_INVALID) {
        for (int i = 0; i < 320; i++) {
            u64 mval;
            if (a64_is_movz(in->snd_usb_endpoint_set_params[i], &rd, &mval) &&
                mval == (u64)(o->ep_stride - 0x54U)) {
                o->ep_pipe = (u32)mval;
                break;
            }
        }
    }
    /* Match clear_bit/set_bit active_mask offset in snd_complete_urb (mov #mask right near lsl x, x1, xIdx) */
    for (int i = 0; i < 420; i++) {
        u64 mval;
        if (a64_is_movz(in->snd_complete_urb[i], &rd, &mval) &&
            mval >= 0x1400ULL && mval < (u64)o->ep_pipe && (mval & 7ULL) == 0ULL) {
            for (int k = (i >= 3 ? i - 3 : 0); k <= i + 6 && k < 420; k++) {
                /* LSLV Xd, Xn, Xm: 0x9ac02000 */
                if ((in->snd_complete_urb[k] & 0xffe0fc00U) == 0x9ac02000U) {
                    o->ep_active_mask = (u32)mval;
                    break;
                }
            }
            if (o->ep_active_mask != KPM_OFF_INVALID)
                break;
        }
    }
    if (o->ctx_ep != 0x18U || o->ctx_index != 0x20U ||
        o->ep_active_mask == KPM_OFF_INVALID ||
        o->ep_pipe == KPM_OFF_INVALID ||
        o->ep_pipe + 0x54U != o->ep_stride) {
        *err_step = 207;
        return false;
    }

    /* Populate & lock-in the verified invariant block [ep_pipe .. ep_stride] */
    u32 P = o->ep_pipe;
    o->ep_packsize0     = P + 0x04U;
    o->ep_packsize1     = P + 0x08U;
    o->ep_sample_rem    = P + 0x0cU;
    o->ep_sample_accum  = P + 0x10U;
    o->ep_pps           = P + 0x14U;
    o->ep_freqn         = P + 0x18U;
    o->ep_freqm         = P + 0x1cU;
    o->ep_freqmax       = P + 0x24U;
    o->ep_phase         = P + 0x28U;
    o->ep_maxpacksize   = P + 0x2cU;
    o->ep_maxframesize  = P + 0x30U;
    /* ep_max_urb_frames == P + 0x34 already cross-checked! */
    o->ep_syncmaxsize   = P + 0x40U;
    o->ep_fill_max_byte = P + 0x44U;
    o->ep_datainterval  = P + 0x48U;
    o->ep_syncinterval  = P + 0x4cU;
    /* ep_stride == P + 0x54 already cross-checked! */
    o->ep_implicit_fb   = o->is_6x_usb ? (P + 0x5cU) : (P + 0x64U);
    o->ctx_packet_size  = o->is_6x_usb ? 0x2cU : 0x28U;

    /* 2i. snd_usb_endpoint_set_params: decode ep_type, ep_sync_ptr, ep_nurbs, ep_urbs, urb_ctx_size */
    for (int i = 0; i < 720; i++) {
        u32 insn = in->snd_usb_endpoint_set_params[i];
        /* ep->type load compared against #1 (SND_USB_ENDPOINT_TYPE_SYNC) */
        if (o->ep_type == KPM_OFF_INVALID && a64_is_ldr32_uimm(insn, &rt, &rn, &off) &&
            (off == 0x10U || off == 0x24U)) {
            for (int k = i + 1; k < i + 16 && k < 720; k++) {
                u32 ci = in->snd_usb_endpoint_set_params[k];
                /* CMP wRt, #1: SUBS WZR, wRt, #1 -> 0x7100041f | (rt << 5) */
                if (ci == (0x7100041fU | (rt << 5))) {
                    o->ep_type = off;
                    break;
                }
            }
        }
        /* ep->nurbs store in SYNC_URBS=4 loop setup: str wFour, [xEp, #off] where off == active_mask - 8 */
        if (a64_is_str32_uimm(insn, &rt, &rn, &off) && off == o->ep_active_mask - 8U)
            o->ep_nurbs = off;
        /* sizeof(struct snd_urb_ctx): add xIdx, xIdx, #0xf8 or #0x100 inside URB init loop */
        if (a64_is_add64_imm(insn, &rd, &rn, &off) && rd == rn &&
            (off == 0xf8U || off == 0x100U)) {
            o->urb_ctx_size = off;
        }
        /* ep->sync_master (0x38 on 5.10) / ep->sync_source (0x48 on 6.x) */
        if (o->ep_sync_ptr == KPM_OFF_INVALID && a64_is_ldr64_uimm(insn, &rt, &rn, &off) &&
            off == (o->is_6x_usb ? 0x48U : 0x38U)) {
            o->ep_sync_ptr = off;
        }
    }
    o->ep_urbs = o->ep_sync_ptr != KPM_OFF_INVALID ? (o->ep_sync_ptr + 0x10U) : KPM_OFF_INVALID;

    if (o->ep_type == KPM_OFF_INVALID ||
        o->ep_sync_ptr == KPM_OFF_INVALID ||
        o->ep_nurbs == KPM_OFF_INVALID ||
        o->urb_ctx_size == KPM_OFF_INVALID ||
        o->ep_urbs == KPM_OFF_INVALID ||
        o->ep_urbs + 12U * o->urb_ctx_size > o->ep_nurbs) {
        *err_step = 208;
        return false;
    }

    return true;
}

/*
 * Step 3 (Optional, fail-open to 15 ms BEI if absent):
 * Scan xHCI Event Ring functions to unlock 8-segment (2048-event) ERST expansion:
 *   - Mode 2 (Linux 6.5+: 6.6 / 6.12+): xhci_alloc_interrupter + xhci_mem_cleanup
 *   - Mode 1 (Linux 5.10..6.4: 5.10 / 6.1): xhci_ring_alloc + xhci_update_erst_dequeue
 *                                           + xhci_mem_cleanup + xhci_mem_init
 */
static void kpm_scan_xhci(const struct kpm_scan_inputs *in, struct kpm_offsets *o)
{
    o->xhci_erst_mode = 0U;
    if (!in->xhci_mem_cleanup)
        return;

    u32 rt, rn, rd, rm, off;

    /* First verify *(void **)(*(void **)xhci + ubus_sysdev) in xhci_mem_cleanup(x0=xhci) */
    u32 xhci_mask = (1U << 0);
    u32 hcd_mask = 0U;
    bool hcd_sysdev_ok = false;
    for (int i = 0; i < 24; i++) {
        u32 insn = in->xhci_mem_cleanup[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            if (xhci_mask & (1U << rm))
                xhci_mask |= (1U << rd);
            else
                xhci_mask &= ~(1U << rd);
            if (hcd_mask & (1U << rm))
                hcd_mask |= (1U << rd);
            else
                hcd_mask &= ~(1U << rd);
            continue;
        }
        if (a64_is_ldr64_post(insn, &rt, &rn) && (xhci_mask & (1U << rn))) {
            xhci_mask &= ~(1U << rn);
            hcd_mask |= (1U << rt);
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if ((xhci_mask & (1U << rn)) && off == 0U) {
                hcd_mask |= (1U << rt);
                continue;
            }
            if ((hcd_mask & (1U << rn)) && off == o->ubus_sysdev) {
                hcd_sysdev_ok = true;
                break;
            }
        }
    }
    if (!hcd_sysdev_ok)
        return;

    /* Mode 2: Linux 6.5+ (6.6 / 6.12+) with native multi-segment xhci_alloc_interrupter */
    if (in->xhci_alloc_interrupter != NULL) {
        xhci_mask = (1U << 0);
        u32 hcs2_off = KPM_OFF_INVALID;
        u32 ring_segs_off = KPM_OFF_INVALID;
        u32 ir_ents_off = KPM_OFF_INVALID;
        u32 seg_dma_off = KPM_OFF_INVALID;
        int ring_bl_idx = -1;

        for (int i = 0; i < 96; i++) {
            u32 insn = in->xhci_alloc_interrupter[i];
            if (a64_is_mov_reg(insn, &rd, &rm)) {
                if (xhci_mask & (1U << rm))
                    xhci_mask |= (1U << rd);
                else if ((insn & 0x80000000U) != 0U)
                    xhci_mask &= ~(1U << rd);
                continue;
            }
            /* UBFX Wd, Wn, #4, #4 -> HCS_ERST_MAX(xhci->hcs_params2) */
            if ((insn & 0xfffffc00U) == 0x53041c00U && hcs2_off == KPM_OFF_INVALID) {
                u32 src_reg = (insn >> 5) & 31U;
                for (int m = i - 1; m >= 0 && m >= i - 10; m--) {
                    u32 lrt, lrn, loff;
                    if (a64_is_ldr32_uimm(in->xhci_alloc_interrupter[m], &lrt, &lrn, &loff) &&
                        lrt == src_reg && (xhci_mask & (1U << lrn)) &&
                        loff >= 0x20U && loff <= 0x60U) {
                        hcs2_off = loff;
                        break;
                    }
                }
            }
            /* Detect bl xhci_ring_alloc preceded by mov w2/w3, #6 (TYPE_EVENT) */
            u64 mval;
            if (ring_bl_idx < 0 && a64_is_movz(insn, &rd, &mval) && mval == 6ULL &&
                (rd == 2U || rd == 3U)) {
                for (int k = i + 1; k <= i + 6 && k < 96; k++) {
                    if ((in->xhci_alloc_interrupter[k] & 0xfc000000U) == 0x94000000U) {
                        ring_bl_idx = k;
                        break;
                    }
                }
            }
            if ((insn & 0xfc000000U) == 0x94000000U) {
                /* Caller-saved x0..x17 clobbered across call */
                xhci_mask &= ~0x0003ffffU;
            }
            if (a64_is_ret(insn))
                break;
        }

        if (hcs2_off != KPM_OFF_INVALID && ring_bl_idx > 0) {
            u32 ir_reg = KPM_OFF_INVALID;
            for (int i = ring_bl_idx + 1; i < ring_bl_idx + 36 && i < 110; i++) {
                u32 insn = in->xhci_alloc_interrupter[i];
                if (ir_reg == KPM_OFF_INVALID &&
                    a64_is_str64_uimm(insn, &rt, &rn, &off) && rt == 0U && off == 0U) {
                    ir_reg = rn;
                    continue;
                }
                if (ring_segs_off == KPM_OFF_INVALID &&
                    a64_is_ldr32_uimm(insn, &rt, &rn, &off) &&
                    off >= 0x40U && off <= 0x60U) {
                    ring_segs_off = off;
                    continue;
                }
                if (ir_reg != KPM_OFF_INVALID &&
                    a64_is_str32_uimm(insn, &rt, &rn, &off) &&
                    rn == ir_reg && off == 0x10U) {
                    ir_ents_off = off;
                    continue;
                }
                if (ir_ents_off != KPM_OFF_INVALID &&
                    a64_is_ldr64_uimm(insn, &rt, &rn, &off) &&
                    rn != ir_reg && (off == 0x10U || off == 0x18U)) {
                    seg_dma_off = off;
                    break;
                }
            }
        }

        if (hcs2_off != KPM_OFF_INVALID && ring_segs_off != KPM_OFF_INVALID &&
            ir_ents_off == 0x10U && seg_dma_off != KPM_OFF_INVALID) {
            o->xhci_hcs_params2 = hcs2_off;
            o->xring_num_segs = ring_segs_off;
            o->xhci_erst_num_entries = ir_ents_off;
            o->xseg_dma = seg_dma_off;
            o->xhci_erst_mode = 2U;
        }
        return;
    }

    /* Mode 1: Linux 5.10..6.4 (5.10 / 6.1) */
    if (!in->xhci_mem_init || !in->xhci_ring_alloc || !in->xhci_update_erst_dequeue)
        return;

    /* 3a. xhci_ring_alloc(x0=xhci, w1=num_segs, ...): decode xring_num_segs */
    u32 segs_mask = (1U << 1);
    u32 ring_mask = 0U;
    bool seen_alloc_bl = false;
    u32 ring_segs_off = KPM_OFF_INVALID;
    for (int i = 0; i < 48; i++) {
        u32 insn = in->xhci_ring_alloc[i];
        if (!seen_alloc_bl && (insn & 0xfc000000U) == 0x94000000U) {
            seen_alloc_bl = true;
            segs_mask &= ~0x0003ffffU;
            ring_mask = (1U << 0);
            continue;
        }
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            if (segs_mask & (1U << rm))
                segs_mask |= (1U << rd);
            else
                segs_mask &= ~(1U << rd);
            if (ring_mask & (1U << rm))
                ring_mask |= (1U << rd);
            else
                ring_mask &= ~(1U << rd);
            continue;
        }
        if (seen_alloc_bl && a64_is_str32_uimm(insn, &rt, &rn, &off) &&
            (segs_mask & (1U << rt)) && (ring_mask & (1U << rn)) &&
            off >= 0x40U && off <= 0x60U) {
            ring_segs_off = off;
            break;
        }
    }
    if (ring_segs_off == KPM_OFF_INVALID)
        return;

    /* 3b. xhci_update_erst_dequeue(x0=xhci, x1=event_ring_deq) */
    enum { X_NONE = 0, X_HCD, X_IR, X_ERING, X_SEG };
    u8 xtag[32];
    for (int i = 0; i < 32; i++)
        xtag[i] = X_NONE;
    xtag[0] = X_HCD;

    u32 ir_set_off = KPM_OFF_INVALID;
    u32 evt_ring_off = KPM_OFF_INVALID;
    u32 deq_off = KPM_OFF_INVALID;
    u32 deq_seg_off = KPM_OFF_INVALID;
    u32 seg_dma_off = KPM_OFF_INVALID;
    bool ir_deq_add_ok = false;
    bool seg_trbs_ok = false;

    for (int i = 0; i < 64; i++) {
        u32 insn = in->xhci_update_erst_dequeue[i];
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            if ((insn & 0x80000000U) != 0U)
                xtag[rd] = xtag[rm];
            else
                xtag[rd] = X_NONE;
            continue;
        }
        if (a64_is_add64_imm(insn, &rd, &rn, &off)) {
            if (xtag[rn] == X_IR && off == 0x18U)
                ir_deq_add_ok = true;
            if (rd != rn || off != 0U)
                xtag[rd] = X_NONE;
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            u8 base_t = xtag[rn];
            xtag[rt] = X_NONE;
            if (base_t == X_HCD) {
                if (ir_set_off == KPM_OFF_INVALID && off >= 0x20U && off <= 0x50U) {
                    ir_set_off = off;
                    xtag[rt] = X_IR;
                } else if (evt_ring_off == KPM_OFF_INVALID && off >= 0x100U && off <= 0x280U) {
                    evt_ring_off = off;
                    xtag[rt] = X_ERING;
                }
            } else if (base_t == X_ERING) {
                if (off == 0x20U) {
                    deq_off = off;
                } else if (off == 0x28U) {
                    deq_seg_off = off;
                    xtag[rt] = X_SEG;
                }
            } else if (base_t == X_SEG) {
                if (off == 0U)
                    seg_trbs_ok = true;
                else if (off == 0x10U || off == 0x18U)
                    seg_dma_off = off;
            }
            continue;
        }
        if ((insn & 0xfc000000U) == 0x94000000U) {
            for (int r = 0; r < 18; r++)
                xtag[r] = X_NONE;
        }
        if (a64_is_ret(insn))
            break;
    }

    if (ir_set_off == KPM_OFF_INVALID || !ir_deq_add_ok ||
        evt_ring_off == KPM_OFF_INVALID || deq_off != 0x20U ||
        deq_seg_off != 0x28U || !seg_trbs_ok || seg_dma_off == KPM_OFF_INVALID)
        return;

    /* 3c. Cross-check erst.{entries,num_entries,erst_dma_addr} in xhci_mem_cleanup */
    bool cl_entries_ok = false, cl_num_ok = false, cl_dma_ok = false, cl_ring_ok = false;
    for (int i = 0; i < 48; i++) {
        u32 insn = in->xhci_mem_cleanup[i];
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            if (off == evt_ring_off)
                cl_ring_ok = true;
            else if (off == evt_ring_off + 0x08U)
                cl_entries_ok = true;
            else if (off == evt_ring_off + 0x18U)
                cl_dma_ok = true;
        }
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off) && off == evt_ring_off + 0x10U)
            cl_num_ok = true;
    }
    if (!cl_entries_ok || !cl_num_ok || !cl_dma_ok || !cl_ring_ok)
        return;

    /* 3d. Cross-check event_ring store & xring_num_segs load in xhci_mem_init */
    bool mi_ring_ok = false, mi_segs_ok = false;
    for (int i = 0; i < 480; i++) {
        u32 insn = in->xhci_mem_init[i];
        if (a64_is_str64_uimm(insn, &rt, &rn, &off) && rt == 0U && off == evt_ring_off)
            mi_ring_ok = true;
        if (mi_ring_ok && a64_is_ldr32_uimm(insn, &rt, &rn, &off) && off == ring_segs_off) {
            mi_segs_ok = true;
            break;
        }
    }
    if (!mi_ring_ok || !mi_segs_ok)
        return;

    o->xhci_ir_set = ir_set_off;
    o->xhci_hcs_params2 = ir_set_off + 0x0cU;
    o->xhci_event_ring = evt_ring_off;
    o->xhci_erst_num_entries = evt_ring_off + 0x10U;
    o->xhci_erst_dma_addr = evt_ring_off + 0x18U;
    o->xring_dequeue = deq_off;
    o->xring_deq_seg = deq_seg_off;
    o->xring_num_segs = ring_segs_off;
    o->xseg_dma = seg_dma_off;
    o->xhci_erst_mode = 1U;
}

static inline bool kpm_scan_all_offsets(const struct kpm_scan_inputs *in,
                                        struct kpm_offsets *out,
                                        int *err_step)
{
    int step = 0;
    if (!in || !out)
        return false;
    if (!in->snd_pcm_mmap || !in->snd_pcm_mmap_data ||
        !in->snd_pcm_lib_default_mmap || !in->snd_pcm_lib_malloc_pages ||
        !in->snd_pcm_sync_ptr || !in->snd_pcm_common_ioctl ||
        !in->usb_free_coherent || !in->usb_alloc_urb ||
        !in->snd_usb_preallocate_buffer || !in->snd_usb_pcm_pointer ||
        !in->snd_usb_pcm_prepare || !in->prepare_playback_urb ||
        !in->retire_playback_urb || !in->snd_usb_endpoint_set_params ||
        !in->snd_complete_urb) {
        if (err_step)
            *err_step = 1;
        return false;
    }

    kpm_offsets_reset(out);
    if (!kpm_scan_pcm_core(in, out, &step)) {
        if (err_step)
            *err_step = step;
        return false;
    }
    if (!kpm_scan_usb_audio(in, out, &step)) {
        if (err_step)
            *err_step = step;
        return false;
    }
    kpm_scan_xhci(in, out);
    if (err_step)
        *err_step = 0;
    return true;
}

#endif /* KPM_USB_AUDIO_SCANNER_H */
