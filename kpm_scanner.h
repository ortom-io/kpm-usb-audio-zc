/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Self-verifying AArch64 live-kernel instruction decoder for usb_audio_zc (.kpm / .ko).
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
    /* --- Cache line 0 (64 B): steady-state Async HI_SOFTIRQ hot offsets --- */
    u32 urb_context;
    u32 urb_status;
    u32 urb_transfer_buffer;
    u32 urb_transfer_dma;
    u32 urb_transfer_buffer_length;
    u32 urb_number_of_packets;
    u32 urb_iso_frame_desc;
    u32 ctx_ep;
    u32 ctx_index;
    u32 ep_freqm;
    u32 ep_phase;
    u32 ep_skip_packets;
    u32 subs_lock;
    u32 subs_hwptr_done;
    u32 subs_transfer_done;
    u32 subs_running_byte;

    /* --- Cache line 1 head: secondary HI_SOFTIRQ offsets (6.x / implicit-fb / adaptive) --- */
    u32 is_6x_usb;
    u32 subs_period_elapsed_pending;
    u32 subs_inflight_bytes;
    u32 subs_last_delay;
    u32 ctx_queued;
    u32 ctx_packets;
    u32 ctx_packet_size;
    u32 ep_sample_accum;

    /* --- Cold setup / ioctl / mmap / prepare offsets --- */
    u32 page_shift;
    u32 page_size;
    u32 has_rt_state_0;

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

    /* struct usb_device, struct usb_bus & struct usb_hcd */
    u32 udev_bus;
    u32 ubus_sysdev;
    u32 hcd_driver;

    /* struct snd_usb_substream & struct audioformat */
    u32 subs_dev;
    u32 subs_pcm_substream;
    u32 subs_direction;
    u32 subs_cur_audiofmt;
    u32 subs_quirk_byte;
    u32 subs_buffer_bytes;
    u32 subs_frame_limit;
    u32 subs_data_ep;
    u32 subs_sync_ep;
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
    u32 ep_pps;
    u32 ep_freqn;
    u32 ep_freqmax;
    u32 ep_maxpacksize;
    u32 ep_maxframesize;
    u32 ep_max_urb_packs;
    u32 ep_max_urb_frames;
    u32 ep_syncmaxsize;
    u32 ep_fill_max_byte;
    u32 ep_datainterval;
    u32 ep_syncinterval;
    u32 ep_stride;
    u32 ep_implicit_fb;

    /* struct snd_urb_ctx & struct urb (cold setup) */
    u32 ctx_urb;
    u32 ctx_buffer_size;
    u32 urb_pipe;
    u32 urb_transfer_flags;
    u32 urb_interval;
    u32 urb_complete;
};

struct kpm_scan_inputs {
    const u32 *snd_pcm_mmap;
    const u32 *snd_pcm_mmap_data;
    const u32 *snd_pcm_lib_default_mmap;
    const u32 *snd_pcm_lib_malloc_pages;
    const u32 *snd_pcm_status64;  /* Primary global symbol for runtime->{status,control} */
    const u32 *snd_pcm_sync_ptr;  /* Optional: NULL on PGO/BOLT kernels where inlined */
    const u32 *snd_pcm_common_ioctl;
    const u32 *usb_free_coherent;
    const u32 *usb_hcd_get_frame_number; /* Optional: decodes usb_hcd->driver for xHCI check */
    const u32 *usb_alloc_urb;
    const u32 *snd_usb_preallocate_buffer;
    const u32 *snd_usb_pcm_pointer;
    const u32 *snd_usb_pcm_prepare;
    const u32 *prepare_playback_urb;
    const u32 *copy_to_urb; /* Optional: NULL on 5.10 where copy_to_urb is inlined */
    const u32 *retire_playback_urb;
    const u32 *snd_usb_endpoint_set_params;
    const u32 *snd_complete_urb;
};

/* AArch64 instruction field extractors */
static inline bool a64_is_ret(u32 insn)
{
    return insn == 0xd65f03c0U || /* RET */
           insn == 0xd65f0bffU || /* RETAA */
           insn == 0xd65f0fffU;   /* RETAB */
}

static inline bool a64_is_call(u32 insn)
{
    return (insn & 0xfc000000U) == 0x94000000U || /* BL imm26 */
           (insn & 0xfffffc1fU) == 0xd63f0000U;   /* BLR Xn */
}

static inline bool a64_is_fn_entry(u32 insn)
{
    return insn == 0xd503233fU || /* PACIASP */
           insn == 0xd503237fU || /* PACIBSP */
           insn == 0xd503245fU;   /* BTI c (never emitted at intra-fn jump tables) */
}

static inline u32 a64_reg_bit(u32 r)
{
    return (r < 31U) ? (1U << r) : 0U;
}

static inline bool a64_is_frame_callee_restore(bool preserve_sp_callee, u32 rn, u32 r)
{
    return preserve_sp_callee && (rn == 31U || rn == 29U) && r >= 19U && r <= 28U;
}

/*
 * Returns bitmask of GPRs (x0..x30) overwritten by insn (excluding BL/BLR).
 * When preserve_sp_callee is true, stack/frame restores of callee-saved x19..x28
 * (mid-function early epilogues) are ignored so linear scanning keeps live
 * callee-saved provenance across basic blocks after an early ret.
 */
static inline u32 a64_written_gpr_mask(u32 insn, bool preserve_sp_callee)
{
    /* Data Processing -- Immediate (op0 = 100x): ADR/ADRP/ADD/SUB/LOG/MOV/BFM/EXTR */
    if ((insn & 0x1c000000U) == 0x10000000U)
        return a64_reg_bit(insn & 31U);

    /* Data Processing -- Register (op0 = x101): exclude CCMP/CCMN and RMIF/SETF */
    if ((insn & 0x0e000000U) == 0x0a000000U) {
        if ((insn & 0x1fe00000U) == 0x1a400000U)
            return 0U;
        if ((insn & 0x1fe00000U) == 0x1a000000U && (insn & 0x00000c00U) != 0U)
            return 0U;
        return a64_reg_bit(insn & 31U);
    }

    /* MRS Xt, sysreg */
    if ((insn & 0xfff00000U) == 0xd5300000U)
        return a64_reg_bit(insn & 31U);

    /* Integer Load/Store Register Pair (LDP/LDNP/LDPSW + pre/post writeback) */
    if ((insn & 0x3e000000U) == 0x28000000U) {
        u32 mask = 0U;
        u32 rn = (insn >> 5) & 31U;
        if (insn & 0x00400000U) { /* L=1: load pair */
            u32 r1 = insn & 31U;
            u32 r2 = (insn >> 10) & 31U;
            if (!a64_is_frame_callee_restore(preserve_sp_callee, rn, r1))
                mask |= a64_reg_bit(r1);
            if (!a64_is_frame_callee_restore(preserve_sp_callee, rn, r2))
                mask |= a64_reg_bit(r2);
        }
        if (insn & 0x00800000U) /* pre/post-index writeback */
            mask |= a64_reg_bit(rn);
        return mask;
    }

    /* Integer Load/Store Single Register (uimm, unscaled, pre/post, reg-off, LSE) */
    if ((insn & 0x3e000000U) == 0x38000000U) {
        u32 mask = 0U;
        u32 size = (insn >> 30) & 3U;
        u32 opc  = (insn >> 22) & 3U;
        u32 rn   = (insn >> 5) & 31U;
        u32 rt   = insn & 31U;
        bool is_uimm = (insn & 0x01000000U) != 0U;
        bool is_lse  = !is_uimm && ((insn & 0x00200c00U) == 0x00200000U);
        bool is_load = is_lse || (opc != 0U && !(size == 3U && opc == 2U));
        if (is_load && !a64_is_frame_callee_restore(preserve_sp_callee, rn, rt))
            mask |= a64_reg_bit(rt);
        if (!is_uimm && !(insn & 0x00200000U) && ((insn >> 10) & 1U))
            mask |= a64_reg_bit(rn);
        return mask;
    }

    /* Load Register (literal): exclude PRFM literal (size == 3) */
    if ((insn & 0x3f000000U) == 0x18000000U && ((insn >> 30) != 3U))
        return a64_reg_bit(insn & 31U);

    /* Load-Acquire / Store-Release / Load-Store Exclusive / CAS */
    if ((insn & 0x3f000000U) == 0x08000000U) {
        u32 mask = 0U;
        if (insn & 0x00800000U) { /* b23=1: STLR (b22=0,b21=0), LDAR (b22=1,b21=0), CAS* (b21=1) */
            if (insn & 0x00200000U)
                mask |= a64_reg_bit((insn >> 16) & 31U); /* CAS/CASA/CASL/CASAL -> Rs */
            else if (insn & 0x00400000U)
                mask |= a64_reg_bit(insn & 31U);         /* LDAR/LDLAR -> Rt */
        } else { /* b23=0: LDXR/LDAXR/LDXP/LDAXP (b22=1) or STXR/STLXR/STXP/CASP (b22=0) */
            if (insn & 0x00400000U) {
                mask |= a64_reg_bit(insn & 31U);
                if (insn & 0x00200000U)
                    mask |= a64_reg_bit((insn >> 10) & 31U);
            } else {
                mask |= a64_reg_bit((insn >> 16) & 31U);
            }
        }
        return mask;
    }

    return 0U;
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

/* 64-bit signed-offset STP Xt1, Xt2, [Xn, #simm7*8] (0xa9000000) */
static inline bool a64_is_stp64_off(u32 insn, u32 *rt1, u32 *rt2, u32 *rn, s32 *off)
{
    if ((insn & 0xffc00000U) == 0xa9000000U) {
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
}

/*
 * Match store of loaded appl_ptr (v_off==0 -> status64+0x28) or
 * hw_ptr (v_off==8 -> status64+0x30) into struct snd_pcm_status64.
 * Returns: 1 = control->appl_ptr, 2 = status->hw_ptr, 0 = no match.
 */
static u32 kpm_match_status64_store(const u32 *fn, int k, int limit,
                                    u32 v_rt, u32 v_off, u32 out_mask)
{
    u32 v_mask = a64_reg_bit(v_rt);
    for (int m = k + 1; m < k + 8 && m < limit; m++) {
        u32 mi = fn[m];
        u32 s_rt, s_rn, s_off, st1, st2, srn, md, mm;
        s32 sloff;
        if (a64_is_call(mi) || a64_is_ret(mi) || a64_is_fn_entry(mi) || mi == 0x00000000U)
            break;
        if (a64_is_str64_uimm(mi, &s_rt, &s_rn, &s_off) &&
            (v_mask & a64_reg_bit(s_rt)) && (out_mask & a64_reg_bit(s_rn))) {
            if (v_off == 0U && s_off == 0x28U)
                return 1U;
            if (v_off == 8U && s_off == 0x30U)
                return 2U;
        } else if (a64_is_stp64_off(mi, &st1, &st2, &srn, &sloff) &&
                   sloff == 0x28 && (out_mask & a64_reg_bit(srn))) {
            if (v_off == 0U && (v_mask & a64_reg_bit(st1)))
                return 1U;
            if (v_off == 8U && (v_mask & a64_reg_bit(st2)))
                return 2U;
        }
        if (a64_is_mov_reg(mi, &md, &mm)) {
            u32 dbit = a64_reg_bit(md);
            out_mask = (out_mask & ~dbit) | ((out_mask & a64_reg_bit(mm)) ? dbit : 0U);
            v_mask   = (v_mask   & ~dbit) | ((v_mask   & a64_reg_bit(mm)) ? dbit : 0U);
            if (!v_mask)
                break;
            continue;
        }
        u32 w = a64_written_gpr_mask(mi, false);
        out_mask &= ~w;
        v_mask   &= ~w;
        if (!v_mask)
            break;
    }
    return 0U;
}

/* Helper: decode runtime->{status,control} from global snd_pcm_status64(x0=sub, x1=status) */
static bool kpm_scan_rt_sc_from_status64(const u32 *fn, u32 sub_rt_off,
                                         u32 *out_status, u32 *out_control)
{
    enum { TS_NONE = 0, TS_SUB, TS_OUT, TS_RT };
    const int limit = 360;
    u8 tag[32];
    u32 found_stat = KPM_OFF_INVALID;
    u32 found_ctrl = KPM_OFF_INVALID;
    u32 rt, rn, rd, rm, off;
    bool seen_entry = false;
    bool seen_ret = false;

    for (int i = 0; i < 32; i++)
        tag[i] = TS_NONE;
    tag[0] = TS_SUB; /* x0 = struct snd_pcm_substream *substream */
    tag[1] = TS_OUT; /* x1 = struct snd_pcm_status64 *status */

    for (int i = 0; i < limit; i++) {
        u32 insn = fn[i];
        s32 loff;
        u32 r1, r2;

        if (insn == 0x00000000U)
            break;
        if (a64_is_fn_entry(insn)) {
            if (seen_entry && seen_ret)
                break;
            seen_entry = true;
            continue;
        }
        if (a64_is_ret(insn)) {
            seen_ret = true;
            continue;
        }
        if (a64_is_call(insn)) {
            /* Active ARM64 ftrace entry (mov x9, x30; bl ftrace_caller) preserves x0..x8. */
            bool is_ftrace = (i > 0 && fn[i - 1] == 0xaa1e03e9U);
            for (int r = is_ftrace ? 9 : 0; r < 19; r++)
                tag[r] = TS_NONE;
            continue;
        }
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            tag[rd] = tag[rm];
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            u8 base = tag[rn];
            if (base == TS_SUB && off == sub_rt_off) {
                tag[rt] = TS_RT;
                continue;
            }
            if (!a64_is_frame_callee_restore(true, rn, rt))
                tag[rt] = TS_NONE;
            if (base == TS_RT && off >= 0xc0U && off <= 0x1c0U && (off & 7U) == 0U) {
                /* Check 2-step chain: ldr xV, [xP, #0|#8] -> str/stp xV, [xOut, #0x28|#0x30] */
                u32 out_mask = 0U;
                for (int r = 0; r < 31; r++)
                    if (tag[r] == TS_OUT)
                        out_mask |= (1U << r);
                for (int k = i + 1; k < i + 16 && k < limit; k++) {
                    u32 ki = fn[k];
                    u32 v_rt, v_rn, v_off, kd, km;
                    if (a64_is_call(ki) || a64_is_ret(ki) || a64_is_fn_entry(ki) || ki == 0x00000000U)
                        break;
                    if (a64_is_ldr64_uimm(ki, &v_rt, &v_rn, &v_off) && v_rn == rt) {
                        if (v_off == 0U || v_off == 8U) {
                            u32 kind = kpm_match_status64_store(fn, k, limit, v_rt, v_off, out_mask);
                            if (kind == 1U)
                                found_ctrl = off;
                            else if (kind == 2U)
                                found_stat = off;
                            if (kind != 0U)
                                break;
                        }
                        if (v_rt == rt)
                            break;
                        out_mask &= ~a64_reg_bit(v_rt);
                        continue;
                    }
                    if (a64_is_mov_reg(ki, &kd, &km)) {
                        u32 dbit = a64_reg_bit(kd);
                        out_mask = (out_mask & ~dbit) | ((out_mask & a64_reg_bit(km)) ? dbit : 0U);
                        if (kd == rt)
                            break;
                        continue;
                    }
                    u32 w = a64_written_gpr_mask(ki, false);
                    out_mask &= ~w;
                    if (w & a64_reg_bit(rt))
                        break;
                }
            }
        } else if (a64_is_ldp64_off(insn, &r1, &r2, &rn, &loff)) {
            u8 base = tag[rn];
            if (!a64_is_frame_callee_restore(true, rn, r1))
                tag[r1] = TS_NONE;
            if (!a64_is_frame_callee_restore(true, rn, r2))
                tag[r2] = TS_NONE;
            if (base == TS_RT && loff >= 0xc0 && loff <= 0x1c0 && (loff & 7) == 0) {
                /* Fused ldp xStat, xCtrl, [xRt, #off]: require exact UAPI stores to +0x30 / +0x28 */
                u32 out_mask = 0U;
                for (int r = 0; r < 31; r++)
                    if (tag[r] == TS_OUT)
                        out_mask |= (1U << r);
                bool alive1 = true, alive2 = true;
                bool ok_s = false, ok_c = false;
                for (int k = i + 1; k < i + 16 && k < limit && (alive1 || alive2); k++) {
                    u32 ki = fn[k];
                    u32 v_rt, v_rn, v_off, kd, km;
                    if (a64_is_call(ki) || a64_is_ret(ki) || a64_is_fn_entry(ki) || ki == 0x00000000U)
                        break;
                    if (a64_is_ldr64_uimm(ki, &v_rt, &v_rn, &v_off)) {
                        if (alive1 && v_rn == r1 && v_off == 8U &&
                            kpm_match_status64_store(fn, k, limit, v_rt, 8U, out_mask) == 2U)
                            ok_s = true;
                        if (alive2 && v_rn == r2 && v_off == 0U &&
                            kpm_match_status64_store(fn, k, limit, v_rt, 0U, out_mask) == 1U)
                            ok_c = true;
                        if (ok_s && ok_c)
                            break;
                    }
                    if (a64_is_mov_reg(ki, &kd, &km)) {
                        u32 dbit = a64_reg_bit(kd);
                        out_mask = (out_mask & ~dbit) | ((out_mask & a64_reg_bit(km)) ? dbit : 0U);
                        if (kd == r1) alive1 = false;
                        if (kd == r2) alive2 = false;
                        continue;
                    }
                    u32 w = a64_written_gpr_mask(ki, false);
                    out_mask &= ~w;
                    if (w & a64_reg_bit(r1)) alive1 = false;
                    if (w & a64_reg_bit(r2)) alive2 = false;
                }
                if (ok_s && ok_c) {
                    found_stat = (u32)loff;
                    found_ctrl = (u32)loff + 8U;
                }
            }
        } else {
            u32 w = a64_written_gpr_mask(insn, true);
            while (w) {
                u32 r = (u32)__builtin_ctz(w);
                tag[r] = TS_NONE;
                w &= w - 1U;
            }
        }

        if (found_stat != KPM_OFF_INVALID && found_ctrl != KPM_OFF_INVALID &&
            found_ctrl == found_stat + 8U) {
            *out_status = found_stat;
            *out_control = found_ctrl;
            return true;
        }
    }
    return false;
}

/* Helper: decode runtime->{status,control} from snd_pcm_sync_ptr (x0=sub) or common_ioctl (x1=sub) */
static bool kpm_scan_rt_sc_from_sync_ptr(const u32 *fn, int max_insns,
                                         u32 sub_arg_reg, u32 sub_rt_off,
                                         u32 *out_status, u32 *out_control)
{
    enum { TS_NONE = 0, TS_SUB, TS_RT };
    u8 tag[32];
    u32 rt, rn, rd, rm, off;
    bool seen_entry = false;
    bool seen_ret = false;

    for (int i = 0; i < 32; i++)
        tag[i] = TS_NONE;
    if (sub_arg_reg < 31U)
        tag[sub_arg_reg] = TS_SUB;

    for (int i = 0; i < max_insns; i++) {
        u32 insn = fn[i];
        s32 loff;
        u32 r1, r2;

        if (insn == 0x00000000U)
            break;
        if (a64_is_fn_entry(insn)) {
            if (seen_entry && seen_ret)
                break;
            seen_entry = true;
            continue;
        }
        if (a64_is_ret(insn)) {
            seen_ret = true;
            continue;
        }
        if (a64_is_call(insn)) {
            /* Active ARM64 ftrace entry (mov x9, x30; bl ftrace_caller) preserves x0..x8. */
            bool is_ftrace = (i > 0 && fn[i - 1] == 0xaa1e03e9U);
            for (int r = is_ftrace ? 9 : 0; r < 19; r++)
                tag[r] = TS_NONE;
            continue;
        }
        if (a64_is_mov_reg(insn, &rd, &rm)) {
            tag[rd] = tag[rm];
            continue;
        }
        if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
            u8 base = tag[rn];
            if (base == TS_SUB && off == sub_rt_off) {
                tag[rt] = TS_RT;
                continue;
            }
            if (!a64_is_frame_callee_restore(true, rn, rt))
                tag[rt] = TS_NONE;
            continue;
        }
        if (a64_is_ldp64_off(insn, &r1, &r2, &rn, &loff)) {
            u8 base = tag[rn];
            if (!a64_is_frame_callee_restore(true, rn, r1))
                tag[r1] = TS_NONE;
            if (!a64_is_frame_callee_restore(true, rn, r2))
                tag[r2] = TS_NONE;
            if (base == TS_RT && loff >= 0xc0 && loff <= 0x1c0 && (loff & 7) == 0) {
                bool inner_ret = seen_ret;
                for (int k = i + 1; k < i + 200 && k < max_insns; k++) {
                    u32 ki = fn[k];
                    u32 st_rt, st_rn, st_off;
                    if (ki == 0x00000000U)
                        break;
                    if (a64_is_fn_entry(ki) && seen_entry && inner_ret)
                        break;
                    if (a64_is_ret(ki)) {
                        inner_ret = true;
                        continue;
                    }
                    if (a64_is_call(ki)) {
                        if (r1 < 19U)
                            break;
                        continue;
                    }
                    if (a64_is_ldr64_uimm(ki, &st_rt, &st_rn, &st_off) &&
                        st_rn == r1 && st_off == 0x10U) {
                        *out_status = (u32)loff;
                        *out_control = (u32)loff + 8U;
                        return true;
                    }
                    if (a64_written_gpr_mask(ki, true) & a64_reg_bit(r1))
                        break;
                }
            }
            continue;
        }
        u32 w = a64_written_gpr_mask(insn, true);
        while (w) {
            u32 r = (u32)__builtin_ctz(w);
            tag[r] = TS_NONE;
            w &= w - 1U;
        }
    }
    return false;
}

/*
 * Step 1: Scan snd_pcm_mmap(file, vma), snd_pcm_mmap_data(substream, file, vma),
 *         snd_pcm_lib_default_mmap(substream, vma), snd_pcm_lib_malloc_pages(substream, size),
 *         snd_pcm_status64(substream, status) / snd_pcm_sync_ptr, and snd_pcm_common_ioctl.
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

    /* 1f. Decode runtime->status & runtime->control:
     *     Primary: global snd_pcm_status64 (never inlined across 5.10..6.18+, PGO/BOLT safe).
     *     Cross-check / fallback: snd_pcm_sync_ptr (if not inlined) or snd_pcm_common_ioctl. */
    u32 sc_st = KPM_OFF_INVALID, sc_ct = KPM_OFF_INVALID;
    u32 sp_st = KPM_OFF_INVALID, sp_ct = KPM_OFF_INVALID;
    bool got_status64 = in->snd_pcm_status64 &&
        kpm_scan_rt_sc_from_status64(in->snd_pcm_status64, o->substream_runtime, &sc_st, &sc_ct);
    bool got_sync_ptr = in->snd_pcm_sync_ptr &&
        kpm_scan_rt_sc_from_sync_ptr(in->snd_pcm_sync_ptr, 460, 0U, o->substream_runtime, &sp_st, &sp_ct);

    if (got_status64 && got_sync_ptr && (sc_st != sp_st || sc_ct != sp_ct)) {
        *err_step = 107;
        return false;
    }
    if (got_status64) {
        o->rt_status = sc_st;
        o->rt_control = sc_ct;
    } else if (got_sync_ptr) {
        o->rt_status = sp_st;
        o->rt_control = sp_ct;
    } else if (kpm_scan_rt_sc_from_sync_ptr(in->snd_pcm_common_ioctl, 1600, 1U,
                                            o->substream_runtime, &sp_st, &sp_ct)) {
        o->rt_status = sp_st;
        o->rt_control = sp_ct;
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

    /* 2a-bis. usb_hcd_get_frame_number(x0=udev): decode struct usb_hcd -> driver offset */
    if (in->usb_hcd_get_frame_number) {
        u32 hcd_mask = 0U;
        for (int i = 0; i < 24; i++) {
            u32 insn = in->usb_hcd_get_frame_number[i];
            if (a64_is_mov_reg(insn, &rd, &rm) && (hcd_mask & (1U << rm))) {
                hcd_mask |= (1U << rd);
                continue;
            }
            if (a64_is_ldr64_uimm(insn, &rt, &rn, &off)) {
                if (rn == 0U && off == o->udev_bus) {
                    hcd_mask |= (1U << rt);
                    continue;
                }
                if ((hcd_mask & (1U << rn)) && off >= 0x100U && off <= 0x400U) {
                    for (int k = i + 1; k <= i + 6 && k < 28; k++) {
                        u32 frt, frn, foff;
                        if (a64_is_ldr64_uimm(in->usb_hcd_get_frame_number[k], &frt, &frn, &foff) &&
                            frn == rt && foff >= 0x40U && foff <= 0x90U) {
                            o->hcd_driver = off;
                            break;
                        }
                    }
                    if (o->hcd_driver != KPM_OFF_INVALID)
                        break;
                }
                hcd_mask &= ~(1U << rt);
            }
            if (a64_is_ret(insn) && o->hcd_driver != KPM_OFF_INVALID)
                break;
        }
        if (o->hcd_driver == KPM_OFF_INVALID) {
            *err_step = 201;
            return false;
        }
    }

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
     *     decode ctx_ep, ctx_index, ep_pipe, ep_nurbs, ep_active_mask.
     *     Supports both 5.10..6.12 (ep_stride - ep_pipe == 0x54) and 6.14+ / LTS backports
     *     with ep->max_urb_packs inserted before max_urb_frames (ep_stride - ep_pipe == 0x58). */
    for (int i = 0; i < 420; i++) {
        u32 insn = in->snd_complete_urb[i];
        u64 mval;
        if (i < 32 && a64_is_ldr64_uimm(insn, &rt, &rn, &off) && off == 0x18U &&
            o->ctx_ep == KPM_OFF_INVALID)
            o->ctx_ep = 0x18U;
        if (a64_is_ldr32_uimm(insn, &rt, &rn, &off) && off == 0x20U &&
            o->ctx_index == KPM_OFF_INVALID)
            o->ctx_index = 0x20U;
        if (a64_is_movz(insn, &rd, &mval) &&
            (mval == (u64)(o->ep_stride - 0x54U) || mval == (u64)(o->ep_stride - 0x58U)))
            o->ep_pipe = (u32)mval;
        if (a64_is_ret(insn) && o->ctx_ep != KPM_OFF_INVALID &&
            o->ctx_index != KPM_OFF_INVALID && o->ep_pipe != KPM_OFF_INVALID)
            break;
    }
    if (o->ep_pipe == KPM_OFF_INVALID) {
        for (int i = 0; i < 320; i++) {
            u64 mval;
            if (a64_is_movz(in->snd_usb_endpoint_set_params[i], &rd, &mval) &&
                (mval == (u64)(o->ep_stride - 0x54U) || mval == (u64)(o->ep_stride - 0x58U))) {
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
    u32 pipe_to_stride = (o->ep_pipe != KPM_OFF_INVALID && o->ep_stride > o->ep_pipe)
        ? (o->ep_stride - o->ep_pipe)
        : 0U;
    if (o->ctx_ep != 0x18U || o->ctx_index != 0x20U ||
        o->ep_active_mask == KPM_OFF_INVALID ||
        o->ep_pipe == KPM_OFF_INVALID ||
        (pipe_to_stride != 0x54U && pipe_to_stride != 0x58U)) {
        *err_step = 207;
        return false;
    }

    /* Populate & lock-in the dual-anchored invariant block [ep_pipe .. ep_implicit_fb] */
    u32 P = o->ep_pipe;
    u32 S = o->ep_stride;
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
    o->ep_max_urb_packs = (pipe_to_stride == 0x58U) ? (P + 0x34U) : KPM_OFF_INVALID;
    /* ep_max_urb_frames == S - 0x20 already cross-checked! */
    o->ep_syncmaxsize   = S - 0x14U;
    o->ep_fill_max_byte = S - 0x10U;
    o->ep_datainterval  = S - 0x0cU;
    o->ep_syncinterval  = S - 0x08U;
    o->ep_skip_packets  = o->is_6x_usb ? (S + 0x04U) : (S + 0x0cU);
    o->ep_implicit_fb   = o->is_6x_usb ? (S + 0x08U) : (S + 0x10U);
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

static inline bool kpm_scan_all_offsets(const struct kpm_scan_inputs *in,
                                        struct kpm_offsets *out,
                                        int *err_step)
{
    int step = 0;
    if (!in || !out)
        return false;
    if (!in->snd_pcm_mmap || !in->snd_pcm_mmap_data ||
        !in->snd_pcm_lib_default_mmap || !in->snd_pcm_lib_malloc_pages ||
        !in->snd_pcm_common_ioctl ||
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
    if (err_step)
        *err_step = 0;
    return true;
}

#endif /* KPM_USB_AUDIO_SCANNER_H */
