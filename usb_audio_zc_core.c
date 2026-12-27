/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * usb_audio_zc (.kpm / .ko) — Shared Hardware Zero-Copy USB Audio, Lock-Free
 *                             Mmap Sync & xHCI BEI Coalescing EL1 Engine (ARM64)
 *
 * Compatible as a single compiled .kpm binary (no rebuild) across:
 *   - KPatch-Next, KernelPatch 0.11..0.14 / APatch, SukiSU-Ultra / ReSukiSU
 *   - Android GKI & custom ARM64 kernels 5.10 / 5.15 / 6.1 / 6.6 / 6.12+ (4K & 16K pages)
 *
 * Four synergistic EL1 optimizations (strictly fail-closed with 0-overhead fallback):
 *   1. Native Zero-Copy Coherent Isochronous DMA Ring (SNDRV_DMA_TYPE_DEV + 1 tail page):
 *      Eliminates vmalloc double-allocation and 100% of copy_to_urb() PCM memcpy in HI_SOFTIRQ.
 *      xHCI reads Isochronous TRBs straight from userspace's coherent mmap ring (L2/L3 snoop
 *      on dma-coherent SoCs such as Qualcomm SM7435 dwc3@a600000; WC + DMB OSHST on NC SoCs).
 *   2. Zero-UAF Persistent STATUS_NEW / CONTROL_NEW Coherent Mmap Pages:
 *      Enables lock-free stlr/ldar appl_ptr & hw_ptr synchronization on ARM64, eliminating
 *      100% of steady-state SNDRV_PCM_IOCTL_SYNC_PTR syscalls and stream spinlocks.
 *   3. Offset-Free 6.x lowlatency_playback Neutralization:
 *      Preserves autonomous softirq URB streaming without requiring .ack SYNC_PTR wakeups.
 *   4. Single-Segment-Native Rate-Adaptive xHCI BEI + Error-Diffused Telescoping SYNC:
 *      15 ms (120 packs @ <=96 kHz, 133.3 IRQ/s), 12 ms (96 packs @ <=192 kHz), 10 ms (80 packs
 *      @ >=352.8 kHz) aligned to 1:1 syncinterval microframe lockstep without invasive xHCI
 *      hardirq hooks, keeping DAC on-chip SRAM FIFOs inside static-PLL zero-jitter deadband
 *      while telescoping 100% of coalesced UAC2 16.16 feedback packets with 0-bit drift.
 */
#define KPM_FREESTANDING 1

#include "zc_platform.h"
#include "kpm_scanner.h"
#include "kpm_usb_audio_uapi.h"

#define KPM_MAX_SLOTS               4U
#define KPM_MAX_URBS                12U
#define KPM_ZC_DATA_NURBS           2U
#define KPM_ZC_SYNC_NURBS           2U
#define KPM_ZC_MIN_TARGET_MS        6U
#define KPM_ZC_MAX_TARGET_MS        15U
#define KPM_ZC_DATA_MAX_PACKS       120U  /* 2 * 120 = 240 TRBs < 255 1-seg xHCI Transfer/Event Ring */
#define KPM_ZC_SYNC_MAX_PACKS       64U   /* 64 * 4 B = 256 B (15 ms even @ XMOS bRefresh=1 / 250 us) */
#define KPM_ZC_SYNC_SLICE_BYTES     256UL /* 2 * 256 B = 512 B top of 4 KB tail page */

/* Linux kernel constants (arch-invariant across ARM64 5.10..7.x) */
#define GFP_KERNEL_VAL          0xcc0U
#define __GFP_ZERO_VAL          0x100U
#define SNDRV_DMA_TYPE_DEV_VAL  2
#define USB_ENDPOINT_TYPE_DATA  0U
#define USB_ENDPOINT_TYPE_SYNC  1U
#define UAC_FORMAT_TYPE_II_VAL  2U
#define VM_READ_BIT             0x00000001UL
#define VM_WRITE_BIT            0x00000002UL
#define VM_SHARED_BIT           0x00000008UL
#define VM_MAYWRITE_BIT         0x00000020UL

struct usb_iso_pkt_desc {
    u32 offset;
    u32 length;
    u32 actual_length;
    s32 status;
};

/* Aliasing-safe word types for freestanding memory primitives */
typedef u16 ATTR_MAY_ALIAS kpm_alias_u16;
typedef u32 ATTR_MAY_ALIAS kpm_alias_u32;
typedef u64 ATTR_MAY_ALIAS kpm_alias_u64;

/* Minimal freestanding memory & formatting primitives (-fno-builtin & TBAA safe) */
static ATTR_INLINE void kpm_memzero(void *dst, size_t n)
{
    u8 *d = (u8 *)dst;
    while (((uintptr_t)d & 7UL) && n) {
        *d++ = 0;
        n--;
    }
    kpm_alias_u64 *d64 = (kpm_alias_u64 *)d;
    while (n >= 8UL) {
        *d64++ = 0;
        n -= 8UL;
    }
    d = (u8 *)d64;
    while (n--)
        *d++ = 0;
}

static ATTR_INLINE void kpm_memcpy(void *__restrict__ dst, const void *__restrict__ src, size_t n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    uintptr_t align_or = (uintptr_t)d | (uintptr_t)s;

    if ((align_or & 7UL) == 0UL) {
        while (n >= 16UL) {
            u64 v0 = ((const kpm_alias_u64 *)s)[0];
            u64 v1 = ((const kpm_alias_u64 *)s)[1];
            ((kpm_alias_u64 *)d)[0] = v0;
            ((kpm_alias_u64 *)d)[1] = v1;
            s += 16;
            d += 16;
            n -= 16;
        }
        if (n & 8UL) {
            *(kpm_alias_u64 *)d = *(const kpm_alias_u64 *)s;
            s += 8;
            d += 8;
            n -= 8;
        }
    } else if ((align_or & 3UL) == 0UL) {
        /* 4B-aligned fast path (e.g. S16_LE stereo 20B packets -> 8B ldp/stp w pairs) */
        while (n >= 8UL) {
            u32 v0 = ((const kpm_alias_u32 *)s)[0];
            u32 v1 = ((const kpm_alias_u32 *)s)[1];
            ((kpm_alias_u32 *)d)[0] = v0;
            ((kpm_alias_u32 *)d)[1] = v1;
            s += 8;
            d += 8;
            n -= 8;
        }
    } else if ((align_or & 1UL) == 0UL) {
        /* 2B-aligned fast path (e.g. S24_3LE stereo 6B stride -> 4B paired u16 loads/stores) */
        while (n >= 4UL) {
            u16 v0 = ((const kpm_alias_u16 *)s)[0];
            u16 v1 = ((const kpm_alias_u16 *)s)[1];
            ((kpm_alias_u16 *)d)[0] = v0;
            ((kpm_alias_u16 *)d)[1] = v1;
            s += 4;
            d += 4;
            n -= 4;
        }
    }

    if ((align_or & 3UL) == 0UL && (n & 4UL)) {
        *(kpm_alias_u32 *)d = *(const kpm_alias_u32 *)s;
        s += 4;
        d += 4;
        n -= 4;
    }
    if ((align_or & 1UL) == 0UL && (n & 2UL)) {
        *(kpm_alias_u16 *)d = *(const kpm_alias_u16 *)s;
        s += 2;
        d += 2;
        n -= 2;
    }
    while (n--)
        *d++ = *s++;
}

/* EL1 hardware MMU stage-1 translation (AT S1E1R -> PAR_EL1) */
static ATTR_INLINE bool kpm_translate_el1_va(const void *va, u32 page_shift,
                                             u64 *out_pfn, u32 *out_attr)
{
    u64 addr = (u64)(uintptr_t)va;
    u64 par;
    asm volatile(
        "at s1e1r, %1\n\t"
        "isb\n\t"
        "mrs %0, par_el1"
        : "=r"(par)
        : "r"(addr)
        : "memory"
    );
    if (unlikely(par & 1ULL))
        return false;
    u64 page_mask = (1ULL << page_shift) - 1ULL;
    u64 pa = (par & 0x000ffffffffff000ULL) | (addr & page_mask);
    if (out_pfn)
        *out_pfn = pa >> page_shift;
    if (out_attr)
        *out_attr = (u32)(par >> 56);
    return true;
}

static ATTR_INLINE bool kpm_attr_is_wb_coherent(u32 attr)
{
    u32 hi = (attr >> 4) & 0xfU;
    u32 lo = attr & 0xfU;
    /* ARMv8 MAIR Normal Inner & Outer Write-Back (0xff, 0xee, 0xfb, 0xbf, etc.) */
    return (hi >= 0x8U && hi != 0x4U) && (lo >= 0x8U && lo != 0x4U);
}

/* Unwrap Clang jump-table CFI stub (`[bti c / nop ...] b <target>`) if present */
static ATTR_INLINE uintptr_t kpm_unwrap_cfi_branch(uintptr_t addr)
{
    if ((addr & 0xffff000000000000ULL) != 0xffff000000000000ULL || (addr & 3ULL) != 0)
        return addr;
    for (u32 k = 0; k < 3U; k++) {
        uintptr_t pc = addr + ((uintptr_t)k << 2);
        u32 insn = *(const u32 *)pc;
        /* Skip leading NOP (0xd503201f) or ARMv8.5 BTI c/j/jc (0xd50324{1,5,9,d}f) */
        if (insn == 0xd503201fU || (insn & 0xffffff3fU) == 0xd503241fU)
            continue;
        if ((insn & 0xfc000000U) == 0x14000000U) {
            u64 imm26 = (u64)(insn & 0x03ffffffU);
            if (imm26 & 0x02000000ULL)
                imm26 |= ~0x03ffffffULL;
            return (uintptr_t)((u64)pc + (imm26 << 2));
        }
        break;
    }
    return addr;
}

/* Per-URB hot state (exact 32 B -> power-of-two lsl #5 indexing; URBs 0..1 share 1 64B line) */
struct kpm_urb_state {
    void *orig_buf;                 /* 0x00: stock urb->transfer_buffer */
    dma_addr_t orig_dma;            /* 0x08: stock urb->transfer_dma */
    u32 zc_bytes;                   /* 0x10: submitted Zero-Copy bytes */
    u32 zc_frames;                  /* 0x14: submitted Zero-Copy PCM frames */
    void *urb;                      /* 0x18: tracked/upgraded struct urb * */
};

_Static_assert(sizeof(struct kpm_urb_state) == 32UL,
               "kpm_urb_state must be 32 bytes so URBs 0..1 fit in one 64B cache line");

/* Per-stream Zero-Copy state (64B cache-line aligned; HI_SOFTIRQ touches only lines 0..2) */
struct ATTR_ALIGNED(64) kpm_zc_slot {
    /* --- Cache line 0 (0x00..0x3f): HI_SOFTIRQ hot path (prepare & retire) --- */
    void *substream;                /* 0x00: struct snd_pcm_substream * (NULL if free) */
    void *subs;                     /* 0x08: struct snd_usb_substream * */
    void *data_ep;                  /* 0x10: struct snd_usb_endpoint * (DATA OUT) */
    void *sync_ep;                  /* 0x18: struct snd_usb_endpoint * (SYNC IN, or NULL) */
    u8 *ring_vaddr;                 /* 0x20: coherent ring base VA */
    dma_addr_t ring_dma;            /* 0x28: coherent ring base IOVA / physical DMA addr */
    u32 buffer_bytes;               /* 0x30: PCM ring byte size */
    u32 period_frames;              /* 0x34: ALSA period_size in frames */
    u32 stride;                     /* 0x38: PCM frame byte stride */
    u32 submit_off;                 /* 0x3c: next microframe byte offset in ring_dma */

    /* --- Cache line 1 (0x40..0x7f): packet rate state, telescoping SYNC & stream flags --- */
    u32 sync_fb_rem;                /* 0x40: sub-LSB error-diffusion remainder for SYNC avg */
    u32 sync_fb_cnt;                /* 0x44: packet count associated with sync_fb_rem */
    u32 sample_rem;                 /* 0x48: adaptive remainder per packet */
    u32 pps;                        /* 0x4c: Isochronous packets per second */
    u32 packsize0;                  /* 0x50: base packet frames */
    u32 packsize1;                  /* 0x54: +1 packet frames */
    u32 maxframesize;               /* 0x58: hardware max frames per packet */
    u32 zc_urb_packs;               /* 0x5c: active Isochronous packets per DATA URB */
    u8 datainterval;                /* 0x60: log2 microframe interval */
    u8 fill_max;                    /* 0x61: UAC fill_max flag */
    u8 has_sync;                    /* 0x62: explicit sync source active */
    u8 is_implicit_fb;              /* 0x63: implicit feedback sink flag */
    u8 zc_active;                   /* 0x64: Zero-Copy fast path armed for current prepare */
    u8 coherent_ok;                 /* 0x65: SNDRV_DMA_TYPE_DEV ring allocated */
    u8 is_hw_coherent;              /* 0x66: PAR_EL1 verified WB hardware cache-coherent */
    u8 mmap_sync_armed;             /* 0x67: STATUS_NEW / CONTROL_NEW mmap permitted */
    u8 bei_deep_active;             /* 0x68: 2 x zc_urb_packs DATA BEI queue active */
    u8 sync_deep_active;            /* 0x69: coalesced multi-packet SYNC URB active */
    u8 preparing;                   /* 0x6a: inside snd_usb_pcm_prepare */
    u8 sync_pkt_len;                /* 0x6b: SYNC feedback packet length (3 or 4 B) */
    u32 par_attr;                   /* 0x6c: PAR_EL1 MAIR attribute byte */
    u32 data_nurbs;                 /* 0x70: active DATA URBs */
    u32 sync_nurbs;                 /* 0x74: active SYNC URBs */
    u32 sync_urb_packets;           /* 0x78: packets per SYNC URB */
    u32 queue_frames;               /* 0x7c: max in-flight PCM frames */

    /* --- Cache line 2 (0x80..0xbf = BEI URBs 0..1; 0xc0..0x1ff = URBs 2..11) --- */
    struct kpm_urb_state data_urbs[KPM_MAX_URBS];

    /* --- Cache lines 8..9 (0x200..0x27f): cold setup, persistent mmap pages & SYNC URBs --- */
    u32 rewind_guard_frames;
    u8 target_ms_used;
    u8 is_xhci;                     /* Verified xHCI HCD ("xhci*") for hardware TRB_BEI */
    u16 pad1;
    size_t ring_alloc_bytes;
    void *sysdev;
    void *orig_status;
    void *orig_control;
    void *kpm_status;
    void *kpm_control;
    u64 status_pfn;
    u64 control_pfn;

    void *zc_sync_urb[KPM_ZC_SYNC_NURBS];
    void *orig_sync_buf[KPM_ZC_SYNC_NURBS];
    dma_addr_t orig_sync_dma[KPM_ZC_SYNC_NURBS];
    u32 orig_sync_len[KPM_ZC_SYNC_NURBS];
};

_Static_assert(__builtin_offsetof(struct kpm_zc_slot, sync_fb_rem) == 64UL,
               "kpm_zc_slot cache line 0 must be exactly 64 bytes");
_Static_assert(__builtin_offsetof(struct kpm_zc_slot, data_urbs) == 128UL,
               "kpm_zc_slot cache line 2 must start at data_urbs[0]");
_Static_assert(__builtin_offsetof(struct kpm_zc_slot, rewind_guard_frames) == 512UL,
               "kpm_zc_slot cold section must start on cache line 8");
_Static_assert(sizeof(struct kpm_zc_slot) == 640UL,
               "kpm_zc_slot must be an exact 10-cache-line multiple");

/* Resolved kernel helper & hooked target function types */
typedef void *(*fn_alloc_pages_exact_t)(size_t size, gfp_t gfp_mask);
typedef void (*fn_free_pages_exact_t)(void *virt, size_t size);
typedef int (*fn_remap_pfn_range_t)(void *vma, unsigned long addr, unsigned long pfn,
                                    unsigned long size, u64 prot);
typedef void *(*fn_memdup_user_t)(const void *src, size_t len);
typedef void (*fn_kfree_t)(const void *objp);
typedef void *(*fn_usb_alloc_urb_t)(int iso_packets, gfp_t mem_flags);
typedef void (*fn_usb_free_urb_t)(void *urb);
typedef void (*fn_snd_pcm_period_elapsed_t)(void *substream);
typedef unsigned long (*fn_raw_spin_lock_irqsave_t)(void *lock);
typedef void (*fn_raw_spin_unlock_irqrestore_t)(void *lock, unsigned long flags);

typedef long (*fn_snd_pcm_common_ioctl_t)(void *file, void *substream, unsigned int cmd, unsigned long arg);
typedef int (*fn_snd_pcm_mmap_t)(void *file, void *vma);
typedef int (*fn_snd_pcm_lib_malloc_pages_t)(void *substream, size_t size);
typedef int (*fn_snd_usb_pcm_prepare_t)(void *substream);
typedef int (*fn_snd_usb_pcm_close_t)(void *substream);
typedef int (*fn_snd_usb_endpoint_start_t)(void *ep);
typedef int (*fn_prepare_playback_urb_t)(void *subs, void *urb, unsigned long in_stream_lock);
typedef void (*fn_retire_playback_urb_t)(void *subs, void *urb);
typedef void (*fn_snd_complete_urb_t)(void *urb);
typedef void (*fn_usb_free_coherent_t)(void *dev, size_t size, void *addr, dma_addr_t dma);

/*
 * Single base-addressed 64B-engineered module state (`sizeof(g_rt) == 3264 B <= 4096 B`):
 *   - Collapses ~50 scattered ET_REL `adrp` relocations into a single `[xRt, #uimm12]` base.
 *   - Packs `active_slots`, `ready`, and all 7 HI_SOFTIRQ function pointers into Cache Line 0.
 *   - Places all 16 steady-state Async HI_SOFTIRQ offsets in Cache Line 1 (`g_rt.off`).
 *   - Isolates writable `slot_lock` / `target_ms_override` into a dedicated cold 64B line.
 */
struct ATTR_ALIGNED(64) kpm_runtime {
    /* --- Cache line 0 (0x000..0x03f): HI_SOFTIRQ read-mostly dispatch & hot fn pointers --- */
    volatile u32 active_slots;
    volatile u32 ready;
    fn_usb_free_urb_t               orig_usb_free_urb;
    fn_snd_complete_urb_t           orig_snd_complete_urb;
    fn_prepare_playback_urb_t       orig_prepare_playback_urb;
    fn_retire_playback_urb_t        orig_retire_playback_urb;
    fn_raw_spin_lock_irqsave_t      fn_raw_spin_lock_irqsave;
    fn_raw_spin_unlock_irqrestore_t fn_raw_spin_unlock_irqrestore;
    fn_snd_pcm_period_elapsed_t     fn_snd_pcm_period_elapsed;

    /* --- Cache lines 1..6 (0x040..0x1bf): read-only decoded kernel offsets (line 1 = hot) --- */
    struct kpm_offsets              off;

    /* --- Cache lines 7..9 (0x1c0..0x27f): read-only cold hook backups & kernel helpers --- */
    fn_snd_pcm_common_ioctl_t       orig_snd_pcm_common_ioctl;
    fn_snd_pcm_mmap_t               orig_snd_pcm_mmap;
    fn_snd_pcm_lib_malloc_pages_t   orig_snd_pcm_lib_malloc_pages;
    fn_snd_usb_pcm_prepare_t        orig_snd_usb_pcm_prepare;
    fn_snd_usb_pcm_close_t          orig_snd_usb_pcm_close;
    fn_snd_usb_endpoint_start_t     orig_snd_usb_endpoint_start;
    fn_usb_free_coherent_t          orig_usb_free_coherent;
    fn_alloc_pages_exact_t          fn_alloc_pages_exact;
    fn_free_pages_exact_t           fn_free_pages_exact;
    fn_remap_pfn_range_t            fn_remap_pfn_range;
    fn_memdup_user_t                fn_memdup_user;
    fn_kfree_t                      fn_kfree;
    fn_usb_alloc_urb_t              fn_usb_alloc_urb;
    kp_kallsyms_lookup_fn_t         kallsyms_lookup;
    void                           *shared_pages_base;
    size_t                          shared_pages_bytes;
    void                           *target_snd_usb_playback_ops;
    uintptr_t                       body_snd_usb_pcm_prepare;
    uintptr_t                       body_snd_usb_pcm_close;
    uintptr_t                       cfi_snd_usb_pcm_prepare;
    uintptr_t                       cfi_snd_usb_pcm_close;

    /* --- Cache line 10 (0x280..0x2bf): isolated cold writable lock/ctl line (0 false sharing) --- */
    ATTR_ALIGNED(64) volatile u32   slot_lock;
    volatile u32                    target_ms_override; /* 0 = auto (15/12/10 ms), or 6..15 ms */

    /* --- Cache lines 11..50 (0x2c0..0xcbf): 64B-aligned per-stream slots --- */
    ATTR_ALIGNED(64) struct kpm_zc_slot slots[KPM_MAX_SLOTS];
};

_Static_assert(__builtin_offsetof(struct kpm_runtime, off) == 64UL,
               "kpm_runtime cache line 0 must be exactly 64 bytes");
_Static_assert(sizeof(struct kpm_offsets) == 384UL,
               "kpm_offsets must be 384 bytes (6 cache lines)");
_Static_assert(__builtin_offsetof(struct kpm_offsets, is_6x_usb) == 64UL,
               "kpm_offsets hot line 0 must be 64 bytes");
_Static_assert(__builtin_offsetof(struct kpm_runtime, slot_lock) == 640UL,
               "kpm_runtime slot_lock must sit on isolated cache line 10");
_Static_assert(sizeof(struct kpm_runtime) <= 4096UL,
               "kpm_runtime must fit inside ARM64 4KB uimm12 addressing window");

static struct kpm_runtime g_rt;

/*
 * Materialize `&g_rt` once in a single base register (`adrp + add`, 0-byte asm barrier)
 * so ET_REL compilation addresses all `g_rt` / `g_rt.off` fields via `[xRt, #uimm12]`
 * and `ldp` pairs instead of emitting separate per-field `R_AARCH64_ADR_PREL_PG_HI21`s.
 */
static ATTR_INLINE struct kpm_runtime *kpm_rt(void)
{
    struct kpm_runtime *rt = &g_rt;
    asm("" : "+r"(rt));
    return rt;
}

/* Cold init/exit hook target storage */
static void *target_snd_pcm_common_ioctl;
static void *target_snd_pcm_mmap;
static void *target_snd_pcm_lib_malloc_pages;
static void *target_snd_usb_pcm_prepare;
static void *target_snd_usb_pcm_close;
static void *target_snd_usb_endpoint_start;
static void *target_prepare_playback_urb;
static void *target_retire_playback_urb;
static void *target_snd_complete_urb;
static void *target_usb_free_coherent;
static void *target_usb_free_urb;

/* Tiny IRQ-masked TTAS spinlock for cold open/close slot allocation */
static ATTR_INLINE unsigned long kpm_slot_lock_irqsave(void)
{
    unsigned long daif;
    asm volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_rt.slot_lock, 1U, __ATOMIC_ACQUIRE) != 0U) {
        while (__atomic_load_n(&g_rt.slot_lock, __ATOMIC_RELAXED) != 0U)
            asm volatile("yield" ::: "memory");
    }
    return daif;
}

static ATTR_INLINE void kpm_slot_unlock_irqrestore(unsigned long daif)
{
    __atomic_store_n(&g_rt.slot_lock, 0U, __ATOMIC_RELEASE);
    asm volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static ATTR_INLINE struct kpm_zc_slot *kpm_find_slot_by_substream(const void *substream)
{
    if (likely(READ_ONCE(g_rt.active_slots) == 0U))
        return NULL;
    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        if (READ_ONCE(g_rt.slots[i].substream) == substream)
            return &g_rt.slots[i];
    }
    return NULL;
}

/*
 * Cold wrap-around tail splice helper (isolated out-of-line so prepare_playback_urb
 * keeps a razor-thin I-cache footprint). Runs at most once per ring wrap (~5.94 s).
 */
static ATTR_COLD ATTR_NOINLINE u32
kpm_splice_wrap_tail(u8 *__restrict__ ring_vaddr, u32 buffer_bytes,
                     u32 sub_off, u32 pkt_bytes,
                     struct usb_iso_pkt_desc *__restrict__ desc)
{
    u32 first = buffer_bytes - sub_off;
    u32 second = pkt_bytes - first;
    u8 *tail = ring_vaddr + buffer_bytes;
    kpm_memcpy(tail, ring_vaddr + sub_off, first);
    if (likely(second > 0U))
        kpm_memcpy(tail + first, ring_vaddr, second);
    desc->offset = buffer_bytes;
    desc->length = pkt_bytes;
    return second;
}

/*
 * Hook 1: prepare_playback_urb — Hardware Zero-Copy Isochronous TRB builder.
 *   - Frameless (0-stack) fast-exit dispatcher for non-KPM streams.
 *   - Unswitched branchless 2x-unrolled contiguous Async fast path (99.75% of URBs:
 *     7.5 insns & 0.5 branches/packet, 0 wrap/clamp branches, 0 stack spills in loop).
 */
static ATTR_HOT ATTR_NOINLINE int
kpm_prepare_playback_urb_zc(const struct kpm_runtime *rt,
                            struct kpm_zc_slot *__restrict__ slot,
                            void *__restrict__ subs,
                            void *__restrict__ urb,
                            unsigned long in_stream_lock)
{
    const struct kpm_offsets *const off = &rt->off;
    void *ctx = *(void **)((u8 *)urb + off->urb_context);
    u32 idx = *(u32 *)((u8 *)ctx + off->ctx_index);
    if (unlikely(idx >= KPM_MAX_URBS))
        return rt->orig_prepare_playback_urb(subs, urb, in_stream_lock);

    void *ep = slot->data_ep;
    void *lock_ptr = (u8 *)subs + off->subs_lock;
    unsigned long irq_flags = rt->fn_raw_spin_lock_irqsave(lock_ptr);

    u8 *ring_va = slot->ring_vaddr;
    *(void **)((u8 *)urb + off->urb_transfer_buffer) = ring_va;
    *(dma_addr_t *)((u8 *)urb + off->urb_transfer_dma) = slot->ring_dma;

    const u32 stride = slot->stride;
    const u32 buffer_bytes = slot->buffer_bytes;
    const u32 maxframes = slot->maxframesize;
    const bool has_sync = (slot->has_sync != 0U);
    const bool fill_max = (slot->fill_max != 0U);
    const bool implicit_fb = (slot->is_implicit_fb != 0U);

    u32 phase = *(u32 *)((u8 *)ep + off->ep_phase);
    u32 sub_off = slot->submit_off;
    u32 total_frames = 0U;
    u32 total_bytes = 0U;
    bool did_splice = false;
    struct usb_iso_pkt_desc *__restrict__ desc =
        (struct usb_iso_pkt_desc *)((u8 *)urb + off->urb_iso_frame_desc);
    u32 loop_packs = slot->zc_urb_packs;
    u32 step = 0U;

    if (likely(has_sync && !fill_max && !implicit_fb)) {
        step = READ_ONCE(*(u32 *)((u8 *)ep + off->ep_freqm)) << slot->datainterval;
        const u32 max_step_counts = (u32)(((u64)step + 0xffffULL) >> 16);
        /* 99.75% fast path: pure register-only 2x-unrolled loop (0 wrap/clamp branches) */
        if (likely(loop_packs > 0U && max_step_counts <= maxframes &&
                   sub_off < buffer_bytes &&
                   ((u64)loop_packs * (u64)(max_step_counts * stride)) <
                       (u64)(buffer_bytes - sub_off))) {
            const u32 start_off = sub_off;
            struct usb_iso_pkt_desc *d = desc;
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
            *(u32 *)((u8 *)ep + off->ep_phase) = phase;
            goto post_packets;
        }
    } else {
        if (implicit_fb)
            loop_packs = *(u32 *)((u8 *)ctx + off->ctx_packets);
        if (has_sync)
            step = READ_ONCE(*(u32 *)((u8 *)ep + off->ep_freqm)) << slot->datainterval;
    }

    {
        /* General path: ring wrap-around boundary, adaptive (!has_sync), fill_max, or implicit_fb */
        u32 accum = has_sync ? 0U : *(u32 *)((u8 *)ep + off->ep_sample_accum);
        const u32 rem = slot->sample_rem;
        const u32 pps = slot->pps;
        const u32 pk0 = slot->packsize0;
        const u32 pk1 = slot->packsize1;
        const u32 *ctx_pkt_sizes = (const u32 *)((const u8 *)ctx + off->ctx_packet_size);

        for (u32 i = 0; i < loop_packs; i++) {
            u32 counts;
            if (unlikely(implicit_fb) && likely(ctx_pkt_sizes[i] != 0U)) {
                counts = ctx_pkt_sizes[i];
                if (counts > maxframes)
                    counts = maxframes;
            } else if (unlikely(fill_max)) {
                counts = maxframes;
            } else if (likely(has_sync)) {
                phase = (phase & 0xffffU) + step;
                counts = phase >> 16;
                if (unlikely(counts > maxframes))
                    counts = maxframes;
            } else {
                accum += rem;
                if (accum >= pps) {
                    accum -= pps;
                    counts = pk1;
                } else {
                    counts = pk0;
                }
            }

            u32 pkt_bytes = counts * stride;
            u32 next_off = sub_off + pkt_bytes;
            if (unlikely(next_off > buffer_bytes)) {
                sub_off = kpm_splice_wrap_tail(ring_va, buffer_bytes, sub_off,
                                               pkt_bytes, &desc[i]);
                did_splice = true;
            } else {
                desc[i].offset = sub_off;
                desc[i].length = pkt_bytes;
                sub_off = (next_off == buffer_bytes) ? 0U : next_off;
            }
            total_frames += counts;
            total_bytes += pkt_bytes;
        }
        *(u32 *)((u8 *)ep + off->ep_phase) = phase;
        if (!has_sync)
            *(u32 *)((u8 *)ep + off->ep_sample_accum) = accum;
    }

post_packets:
    slot->submit_off = sub_off;
    slot->data_urbs[idx].zc_bytes = total_bytes;
    slot->data_urbs[idx].zc_frames = total_frames;

    if (off->is_6x_usb) {
        *(u32 *)((u8 *)ctx + off->ctx_queued) = 0U;
        *(u32 *)((u8 *)subs + off->subs_inflight_bytes) = 0U;
    } else if (off->subs_last_delay != KPM_OFF_INVALID) {
        *(u32 *)((u8 *)subs + off->subs_last_delay) = 0U;
    }

    *(u32 *)((u8 *)urb + off->urb_number_of_packets) = loop_packs;
    *(u32 *)((u8 *)urb + off->urb_transfer_buffer_length) = total_bytes;

    rt->fn_raw_spin_unlock_irqrestore(lock_ptr, irq_flags);

    if (unlikely(did_splice))
        asm volatile("dmb oshst" ::: "memory");

    return 0;
}

static ATTR_HOT int hook_prepare_playback_urb(void *subs, void *urb, unsigned long in_stream_lock)
{
    struct kpm_runtime *const rt = kpm_rt();
    if (likely(READ_ONCE(rt->active_slots) != 0U)) {
        #pragma clang loop unroll(disable)
        for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
            struct kpm_zc_slot *slot = &rt->slots[i];
            if (READ_ONCE(slot->subs) == subs && READ_ONCE(slot->substream) != NULL) {
                if (likely(slot->zc_active))
                    return kpm_prepare_playback_urb_zc(rt, slot, subs, urb, in_stream_lock);
                break;
            }
        }
    }
    return rt->orig_prepare_playback_urb(subs, urb, in_stream_lock);
}

/*
 * Hook 2: retire_playback_urb — Retirement-driven hwptr_done & period_elapsed.
 * Frameless fast-exit dispatcher + single-cache-line URB retirement accounting.
 */
static ATTR_HOT ATTR_NOINLINE void
kpm_retire_playback_urb_zc(const struct kpm_runtime *rt,
                           struct kpm_zc_slot *__restrict__ slot,
                           void *__restrict__ subs,
                           void *__restrict__ urb)
{
    const struct kpm_offsets *const off = &rt->off;
    void *ctx = *(void **)((u8 *)urb + off->urb_context);
    u32 idx = *(u32 *)((u8 *)ctx + off->ctx_index);
    if (unlikely(idx >= KPM_MAX_URBS))
        return;

    void *lock_ptr = (u8 *)subs + off->subs_lock;
    unsigned long irq_flags = rt->fn_raw_spin_lock_irqsave(lock_ptr);

    struct kpm_urb_state *ust = &slot->data_urbs[idx];
    u32 bytes = ust->zc_bytes;
    u32 frames = ust->zc_frames;
    ust->zc_bytes = 0U;
    ust->zc_frames = 0U;

    if (unlikely(bytes == 0U)) {
        rt->fn_raw_spin_unlock_irqrestore(lock_ptr, irq_flags);
        return;
    }

    u32 buf_bytes = slot->buffer_bytes;
    u32 hwptr = *(u32 *)((u8 *)subs + off->subs_hwptr_done) + bytes;
    if (unlikely(hwptr >= buf_bytes)) {
        hwptr -= buf_bytes;
        if (unlikely(hwptr >= buf_bytes))
            hwptr %= buf_bytes;
    }
    *(u32 *)((u8 *)subs + off->subs_hwptr_done) = hwptr;

    u32 pframes = slot->period_frames;
    u32 tdone = *(u32 *)((u8 *)subs + off->subs_transfer_done) + frames;
    bool elapsed = false;
    if (unlikely(tdone >= pframes)) {
        tdone -= pframes;
        if (unlikely(tdone >= pframes))
            tdone %= pframes;
        elapsed = true;
    }
    *(u32 *)((u8 *)subs + off->subs_transfer_done) = tdone;

    if (off->is_6x_usb && off->subs_period_elapsed_pending != KPM_OFF_INVALID)
        *(u32 *)((u8 *)subs + off->subs_period_elapsed_pending) = 0U;

    bool running = ((*(u8 *)((u8 *)subs + off->subs_running_byte)) & 1U) != 0U;

    rt->fn_raw_spin_unlock_irqrestore(lock_ptr, irq_flags);

    if (unlikely(elapsed && running))
        rt->fn_snd_pcm_period_elapsed(slot->substream);
}

static ATTR_HOT void hook_retire_playback_urb(void *subs, void *urb)
{
    struct kpm_runtime *const rt = kpm_rt();
    if (likely(READ_ONCE(rt->active_slots) != 0U)) {
        #pragma clang loop unroll(disable)
        for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
            struct kpm_zc_slot *slot = &rt->slots[i];
            if (READ_ONCE(slot->subs) == subs && READ_ONCE(slot->substream) != NULL) {
                if (likely(slot->zc_active)) {
                    kpm_retire_playback_urb_zc(rt, slot, subs, urb);
                    return;
                }
                break;
            }
        }
    }
    rt->orig_retire_playback_urb(subs, urb);
}

/* Branchless 3-element median (compiles to 6 ARM64 cmp/csel instructions) */
static ATTR_INLINE u32 kpm_median3_u32(u32 a, u32 b, u32 c)
{
    if (a > b) {
        u32 t = a;
        a = b;
        b = t;
    }
    if (b > c)
        b = c;
    return (a > b) ? a : b;
}

/*
 * Hook 3: snd_complete_urb — Bulletproof DMA address restoration & Telescoping SYNC integrator.
 *   1. Restores urb->transfer_dma = orig_urb_dma[idx] BEFORE orig_snd_complete_urb runs,
 *      covering both normal completions, PAUSE silent transitions, and unlinked URBs
 *      (-ENOENT / -ECONNRESET / -ESHUTDOWN / -ENODEV) that bypass retire_playback_urb.
 *   2. Integrates all valid packets of a coalesced BEI SYNC feedback URB via error-diffused
 *      telescoping boxcar summation into iso_frame_desc[0] / *(u32 *)transfer_buffer.
 */
static ATTR_HOT ATTR_NOINLINE void
kpm_complete_sync_urb_zc(const struct kpm_runtime *rt,
                         struct kpm_zc_slot *__restrict__ slot,
                         void *__restrict__ ep,
                         void *__restrict__ urb)
{
    const struct kpm_offsets *const off = &rt->off;
    u32 npacks = slot->sync_urb_packets;
    if (likely(npacks > 1U)) {
        *(u32 *)((u8 *)urb + off->urb_number_of_packets) = npacks;
        *(u32 *)((u8 *)urb + off->urb_transfer_buffer_length) = npacks * 4U;
    }
    s32 st = *(s32 *)((u8 *)urb + off->urb_status);
    if (likely(st == 0)) {
        u32 urb_npacks = *(u32 *)((u8 *)urb + off->urb_number_of_packets);
        if (unlikely(urb_npacks > KPM_ZC_SYNC_MAX_PACKS))
            urb_npacks = KPM_ZC_SYNC_MAX_PACKS;

        /* Packet-accurate skip_packets quirk handling (e.g. Playback Design 0x23ba
         * sets skip_packets = 4): skip exact startup packets without delaying 60 ms */
        s32 k_min = 0;
        if (off->ep_skip_packets != KPM_OFF_INVALID) {
            s32 skip = *(s32 *)((u8 *)ep + off->ep_skip_packets);
            if (unlikely(skip > 0)) {
                if ((u32)skip >= urb_npacks) {
                    *(s32 *)((u8 *)ep + off->ep_skip_packets) =
                        skip - (s32)(urb_npacks - 1U);
                    slot->sync_fb_rem = 0U;
                    slot->sync_fb_cnt = 0U;
                    rt->orig_snd_complete_urb(urb);
                    return;
                }
                *(s32 *)((u8 *)ep + off->ep_skip_packets) = 0;
                k_min = skip;
            }
        }

        struct usb_iso_pkt_desc *desc =
            (struct usb_iso_pkt_desc *)((u8 *)urb + off->urb_iso_frame_desc);
        u32 *tbuf32 = *(u32 **)((u8 *)urb + off->urb_transfer_buffer);
        s32 fresh = -1;
        u32 ref_len = 0U;
        u32 mask = 0x0fffffffU;
        u32 c0 = 0U, c1 = 0U, c2 = 0U;
        u32 cand_n = 0U;
        for (s32 k = (s32)urb_npacks - 1; k >= k_min; k--) {
            u32 alen = desc[k].actual_length;
            if (desc[k].status == 0 && alen >= 3U) {
                u32 m = (alen == 3U) ? 0x00ffffffU : 0x0fffffffU;
                u32 fk = tbuf32[(u32)k] & m;
                if (fk != 0U) {
                    if (cand_n == 0U) {
                        fresh = k;
                        ref_len = alen;
                        mask = m;
                        c0 = fk;
                        cand_n = 1U;
                    } else if (alen == ref_len) {
                        if (cand_n == 1U) {
                            c1 = fk;
                            cand_n = 2U;
                        } else {
                            c2 = fk;
                            cand_n = 3U;
                            break;
                        }
                    }
                }
            }
        }
        if (likely(fresh >= k_min)) {
            /* Median-of-3 outlier-immune reference + error-diffused telescoping
             * boxcar integration: rejects single-packet spikes even on the final
             * packet, cancels SOF edge jitter, and conserves 0-bit phase drift. */
            u32 f_ref = (cand_n == 3U)
                ? kpm_median3_u32(c0, c1, c2)
                : c0;
            u32 tol = (f_ref >> 5) + 4U;
            u64 sum = 0ULL;
            u32 cnt = 0U;
            for (u32 k = (u32)k_min; k <= (u32)fresh; k++) {
                if (desc[k].status == 0 && desc[k].actual_length == ref_len) {
                    u32 fk = tbuf32[k] & mask;
                    if (fk != 0U) {
                        u32 diff = (fk >= f_ref) ? (fk - f_ref) : (f_ref - fk);
                        if (likely(diff <= tol)) {
                            sum += (u64)fk;
                            cnt++;
                        }
                    }
                }
            }
            u32 f_out = f_ref;
            if (likely(cnt > 1U)) {
                u32 rem = (slot->sync_fb_cnt == cnt) ? slot->sync_fb_rem : 0U;
                u64 total = sum + (u64)rem;
                f_out = (u32)(total / (u64)cnt);
                slot->sync_fb_rem = (u32)(total % (u64)cnt);
                slot->sync_fb_cnt = cnt;
            } else {
                slot->sync_fb_rem = 0U;
                slot->sync_fb_cnt = 0U;
            }
            tbuf32[0] = f_out;
            desc[0].actual_length = ref_len;
            desc[0].status = 0;
        } else {
            slot->sync_fb_rem = 0U;
            slot->sync_fb_cnt = 0U;
            desc[0].actual_length = 0U;
            desc[0].status = -EPROTO;
        }
    }
    rt->orig_snd_complete_urb(urb);
}

static ATTR_HOT void hook_snd_complete_urb(void *urb)
{
    struct kpm_runtime *const rt = kpm_rt();
    const struct kpm_offsets *const off = &rt->off;
    if (likely(READ_ONCE(rt->active_slots) != 0U) && likely(urb != NULL)) {
        void *ctx = *(void **)((u8 *)urb + off->urb_context);
        if (likely(ctx != NULL)) {
            void *ep = *(void **)((u8 *)ctx + off->ctx_ep);
            u32 idx = *(u32 *)((u8 *)ctx + off->ctx_index);

            if (likely(idx < KPM_MAX_URBS)) {
                #pragma clang loop unroll(disable)
                for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
                    struct kpm_zc_slot *slot = &rt->slots[s];
                    if (!READ_ONCE(slot->substream))
                        continue;

                    if (ep == slot->data_ep) {
                        struct kpm_urb_state *ust = &slot->data_urbs[idx];
                        void *obuf = ust->orig_buf;
                        dma_addr_t odma = ust->orig_dma;
                        if (likely(obuf != NULL)) {
                            *(void **)((u8 *)urb + off->urb_transfer_buffer) = obuf;
                            *(dma_addr_t *)((u8 *)urb + off->urb_transfer_dma) = odma;
                        } else if (odma != 0ULL) {
                            *(dma_addr_t *)((u8 *)urb + off->urb_transfer_dma) = odma;
                        }
                        s32 st = *(s32 *)((u8 *)urb + off->urb_status);
                        if (unlikely(st == -ENOENT || st == -ECONNRESET ||
                                     st == -ESHUTDOWN || st == -ENODEV)) {
                            ust->zc_bytes = 0U;
                            ust->zc_frames = 0U;
                        }
                        break;
                    }

                    if (ep == slot->sync_ep && slot->sync_deep_active && idx < KPM_ZC_SYNC_NURBS) {
                        kpm_complete_sync_urb_zc(rt, slot, ep, urb);
                        return;
                    }
                }
            }
        }
    }

    rt->orig_snd_complete_urb(urb);
}

/*
 * Hook 4: usb_free_coherent — Cold belt-and-suspenders guard ensuring slot->ring_dma
 * or tail-page SYNC slices can never be passed to hcd_buffer_free.
 */
static ATTR_COLD void hook_usb_free_coherent(void *dev, size_t size, void *addr, dma_addr_t dma)
{
    if (READ_ONCE(g_rt.active_slots) != 0U && addr != NULL) {
        for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
            struct kpm_zc_slot *slot = &g_rt.slots[s];
            if (!READ_ONCE(slot->substream))
                continue;

            /* release_urbs() frees sync_ep->syncbuf AFTER usb_free_urb() on SYNC URBs */
            if (slot->orig_sync_buf[0] != NULL && addr == slot->orig_sync_buf[0]) {
                for (u32 u = 0; u < KPM_ZC_SYNC_NURBS; u++) {
                    slot->zc_sync_urb[u] = NULL;
                    slot->orig_sync_buf[u] = NULL;
                    slot->orig_sync_dma[u] = 0ULL;
                    slot->orig_sync_len[u] = 0U;
                }
                slot->sync_deep_active = 0U;
                slot->sync_ep = NULL;
                break;
            }

            /* release_urb_ctx() frees DATA URB buffers; ensure true stock DMA handle is used */
            bool matched_data_buf = false;
            #pragma clang loop unroll(disable)
            for (u32 i = 0; i < KPM_MAX_URBS; i++) {
                struct kpm_urb_state *ust = &slot->data_urbs[i];
                if (ust->orig_buf != NULL && addr == ust->orig_buf) {
                    if (ust->orig_dma != 0ULL)
                        dma = ust->orig_dma;
                    ust->urb = NULL;
                    ust->orig_buf = NULL;
                    ust->orig_dma = 0ULL;
                    matched_data_buf = true;
                    break;
                }
            }
            if (matched_data_buf)
                break;

            if (slot->ring_vaddr != NULL) {
                uintptr_t base = (uintptr_t)slot->ring_vaddr;
                uintptr_t end = base + slot->ring_alloc_bytes;
                uintptr_t p = (uintptr_t)addr;
                if (unlikely((p >= base && p < end) ||
                             (dma >= slot->ring_dma && dma < slot->ring_dma + slot->ring_alloc_bytes))) {
                    return;
                }
            }
        }
    }
    g_rt.orig_usb_free_coherent(dev, size, addr, dma);
}

/*
 * Hook 4b: usb_free_urb — Razor-thin (~36 B) hot kref > 1 fast-pass + cold final teardown.
 *
 * CRITICAL: In Linux USB core, usb_put_urb() is `#define usb_put_urb usb_free_urb`,
 * called by __usb_hcd_giveback_urb() after every URB completion with kref >= 2.
 * Isolating kref == 1 teardown into ATTR_COLD ATTR_NOINLINE shrinks the hot path
 * from 1,196 B (19 L1I cache lines) down to < 1 single 64B L1I cache line!
 */
static ATTR_COLD ATTR_NOINLINE void kpm_free_urb_final(void *urb)
{
    const struct kpm_offsets *const off = &g_rt.off;
    #pragma clang loop unroll(disable)
    for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
        struct kpm_zc_slot *slot = &g_rt.slots[s];
        if (!READ_ONCE(slot->substream))
            continue;
        #pragma clang loop unroll(disable)
        for (u32 i = 0; i < KPM_MAX_URBS; i++) {
            struct kpm_urb_state *ust = &slot->data_urbs[i];
            if (ust->urb == urb) {
                if (ust->orig_dma != 0ULL)
                    *(dma_addr_t *)((u8 *)urb + off->urb_transfer_dma) = ust->orig_dma;
                if (ust->orig_buf != NULL)
                    *(void **)((u8 *)urb + off->urb_transfer_buffer) = ust->orig_buf;
                ust->urb = NULL;
                ust->orig_buf = NULL;
                ust->orig_dma = 0ULL;
                ust->zc_bytes = 0U;
                ust->zc_frames = 0U;
                if (i == 0U)
                    slot->bei_deep_active = 0U;
            }
        }
        #pragma clang loop unroll(disable)
        for (u32 u = 0; u < KPM_ZC_SYNC_NURBS; u++) {
            if (slot->zc_sync_urb[u] == urb) {
                if (slot->orig_sync_buf[u] != NULL) {
                    *(void **)((u8 *)urb + off->urb_transfer_buffer) = slot->orig_sync_buf[u];
                    *(dma_addr_t *)((u8 *)urb + off->urb_transfer_dma) = slot->orig_sync_dma[u];
                    *(u32 *)((u8 *)urb + off->urb_transfer_buffer_length) = slot->orig_sync_len[u];
                }
                slot->zc_sync_urb[u] = NULL;
                slot->orig_sync_buf[u] = NULL;
                slot->orig_sync_dma[u] = 0ULL;
                slot->orig_sync_len[u] = 0U;
                if (u == 0U) {
                    slot->sync_deep_active = 0U;
                    slot->sync_ep = NULL;
                }
            }
        }
    }
    g_rt.orig_usb_free_urb(urb);
}

static ATTR_HOT void hook_usb_free_urb(void *urb)
{
    struct kpm_runtime *const rt = kpm_rt();
    if (unlikely(urb != NULL && READ_ONCE(*(const u32 *)urb) <= 1U &&
                 READ_ONCE(rt->active_slots) != 0U)) {
        kpm_free_urb_final(urb);
        return;
    }
    rt->orig_usb_free_urb(urb);
}

/*
 * Hook 5: snd_usb_endpoint_start — Upgrades DATA OUT & SYNC IN URBs for xHCI BEI
 * coalescing in sleepable GFP_KERNEL process context right before URB submission.
 */
static ATTR_COLD void kpm_upgrade_data_ep(struct kpm_zc_slot *slot, void *ep)
{
    const struct kpm_offsets *const off = &g_rt.off;
    u32 orig_nurbs = *(u32 *)((u8 *)ep + off->ep_nurbs);
    if (orig_nurbs == 0U || orig_nurbs > KPM_MAX_URBS)
        return;

    /* Idempotency across repeated prepare() calls when need_setup == false */
    u8 *urbs_base = (u8 *)ep + off->ep_urbs;
    void *urb0 = *(void **)(urbs_base + off->ctx_urb);
    if (slot->data_ep == ep && slot->data_urbs[0].urb != NULL && urb0 == slot->data_urbs[0].urb) {
        if (*(u64 *)((u8 *)ep + off->ep_active_mask) != 0ULL)
            return;
        for (u32 i = 0; i < orig_nurbs; i++) {
            u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
            void *u = *(void **)(ctx + off->ctx_urb);
            struct kpm_urb_state *ust = &slot->data_urbs[i];
            if (u && ust->orig_buf != NULL) {
                *(void **)((u8 *)u + off->urb_transfer_buffer) = ust->orig_buf;
                *(dma_addr_t *)((u8 *)u + off->urb_transfer_dma) = ust->orig_dma;
            }
            ust->zc_bytes = 0U;
            ust->zc_frames = 0U;
        }
        return;
    }

    /* Record stock DMA addresses first so Zero-Copy works even if BEI upgrade is skipped */
    u32 stock_packs = *(u32 *)(urbs_base + off->ctx_packets);
    for (u32 i = 0; i < orig_nurbs; i++) {
        u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
        void *u = *(void **)(ctx + off->ctx_urb);
        struct kpm_urb_state *ust = &slot->data_urbs[i];
        ust->urb = u;
        ust->orig_buf = u ? *(void **)((u8 *)u + off->urb_transfer_buffer) : NULL;
        ust->orig_dma = u ? *(dma_addr_t *)((u8 *)u + off->urb_transfer_dma) : 0ULL;
        ust->zc_bytes = 0U;
        ust->zc_frames = 0U;
    }
    slot->data_nurbs = orig_nurbs;
    slot->zc_urb_packs = stock_packs;
    slot->bei_deep_active = 0U;
    slot->target_ms_used = 0U;

    /* Gate non-power-of-two BEI URB resizing strictly on verified xHCI HCD ("xhci*"),
     * active_mask == 0, and non-implicit feedback (DWC2 DDMA uses &(npacks-1) bitmask). */
    if (!slot->is_xhci || *(u64 *)((u8 *)ep + off->ep_active_mask) != 0ULL || slot->is_implicit_fb)
        return;

    void *runtime = *(void **)((u8 *)slot->substream + off->substream_runtime);
    u32 rate = *(u32 *)((u8 *)runtime + off->rt_rate);
    u64 buf_frames = *(u64 *)((u8 *)runtime + off->rt_buffer_size);
    u64 per_frames = *(u64 *)((u8 *)runtime + off->rt_period_size);
    u32 pps = *(u32 *)((u8 *)ep + off->ep_pps);
    u32 datainterval = *(u32 *)((u8 *)ep + off->ep_datainterval);
    if (rate == 0U || pps == 0U || datainterval > 6U)
        return;

    void *sync_ep = slot->subs ? *(void **)((u8 *)slot->subs + off->subs_sync_ep) : NULL;
    u32 syncinterval = 32U;
    if (sync_ep != NULL && sync_ep != ep &&
        *(u32 *)((u8 *)sync_ep + off->ep_type) == USB_ENDPOINT_TYPE_SYNC) {
        syncinterval = *(u32 *)((u8 *)sync_ep + off->ep_syncinterval);
    }

    /* Single-segment-native rate-adaptive BEI target (0 xHCI hardirq/ERST hooks, 240 < 255 TRBs):
     *   <=  96 kHz: 15 ms (120 packs @ HS 125 us = 66.67 Hz -> 133.3 IRQ/s, static-PLL deadband)
     *   <= 192 kHz: 12 ms ( 96 packs @ HS 125 us = 83.33 Hz -> 166.7 IRQ/s, 2x DAC FIFO drain)
     *   >  192 kHz: 10 ms ( 80 packs @ HS 125 us = 100.0 Hz -> 200.0 IRQ/s, 4x..8x DAC FIFO drain) */
    u32 override_ms = READ_ONCE(g_rt.target_ms_override);
    u32 target_ms;
    if (override_ms >= KPM_ZC_MIN_TARGET_MS && override_ms <= KPM_ZC_MAX_TARGET_MS) {
        target_ms = override_ms;
    } else if (rate <= 96000U) {
        target_ms = 15U;
    } else if (rate <= 192000U) {
        target_ms = 12U;
    } else {
        target_ms = 10U;
    }

    u32 target_packs = (pps * target_ms) / 1000U;
    if (target_packs < 1U)
        target_packs = 1U;
    if (target_packs > KPM_ZC_DATA_MAX_PACKS)
        target_packs = KPM_ZC_DATA_MAX_PACKS;

    /* Keep DATA + SYNC Event TRBs strictly inside 1-segment 256-TRB Event Ring (<= 192 TRBs) */
    u32 packs_per_ms = (pps >= 1000U) ? (pps / 1000U) : 1U;
    while (target_packs > packs_per_ms) {
        u32 sp = (syncinterval <= 10U)
            ? ((target_packs << datainterval) >> syncinterval)
            : 0U;
        if (sp > KPM_ZC_SYNC_MAX_PACKS)
            sp = KPM_ZC_SYNC_MAX_PACKS;
        if (target_packs + sp <= 192U)
            break;
        target_packs -= packs_per_ms;
    }

    u64 cap_frames = buf_frames / 4ULL;
    if (per_frames / 2ULL < cap_frames)
        cap_frames = per_frames / 2ULL;
    u64 safe_packs64 = (cap_frames * (u64)pps) / (u64)rate;
    u32 zc_packs = (safe_packs64 < (u64)target_packs) ? (u32)safe_packs64 : target_packs;

    /* Snap DATA packet count to exact syncinterval microframe multiple (e.g. 8 @ 1ms -> 120,
     * 16 @ 2ms -> 112, 32 @ 4ms -> 96, 64 @ 8ms -> 64) for 1:1 DATA/SYNC lockstep & 0 Hz beat */
    if (syncinterval > datainterval && syncinterval <= 7U) {
        u32 sync_step = 1U << (syncinterval - datainterval);
        if (zc_packs >= sync_step)
            zc_packs &= ~(sync_step - 1U);
    }

    if (zc_packs <= stock_packs || orig_nurbs < KPM_ZC_DATA_NURBS)
        return;

    /* Allocate 2 replacement URBs with zc_packs iso_frame_desc slots before mutating ep */
    void *new_urbs[KPM_ZC_DATA_NURBS] = { NULL, NULL };
    for (u32 i = 0; i < KPM_ZC_DATA_NURBS; i++) {
        new_urbs[i] = g_rt.fn_usb_alloc_urb((int)zc_packs, GFP_KERNEL_VAL);
        if (!new_urbs[i]) {
            for (u32 j = 0; j < i; j++)
                g_rt.orig_usb_free_urb(new_urbs[j]);
            return;
        }
    }

    void *chip = *(void **)((u8 *)ep + off->ep_chip);
    void *udev = chip ? *(void **)((u8 *)chip + 0x8U) : NULL;

    /* Free excess stock URBs [KPM_ZC_DATA_NURBS .. orig_nurbs - 1] */
    for (u32 i = KPM_ZC_DATA_NURBS; i < orig_nurbs; i++) {
        u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
        void *old_u = *(void **)(ctx + off->ctx_urb);
        u32 bsz = *(u32 *)(ctx + off->ctx_buffer_size);
        if (old_u) {
            void *tbuf = *(void **)((u8 *)old_u + off->urb_transfer_buffer);
            dma_addr_t tdma = *(dma_addr_t *)((u8 *)old_u + off->urb_transfer_dma);
            if (udev && tbuf && bsz)
                g_rt.orig_usb_free_coherent(udev, bsz, tbuf, tdma);
            g_rt.orig_usb_free_urb(old_u);
            *(void **)(ctx + off->ctx_urb) = NULL;
        }
        *(u32 *)(ctx + off->ctx_buffer_size) = 0U;
        slot->data_urbs[i].urb = NULL;
        slot->data_urbs[i].orig_buf = NULL;
        slot->data_urbs[i].orig_dma = 0ULL;
    }

    /* Install upgraded URBs [0 .. KPM_ZC_DATA_NURBS - 1] keeping ctx->packets at stock_packs
     * so prepare_silent_urb during PREPARED/PAUSED never exceeds stock coherent buffer_size! */
    for (u32 i = 0; i < KPM_ZC_DATA_NURBS; i++) {
        u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
        void *old_u = *(void **)(ctx + off->ctx_urb);
        void *nu = new_urbs[i];
        struct kpm_urb_state *ust = &slot->data_urbs[i];

        *(void **)((u8 *)nu + 0x40U)                       = *(void **)((u8 *)old_u + 0x40U); /* dev */
        *(u32 *)((u8 *)nu + off->urb_pipe)                 = *(u32 *)((u8 *)old_u + off->urb_pipe);
        *(u32 *)((u8 *)nu + off->urb_transfer_flags)       = *(u32 *)((u8 *)old_u + off->urb_transfer_flags);
        *(void **)((u8 *)nu + off->urb_transfer_buffer)    = *(void **)((u8 *)old_u + off->urb_transfer_buffer);
        *(dma_addr_t *)((u8 *)nu + off->urb_transfer_dma)  = *(dma_addr_t *)((u8 *)old_u + off->urb_transfer_dma);
        *(u32 *)((u8 *)nu + off->urb_interval)             = *(u32 *)((u8 *)old_u + off->urb_interval);
        *(void **)((u8 *)nu + off->urb_context)            = *(void **)((u8 *)old_u + off->urb_context);
        *(void **)((u8 *)nu + off->urb_complete)           = *(void **)((u8 *)old_u + off->urb_complete);

        g_rt.orig_usb_free_urb(old_u);
        *(void **)(ctx + off->ctx_urb) = nu;
        ust->urb = nu;
        ust->orig_buf = *(void **)((u8 *)nu + off->urb_transfer_buffer);
        ust->orig_dma = *(dma_addr_t *)((u8 *)nu + off->urb_transfer_dma);
    }

    *(u32 *)((u8 *)ep + off->ep_nurbs) = KPM_ZC_DATA_NURBS;
    slot->data_nurbs = KPM_ZC_DATA_NURBS;
    slot->zc_urb_packs = zc_packs;
    slot->target_ms_used = (u8)((zc_packs * 1000U) / pps);
    slot->bei_deep_active = 1U;
}

static ATTR_COLD void kpm_upgrade_sync_ep(struct kpm_zc_slot *slot, void *ep)
{
    const struct kpm_offsets *const off = &g_rt.off;
    u32 ep_type = *(u32 *)((u8 *)ep + off->ep_type);
    u32 ep_pipe = *(u32 *)((u8 *)ep + off->ep_pipe);
    u32 orig_nurbs = *(u32 *)((u8 *)ep + off->ep_nurbs);
    /* Coalesce inbound (USB_DIR_IN = 0x80) explicit feedback endpoints on verified xHCI only */
    if (!slot->is_xhci || ep_type != USB_ENDPOINT_TYPE_SYNC || (ep_pipe & 0x80U) == 0U ||
        orig_nurbs < KPM_ZC_SYNC_NURBS || orig_nurbs > KPM_MAX_URBS ||
        !slot->coherent_ok || !slot->ring_vaddr)
        return;
    if (*(u64 *)((u8 *)ep + off->ep_active_mask) != 0ULL)
        return;

    u32 syncmaxsize = *(u32 *)((u8 *)ep + off->ep_syncmaxsize);
    u32 sync_len = (syncmaxsize < 4U) ? syncmaxsize : 4U;
    if (sync_len < 3U)
        return;

    u8 *urbs_base = (u8 *)ep + off->ep_urbs;
    void *urb0 = *(void **)(urbs_base + off->ctx_urb);
    if (slot->sync_ep == ep && slot->zc_sync_urb[0] != NULL && urb0 == slot->zc_sync_urb[0]) {
        u32 sp = slot->sync_urb_packets;
        size_t fb_base_off = slot->ring_alloc_bytes - (2UL * KPM_ZC_SYNC_SLICE_BYTES);
        for (u32 i = 0; i < KPM_ZC_SYNC_NURBS; i++) {
            void *su = slot->zc_sync_urb[i];
            if (!su)
                continue;
            size_t slice_off = fb_base_off + (size_t)i * KPM_ZC_SYNC_SLICE_BYTES;
            u8 *fb_va = slot->ring_vaddr + slice_off;
            dma_addr_t fb_dma = slot->ring_dma + slice_off;
            kpm_memzero(fb_va, KPM_ZC_SYNC_SLICE_BYTES);
            *(void **)((u8 *)su + off->urb_transfer_buffer) = fb_va;
            *(dma_addr_t *)((u8 *)su + off->urb_transfer_dma) = fb_dma;
            *(u32 *)((u8 *)su + off->urb_transfer_buffer_length) = sp * 4U;
            *(u32 *)((u8 *)su + off->urb_number_of_packets) = sp;
            struct usb_iso_pkt_desc *desc =
                (struct usb_iso_pkt_desc *)((u8 *)su + off->urb_iso_frame_desc);
            for (u32 k = 0; k < sp; k++) {
                desc[k].offset = k * 4U;
                desc[k].length = sync_len;
                desc[k].actual_length = 0U;
                desc[k].status = 0;
            }
        }
        slot->sync_fb_rem = 0U;
        slot->sync_fb_cnt = 0U;
        slot->sync_pkt_len = (u8)sync_len;
        slot->sync_deep_active = 1U;
        return;
    }

    u32 syncinterval = *(u32 *)((u8 *)ep + off->ep_syncinterval);
    if (syncinterval > 10U)
        return;

    /* Match active DATA URB microframe span (e.g. 120 uf = 15 ms -> 15 SYNC packs @ 1 ms) */
    u32 data_di = (slot->data_ep != NULL)
        ? *(u32 *)((u8 *)slot->data_ep + off->ep_datainterval)
        : 0U;
    if (data_di > 6U)
        data_di = 0U;
    u32 span_uf = (slot->zc_urb_packs > 0U) ? (slot->zc_urb_packs << data_di) : 120U;
    u32 sync_packs = span_uf >> syncinterval;
    if (sync_packs > KPM_ZC_SYNC_MAX_PACKS)
        sync_packs = KPM_ZC_SYNC_MAX_PACKS;
    if (sync_packs <= 1U) {
        slot->sync_nurbs = orig_nurbs;
        slot->sync_urb_packets = 1U;
        slot->sync_pkt_len = (u8)sync_len;
        return;
    }

    void *new_urbs[KPM_ZC_SYNC_NURBS] = { NULL, NULL };
    for (u32 i = 0; i < KPM_ZC_SYNC_NURBS; i++) {
        new_urbs[i] = g_rt.fn_usb_alloc_urb((int)sync_packs, GFP_KERNEL_VAL);
        if (!new_urbs[i]) {
            for (u32 j = 0; j < i; j++)
                g_rt.orig_usb_free_urb(new_urbs[j]);
            return;
        }
    }

    /* Free excess stock SYNC URBs [KPM_ZC_SYNC_NURBS .. orig_nurbs - 1] (no per-URB coherent buf;
     * sync_ep->syncbuf is left intact so release_urbs() frees its 16B buffer cleanly). */
    for (u32 i = KPM_ZC_SYNC_NURBS; i < orig_nurbs; i++) {
        u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
        void *old_u = *(void **)(ctx + off->ctx_urb);
        if (old_u) {
            g_rt.orig_usb_free_urb(old_u);
            *(void **)(ctx + off->ctx_urb) = NULL;
        }
    }

    /* Carve 2 x 256B coherent feedback buffers from the top 512B of our kernel-only tail page */
    size_t fb_base_off = slot->ring_alloc_bytes - (2UL * KPM_ZC_SYNC_SLICE_BYTES);
    for (u32 i = 0; i < KPM_ZC_SYNC_NURBS; i++) {
        u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
        void *old_u = *(void **)(ctx + off->ctx_urb);
        void *nu = new_urbs[i];
        size_t slice_off = fb_base_off + (size_t)i * KPM_ZC_SYNC_SLICE_BYTES;
        u8 *fb_va = slot->ring_vaddr + slice_off;
        dma_addr_t fb_dma = slot->ring_dma + slice_off;

        slot->orig_sync_buf[i] = *(void **)((u8 *)old_u + off->urb_transfer_buffer);
        slot->orig_sync_dma[i] = *(dma_addr_t *)((u8 *)old_u + off->urb_transfer_dma);
        slot->orig_sync_len[i] = *(u32 *)((u8 *)old_u + off->urb_transfer_buffer_length);

        kpm_memzero(fb_va, KPM_ZC_SYNC_SLICE_BYTES);
        *(void **)((u8 *)nu + 0x40U)                        = *(void **)((u8 *)old_u + 0x40U);
        *(u32 *)((u8 *)nu + off->urb_pipe)                  = *(u32 *)((u8 *)old_u + off->urb_pipe);
        *(u32 *)((u8 *)nu + off->urb_transfer_flags)        = *(u32 *)((u8 *)old_u + off->urb_transfer_flags);
        *(void **)((u8 *)nu + off->urb_transfer_buffer)     = fb_va;
        *(dma_addr_t *)((u8 *)nu + off->urb_transfer_dma)   = fb_dma;
        *(u32 *)((u8 *)nu + off->urb_transfer_buffer_length)= sync_packs * 4U;
        *(u32 *)((u8 *)nu + off->urb_number_of_packets)     = sync_packs;
        *(u32 *)((u8 *)nu + off->urb_interval)              = *(u32 *)((u8 *)old_u + off->urb_interval);
        *(void **)((u8 *)nu + off->urb_context)             = *(void **)((u8 *)old_u + off->urb_context);
        *(void **)((u8 *)nu + off->urb_complete)            = *(void **)((u8 *)old_u + off->urb_complete);

        struct usb_iso_pkt_desc *desc =
            (struct usb_iso_pkt_desc *)((u8 *)nu + off->urb_iso_frame_desc);
        for (u32 k = 0; k < sync_packs; k++) {
            desc[k].offset = k * 4U;
            desc[k].length = sync_len;
            desc[k].actual_length = 0U;
            desc[k].status = 0;
        }

        g_rt.orig_usb_free_urb(old_u);
        *(void **)(ctx + off->ctx_urb) = nu;
        *(u32 *)(ctx + off->ctx_packets) = sync_packs;
        slot->zc_sync_urb[i] = nu;
    }

    *(u32 *)((u8 *)ep + off->ep_nurbs) = KPM_ZC_SYNC_NURBS;
    slot->sync_ep = ep;
    slot->sync_nurbs = KPM_ZC_SYNC_NURBS;
    slot->sync_urb_packets = sync_packs;
    slot->sync_pkt_len = (u8)sync_len;
    slot->sync_deep_active = 1U;
}

static ATTR_COLD int hook_snd_usb_endpoint_start(void *ep)
{
    const struct kpm_offsets *const off = &g_rt.off;
    if (READ_ONCE(g_rt.active_slots) != 0U && ep != NULL) {
        for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
            struct kpm_zc_slot *slot = &g_rt.slots[s];
            if (!READ_ONCE(slot->substream) || !slot->preparing || !slot->zc_active)
                continue;
            void *subs = slot->subs;
            if (!subs)
                continue;
            void *data_ep = *(void **)((u8 *)subs + off->subs_data_ep);
            void *sync_ep = *(void **)((u8 *)subs + off->subs_sync_ep);
            if (ep == data_ep) {
                slot->data_ep = ep;
                kpm_upgrade_data_ep(slot, ep);
                break;
            }
            if (sync_ep != NULL && ep == sync_ep && ep != data_ep) {
                kpm_upgrade_sync_ep(slot, ep);
                break;
            }
        }
    }
    return g_rt.orig_snd_usb_endpoint_start(ep);
}

/*
 * Hook 6: snd_usb_pcm_prepare — Validates PCM format/quirks, neutralizes 6.x
 * lowlatency_playback via temporary stop_threshold + 1 across orig_prepare, and
 * caches all hot-path endpoint invariants into cache line 0/1 of slot.
 */
static ATTR_COLD int hook_snd_usb_pcm_prepare(void *substream)
{
    const struct kpm_offsets *const off = &g_rt.off;
    struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
    if (!slot)
        return g_rt.orig_snd_usb_pcm_prepare(substream);

    void *runtime = *(void **)((u8 *)substream + off->substream_runtime);
    void *subs = runtime ? *(void **)((u8 *)runtime + off->rt_private_data) : NULL;
    if (!runtime || !subs || subs != slot->subs) {
        slot->zc_active = 0U;
        return g_rt.orig_snd_usb_pcm_prepare(substream);
    }

    /* Fail-closed format & quirk check BEFORE endpoint start */
    bool can_zc = (slot->coherent_ok != 0U) && (slot->ring_vaddr != NULL);
    void *fmt = *(void **)((u8 *)subs + off->subs_cur_audiofmt);
    if (!fmt) {
        can_zc = false;
    } else {
        u32 fmt_type = *(u32 *)((u8 *)fmt + off->fmt_type);
        u8 dsd_dop = *(u8 *)((u8 *)fmt + off->fmt_dsd_dop);
        u8 dsd_bitrev = *(u8 *)((u8 *)fmt + off->fmt_dsd_bitrev);
        u8 quirk_b = *(u8 *)((u8 *)subs + off->subs_quirk_byte);
        if (fmt_type == UAC_FORMAT_TYPE_II_VAL || dsd_dop != 0U ||
            dsd_bitrev != 0U || (quirk_b & 2U) != 0U)
            can_zc = false;
    }

    void *pre_data_ep = *(void **)((u8 *)subs + off->subs_data_ep);
    void *pre_sync_ep = *(void **)((u8 *)subs + off->subs_sync_ep);
    slot->is_implicit_fb = 0U;
    if ((pre_sync_ep != NULL &&
         *(u32 *)((u8 *)pre_sync_ep + off->ep_type) == USB_ENDPOINT_TYPE_DATA) ||
        (off->is_6x_usb && pre_data_ep != NULL &&
         *(u8 *)((u8 *)pre_data_ep + off->ep_implicit_fb) != 0U)) {
        slot->is_implicit_fb = 1U;
    }

    u64 orig_stop = *(u64 *)((u8 *)runtime + off->rt_stop_threshold);
    u64 buf_sz = *(u64 *)((u8 *)runtime + off->rt_buffer_size);
    bool bumped_stop = false;
    if (off->is_6x_usb && !slot->is_implicit_fb && orig_stop < buf_sz) {
        /* Custom sub-buffer stop_threshold on 6.x: preserve 100% stock lowlatency_playback */
        can_zc = false;
        slot->mmap_sync_armed = 0U;
    } else if ((can_zc || slot->mmap_sync_armed) && off->is_6x_usb &&
               !slot->is_implicit_fb && orig_stop == buf_sz) {
        /* Temporarily bump stop_threshold by +1 across 6.x snd_usb_pcm_prepare so
         * in_free_wheeling_mode(runtime) disables lowlatency_playback & starts endpoints
         * autonomously (eliminating any need for .ack SYNC_PTR calls under mmap_sync). */
        *(u64 *)((u8 *)runtime + off->rt_stop_threshold) = buf_sz + 1ULL;
        bumped_stop = true;
    }

    slot->zc_active = can_zc ? 1U : 0U;
    slot->submit_off = 0U;
    slot->sync_fb_rem = 0U;
    slot->sync_fb_cnt = 0U;
    for (u32 i = 0; i < KPM_MAX_URBS; i++) {
        slot->data_urbs[i].zc_bytes = 0U;
        slot->data_urbs[i].zc_frames = 0U;
    }

    slot->preparing = 1U;
    int rc = g_rt.orig_snd_usb_pcm_prepare(substream);
    slot->preparing = 0U;

    if (bumped_stop)
        *(u64 *)((u8 *)runtime + off->rt_stop_threshold) = orig_stop;

    if (rc < 0 || !can_zc) {
        slot->zc_active = 0U;
        return rc;
    }

    /* Snapshot verified post-prepare endpoint & runtime invariants into slot cache line 0/1 */
    void *ep = *(void **)((u8 *)subs + off->subs_data_ep);
    void *sync_ep = *(void **)((u8 *)subs + off->subs_sync_ep);
    if (!ep) {
        slot->zc_active = 0U;
        return rc;
    }
    if (off->is_6x_usb && (*(u8 *)((u8 *)ep + off->ep_implicit_fb) != 0U))
        slot->is_implicit_fb = 1U;

    /* Fail-closed if vendor DSP offload (e.g. Exynos ABOX snd_vendor_set_rate) bypassed
     * start_endpoints(), leaving active_mask == 0 or stock URB pointers unrecorded. */
    if (slot->data_urbs[0].urb == NULL || slot->data_urbs[0].orig_buf == NULL ||
        (!slot->is_implicit_fb && *(u64 *)((u8 *)ep + off->ep_active_mask) == 0ULL)) {
        slot->zc_active = 0U;
        return rc;
    }

    u32 frame_bits = *(u32 *)((u8 *)runtime + off->rt_frame_bits);
    u32 stride = *(u32 *)((u8 *)ep + off->ep_stride);
    if (stride == 0U || stride != (frame_bits >> 3)) {
        slot->zc_active = 0U;
        return rc;
    }

    u64 rt_buf_frames = *(u64 *)((u8 *)runtime + off->rt_buffer_size);
    u64 rt_per_frames = *(u64 *)((u8 *)runtime + off->rt_period_size);
    u64 buf_bytes64 = rt_buf_frames * (u64)stride;
    u32 maxframes = *(u32 *)((u8 *)ep + off->ep_maxframesize);
    u64 max_pkt_bytes = (u64)maxframes * (u64)stride;
    if (buf_bytes64 == 0ULL || max_pkt_bytes == 0ULL ||
        buf_bytes64 + max_pkt_bytes + (2ULL * KPM_ZC_SYNC_SLICE_BYTES) > slot->ring_alloc_bytes) {
        slot->zc_active = 0U;
        return rc;
    }

    slot->data_ep      = ep;
    slot->sync_ep      = sync_ep;
    slot->stride       = stride;
    slot->buffer_bytes = (u32)buf_bytes64;
    slot->period_frames= (u32)rt_per_frames;
    slot->sample_rem   = *(u32 *)((u8 *)ep + off->ep_sample_rem);
    slot->pps          = *(u32 *)((u8 *)ep + off->ep_pps);
    slot->packsize0    = *(u32 *)((u8 *)ep + off->ep_packsize0);
    slot->packsize1    = *(u32 *)((u8 *)ep + off->ep_packsize1);
    slot->maxframesize = *(u32 *)((u8 *)ep + off->ep_maxframesize);
    slot->datainterval = (u8)(*(u32 *)((u8 *)ep + off->ep_datainterval));
    slot->fill_max     = (*(u8 *)((u8 *)ep + off->ep_fill_max_byte)) & 1U;
    void *ep_sync_src  = *(void **)((u8 *)ep + off->ep_sync_ptr);
    slot->has_sync     = (ep_sync_src != NULL && !slot->is_implicit_fb) ? 1U : 0U;

    if (slot->data_nurbs == 0U)
        slot->data_nurbs = *(u32 *)((u8 *)ep + off->ep_nurbs);
    if (slot->zc_urb_packs == 0U) {
        u8 *urbs_base = (u8 *)ep + off->ep_urbs;
        slot->zc_urb_packs = *(u32 *)(urbs_base + off->ctx_packets);
    }

    u32 rate = *(u32 *)((u8 *)runtime + off->rt_rate);
    u32 hard_max_frames = slot->zc_urb_packs * slot->maxframesize;
    u32 urb_frames = hard_max_frames;
    if (!slot->fill_max && rate > 0U && slot->pps > 0U) {
        /* Compute tight current-rate URB frame bound (nominal + ~1.56% + 2 frames, >30x USB 2.0
         * +-500 ppm clock tolerance). Prevents UAC2 multi-rate altsetting wMaxPacketSize
         * (sized for 384/768 kHz even at 44.1 kHz) from inflating seek/pause rewind_guard. */
        u64 nom = (((u64)rate * (u64)slot->zc_urb_packs) + (u64)slot->pps - 1ULL) /
                  (u64)slot->pps;
        u64 tight = nom + (nom >> 6) + 2ULL;
        if (tight > 0ULL && tight < (u64)hard_max_frames)
            urb_frames = (u32)tight;
    }
    slot->queue_frames = slot->data_nurbs * urb_frames;
    slot->rewind_guard_frames = (slot->data_nurbs + 1U) * urb_frames;
    return rc;
}

static ATTR_COLD void kpm_restore_ep_urbs(struct kpm_zc_slot *slot);

/*
 * Hook 7: snd_pcm_lib_malloc_pages — Allocates one contiguous DMA-coherent ring
 * plus 1 extra coherent tail page via SNDRV_DMA_TYPE_DEV on the USB controller's
 * sysdev (dwc3/xhci SMMU), eliminating the wasted stock vmalloc buffer and page faults.
 */
static ATTR_COLD int hook_snd_pcm_lib_malloc_pages(void *substream, size_t size)
{
    const struct kpm_offsets *const off = &g_rt.off;
    struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
    if (!slot || !slot->sysdev || size == 0UL)
        return g_rt.orig_snd_pcm_lib_malloc_pages(substream, size);

    void *runtime = *(void **)((u8 *)substream + off->substream_runtime);
    if (!runtime)
        return g_rt.orig_snd_pcm_lib_malloc_pages(substream, size);

    /* Detach any cached SYNC/DATA URB pointers before orig_malloc frees a prior ring */
    if (slot->ring_vaddr != NULL)
        kpm_restore_ep_urbs(slot);

    s32 orig_type = *(s32 *)((u8 *)substream + off->substream_dmab_type);
    void *orig_dev = *(void **)((u8 *)substream + off->substream_dmab_dev);

    size_t pg = (size_t)off->page_size;
    size_t aligned_ring = (size + pg - 1UL) & ~(pg - 1UL);
    size_t alloc_bytes = aligned_ring + pg;

    *(s32 *)((u8 *)substream + off->substream_dmab_type) = SNDRV_DMA_TYPE_DEV_VAL;
    *(void **)((u8 *)substream + off->substream_dmab_dev) = slot->sysdev;

    int rc = g_rt.orig_snd_pcm_lib_malloc_pages(substream, alloc_bytes);

    /* Immediately restore persistent substream->dma_buffer.dev (runtime->dma_buffer_p
     * already copied SNDRV_DMA_TYPE_DEV + sysdev for mmap and free_pages). */
    *(s32 *)((u8 *)substream + off->substream_dmab_type) = orig_type;
    *(void **)((u8 *)substream + off->substream_dmab_dev) = orig_dev;

    if (unlikely(rc < 0)) {
        /* Fail-closed automatic fallback to stock vmalloc allocator */
        slot->coherent_ok = 0U;
        slot->ring_vaddr = NULL;
        slot->ring_dma = 0ULL;
        slot->ring_alloc_bytes = 0UL;
        return g_rt.orig_snd_pcm_lib_malloc_pages(substream, size);
    }

    /* Expose exact requested PCM ring size to snd_pcm_mmap_data while dmab->bytes
     * retains alloc_bytes so snd_pcm_lib_free_pages frees ring + tail page cleanly */
    *(size_t *)((u8 *)runtime + off->rt_dma_bytes) = size;

    u8 *area = *(u8 **)((u8 *)runtime + off->rt_dma_area);
    dma_addr_t dma = *(dma_addr_t *)((u8 *)runtime + off->rt_dma_addr);
    if (unlikely(!area || dma == 0ULL)) {
        slot->coherent_ok = 0U;
        slot->ring_vaddr = NULL;
        slot->ring_dma = 0ULL;
        slot->ring_alloc_bytes = 0UL;
        return rc;
    }
    kpm_memzero(area + aligned_ring, pg);

    u64 pfn = 0ULL;
    u32 attr = 0U;
    bool tr_ok = kpm_translate_el1_va(area, off->page_shift, &pfn, &attr);

    slot->ring_vaddr = area;
    slot->ring_dma = dma;
    slot->ring_alloc_bytes = alloc_bytes;
    slot->par_attr = tr_ok ? attr : 0U;
    slot->is_hw_coherent = (tr_ok && kpm_attr_is_wb_coherent(attr)) ? 1U : 0U;
    slot->coherent_ok = 1U;
    return rc;
}

/*
 * Hook 8: snd_pcm_mmap — Unlocks zero-fault coherent remap_pfn_range mapping of
 * persistent STATUS_NEW (RO, VM_MAYWRITE cleared) and CONTROL_NEW (RW) pages ONLY
 * for substreams explicitly armed via SNDRV_PCM_IOCTL_KPM_ZC.
 */
static ATTR_COLD int hook_snd_pcm_mmap(void *file, void *vma)
{
    const struct kpm_offsets *const off = &g_rt.off;
    if (READ_ONCE(g_rt.active_slots) != 0U && file != NULL && vma != NULL) {
        void *pcm_file = *(void **)((u8 *)file + off->file_private_data);
        void *substream = pcm_file ? *(void **)((u8 *)pcm_file + off->pcm_file_substream) : NULL;
        struct kpm_zc_slot *slot = substream ? kpm_find_slot_by_substream(substream) : NULL;

        if (slot && slot->mmap_sync_armed) {
            u64 pgoff = *(u64 *)((u8 *)vma + off->vma_pgoff);
            u64 byte_off = pgoff << off->page_shift;

            if (byte_off == SNDRV_PCM_MMAP_OFFSET_STATUS_NEW ||
                byte_off == SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW) {
                bool is_status = (byte_off == SNDRV_PCM_MMAP_OFFSET_STATUS_NEW);
                u64 vm_start = *(u64 *)((u8 *)vma + 0x0U);
                u64 vm_end   = *(u64 *)((u8 *)vma + 0x8U);
                u64 vm_flags = *(u64 *)((u8 *)vma + off->vma_flags);
                u64 vm_prot  = *(u64 *)((u8 *)vma + off->vma_page_prot);

                if ((vm_end - vm_start) != (u64)off->page_size)
                    return -EINVAL;
                if (!(vm_flags & VM_READ_BIT) || !(vm_flags & VM_SHARED_BIT))
                    return -EINVAL;
                if (is_status && (vm_flags & VM_WRITE_BIT))
                    return -EINVAL;

                u64 pfn = is_status ? slot->status_pfn : slot->control_pfn;
                int rc = g_rt.fn_remap_pfn_range(vma, vm_start, pfn, off->page_size, vm_prot);
                if (rc == 0 && is_status) {
                    /* VMA is write-locked by remap_pfn_range; block future mprotect(PROT_WRITE) */
                    *(u64 *)((u8 *)vma + off->vma_flags) &= ~VM_MAYWRITE_BIT;
                }
                return rc;
            }
        }
    }
    return g_rt.orig_snd_pcm_mmap(file, vma);
}

/*
 * Restores cached chip->ep_list DATA & SYNC URBs back to genuine stock buffers/descriptors
 * at PCM close() (after hw_free has stopped all URBs and freed slot->ring_vaddr/ring_dma),
 * guaranteeing zero dangling pointers across 6.x need_setup==false reopens or KPM unload.
 */
static ATTR_COLD void kpm_restore_ep_urbs(struct kpm_zc_slot *slot)
{
    const struct kpm_offsets *const off = &g_rt.off;
    void *data_ep = slot->data_ep;
    if (data_ep != NULL && *(u64 *)((u8 *)data_ep + off->ep_active_mask) == 0ULL) {
        u8 *urbs_base = (u8 *)data_ep + off->ep_urbs;
        for (u32 i = 0; i < KPM_MAX_URBS; i++) {
            struct kpm_urb_state *ust = &slot->data_urbs[i];
            void *u = ust->urb;
            if (!u)
                continue;
            u8 *ctx = urbs_base + (size_t)i * off->urb_ctx_size;
            if (*(void **)(ctx + off->ctx_urb) == u) {
                if (ust->orig_dma != 0ULL)
                    *(dma_addr_t *)((u8 *)u + off->urb_transfer_dma) = ust->orig_dma;
                if (ust->orig_buf != NULL)
                    *(void **)((u8 *)u + off->urb_transfer_buffer) = ust->orig_buf;
                u32 spacks = *(u32 *)(ctx + off->ctx_packets);
                if (spacks > 0U)
                    *(u32 *)((u8 *)u + off->urb_number_of_packets) = spacks;
            }
        }
    }

    void *sync_ep = slot->sync_ep;
    if (sync_ep != NULL && sync_ep != data_ep &&
        *(u64 *)((u8 *)sync_ep + off->ep_active_mask) == 0ULL) {
        u8 *urbs_base = (u8 *)sync_ep + off->ep_urbs;
        u32 slen = (slot->sync_pkt_len >= 3U && slot->sync_pkt_len <= 4U)
            ? (u32)slot->sync_pkt_len
            : 4U;
        for (u32 u = 0; u < KPM_ZC_SYNC_NURBS; u++) {
            void *su = slot->zc_sync_urb[u];
            if (!su || !slot->orig_sync_buf[u])
                continue;
            u8 *ctx = urbs_base + (size_t)u * off->urb_ctx_size;
            if (*(void **)(ctx + off->ctx_urb) == su) {
                *(void **)((u8 *)su + off->urb_transfer_buffer) = slot->orig_sync_buf[u];
                *(dma_addr_t *)((u8 *)su + off->urb_transfer_dma) = slot->orig_sync_dma[u];
                *(u32 *)((u8 *)su + off->urb_transfer_buffer_length) =
                    slot->orig_sync_len[u] ? slot->orig_sync_len[u] : 4U;
                *(u32 *)((u8 *)su + off->urb_number_of_packets) = 1U;
                *(u32 *)(ctx + off->ctx_packets) = 1U;
                struct usb_iso_pkt_desc *desc =
                    (struct usb_iso_pkt_desc *)((u8 *)su + off->urb_iso_frame_desc);
                desc[0].offset = 0U;
                desc[0].length = slen;
                desc[0].actual_length = 0U;
                desc[0].status = 0;
            }
        }
    }
}

/*
 * Hook 9: snd_usb_pcm_close — Restores stock runtime->status & runtime->control
 * right before snd_pcm_release_substream invokes snd_pcm_detach_substream(),
 * restores cached endpoint URBs, and releases the slot.
 */
static ATTR_COLD int hook_snd_usb_pcm_close(void *substream)
{
    const struct kpm_offsets *const off = &g_rt.off;
    int rc = g_rt.orig_snd_usb_pcm_close(substream);

    struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
    if (slot) {
        kpm_restore_ep_urbs(slot);

        void *runtime = *(void **)((u8 *)substream + off->substream_runtime);
        if (runtime) {
            if (slot->orig_status)
                *(void **)((u8 *)runtime + off->rt_status) = slot->orig_status;
            if (slot->orig_control)
                *(void **)((u8 *)runtime + off->rt_control) = slot->orig_control;
        }

        unsigned long daif = kpm_slot_lock_irqsave();
        void *keep_st = slot->kpm_status;
        void *keep_ct = slot->kpm_control;
        u64 keep_st_pfn = slot->status_pfn;
        u64 keep_ct_pfn = slot->control_pfn;

        kpm_memzero(slot, sizeof(*slot));
        slot->kpm_status = keep_st;
        slot->kpm_control = keep_ct;
        slot->status_pfn = keep_st_pfn;
        slot->control_pfn = keep_ct_pfn;

        __atomic_sub_fetch(&g_rt.active_slots, 1U, __ATOMIC_RELEASE);
        kpm_slot_unlock_irqrestore(daif);
        zc_plat_slot_put();
    }

    return rc;
}

/*
 * Hook 10: snd_pcm_common_ioctl — Handles SNDRV_PCM_IOCTL_KPM_ZC handshake.
 *   - KPM_ZC_OP_INIT: Verifies substream is a snd_usb_playback_ops USB audio
 *     playback stream, binds a persistent slot, and swaps status/control pages.
 *   - KPM_ZC_OP_QUERY: Returns active Zero-Copy / Coherent / BEI flags and
 *     exact queue & rewind guard frame bounds after snd_pcm_prepare().
 */
static ATTR_COLD bool kpm_match_usb_playback_ops(const void *ops)
{
    if (g_rt.target_snd_usb_playback_ops != NULL && ops == g_rt.target_snd_usb_playback_ops)
        return true;

    uintptr_t raw_close = *(const uintptr_t *)((const u8 *)ops + 0x08U);
    uintptr_t raw_prep  = *(const uintptr_t *)((const u8 *)ops + 0x28U);

    bool ok_close = (raw_close == (uintptr_t)target_snd_usb_pcm_close) ||
                    (g_rt.cfi_snd_usb_pcm_close != 0UL && raw_close == g_rt.cfi_snd_usb_pcm_close) ||
                    (kpm_unwrap_cfi_branch(raw_close) == g_rt.body_snd_usb_pcm_close);
    bool ok_prep  = (raw_prep == (uintptr_t)target_snd_usb_pcm_prepare) ||
                    (g_rt.cfi_snd_usb_pcm_prepare != 0UL && raw_prep == g_rt.cfi_snd_usb_pcm_prepare) ||
                    (kpm_unwrap_cfi_branch(raw_prep) == g_rt.body_snd_usb_pcm_prepare);
    return ok_close && ok_prep;
}

static ATTR_COLD ATTR_NOINLINE long kpm_handle_zc_ioctl(void *substream, unsigned long arg)
{
    const struct kpm_offsets *const off = &g_rt.off;
    if (!substream || !arg || !READ_ONCE(g_rt.ready))
        return -ENOTTY;

    struct snd_kpm_zc_info *ubuf =
        (struct snd_kpm_zc_info *)g_rt.fn_memdup_user((const void *)arg, sizeof(struct snd_kpm_zc_info));
    if (IS_ERR(ubuf))
        return PTR_ERR(ubuf);

    struct snd_kpm_zc_info req = *ubuf;
    g_rt.fn_kfree(ubuf);

    if (req.magic != KPM_ZC_MAGIC || req.abi_version != KPM_ZC_ABI_VERSION)
        return -EINVAL;

    u32 stream_dir = *(u32 *)((u8 *)substream + off->substream_stream);
    if (stream_dir != 0U)
        return -ENOTTY; /* Playback only */

    void *runtime = *(void **)((u8 *)substream + off->substream_runtime);
    void *ops = *(void **)((u8 *)substream + (off->substream_runtime - 8U));
    if (!runtime || !ops)
        return -ENXIO;

    /* Prove mathematically that substream->ops is snd_usb_playback_ops (rejects I2S/ADSP cards) */
    if (!kpm_match_usb_playback_ops(ops))
        return -ENOTTY;

    struct snd_kpm_zc_info resp;
    kpm_memzero(&resp, sizeof(resp));
    resp.magic = KPM_ZC_MAGIC;
    resp.abi_version = KPM_ZC_ABI_VERSION;
    resp.op = req.op;
    resp.page_size = off->page_size;

    if (req.op == KPM_ZC_OP_INIT) {
        void *subs = *(void **)((u8 *)runtime + off->rt_private_data);
        if (!subs || *(void **)((u8 *)subs + off->subs_pcm_substream) != substream ||
            *(u32 *)((u8 *)subs + off->subs_direction) != 0U)
            return -ENXIO;

        void *udev = *(void **)((u8 *)subs + off->subs_dev);
        void *bus  = udev ? *(void **)((u8 *)udev + off->udev_bus) : NULL;
        void *sdev = bus  ? *(void **)((u8 *)bus + off->ubus_sysdev) : NULL;
        if (!sdev)
            return -ENODEV;

        /* Verify whether host controller is xHCI ("xhci*"); non-xHCI HCDs (dwc2, musb, ehci)
         * still receive Zero-Copy + MMAP_SYNC while keeping stock power-of-two URB packet counts */
        u8 is_xhci = 0U;
        if (off->hcd_driver != KPM_OFF_INVALID) {
            const void *drv = *(const void *const *)((const u8 *)bus + off->hcd_driver);
            const char *desc = drv ? *(const char *const *)drv : NULL;
            if (desc && desc[0] == 'x' && desc[1] == 'h' && desc[2] == 'c' && desc[3] == 'i')
                is_xhci = 1U;
        }

        struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
        if (!slot) {
            if (!zc_plat_slot_try_get())
                return -EBUSY;

            bool got_ref = true;
            unsigned long daif = kpm_slot_lock_irqsave();
            for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
                if (g_rt.slots[i].substream == substream) {
                    slot = &g_rt.slots[i];
                    break;
                }
            }
            if (!slot) {
                for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
                    if (g_rt.slots[i].substream == NULL) {
                        slot = &g_rt.slots[i];
                        void *keep_st = slot->kpm_status;
                        void *keep_ct = slot->kpm_control;
                        u64 keep_st_pfn = slot->status_pfn;
                        u64 keep_ct_pfn = slot->control_pfn;
                        kpm_memzero(slot, sizeof(*slot));
                        slot->kpm_status = keep_st;
                        slot->kpm_control = keep_ct;
                        slot->status_pfn = keep_st_pfn;
                        slot->control_pfn = keep_ct_pfn;

                        slot->orig_status  = *(void **)((u8 *)runtime + off->rt_status);
                        slot->orig_control = *(void **)((u8 *)runtime + off->rt_control);
                        kpm_memzero(slot->kpm_status, off->page_size);
                        kpm_memzero(slot->kpm_control, off->page_size);
                        if (slot->orig_status)
                            kpm_memcpy(slot->kpm_status, slot->orig_status, 64UL);
                        if (slot->orig_control)
                            kpm_memcpy(slot->kpm_control, slot->orig_control, 16UL);

                        *(void **)((u8 *)runtime + off->rt_status)  = slot->kpm_status;
                        *(void **)((u8 *)runtime + off->rt_control) = slot->kpm_control;

                        slot->subs = subs;
                        slot->sysdev = sdev;
                        slot->is_xhci = is_xhci;
                        slot->mmap_sync_armed = 1U;
                        WRITE_ONCE(slot->substream, substream);
                        __atomic_add_fetch(&g_rt.active_slots, 1U, __ATOMIC_RELEASE);
                        got_ref = false; /* Ref transferred to bound slot until close */
                        break;
                    }
                }
            }
            kpm_slot_unlock_irqrestore(daif);

            if (got_ref)
                zc_plat_slot_put();
        }

        if (!slot)
            return -EBUSY;

        resp.flags = KPM_ZC_FLAG_ARMED | KPM_ZC_FLAG_MMAP_SYNC | ZC_BUILD_FLAG;
    } else if (req.op == KPM_ZC_OP_QUERY) {
        struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
        if (!slot)
            return -ENXIO;

        u32 flags = KPM_ZC_FLAG_ARMED | ZC_BUILD_FLAG;
        if (slot->mmap_sync_armed)
            flags |= KPM_ZC_FLAG_MMAP_SYNC;
        if (slot->zc_active) {
            flags |= KPM_ZC_FLAG_ACTIVE;
            if (slot->is_hw_coherent)
                flags |= KPM_ZC_FLAG_COHERENT;
            if (slot->bei_deep_active)
                flags |= KPM_ZC_FLAG_BEI_DEEP;
            if (slot->sync_deep_active)
                flags |= KPM_ZC_FLAG_SYNC_DEEP;
        }
        resp.flags               = flags;
        resp.par_attr            = slot->par_attr;
        resp.data_nurbs          = slot->data_nurbs;
        resp.data_urb_packets    = slot->zc_urb_packs;
        resp.sync_nurbs          = slot->sync_nurbs;
        resp.sync_urb_packets    = slot->sync_urb_packets;
        resp.queue_frames        = slot->queue_frames;
        resp.rewind_guard_frames = slot->rewind_guard_frames;
    } else {
        return -EINVAL;
    }

    if (zc_plat_copy_to_user((void *)arg, &resp, (int)sizeof(resp)) != (int)sizeof(resp))
        return -EFAULT;
    return 0;
}

static ATTR_HOT long hook_snd_pcm_common_ioctl(void *file, void *substream, unsigned int cmd, unsigned long arg)
{
    if (unlikely(cmd == (unsigned int)SNDRV_PCM_IOCTL_KPM_ZC))
        return kpm_handle_zc_ioctl(substream, arg);
    return g_rt.orig_snd_pcm_common_ioctl(file, substream, cmd, arg);
}

/* Hook installation table for clean transactional rollback */
struct kpm_hook_entry {
    void **target;
    void *replace;
    void **backup;
    bool installed;
};

static struct kpm_hook_entry g_hooks[] = {
    { &target_usb_free_urb,             (void *)hook_usb_free_urb,             (void **)&g_rt.orig_usb_free_urb,             false },
    { &target_usb_free_coherent,        (void *)hook_usb_free_coherent,        (void **)&g_rt.orig_usb_free_coherent,        false },
    { &target_snd_complete_urb,         (void *)hook_snd_complete_urb,         (void **)&g_rt.orig_snd_complete_urb,         false },
    { &target_retire_playback_urb,      (void *)hook_retire_playback_urb,      (void **)&g_rt.orig_retire_playback_urb,      false },
    { &target_prepare_playback_urb,     (void *)hook_prepare_playback_urb,     (void **)&g_rt.orig_prepare_playback_urb,     false },
    { &target_snd_usb_endpoint_start,   (void *)hook_snd_usb_endpoint_start,   (void **)&g_rt.orig_snd_usb_endpoint_start,   false },
    { &target_snd_usb_pcm_prepare,      (void *)hook_snd_usb_pcm_prepare,      (void **)&g_rt.orig_snd_usb_pcm_prepare,      false },
    { &target_snd_usb_pcm_close,        (void *)hook_snd_usb_pcm_close,        (void **)&g_rt.orig_snd_usb_pcm_close,        false },
    { &target_snd_pcm_lib_malloc_pages, (void *)hook_snd_pcm_lib_malloc_pages, (void **)&g_rt.orig_snd_pcm_lib_malloc_pages, false },
    { &target_snd_pcm_mmap,             (void *)hook_snd_pcm_mmap,             (void **)&g_rt.orig_snd_pcm_mmap,             false },
    { &target_snd_pcm_common_ioctl,     (void *)hook_snd_pcm_common_ioctl,     (void **)&g_rt.orig_snd_pcm_common_ioctl,     false },
};

static ATTR_COLD void kpm_uninstall_all_hooks(void)
{
    for (s32 i = (s32)(sizeof(g_hooks) / sizeof(g_hooks[0])) - 1; i >= 0; i--) {
        if (g_hooks[i].installed && *g_hooks[i].target) {
            zc_plat_unhook(*g_hooks[i].target);
            g_hooks[i].installed = false;
        }
    }
}

static ATTR_COLD void *kpm_lookup_sym(const char *name)
{
    unsigned long addr = g_rt.kallsyms_lookup(name);
    if (!addr)
        return NULL;
    return (void *)kpm_unwrap_cfi_branch((uintptr_t)addr);
}

/* Minimal freestanding formatter for KPM_CTL0 status reporting */
struct kpm_sbuf {
    char *buf;
    size_t cap;
    size_t len;
};

static ATTR_COLD void sbuf_putc(struct kpm_sbuf *sb, char c)
{
    if (sb->len + 1UL < sb->cap)
        sb->buf[sb->len++] = c;
}

static ATTR_COLD void sbuf_puts(struct kpm_sbuf *sb, const char *s)
{
    while (*s)
        sbuf_putc(sb, *s++);
}

static ATTR_COLD void sbuf_putu(struct kpm_sbuf *sb, u64 v)
{
    char tmp[24];
    int n = 0;
    if (v == 0ULL) {
        sbuf_putc(sb, '0');
        return;
    }
    while (v > 0ULL) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0)
        sbuf_putc(sb, tmp[--n]);
}

static ATTR_COLD void sbuf_putx(struct kpm_sbuf *sb, u64 v)
{
    static const char hex[] = "0123456789abcdef";
    sbuf_puts(sb, "0x");
    if (v == 0ULL) {
        sbuf_putc(sb, '0');
        return;
    }
    int shift = 60;
    while (shift > 0 && ((v >> shift) & 0xfULL) == 0ULL)
        shift -= 4;
    for (; shift >= 0; shift -= 4)
        sbuf_putc(sb, hex[(v >> shift) & 0xfULL]);
}

static ATTR_COLD long usb_audio_zc_core_init(int *err_step_out)
{
    kpm_memzero(&g_rt, sizeof(g_rt));
    if (err_step_out)
        *err_step_out = 0;

    g_rt.kallsyms_lookup = zc_plat_resolve_kallsyms();
    if (!g_rt.kallsyms_lookup) {
        if (err_step_out)
            *err_step_out = 10;
        return -ENOENT;
    }

    int hook_init_rc = zc_plat_hook_init(g_rt.kallsyms_lookup);
    if (hook_init_rc != 0) {
        if (err_step_out)
            *err_step_out = 11;
        return hook_init_rc;
    }

    /* 1. Resolve kernel helpers (handle 6.10+ _noprof allocator rename seamlessly) */
    g_rt.fn_alloc_pages_exact = (fn_alloc_pages_exact_t)kpm_lookup_sym("alloc_pages_exact");
    if (!g_rt.fn_alloc_pages_exact)
        g_rt.fn_alloc_pages_exact = (fn_alloc_pages_exact_t)kpm_lookup_sym("alloc_pages_exact_noprof");
    g_rt.fn_free_pages_exact           = (fn_free_pages_exact_t)kpm_lookup_sym("free_pages_exact");
    g_rt.fn_remap_pfn_range            = (fn_remap_pfn_range_t)kpm_lookup_sym("remap_pfn_range");
    g_rt.fn_memdup_user                = (fn_memdup_user_t)kpm_lookup_sym("memdup_user");
    if (!g_rt.fn_memdup_user)
        g_rt.fn_memdup_user            = (fn_memdup_user_t)kpm_lookup_sym("memdup_user_noprof");
    g_rt.fn_kfree                      = (fn_kfree_t)kpm_lookup_sym("kfree");
    g_rt.fn_usb_alloc_urb              = (fn_usb_alloc_urb_t)kpm_lookup_sym("usb_alloc_urb");
    if (!g_rt.fn_usb_alloc_urb)
        g_rt.fn_usb_alloc_urb          = (fn_usb_alloc_urb_t)kpm_lookup_sym("usb_alloc_urb_noprof");
    target_usb_free_urb                = kpm_lookup_sym("usb_free_urb");
    g_rt.fn_snd_pcm_period_elapsed     = (fn_snd_pcm_period_elapsed_t)kpm_lookup_sym("snd_pcm_period_elapsed");
    g_rt.fn_raw_spin_lock_irqsave      = (fn_raw_spin_lock_irqsave_t)kpm_lookup_sym("_raw_spin_lock_irqsave");
    g_rt.fn_raw_spin_unlock_irqrestore = (fn_raw_spin_unlock_irqrestore_t)kpm_lookup_sym("_raw_spin_unlock_irqrestore");

    if (!g_rt.fn_alloc_pages_exact || !g_rt.fn_free_pages_exact || !g_rt.fn_remap_pfn_range ||
        !g_rt.fn_memdup_user || !g_rt.fn_kfree || !g_rt.fn_usb_alloc_urb || !target_usb_free_urb ||
        !g_rt.fn_snd_pcm_period_elapsed || !g_rt.fn_raw_spin_lock_irqsave || !g_rt.fn_raw_spin_unlock_irqrestore) {
        if (err_step_out)
            *err_step_out = 12;
        return -ENOENT;
    }

    /* 2. Resolve hooked targets & scanner inspection targets */
    target_snd_pcm_common_ioctl     = kpm_lookup_sym("snd_pcm_common_ioctl");
    target_snd_pcm_mmap             = kpm_lookup_sym("snd_pcm_mmap");
    target_snd_pcm_lib_malloc_pages = kpm_lookup_sym("snd_pcm_lib_malloc_pages");
    target_snd_usb_pcm_prepare      = kpm_lookup_sym("snd_usb_pcm_prepare");
    target_snd_usb_pcm_close        = kpm_lookup_sym("snd_usb_pcm_close");
    target_snd_usb_endpoint_start   = kpm_lookup_sym("snd_usb_endpoint_start");
    target_prepare_playback_urb     = kpm_lookup_sym("prepare_playback_urb");
    target_retire_playback_urb      = kpm_lookup_sym("retire_playback_urb");
    target_snd_complete_urb         = kpm_lookup_sym("snd_complete_urb");
    target_usb_free_coherent        = kpm_lookup_sym("usb_free_coherent");
    g_rt.target_snd_usb_playback_ops= (void *)g_rt.kallsyms_lookup("snd_usb_playback_ops");
    g_rt.cfi_snd_usb_pcm_prepare    = (uintptr_t)g_rt.kallsyms_lookup("snd_usb_pcm_prepare.cfi_jt");
    g_rt.cfi_snd_usb_pcm_close      = (uintptr_t)g_rt.kallsyms_lookup("snd_usb_pcm_close.cfi_jt");

    struct kpm_scan_inputs scan_in = {
        .snd_pcm_mmap               = (const u32 *)target_snd_pcm_mmap,
        .snd_pcm_mmap_data          = (const u32 *)kpm_lookup_sym("snd_pcm_mmap_data"),
        .snd_pcm_lib_default_mmap   = (const u32 *)kpm_lookup_sym("snd_pcm_lib_default_mmap"),
        .snd_pcm_lib_malloc_pages   = (const u32 *)target_snd_pcm_lib_malloc_pages,
        .snd_pcm_status64           = (const u32 *)kpm_lookup_sym("snd_pcm_status64"),
        .snd_pcm_sync_ptr           = (const u32 *)kpm_lookup_sym("snd_pcm_sync_ptr"),
        .snd_pcm_common_ioctl       = (const u32 *)target_snd_pcm_common_ioctl,
        .usb_free_coherent          = (const u32 *)target_usb_free_coherent,
        .usb_hcd_get_frame_number   = (const u32 *)kpm_lookup_sym("usb_hcd_get_frame_number"),
        .usb_alloc_urb              = (const u32 *)g_rt.fn_usb_alloc_urb,
        .snd_usb_preallocate_buffer = (const u32 *)kpm_lookup_sym("snd_usb_preallocate_buffer"),
        .snd_usb_pcm_pointer        = (const u32 *)kpm_lookup_sym("snd_usb_pcm_pointer"),
        .snd_usb_pcm_prepare        = (const u32 *)target_snd_usb_pcm_prepare,
        .prepare_playback_urb       = (const u32 *)target_prepare_playback_urb,
        .copy_to_urb                = (const u32 *)kpm_lookup_sym("copy_to_urb"),
        .retire_playback_urb        = (const u32 *)target_retire_playback_urb,
        .snd_usb_endpoint_set_params = (const u32 *)kpm_lookup_sym("snd_usb_endpoint_set_params"),
        .snd_complete_urb           = (const u32 *)target_snd_complete_urb,
    };

    if (!target_snd_usb_pcm_close || !target_snd_usb_endpoint_start) {
        if (err_step_out)
            *err_step_out = 13;
        return -ENOENT;
    }

    int err_step = 0;
    if (!kpm_scan_all_offsets(&scan_in, &g_rt.off, &err_step)) {
        if (err_step_out)
            *err_step_out = err_step;
        return -EINVAL;
    }

    /* Cross-check decoded PAGE_SHIFT against hardware TCR_EL1.TG1 */
    u64 tcr_el1;
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr_el1));
    u32 tg1 = (u32)((tcr_el1 >> 30) & 3U);
    u32 hw_shift = (tg1 == 2U) ? 12U : ((tg1 == 1U) ? 14U : ((tg1 == 3U) ? 16U : 0U));
    if (hw_shift != g_rt.off.page_shift) {
        if (err_step_out)
            *err_step_out = 300;
        return -EINVAL;
    }

    g_rt.body_snd_usb_pcm_prepare = kpm_unwrap_cfi_branch((uintptr_t)target_snd_usb_pcm_prepare);
    g_rt.body_snd_usb_pcm_close   = kpm_unwrap_cfi_branch((uintptr_t)target_snd_usb_pcm_close);

    /* 3. Preallocate persistent Zero-UAF STATUS_NEW / CONTROL_NEW pages for all slots */
    g_rt.shared_pages_bytes = (size_t)KPM_MAX_SLOTS * 2UL * (size_t)g_rt.off.page_size;
    g_rt.shared_pages_base = g_rt.fn_alloc_pages_exact(g_rt.shared_pages_bytes, GFP_KERNEL_VAL | __GFP_ZERO_VAL);
    if (!g_rt.shared_pages_base) {
        if (err_step_out)
            *err_step_out = 301;
        return -ENOMEM;
    }

    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        u8 *st_va = (u8 *)g_rt.shared_pages_base + ((size_t)(i * 2U) * g_rt.off.page_size);
        u8 *ct_va = st_va + g_rt.off.page_size;
        u64 st_pfn = 0ULL, ct_pfn = 0ULL;
        if (!kpm_translate_el1_va(st_va, g_rt.off.page_shift, &st_pfn, NULL) ||
            !kpm_translate_el1_va(ct_va, g_rt.off.page_shift, &ct_pfn, NULL)) {
            g_rt.fn_free_pages_exact(g_rt.shared_pages_base, g_rt.shared_pages_bytes);
            g_rt.shared_pages_base = NULL;
            if (err_step_out)
                *err_step_out = 302;
            return -EFAULT;
        }
        g_rt.slots[i].kpm_status  = st_va;
        g_rt.slots[i].kpm_control = ct_va;
        g_rt.slots[i].status_pfn  = st_pfn;
        g_rt.slots[i].control_pfn = ct_pfn;
    }

    /* 4. Install EL1 inline hooks transactionally */
    for (size_t i = 0; i < sizeof(g_hooks) / sizeof(g_hooks[0]); i++) {
        int herr = zc_plat_hook(*g_hooks[i].target, g_hooks[i].replace, g_hooks[i].backup);
        if (herr != 0) {
            kpm_uninstall_all_hooks();
            g_rt.fn_free_pages_exact(g_rt.shared_pages_base, g_rt.shared_pages_bytes);
            g_rt.shared_pages_base = NULL;
            if (err_step_out)
                *err_step_out = 400 + (int)i;
            return herr;
        }
        g_hooks[i].installed = true;
    }

    WRITE_ONCE(g_rt.ready, 1U);
    return 0;
}

static ATTR_COLD int usb_audio_zc_core_set_target_ms(const char *val)
{
    if (!val)
        return -EINVAL;
    while (*val == ' ' || *val == '\t')
        val++;
    if (val[0] == 'm' && val[1] == 's' && val[2] == '=')
        val += 3;
    if (val[0] == 'a' || val[0] == '0') {
        WRITE_ONCE(g_rt.target_ms_override, 0U);
        return 0;
    }
    u32 v = 0U;
    bool has_digit = false;
    while (*val >= '0' && *val <= '9') {
        has_digit = true;
        v = v * 10U + (u32)(*val - '0');
        if (v > KPM_ZC_MAX_TARGET_MS)
            return -EINVAL;
        val++;
    }
    if (!has_digit || v < KPM_ZC_MIN_TARGET_MS || v > KPM_ZC_MAX_TARGET_MS)
        return -EINVAL;
    WRITE_ONCE(g_rt.target_ms_override, v);
    return 0;
}

static ATTR_COLD int usb_audio_zc_core_format_status(char *out_buf, size_t out_cap)
{
    if (!out_buf || out_cap <= 1UL)
        return -EINVAL;

    struct kpm_sbuf sb = { .buf = out_buf, .cap = out_cap, .len = 0 };

    sbuf_puts(&sb, "usb_audio_zc v" ZC_MODULE_VERSION " (" ZC_BUILD_MODE "): ready=");
    sbuf_putu(&sb, READ_ONCE(g_rt.ready));
    sbuf_puts(&sb, " active=");
    sbuf_putu(&sb, READ_ONCE(g_rt.active_slots));
    sbuf_puts(&sb, " page=");
    sbuf_putu(&sb, g_rt.off.page_size);
    sbuf_puts(&sb, " target_ms=");
    u32 ov_ms = READ_ONCE(g_rt.target_ms_override);
    if (ov_ms == 0U)
        sbuf_puts(&sb, "auto");
    else
        sbuf_putu(&sb, ov_ms);

    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        if (READ_ONCE(g_rt.slots[i].substream)) {
            sbuf_puts(&sb, "\nslot[");
            sbuf_putu(&sb, i);
            sbuf_puts(&sb, "]: zc=");
            sbuf_putu(&sb, g_rt.slots[i].zc_active);
            sbuf_puts(&sb, " coh=");
            sbuf_putu(&sb, g_rt.slots[i].is_hw_coherent);
            sbuf_puts(&sb, " attr=");
            sbuf_putx(&sb, g_rt.slots[i].par_attr);
            sbuf_puts(&sb, " ms=");
            sbuf_putu(&sb, g_rt.slots[i].target_ms_used);
            sbuf_puts(&sb, " data=");
            sbuf_putu(&sb, g_rt.slots[i].data_nurbs);
            sbuf_putc(&sb, 'x');
            sbuf_putu(&sb, g_rt.slots[i].zc_urb_packs);
            sbuf_puts(&sb, " sync=");
            sbuf_putu(&sb, g_rt.slots[i].sync_nurbs);
            sbuf_putc(&sb, 'x');
            sbuf_putu(&sb, g_rt.slots[i].sync_urb_packets);
        }
    }
    sbuf_putc(&sb, '\n');
    out_buf[sb.len] = '\0';
    return (int)sb.len;
}

static ATTR_COLD long usb_audio_zc_core_exit(void)
{
    if (READ_ONCE(g_rt.active_slots) != 0U)
        return -EBUSY;

    WRITE_ONCE(g_rt.ready, 0U);
    kpm_uninstall_all_hooks();
    zc_plat_sync_after_unhook();

    if (g_rt.shared_pages_base) {
        g_rt.fn_free_pages_exact(g_rt.shared_pages_base, g_rt.shared_pages_bytes);
        g_rt.shared_pages_base = NULL;
        g_rt.shared_pages_bytes = 0UL;
    }
    return 0;
}
