/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * usb_audio_zc.kpm — Hardware Zero-Copy USB Audio, Lock-Free Mmap Sync &
 *                    xHCI BEI Interrupt Coalescing KernelPatch Module (ARM64 EL1)
 *
 * Compatible as a single compiled .kpm binary (no rebuild) across:
 *   - KPatch-Next, KernelPatch 0.11..0.14 / APatch, SukiSU-Ultra / ReSukiSU
 *   - Android GKI & custom ARM64 kernels 5.10 / 5.15 / 6.1 / 6.6 / 6.12+ (4K & 16K pages)
 *
 * Five synergistic EL1 optimizations (strictly fail-closed with 0-overhead fallback):
 *   1. Native Zero-Copy Coherent Isochronous DMA Ring (SNDRV_DMA_TYPE_DEV + 1 tail page):
 *      Eliminates vmalloc double-allocation and 100% of copy_to_urb() PCM memcpy in HI_SOFTIRQ.
 *      xHCI reads Isochronous TRBs straight from userspace's coherent mmap ring (L2/L3 snoop
 *      on dma-coherent SoCs such as Qualcomm SM7435 dwc3@a600000; WC + DMB OSHST on NC SoCs).
 *   2. Zero-UAF Persistent STATUS_NEW / CONTROL_NEW Coherent Mmap Pages:
 *      Enables lock-free stlr/ldar appl_ptr & hw_ptr synchronization on ARM64, eliminating
 *      100% of steady-state SNDRV_PCM_IOCTL_SYNC_PTR syscalls and stream spinlocks.
 *   3. Offset-Free 6.x lowlatency_playback Neutralization:
 *      Preserves autonomous softirq URB streaming without requiring .ack SYNC_PTR wakeups.
 *   4. Multi-Segment xHCI Event Ring Expander (8 segments = 2048 Event TRBs across 5.10..6.12+):
 *      Lifts the stock 1-segment (256-event) COMP_EVENT_RING_FULL_ERROR ceiling on 5.10/6.1
 *      (with full 3-bit ERDP DESI tracking) and 2-segment ceiling on 6.6/6.12+, while leaving
 *      Qualcomm ADSP secondary offload interrupters (xhci-sec) 100% untouched.
 *   5. Rate-Adaptive Sub-Audible xHCI BEI Coalescing (40 ms / 25.0 Hz @ <=96 kHz -> 50 IRQ/s
 *      total, 41.4x lower than stock; 20 ms @ 176.4/192 kHz; 15 ms @ >=352.8 kHz):
 *      Bounded strictly <= PAGE_ALLOC_COSTLY_ORDER (order-3, 32 KB) with automatic fallback
 *      to 15 ms if the active controller's Event Ring has not been expanded yet.
 */
#define KPM_FREESTANDING 1

#include "kp_sdk.h"
#include "kpm_scanner.h"
#include "kpm_usb_audio_uapi.h"

KPM_NAME("usb_audio_zc");
KPM_VERSION("1.0.3");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("NLPlayer");
KPM_DESCRIPTION("Hardware Zero-Copy USB Audio, Lock-Free Mmap Sync & Sub-Audible xHCI BEI");

#define KPM_MAX_SLOTS               4U
#define KPM_MAX_XHCI_HOSTS          4U
#define KPM_MAX_URBS                12U
#define KPM_ZC_DATA_NURBS           2U
#define KPM_ZC_SYNC_NURBS           2U
#define KPM_ZC_FALLBACK_MS          15U
#define KPM_ZC_MAX_TARGET_MS        42U
#define KPM_ZC_DATA_MAX_PACKS       336U  /* 8 + 336*96 = 32264 B <= 32768 B (order-3 non-costly) */
#define KPM_ZC_SYNC_MAX_PACKS       160U  /* 160 * 4 B = 640 B (40 ms even @ XMOS bRefresh=1) */
#define KPM_ZC_SYNC_SLICE_BYTES     640UL /* 2 * 640 B = 1280 B top of 4 KB tail page */
#define KPM_XHCI_TARGET_ERST_SEGS   8U    /* 8 * 256 = 2048 Event TRBs (3-bit DESI 0..7) */
#define KPM_XHCI_TYPE_EVENT         6U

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

/* Minimal freestanding memory & formatting primitives (-fno-builtin safe) */
static ATTR_INLINE void kpm_memzero(void *dst, size_t n)
{
    u8 *d = (u8 *)dst;
    while (((uintptr_t)d & 7UL) && n) {
        *d++ = 0;
        n--;
    }
    u64 *d64 = (u64 *)d;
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
    while (n >= 8UL && (((uintptr_t)d | (uintptr_t)s) & 7UL) == 0) {
        *(u64 *)d = *(const u64 *)s;
        d += 8;
        s += 8;
        n -= 8;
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
    u64 pa = (par & 0x0000fffffffff000ULL) | (addr & page_mask);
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

/* ARM64 Linux-equivalent ordered MMIO primitives for xHCI Interrupter Register Set */
static ATTR_INLINE u32 kpm_mmio_readl(const volatile void *addr)
{
    u32 val;
    asm volatile("ldr %w0, [%1]\n\tdmb oshld" : "=r"(val) : "r"(addr) : "memory");
    return val;
}

static ATTR_INLINE void kpm_mmio_writel(u32 val, volatile void *addr)
{
    asm volatile("dmb oshst\n\tstr %w0, [%1]" :: "r"(val), "r"(addr) : "memory");
}

static ATTR_INLINE u64 kpm_mmio_readq_lo_hi(const u8 *addr)
{
    u32 lo = kpm_mmio_readl(addr);
    u32 hi = kpm_mmio_readl(addr + 4U);
    return (u64)lo | ((u64)hi << 32);
}

static ATTR_INLINE void kpm_mmio_writeq_lo_hi(u64 val, u8 *addr)
{
    kpm_mmio_writel((u32)val, addr);
    kpm_mmio_writel((u32)(val >> 32), addr + 4U);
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
            s64 imm26 = (s64)(insn & 0x03ffffffU);
            if (imm26 & 0x02000000LL)
                imm26 -= 0x04000000LL;
            return (uintptr_t)((s64)pc + (imm26 << 2));
        }
        break;
    }
    return addr;
}

/* Per-stream Zero-Copy state (64B cache-line aligned; hot fields packed in line 0) */
struct ATTR_ALIGNED(64) kpm_zc_slot {
    /* --- Cache line 0: HI_SOFTIRQ hot path (prepare_playback_urb & retire_playback_urb) --- */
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

    /* --- Cache line 1: packet phase state & stream flags --- */
    u32 phase;                      /* 0x40: 16.16 UAC feedback fractional phase */
    u32 sample_accum;               /* 0x44: adaptive/sync fallback accumulator */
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

    /* --- Cache line 2+: URB DMA restoration & persistent mmap pages --- */
    u32 rewind_guard_frames;
    u8 erst_segs;
    u8 target_ms_used;
    u16 pad1;
    size_t ring_alloc_bytes;
    void *sysdev;
    void *orig_status;
    void *orig_control;
    void *kpm_status;
    void *kpm_control;
    u64 status_pfn;
    u64 control_pfn;

    void *zc_data_urb[KPM_MAX_URBS];
    void *orig_urb_buf[KPM_MAX_URBS];
    dma_addr_t orig_urb_dma[KPM_MAX_URBS];
    u32 urb_zc_bytes[KPM_MAX_URBS];
    u32 urb_zc_frames[KPM_MAX_URBS];

    void *zc_sync_urb[KPM_ZC_SYNC_NURBS];
    void *orig_sync_buf[KPM_ZC_SYNC_NURBS];
    dma_addr_t orig_sync_dma[KPM_ZC_SYNC_NURBS];
    u32 orig_sync_len[KPM_ZC_SYNC_NURBS];

    u64 stat_zc_urbs;
    u64 stat_zc_bytes;
    u64 stat_wrap_splices;
    u64 stat_periods;
    u64 stat_sync_urbs;
};

_Static_assert(__builtin_offsetof(struct kpm_zc_slot, phase) == 64UL,
               "kpm_zc_slot cache line 0 must be exactly 64 bytes");
_Static_assert(__builtin_offsetof(struct kpm_zc_slot, rewind_guard_frames) == 128UL,
               "kpm_zc_slot cache line 1 must be exactly 64 bytes");

/* Live mounted xHCI host Event Ring capacity tracker */
struct kpm_xhci_host_entry {
    void *xhci;
    void *sysdev;
    u32 erst_segs;
    u32 needs_5x_deq;
};

/* Global runtime state */
static kp_kallsyms_lookup_fn_t g_kallsyms_lookup;
static kp_printk_fn_t g_printk;
static struct kpm_offsets g_off;
static struct kpm_zc_slot g_slots[KPM_MAX_SLOTS];
static struct kpm_xhci_host_entry g_xhci_hosts[KPM_MAX_XHCI_HOSTS];
static void *volatile g_cur_init_xhci;
static volatile u32 g_target_ms_override; /* 0 = auto (40/20/15 ms), or explicit 6..42 ms */
static volatile u32 g_max_erst_segs_seen;
static volatile u32 g_slot_lock;
static volatile u32 g_active_slots;
static volatile u32 g_ready;
static void *g_shared_pages_base;
static size_t g_shared_pages_bytes;

/* Cumulative lifetime telemetry for KPM_CTL0 */
static volatile u64 g_total_opens;
static volatile u64 g_total_zc_urbs;
static volatile u64 g_total_zc_bytes;
static volatile u64 g_total_splices;
static volatile u64 g_total_sync_urbs;
static volatile u64 g_total_rejects;
static volatile u32 g_last_reject_step;

/* Resolved kernel helper functions */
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

static fn_alloc_pages_exact_t           fn_alloc_pages_exact;
static fn_free_pages_exact_t            fn_free_pages_exact;
static fn_remap_pfn_range_t             fn_remap_pfn_range;
static fn_memdup_user_t                 fn_memdup_user;
static fn_kfree_t                       fn_kfree;
static fn_usb_alloc_urb_t               fn_usb_alloc_urb;
static fn_snd_pcm_period_elapsed_t      fn_snd_pcm_period_elapsed;
static fn_raw_spin_lock_irqsave_t       fn_raw_spin_lock_irqsave;
static fn_raw_spin_unlock_irqrestore_t  fn_raw_spin_unlock_irqrestore;

/* Target function addresses & inline-hook backups */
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
typedef int (*fn_xhci_mem_init_t)(void *xhci, gfp_t flags);
typedef void (*fn_xhci_mem_cleanup_t)(void *xhci);
typedef void *(*fn_xhci_ring_alloc_t)(void *xhci, unsigned int num_segs,
                                      unsigned int cycle_state, unsigned int type,
                                      unsigned int max_packet, gfp_t flags);
typedef void (*fn_xhci_update_erst_dequeue_t)(void *xhci, void *event_ring_deq);
typedef void *(*fn_xhci_alloc_interrupter_t)(void *xhci, int segs, gfp_t flags);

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
static void *target_snd_usb_playback_ops;
static void *target_xhci_mem_init;
static void *target_xhci_mem_cleanup;
static void *target_xhci_ring_alloc;
static void *target_xhci_update_erst_dequeue;
static void *target_xhci_alloc_interrupter;

static uintptr_t body_snd_usb_pcm_prepare;
static uintptr_t body_snd_usb_pcm_close;
static uintptr_t cfi_snd_usb_pcm_prepare;
static uintptr_t cfi_snd_usb_pcm_close;

static fn_snd_pcm_common_ioctl_t        orig_snd_pcm_common_ioctl;
static fn_snd_pcm_mmap_t                orig_snd_pcm_mmap;
static fn_snd_pcm_lib_malloc_pages_t    orig_snd_pcm_lib_malloc_pages;
static fn_snd_usb_pcm_prepare_t         orig_snd_usb_pcm_prepare;
static fn_snd_usb_pcm_close_t           orig_snd_usb_pcm_close;
static fn_snd_usb_endpoint_start_t      orig_snd_usb_endpoint_start;
static fn_prepare_playback_urb_t        orig_prepare_playback_urb;
static fn_retire_playback_urb_t         orig_retire_playback_urb;
static fn_snd_complete_urb_t            orig_snd_complete_urb;
static fn_usb_free_coherent_t           orig_usb_free_coherent;
static fn_usb_free_urb_t                orig_usb_free_urb;
static fn_xhci_mem_init_t               orig_xhci_mem_init;
static fn_xhci_mem_cleanup_t            orig_xhci_mem_cleanup;
static fn_xhci_ring_alloc_t             orig_xhci_ring_alloc;
static fn_xhci_update_erst_dequeue_t    orig_xhci_update_erst_dequeue;
static fn_xhci_alloc_interrupter_t      orig_xhci_alloc_interrupter;

/* Tiny IRQ-masked TTAS spinlock for cold open/close slot allocation */
static ATTR_INLINE unsigned long kpm_slot_lock_irqsave(void)
{
    unsigned long daif;
    asm volatile("mrs %0, daif\n\tmsr daifset, #2" : "=r"(daif) :: "memory");
    while (__atomic_exchange_n(&g_slot_lock, 1U, __ATOMIC_ACQUIRE) != 0U) {
        while (__atomic_load_n(&g_slot_lock, __ATOMIC_RELAXED) != 0U)
            asm volatile("yield" ::: "memory");
    }
    return daif;
}

static ATTR_INLINE void kpm_slot_unlock_irqrestore(unsigned long daif)
{
    __atomic_store_n(&g_slot_lock, 0U, __ATOMIC_RELEASE);
    asm volatile("msr daif, %0" :: "r"(daif) : "memory");
}

static ATTR_INLINE struct kpm_zc_slot *kpm_find_slot_by_substream(const void *substream)
{
    if (likely(READ_ONCE(g_active_slots) == 0U))
        return NULL;
    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        if (READ_ONCE(g_slots[i].substream) == substream)
            return &g_slots[i];
    }
    return NULL;
}

static ATTR_INLINE struct kpm_zc_slot *kpm_find_slot_by_subs(const void *subs)
{
    if (unlikely(READ_ONCE(g_active_slots) == 0U))
        return NULL;
    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        if (READ_ONCE(g_slots[i].subs) == subs && READ_ONCE(g_slots[i].substream) != NULL)
            return &g_slots[i];
    }
    return NULL;
}

/*
 * Multi-Segment xHCI Event Ring Expander (8 segments = 2048 Event TRBs)
 * Tracks live expanded Event Ring depth per controller sysdev and leaves
 * Qualcomm ADSP secondary offload interrupters (xhci-sec) untouched.
 */
static ATTR_COLD void kpm_register_xhci_host(void *xhci, void *sysdev,
                                             u32 erst_segs, u32 needs_5x_deq)
{
    if (!xhci || !sysdev || erst_segs == 0U)
        return;
    unsigned long daif = kpm_slot_lock_irqsave();
    s32 free_idx = -1;
    for (u32 i = 0; i < KPM_MAX_XHCI_HOSTS; i++) {
        if (g_xhci_hosts[i].xhci == xhci || g_xhci_hosts[i].sysdev == sysdev) {
            free_idx = (s32)i;
            break;
        }
        if (free_idx < 0 && g_xhci_hosts[i].xhci == NULL)
            free_idx = (s32)i;
    }
    if (free_idx >= 0) {
        g_xhci_hosts[free_idx].xhci = xhci;
        g_xhci_hosts[free_idx].sysdev = sysdev;
        g_xhci_hosts[free_idx].erst_segs = erst_segs;
        g_xhci_hosts[free_idx].needs_5x_deq = needs_5x_deq;
    }
    if (erst_segs > READ_ONCE(g_max_erst_segs_seen))
        WRITE_ONCE(g_max_erst_segs_seen, erst_segs);
    kpm_slot_unlock_irqrestore(daif);
}

static ATTR_COLD void kpm_unregister_xhci_host(const void *xhci)
{
    if (!xhci)
        return;
    unsigned long daif = kpm_slot_lock_irqsave();
    for (u32 i = 0; i < KPM_MAX_XHCI_HOSTS; i++) {
        if (g_xhci_hosts[i].xhci == xhci) {
            kpm_memzero(&g_xhci_hosts[i], sizeof(g_xhci_hosts[i]));
            break;
        }
    }
    kpm_slot_unlock_irqrestore(daif);
}

static ATTR_COLD u32 kpm_lookup_xhci_erst_segs(const void *sysdev)
{
    u32 segs = 1U;
    if (!sysdev)
        return 1U;
    unsigned long daif = kpm_slot_lock_irqsave();
    for (u32 i = 0; i < KPM_MAX_XHCI_HOSTS; i++) {
        if (g_xhci_hosts[i].xhci != NULL && g_xhci_hosts[i].sysdev == sysdev) {
            if (g_xhci_hosts[i].erst_segs > segs)
                segs = g_xhci_hosts[i].erst_segs;
            break;
        }
    }
    kpm_slot_unlock_irqrestore(daif);
    return segs;
}

static ATTR_COLD bool kpm_has_live_5x_erst_hosts(void)
{
    bool busy = false;
    unsigned long daif = kpm_slot_lock_irqsave();
    for (u32 i = 0; i < KPM_MAX_XHCI_HOSTS; i++) {
        if (g_xhci_hosts[i].xhci != NULL && g_xhci_hosts[i].needs_5x_deq != 0U) {
            busy = true;
            break;
        }
    }
    kpm_slot_unlock_irqrestore(daif);
    return busy;
}

static ATTR_COLD void hook_xhci_mem_cleanup(void *xhci)
{
    kpm_unregister_xhci_host(xhci);
    orig_xhci_mem_cleanup(xhci);
}

/* Mode 1 (5.10..6.4): Scoped strictly to primary xhci_mem_init Event Ring allocation */
static ATTR_HOT void *hook_xhci_ring_alloc(void *xhci, unsigned int num_segs,
                                           unsigned int cycle_state, unsigned int type,
                                           unsigned int max_packet, gfp_t flags)
{
    if (unlikely(xhci != NULL && xhci == READ_ONCE(g_cur_init_xhci) &&
                 type == KPM_XHCI_TYPE_EVENT && num_segs == 1U)) {
        u32 hcs2 = *(const u32 *)((const u8 *)xhci + g_off.xhci_hcs_params2);
        u32 max_segs = 1U << ((hcs2 >> 4) & 0xfU);
        u32 target = (max_segs < KPM_XHCI_TARGET_ERST_SEGS)
            ? max_segs
            : KPM_XHCI_TARGET_ERST_SEGS;
        if (target > 1U) {
            void *ring = orig_xhci_ring_alloc(xhci, target, cycle_state,
                                              type, max_packet, flags);
            if (likely(ring != NULL))
                return ring;
        }
    }
    return orig_xhci_ring_alloc(xhci, num_segs, cycle_state, type, max_packet, flags);
}

/* Mode 1 (5.10..6.4): Latches expanded ERSTSZ & ERSTBA while xHC is halted before xhci_run */
static ATTR_COLD int hook_xhci_mem_init(void *xhci, gfp_t flags)
{
    WRITE_ONCE(g_cur_init_xhci, xhci);
    int rc = orig_xhci_mem_init(xhci, flags);
    WRITE_ONCE(g_cur_init_xhci, NULL);

    if (rc == 0 && xhci != NULL) {
        void *evt_ring = *(void **)((u8 *)xhci + g_off.xhci_event_ring);
        void *main_hcd = *(void **)xhci;
        void *sysdev = main_hcd ? *(void **)((u8 *)main_hcd + g_off.ubus_sysdev) : NULL;
        u32 nsegs = evt_ring ? *(u32 *)((u8 *)evt_ring + g_off.xring_num_segs) : 0U;
        u32 nents = *(u32 *)((u8 *)xhci + g_off.xhci_erst_num_entries);

        if (evt_ring && nsegs > 1U && nsegs <= KPM_XHCI_TARGET_ERST_SEGS && nents == nsegs) {
            u8 *ir_set = *(u8 **)((u8 *)xhci + g_off.xhci_ir_set);
            void *first_seg = *(void **)evt_ring;
            u64 erst_dma = *(u64 *)((u8 *)xhci + g_off.xhci_erst_dma_addr);
            u64 first_dma = first_seg ? *(u64 *)((u8 *)first_seg + g_off.xseg_dma) : 0ULL;

            if (ir_set && erst_dma != 0ULL && first_dma != 0ULL) {
                /* xHCI Spec 4.9.4 / 5.5.2.3: program ERSTSZ, ERDP (DESI=0), then ERSTBA */
                u32 sz = (kpm_mmio_readl(ir_set + 0x08U) & 0xffff0000U) | nsegs;
                kpm_mmio_writel(sz, ir_set + 0x08U);

                u64 erdp = (first_dma & ~0xfULL);
                kpm_mmio_writeq_lo_hi(erdp, ir_set + 0x18U);

                u64 base = (kpm_mmio_readq_lo_hi(ir_set + 0x10U) & 0x3fULL) |
                           (erst_dma & ~0x3fULL);
                kpm_mmio_writeq_lo_hi(base, ir_set + 0x10U);

                if (sysdev)
                    kpm_register_xhci_host(xhci, sysdev, nsegs, 1U);
                return rc;
            }
        }
        if (sysdev && nsegs >= 1U)
            kpm_register_xhci_host(xhci, sysdev, 1U, 0U);
    }
    return rc;
}

/* Mode 1 (5.10..6.4): Writes 3-bit DESI (segment index 0..7) + ERST_EHB into ERDP */
static ATTR_HOT void hook_xhci_update_erst_dequeue(void *xhci, void *event_ring_deq)
{
    if (likely(xhci != NULL)) {
        void *evt_ring = *(void **)((u8 *)xhci + g_off.xhci_event_ring);
        if (likely(evt_ring != NULL)) {
            u32 nsegs = *(u32 *)((u8 *)evt_ring + g_off.xring_num_segs);
            if (nsegs > 1U && nsegs <= KPM_XHCI_TARGET_ERST_SEGS) {
                u8 *ir_set = *(u8 **)((u8 *)xhci + g_off.xhci_ir_set);
                if (unlikely(!ir_set))
                    return;
                u64 temp_64 = kpm_mmio_readq_lo_hi(ir_set + 0x18U);
                void *cur_deq = *(void **)((u8 *)evt_ring + g_off.xring_dequeue);

                if (event_ring_deq != cur_deq) {
                    void *deq_seg = *(void **)((u8 *)evt_ring + g_off.xring_deq_seg);
                    void *first_seg = *(void **)evt_ring;
                    if (likely(deq_seg != NULL && first_seg != NULL && cur_deq != NULL)) {
                        u8 *trbs = *(u8 **)deq_seg;
                        uintptr_t diff = (uintptr_t)cur_deq - (uintptr_t)trbs;
                        if (likely((uintptr_t)cur_deq >= (uintptr_t)trbs && diff < 4096UL)) {
                            u64 seg_dma = *(u64 *)((u8 *)deq_seg + g_off.xseg_dma);
                            u64 deq_dma = seg_dma + (u64)diff;
                            if (likely(deq_dma != 0ULL)) {
                                u32 desi = 0U;
                                void *s = first_seg;
                                for (u32 k = 0; k < nsegs; k++) {
                                    if (s == deq_seg) {
                                        desi = k & 0x7U;
                                        break;
                                    }
                                    s = *(void **)((u8 *)s + 0x8U);
                                    if (!s)
                                        break;
                                }
                                u64 new_ptr = (deq_dma & ~0xfULL) | (u64)desi;
                                if ((temp_64 & ~0x8ULL) == new_ptr)
                                    return;
                                temp_64 = new_ptr;
                            }
                        }
                    }
                }
                temp_64 |= 0x8ULL; /* ERST_EHB (RW1C) */
                kpm_mmio_writeq_lo_hi(temp_64, ir_set + 0x18U);
                return;
            }
        }
    }
    orig_xhci_update_erst_dequeue(xhci, event_ring_deq);
}

/* Mode 2 (6.5+: 6.6 / 6.12+): Expands primary interrupter (segs == 0) natively */
static ATTR_COLD void *hook_xhci_alloc_interrupter(void *xhci, int segs, gfp_t flags)
{
    if (xhci != NULL && segs == 0) {
        u32 hcs2 = *(const u32 *)((const u8 *)xhci + g_off.xhci_hcs_params2);
        u32 max_segs = 1U << ((hcs2 >> 4) & 0xfU);
        u32 target = (max_segs < KPM_XHCI_TARGET_ERST_SEGS)
            ? max_segs
            : KPM_XHCI_TARGET_ERST_SEGS;
        void *ir = orig_xhci_alloc_interrupter(xhci, (int)target, flags);
        if (unlikely(!ir && target > 2U))
            ir = orig_xhci_alloc_interrupter(xhci, 0, flags);
        if (ir != NULL) {
            u32 nents = *(const u32 *)((const u8 *)ir + g_off.xhci_erst_num_entries);
            void *main_hcd = *(void **)xhci;
            void *sysdev = main_hcd ? *(void **)((u8 *)main_hcd + g_off.ubus_sysdev) : NULL;
            if (sysdev && nents >= 1U)
                kpm_register_xhci_host(xhci, sysdev, nents, 0U);
        }
        return ir;
    }
    return orig_xhci_alloc_interrupter(xhci, segs, flags);
}

/*
 * Cold wrap-around tail splice helper (isolated out-of-line so prepare_playback_urb
 * keeps a razor-thin I-cache footprint). Runs at most once per ring wrap (~5.94 s).
 */
static ATTR_COLD ATTR_NOINLINE u32
kpm_splice_wrap_tail(u8 *__restrict__ ring_vaddr, u32 buffer_bytes,
                     u32 sub_off, u32 pkt_bytes,
                     struct usb_iso_pkt_desc *__restrict__ desc,
                     struct kpm_zc_slot *__restrict__ slot)
{
    u32 first = buffer_bytes - sub_off;
    u32 second = pkt_bytes - first;
    u8 *tail = ring_vaddr + buffer_bytes;
    kpm_memcpy(tail, ring_vaddr + sub_off, first);
    if (likely(second > 0U))
        kpm_memcpy(tail + first, ring_vaddr, second);
    desc->offset = buffer_bytes;
    desc->length = pkt_bytes;
    slot->stat_wrap_splices++;
    return second;
}

/*
 * Hook 1: prepare_playback_urb — Hardware Zero-Copy Isochronous TRB builder.
 * Replaces 128 per-packet spinlocks + copy_to_urb() memcpy + MMIO MFINDEX read
 * with a single register-only 16.16 phase loop pointing TRBs directly at ring_dma.
 */
static ATTR_HOT int hook_prepare_playback_urb(void *subs, void *urb, unsigned long in_stream_lock)
{
    struct kpm_zc_slot *slot = kpm_find_slot_by_subs(subs);
    if (unlikely(!slot || !slot->zc_active))
        return orig_prepare_playback_urb(subs, urb, in_stream_lock);

    void *ctx = *(void **)((u8 *)urb + g_off.urb_context);
    u32 idx = *(u32 *)((u8 *)ctx + g_off.ctx_index);
    if (unlikely(idx >= KPM_MAX_URBS))
        return orig_prepare_playback_urb(subs, urb, in_stream_lock);

    void *ep = slot->data_ep;
    void *lock_ptr = (u8 *)subs + g_off.subs_lock;
    unsigned long irq_flags = fn_raw_spin_lock_irqsave(lock_ptr);

    *(dma_addr_t *)((u8 *)urb + g_off.urb_transfer_dma) = slot->ring_dma;

    const u32 stride = slot->stride;
    const u32 buffer_bytes = slot->buffer_bytes;
    const u32 maxframes = slot->maxframesize;
    const u32 npacks = slot->zc_urb_packs;
    const bool has_sync = (slot->has_sync != 0);
    const bool fill_max = (slot->fill_max != 0);
    const bool implicit_fb = (slot->is_implicit_fb != 0);

    u32 phase = slot->phase;
    u32 accum = slot->sample_accum;
    const u32 rem = slot->sample_rem;
    const u32 pps = slot->pps;
    const u32 pk0 = slot->packsize0;
    const u32 pk1 = slot->packsize1;
    const u32 step = has_sync
        ? (READ_ONCE(*(u32 *)((u8 *)ep + g_off.ep_freqm)) << slot->datainterval)
        : 0U;

    u32 sub_off = slot->submit_off;
    u32 total_frames = 0U;
    u32 total_bytes = 0U;
    bool did_splice = false;
    u8 *ring_va = slot->ring_vaddr;
    struct usb_iso_pkt_desc *__restrict__ desc =
        (struct usb_iso_pkt_desc *)((u8 *)urb + g_off.urb_iso_frame_desc);
    const u32 *ctx_pkt_sizes = (const u32 *)((const u8 *)ctx + g_off.ctx_packet_size);
    const u32 loop_packs = implicit_fb
        ? *(u32 *)((u8 *)ctx + g_off.ctx_packets)
        : npacks;

    for (u32 i = 0; i < loop_packs; i++) {
        u32 counts;
        if (unlikely(implicit_fb)) {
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
                                           pkt_bytes, &desc[i], slot);
            did_splice = true;
        } else {
            desc[i].offset = sub_off;
            desc[i].length = pkt_bytes;
            sub_off = (next_off == buffer_bytes) ? 0U : next_off;
        }
        total_frames += counts;
        total_bytes += pkt_bytes;
    }

    slot->submit_off = sub_off;
    slot->phase = phase;
    slot->sample_accum = accum;
    *(u32 *)((u8 *)ep + g_off.ep_phase) = phase;

    slot->urb_zc_bytes[idx] = total_bytes;
    slot->urb_zc_frames[idx] = total_frames;

    if (g_off.is_6x_usb) {
        *(u32 *)((u8 *)ctx + g_off.ctx_queued) = 0U;
        *(u32 *)((u8 *)subs + g_off.subs_inflight_bytes) = 0U;
    } else if (g_off.subs_last_delay != KPM_OFF_INVALID) {
        *(u32 *)((u8 *)subs + g_off.subs_last_delay) = 0U;
    }

    *(u32 *)((u8 *)urb + g_off.urb_number_of_packets) = loop_packs;
    *(u32 *)((u8 *)urb + g_off.urb_transfer_buffer_length) = total_bytes;

    fn_raw_spin_unlock_irqrestore(lock_ptr, irq_flags);

    if (unlikely(did_splice))
        asm volatile("dmb oshst" ::: "memory");

    return 0;
}

/*
 * Hook 2: retire_playback_urb — Retirement-driven hwptr_done & period_elapsed.
 * Advances ALSA hw_ptr only AFTER xHCI finishes DMA-reading the URB from ring_dma,
 * eliminating period-boundary overwrites and all uncached MMIO MFINDEX register reads.
 */
static ATTR_HOT void hook_retire_playback_urb(void *subs, void *urb)
{
    struct kpm_zc_slot *slot = kpm_find_slot_by_subs(subs);
    if (unlikely(!slot || !slot->zc_active)) {
        orig_retire_playback_urb(subs, urb);
        return;
    }

    void *ctx = *(void **)((u8 *)urb + g_off.urb_context);
    u32 idx = *(u32 *)((u8 *)ctx + g_off.ctx_index);
    if (unlikely(idx >= KPM_MAX_URBS))
        return;

    void *lock_ptr = (u8 *)subs + g_off.subs_lock;
    unsigned long irq_flags = fn_raw_spin_lock_irqsave(lock_ptr);

    u32 bytes = slot->urb_zc_bytes[idx];
    u32 frames = slot->urb_zc_frames[idx];
    slot->urb_zc_bytes[idx] = 0U;
    slot->urb_zc_frames[idx] = 0U;

    if (unlikely(bytes == 0U)) {
        fn_raw_spin_unlock_irqrestore(lock_ptr, irq_flags);
        return;
    }

    u32 buf_bytes = slot->buffer_bytes;
    u32 hwptr = *(u32 *)((u8 *)subs + g_off.subs_hwptr_done) + bytes;
    while (unlikely(hwptr >= buf_bytes))
        hwptr -= buf_bytes;
    *(u32 *)((u8 *)subs + g_off.subs_hwptr_done) = hwptr;

    u32 pframes = slot->period_frames;
    u32 tdone = *(u32 *)((u8 *)subs + g_off.subs_transfer_done) + frames;
    bool elapsed = false;
    if (unlikely(tdone >= pframes)) {
        tdone -= pframes;
        if (unlikely(tdone >= pframes))
            tdone %= pframes;
        elapsed = true;
    }
    *(u32 *)((u8 *)subs + g_off.subs_transfer_done) = tdone;

    if (g_off.is_6x_usb && g_off.subs_period_elapsed_pending != KPM_OFF_INVALID)
        *(u32 *)((u8 *)subs + g_off.subs_period_elapsed_pending) = 0U;

    bool running = ((*(u8 *)((u8 *)subs + g_off.subs_running_byte)) & 1U) != 0U;
    slot->stat_zc_urbs++;
    slot->stat_zc_bytes += bytes;

    fn_raw_spin_unlock_irqrestore(lock_ptr, irq_flags);

    if (unlikely(elapsed && running)) {
        slot->stat_periods++;
        fn_snd_pcm_period_elapsed(slot->substream);
    }
}

/*
 * Hook 3: snd_complete_urb — Bulletproof DMA address restoration & SYNC BEI normalizer.
 *   1. Restores urb->transfer_dma = orig_urb_dma[idx] BEFORE orig_snd_complete_urb runs,
 *      covering both normal completions, PAUSE silent transitions, and unlinked URBs
 *      (-ENOENT / -ECONNRESET / -ESHUTDOWN / -ENODEV) that bypass retire_playback_urb.
 *   2. Normalizes the freshest valid packet of a multi-packet BEI SYNC feedback URB
 *      into iso_frame_desc[0] / *(u32 *)transfer_buffer for snd_usb_handle_sync_urb.
 */
static ATTR_HOT void hook_snd_complete_urb(void *urb)
{
    if (likely(READ_ONCE(g_active_slots) != 0U) && likely(urb != NULL)) {
        void *ctx = *(void **)((u8 *)urb + g_off.urb_context);
        if (likely(ctx != NULL)) {
            void *ep = *(void **)((u8 *)ctx + g_off.ctx_ep);
            u32 idx = *(u32 *)((u8 *)ctx + g_off.ctx_index);

            for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
                struct kpm_zc_slot *slot = &g_slots[s];
                if (!READ_ONCE(slot->substream))
                    continue;

                if (ep == slot->data_ep && idx < KPM_MAX_URBS) {
                    if (slot->orig_urb_dma[idx] != 0ULL)
                        *(dma_addr_t *)((u8 *)urb + g_off.urb_transfer_dma) = slot->orig_urb_dma[idx];
                    s32 st = *(s32 *)((u8 *)urb + g_off.urb_status);
                    if (unlikely(st == -ENOENT || st == -ECONNRESET ||
                                 st == -ESHUTDOWN || st == -ENODEV)) {
                        slot->urb_zc_bytes[idx] = 0U;
                        slot->urb_zc_frames[idx] = 0U;
                    }
                    break;
                }

                if (ep == slot->sync_ep && slot->sync_deep_active && idx < KPM_ZC_SYNC_NURBS) {
                    u32 npacks = slot->sync_urb_packets;
                    if (likely(npacks > 1U)) {
                        *(u32 *)((u8 *)urb + g_off.urb_number_of_packets) = npacks;
                        *(u32 *)((u8 *)urb + g_off.urb_transfer_buffer_length) = npacks * 4U;
                    }
                    s32 st = *(s32 *)((u8 *)urb + g_off.urb_status);
                    if (likely(st == 0)) {
                        u32 urb_npacks = *(u32 *)((u8 *)urb + g_off.urb_number_of_packets);
                        struct usb_iso_pkt_desc *desc =
                            (struct usb_iso_pkt_desc *)((u8 *)urb + g_off.urb_iso_frame_desc);
                        u8 *tbuf = *(u8 **)((u8 *)urb + g_off.urb_transfer_buffer);
                        s32 fresh = -1;
                        for (s32 k = (s32)urb_npacks - 1; k >= 0; k--) {
                            if (desc[k].status == 0 && desc[k].actual_length >= 3U) {
                                fresh = k;
                                break;
                            }
                        }
                        if (likely(fresh > 0)) {
                            *(u32 *)tbuf = *(const u32 *)(tbuf + ((u32)fresh * 4U));
                            desc[0].actual_length = desc[fresh].actual_length;
                            desc[0].status = 0;
                        } else if (unlikely(fresh < 0)) {
                            desc[0].actual_length = 0U;
                            desc[0].status = -EPROTO;
                        }
                        slot->stat_sync_urbs++;
                    }
                    break;
                }
            }
        }
    }

    orig_snd_complete_urb(urb);
}

/*
 * Hook 4: usb_free_coherent — Cold belt-and-suspenders guard ensuring slot->ring_dma
 * or tail-page SYNC slices can never be passed to hcd_buffer_free.
 */
static ATTR_COLD void hook_usb_free_coherent(void *dev, size_t size, void *addr, dma_addr_t dma)
{
    if (READ_ONCE(g_active_slots) != 0U && addr != NULL) {
        for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
            struct kpm_zc_slot *slot = &g_slots[s];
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
            for (u32 i = 0; i < KPM_MAX_URBS; i++) {
                if (slot->orig_urb_buf[i] != NULL && addr == slot->orig_urb_buf[i]) {
                    if (slot->orig_urb_dma[i] != 0ULL)
                        dma = slot->orig_urb_dma[i];
                    slot->zc_data_urb[i] = NULL;
                    slot->orig_urb_buf[i] = NULL;
                    slot->orig_urb_dma[i] = 0ULL;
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
    orig_usb_free_coherent(dev, size, addr, dma);
}

/*
 * Hook 4b: usb_free_urb — Deterministically clears upgraded URB slot references
 * ONLY on final URB destruction (kref == 1 during release_urbs()) even on Full-LTO
 * kernels where usb_free_coherent is inlined.
 *
 * CRITICAL: In Linux USB core, usb_put_urb() is `#define usb_put_urb usb_free_urb`,
 * called by __usb_hcd_giveback_urb() after every URB completion with kref >= 2.
 * Non-final kref decrements (> 1) MUST pass straight through without touching live URBs!
 */
static ATTR_HOT void hook_usb_free_urb(void *urb)
{
    if (likely(urb == NULL || READ_ONCE(*(const u32 *)urb) > 1U)) {
        orig_usb_free_urb(urb);
        return;
    }
    if (READ_ONCE(g_active_slots) != 0U) {
        for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
            struct kpm_zc_slot *slot = &g_slots[s];
            if (!READ_ONCE(slot->substream))
                continue;
            for (u32 i = 0; i < KPM_MAX_URBS; i++) {
                if (slot->zc_data_urb[i] == urb) {
                    if (slot->orig_urb_dma[i] != 0ULL)
                        *(dma_addr_t *)((u8 *)urb + g_off.urb_transfer_dma) = slot->orig_urb_dma[i];
                    if (slot->orig_urb_buf[i] != NULL)
                        *(void **)((u8 *)urb + g_off.urb_transfer_buffer) = slot->orig_urb_buf[i];
                    slot->zc_data_urb[i] = NULL;
                    slot->orig_urb_buf[i] = NULL;
                    slot->orig_urb_dma[i] = 0ULL;
                    slot->urb_zc_bytes[i] = 0U;
                    slot->urb_zc_frames[i] = 0U;
                    if (i == 0U)
                        slot->bei_deep_active = 0U;
                }
            }
            for (u32 u = 0; u < KPM_ZC_SYNC_NURBS; u++) {
                if (slot->zc_sync_urb[u] == urb) {
                    if (slot->orig_sync_buf[u] != NULL) {
                        *(void **)((u8 *)urb + g_off.urb_transfer_buffer) = slot->orig_sync_buf[u];
                        *(dma_addr_t *)((u8 *)urb + g_off.urb_transfer_dma) = slot->orig_sync_dma[u];
                        *(u32 *)((u8 *)urb + g_off.urb_transfer_buffer_length) = slot->orig_sync_len[u];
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
    }
    orig_usb_free_urb(urb);
}

/*
 * Hook 5: snd_usb_endpoint_start — Upgrades DATA OUT & SYNC IN URBs for xHCI BEI
 * coalescing in sleepable GFP_KERNEL process context right before URB submission.
 */
static ATTR_COLD void kpm_upgrade_data_ep(struct kpm_zc_slot *slot, void *ep)
{
    u32 orig_nurbs = *(u32 *)((u8 *)ep + g_off.ep_nurbs);
    if (orig_nurbs == 0U || orig_nurbs > KPM_MAX_URBS)
        return;

    /* Idempotency across repeated prepare() calls when need_setup == false */
    u8 *urbs_base = (u8 *)ep + g_off.ep_urbs;
    void *urb0 = *(void **)(urbs_base + g_off.ctx_urb);
    if (slot->data_ep == ep && slot->zc_data_urb[0] != NULL && urb0 == slot->zc_data_urb[0]) {
        for (u32 i = 0; i < orig_nurbs; i++) {
            u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
            void *u = *(void **)(ctx + g_off.ctx_urb);
            if (u && slot->orig_urb_dma[i] != 0ULL)
                *(dma_addr_t *)((u8 *)u + g_off.urb_transfer_dma) = slot->orig_urb_dma[i];
            slot->urb_zc_bytes[i] = 0U;
            slot->urb_zc_frames[i] = 0U;
        }
        return;
    }

    /* Record stock DMA addresses first so Zero-Copy works even if BEI upgrade is skipped */
    u32 stock_packs = *(u32 *)(urbs_base + g_off.ctx_packets);
    for (u32 i = 0; i < orig_nurbs; i++) {
        u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
        void *u = *(void **)(ctx + g_off.ctx_urb);
        slot->zc_data_urb[i] = u;
        slot->orig_urb_buf[i] = u ? *(void **)((u8 *)u + g_off.urb_transfer_buffer) : NULL;
        slot->orig_urb_dma[i] = u ? *(dma_addr_t *)((u8 *)u + g_off.urb_transfer_dma) : 0ULL;
        slot->urb_zc_bytes[i] = 0U;
        slot->urb_zc_frames[i] = 0U;
    }
    slot->data_nurbs = orig_nurbs;
    slot->zc_urb_packs = stock_packs;
    slot->bei_deep_active = 0U;
    slot->erst_segs = 1U;
    slot->target_ms_used = 0U;

    /* Skip BEI URB resizing if active_mask != 0 or implicit feedback sink */
    if (*(u64 *)((u8 *)ep + g_off.ep_active_mask) != 0ULL || slot->is_implicit_fb)
        return;

    void *runtime = *(void **)((u8 *)slot->substream + g_off.substream_runtime);
    u32 rate = *(u32 *)((u8 *)runtime + g_off.rt_rate);
    u64 buf_frames = *(u64 *)((u8 *)runtime + g_off.rt_buffer_size);
    u64 per_frames = *(u64 *)((u8 *)runtime + g_off.rt_period_size);
    u32 pps = *(u32 *)((u8 *)ep + g_off.ep_pps);
    u32 datainterval = *(u32 *)((u8 *)ep + g_off.ep_datainterval);
    if (rate == 0U || pps == 0U || datainterval > 6U)
        return;

    u32 erst_segs = kpm_lookup_xhci_erst_segs(slot->sysdev);
    slot->erst_segs = (u8)erst_segs;

    void *sync_ep = slot->subs ? *(void **)((u8 *)slot->subs + g_off.subs_sync_ep) : NULL;
    u32 syncinterval = 32U;
    if (sync_ep != NULL && sync_ep != ep &&
        *(u32 *)((u8 *)sync_ep + g_off.ep_type) == USB_ENDPOINT_TYPE_SYNC) {
        syncinterval = *(u32 *)((u8 *)sync_ep + g_off.ep_syncinterval);
    }

    /* Rate-adaptive BEI target:
     *   <=  96 kHz: 40 ms (320 packs @ HS 125 us = 25.00 Hz -> 50.0 IRQ/s total, order-3 safe)
     *   <= 192 kHz: 20 ms (160 packs = 50.00 Hz, scales with 4x DAC SRAM FIFO drain rate)
     *   >  192 kHz: 15 ms (120 packs = 66.67 Hz, tight UAC2 feedback agility for 352.8..768 kHz) */
    u32 override_ms = READ_ONCE(g_target_ms_override);
    u32 target_ms;
    if (override_ms >= 6U && override_ms <= KPM_ZC_MAX_TARGET_MS) {
        target_ms = override_ms;
    } else if (rate <= 96000U) {
        target_ms = 40U;
    } else if (rate <= 192000U) {
        target_ms = 20U;
    } else {
        target_ms = KPM_ZC_FALLBACK_MS;
    }

    /* Automatic fail-closed Event Ring budget clamp:
     *   - If ERST is unexpanded (1 seg = 256 Event TRBs), cap strictly to battle-tested 15 ms.
     *   - On expanded ERST (2..8 segs = 512..2048 Event TRBs), keep DATA+SYNC events <= 75% ring. */
    if (erst_segs <= 1U && target_ms > KPM_ZC_FALLBACK_MS)
        target_ms = KPM_ZC_FALLBACK_MS;

    u32 target_packs = (pps * target_ms) / 1000U;
    if (target_packs < 1U)
        target_packs = 1U;
    if (target_packs > KPM_ZC_DATA_MAX_PACKS)
        target_packs = KPM_ZC_DATA_MAX_PACKS;
    if (erst_segs <= 1U && target_packs > 120U)
        target_packs = 120U;

    u32 max_ev = (erst_segs * 256U * 3U) / 4U;
    u32 packs_per_ms = (pps >= 1000U) ? (pps / 1000U) : 1U;
    while (target_packs > packs_per_ms) {
        u32 sp = (syncinterval <= 10U)
            ? ((target_packs << datainterval) >> syncinterval)
            : 0U;
        if (sp > KPM_ZC_SYNC_MAX_PACKS)
            sp = KPM_ZC_SYNC_MAX_PACKS;
        if (target_packs + sp <= max_ev)
            break;
        target_packs -= packs_per_ms;
    }

    u64 cap_frames = buf_frames / 4ULL;
    if (per_frames / 2ULL < cap_frames)
        cap_frames = per_frames / 2ULL;
    u64 safe_packs64 = (cap_frames * (u64)pps) / (u64)rate;
    u32 zc_packs = (safe_packs64 < (u64)target_packs) ? (u32)safe_packs64 : target_packs;

    if (zc_packs <= stock_packs || orig_nurbs < KPM_ZC_DATA_NURBS)
        return;

    /* Allocate 2 replacement URBs with zc_packs iso_frame_desc slots before mutating ep */
    void *new_urbs[KPM_ZC_DATA_NURBS] = { NULL, NULL };
    for (u32 i = 0; i < KPM_ZC_DATA_NURBS; i++) {
        new_urbs[i] = fn_usb_alloc_urb((int)zc_packs, GFP_KERNEL_VAL);
        if (!new_urbs[i]) {
            for (u32 j = 0; j < i; j++)
                orig_usb_free_urb(new_urbs[j]);
            return;
        }
    }

    void *chip = *(void **)((u8 *)ep + g_off.ep_chip);
    void *udev = chip ? *(void **)((u8 *)chip + 0x8U) : NULL;

    /* Free excess stock URBs [KPM_ZC_DATA_NURBS .. orig_nurbs - 1] */
    for (u32 i = KPM_ZC_DATA_NURBS; i < orig_nurbs; i++) {
        u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
        void *old_u = *(void **)(ctx + g_off.ctx_urb);
        u32 bsz = *(u32 *)(ctx + g_off.ctx_buffer_size);
        if (old_u) {
            void *tbuf = *(void **)((u8 *)old_u + g_off.urb_transfer_buffer);
            dma_addr_t tdma = *(dma_addr_t *)((u8 *)old_u + g_off.urb_transfer_dma);
            if (udev && tbuf && bsz)
                orig_usb_free_coherent(udev, bsz, tbuf, tdma);
            orig_usb_free_urb(old_u);
            *(void **)(ctx + g_off.ctx_urb) = NULL;
        }
        *(u32 *)(ctx + g_off.ctx_buffer_size) = 0U;
        slot->zc_data_urb[i] = NULL;
        slot->orig_urb_buf[i] = NULL;
        slot->orig_urb_dma[i] = 0ULL;
    }

    /* Install upgraded URBs [0 .. KPM_ZC_DATA_NURBS - 1] keeping ctx->packets at stock_packs
     * so prepare_silent_urb during PREPARED/PAUSED never exceeds stock coherent buffer_size! */
    for (u32 i = 0; i < KPM_ZC_DATA_NURBS; i++) {
        u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
        void *old_u = *(void **)(ctx + g_off.ctx_urb);
        void *nu = new_urbs[i];

        *(void **)((u8 *)nu + 0x40U)                     = *(void **)((u8 *)old_u + 0x40U); /* dev */
        *(u32 *)((u8 *)nu + g_off.urb_pipe)              = *(u32 *)((u8 *)old_u + g_off.urb_pipe);
        *(u32 *)((u8 *)nu + g_off.urb_transfer_flags)    = *(u32 *)((u8 *)old_u + g_off.urb_transfer_flags);
        *(void **)((u8 *)nu + g_off.urb_transfer_buffer) = *(void **)((u8 *)old_u + g_off.urb_transfer_buffer);
        *(dma_addr_t *)((u8 *)nu + g_off.urb_transfer_dma) = *(dma_addr_t *)((u8 *)old_u + g_off.urb_transfer_dma);
        *(u32 *)((u8 *)nu + g_off.urb_interval)          = *(u32 *)((u8 *)old_u + g_off.urb_interval);
        *(void **)((u8 *)nu + g_off.urb_context)         = *(void **)((u8 *)old_u + g_off.urb_context);
        *(void **)((u8 *)nu + g_off.urb_complete)        = *(void **)((u8 *)old_u + g_off.urb_complete);

        orig_usb_free_urb(old_u);
        *(void **)(ctx + g_off.ctx_urb) = nu;
        slot->zc_data_urb[i] = nu;
        slot->orig_urb_buf[i] = *(void **)((u8 *)nu + g_off.urb_transfer_buffer);
        slot->orig_urb_dma[i] = *(dma_addr_t *)((u8 *)nu + g_off.urb_transfer_dma);
    }

    *(u32 *)((u8 *)ep + g_off.ep_nurbs) = KPM_ZC_DATA_NURBS;
    slot->data_nurbs = KPM_ZC_DATA_NURBS;
    slot->zc_urb_packs = zc_packs;
    slot->target_ms_used = (u8)((zc_packs * 1000U) / pps);
    slot->bei_deep_active = 1U;
}

static ATTR_COLD void kpm_upgrade_sync_ep(struct kpm_zc_slot *slot, void *ep)
{
    u32 ep_type = *(u32 *)((u8 *)ep + g_off.ep_type);
    u32 ep_pipe = *(u32 *)((u8 *)ep + g_off.ep_pipe);
    u32 orig_nurbs = *(u32 *)((u8 *)ep + g_off.ep_nurbs);
    /* Coalesce inbound (USB_DIR_IN = 0x80) explicit feedback endpoints only */
    if (ep_type != USB_ENDPOINT_TYPE_SYNC || (ep_pipe & 0x80U) == 0U ||
        orig_nurbs < KPM_ZC_SYNC_NURBS || orig_nurbs > KPM_MAX_URBS ||
        !slot->coherent_ok || !slot->ring_vaddr)
        return;
    if (*(u64 *)((u8 *)ep + g_off.ep_active_mask) != 0ULL)
        return;

    u32 syncmaxsize = *(u32 *)((u8 *)ep + g_off.ep_syncmaxsize);
    u32 sync_len = (syncmaxsize < 4U) ? syncmaxsize : 4U;
    if (sync_len < 3U)
        return;

    u8 *urbs_base = (u8 *)ep + g_off.ep_urbs;
    void *urb0 = *(void **)(urbs_base + g_off.ctx_urb);
    if (slot->sync_ep == ep && slot->zc_sync_urb[0] != NULL && urb0 == slot->zc_sync_urb[0]) {
        u32 sp = slot->sync_urb_packets;
        for (u32 i = 0; i < KPM_ZC_SYNC_NURBS; i++) {
            void *su = slot->zc_sync_urb[i];
            if (!su)
                continue;
            u8 *fb_va = *(u8 **)((u8 *)su + g_off.urb_transfer_buffer);
            if (fb_va)
                kpm_memzero(fb_va, KPM_ZC_SYNC_SLICE_BYTES);
            *(u32 *)((u8 *)su + g_off.urb_transfer_buffer_length) = sp * 4U;
            *(u32 *)((u8 *)su + g_off.urb_number_of_packets) = sp;
            struct usb_iso_pkt_desc *desc =
                (struct usb_iso_pkt_desc *)((u8 *)su + g_off.urb_iso_frame_desc);
            for (u32 k = 0; k < sp; k++) {
                desc[k].offset = k * 4U;
                desc[k].length = sync_len;
                desc[k].actual_length = 0U;
                desc[k].status = 0;
            }
        }
        slot->sync_pkt_len = (u8)sync_len;
        slot->sync_deep_active = 1U;
        return;
    }

    u32 syncinterval = *(u32 *)((u8 *)ep + g_off.ep_syncinterval);
    if (syncinterval > 10U)
        return;

    /* Match active DATA URB microframe span (e.g. 320 uf = 40 ms -> 40 SYNC packs @ 1 ms) */
    u32 data_di = (slot->data_ep != NULL)
        ? *(u32 *)((u8 *)slot->data_ep + g_off.ep_datainterval)
        : 0U;
    if (data_di > 6U)
        data_di = 0U;
    u32 span_uf = (slot->zc_urb_packs > 0U) ? (slot->zc_urb_packs << data_di) : 120U;
    u32 sync_packs = span_uf >> syncinterval;
    u32 max_sync_packs = (slot->erst_segs > 1U) ? KPM_ZC_SYNC_MAX_PACKS : 64U;
    if (sync_packs > max_sync_packs)
        sync_packs = max_sync_packs;
    if (sync_packs <= 1U) {
        slot->sync_nurbs = orig_nurbs;
        slot->sync_urb_packets = 1U;
        slot->sync_pkt_len = (u8)sync_len;
        return;
    }

    void *new_urbs[KPM_ZC_SYNC_NURBS] = { NULL, NULL };
    for (u32 i = 0; i < KPM_ZC_SYNC_NURBS; i++) {
        new_urbs[i] = fn_usb_alloc_urb((int)sync_packs, GFP_KERNEL_VAL);
        if (!new_urbs[i]) {
            for (u32 j = 0; j < i; j++)
                orig_usb_free_urb(new_urbs[j]);
            return;
        }
    }

    /* Free excess stock SYNC URBs [KPM_ZC_SYNC_NURBS .. orig_nurbs - 1] (no per-URB coherent buf;
     * sync_ep->syncbuf is left intact so release_urbs() frees its 16B buffer cleanly). */
    for (u32 i = KPM_ZC_SYNC_NURBS; i < orig_nurbs; i++) {
        u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
        void *old_u = *(void **)(ctx + g_off.ctx_urb);
        if (old_u) {
            orig_usb_free_urb(old_u);
            *(void **)(ctx + g_off.ctx_urb) = NULL;
        }
    }

    /* Carve 2 x 256B coherent feedback buffers from the top 512B of our kernel-only tail page */
    size_t fb_base_off = slot->ring_alloc_bytes - (2UL * KPM_ZC_SYNC_SLICE_BYTES);
    for (u32 i = 0; i < KPM_ZC_SYNC_NURBS; i++) {
        u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
        void *old_u = *(void **)(ctx + g_off.ctx_urb);
        void *nu = new_urbs[i];
        size_t slice_off = fb_base_off + (size_t)i * KPM_ZC_SYNC_SLICE_BYTES;
        u8 *fb_va = slot->ring_vaddr + slice_off;
        dma_addr_t fb_dma = slot->ring_dma + slice_off;

        slot->orig_sync_buf[i] = *(void **)((u8 *)old_u + g_off.urb_transfer_buffer);
        slot->orig_sync_dma[i] = *(dma_addr_t *)((u8 *)old_u + g_off.urb_transfer_dma);
        slot->orig_sync_len[i] = *(u32 *)((u8 *)old_u + g_off.urb_transfer_buffer_length);

        kpm_memzero(fb_va, KPM_ZC_SYNC_SLICE_BYTES);
        *(void **)((u8 *)nu + 0x40U)                      = *(void **)((u8 *)old_u + 0x40U);
        *(u32 *)((u8 *)nu + g_off.urb_pipe)               = *(u32 *)((u8 *)old_u + g_off.urb_pipe);
        *(u32 *)((u8 *)nu + g_off.urb_transfer_flags)     = *(u32 *)((u8 *)old_u + g_off.urb_transfer_flags);
        *(void **)((u8 *)nu + g_off.urb_transfer_buffer)  = fb_va;
        *(dma_addr_t *)((u8 *)nu + g_off.urb_transfer_dma)= fb_dma;
        *(u32 *)((u8 *)nu + g_off.urb_transfer_buffer_length) = sync_packs * 4U;
        *(u32 *)((u8 *)nu + g_off.urb_number_of_packets)  = sync_packs;
        *(u32 *)((u8 *)nu + g_off.urb_interval)           = *(u32 *)((u8 *)old_u + g_off.urb_interval);
        *(void **)((u8 *)nu + g_off.urb_context)          = *(void **)((u8 *)old_u + g_off.urb_context);
        *(void **)((u8 *)nu + g_off.urb_complete)         = *(void **)((u8 *)old_u + g_off.urb_complete);

        struct usb_iso_pkt_desc *desc =
            (struct usb_iso_pkt_desc *)((u8 *)nu + g_off.urb_iso_frame_desc);
        for (u32 k = 0; k < sync_packs; k++) {
            desc[k].offset = k * 4U;
            desc[k].length = sync_len;
            desc[k].actual_length = 0U;
            desc[k].status = 0;
        }

        orig_usb_free_urb(old_u);
        *(void **)(ctx + g_off.ctx_urb) = nu;
        *(u32 *)(ctx + g_off.ctx_packets) = sync_packs;
        slot->zc_sync_urb[i] = nu;
    }

    *(u32 *)((u8 *)ep + g_off.ep_nurbs) = KPM_ZC_SYNC_NURBS;
    slot->sync_ep = ep;
    slot->sync_nurbs = KPM_ZC_SYNC_NURBS;
    slot->sync_urb_packets = sync_packs;
    slot->sync_pkt_len = (u8)sync_len;
    slot->sync_deep_active = 1U;
}

static ATTR_COLD int hook_snd_usb_endpoint_start(void *ep)
{
    if (READ_ONCE(g_active_slots) != 0U && ep != NULL) {
        for (u32 s = 0; s < KPM_MAX_SLOTS; s++) {
            struct kpm_zc_slot *slot = &g_slots[s];
            if (!READ_ONCE(slot->substream) || !slot->preparing || !slot->zc_active)
                continue;
            void *subs = slot->subs;
            if (!subs)
                continue;
            void *data_ep = *(void **)((u8 *)subs + g_off.subs_data_ep);
            void *sync_ep = *(void **)((u8 *)subs + g_off.subs_sync_ep);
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
    return orig_snd_usb_endpoint_start(ep);
}

/*
 * Hook 6: snd_usb_pcm_prepare — Validates PCM format/quirks, neutralizes 6.x
 * lowlatency_playback via temporary stop_threshold + 1 across orig_prepare, and
 * caches all hot-path endpoint invariants into cache line 0/1 of slot.
 */
static ATTR_COLD int hook_snd_usb_pcm_prepare(void *substream)
{
    struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
    if (!slot)
        return orig_snd_usb_pcm_prepare(substream);

    void *runtime = *(void **)((u8 *)substream + g_off.substream_runtime);
    void *subs = runtime ? *(void **)((u8 *)runtime + g_off.rt_private_data) : NULL;
    if (!runtime || !subs || subs != slot->subs) {
        slot->zc_active = 0U;
        return orig_snd_usb_pcm_prepare(substream);
    }

    /* Fail-closed format & quirk check BEFORE endpoint start */
    bool can_zc = (slot->coherent_ok != 0U) && (slot->ring_vaddr != NULL);
    void *fmt = *(void **)((u8 *)subs + g_off.subs_cur_audiofmt);
    if (!fmt) {
        can_zc = false;
    } else {
        u32 fmt_type = *(u32 *)((u8 *)fmt + g_off.fmt_type);
        u8 dsd_dop = *(u8 *)((u8 *)fmt + g_off.fmt_dsd_dop);
        u8 dsd_bitrev = *(u8 *)((u8 *)fmt + g_off.fmt_dsd_bitrev);
        u8 quirk_b = *(u8 *)((u8 *)subs + g_off.subs_quirk_byte);
        if (fmt_type == UAC_FORMAT_TYPE_II_VAL || dsd_dop != 0U ||
            dsd_bitrev != 0U || (quirk_b & 2U) != 0U)
            can_zc = false;
    }

    void *pre_sync_ep = *(void **)((u8 *)subs + g_off.subs_sync_ep);
    slot->is_implicit_fb = 0U;
    if (pre_sync_ep != NULL &&
        *(u32 *)((u8 *)pre_sync_ep + g_off.ep_type) == USB_ENDPOINT_TYPE_DATA) {
        slot->is_implicit_fb = 1U;
    }

    slot->zc_active = can_zc ? 1U : 0U;
    slot->submit_off = 0U;
    slot->phase = 0U;
    slot->sample_accum = 0U;
    for (u32 i = 0; i < KPM_MAX_URBS; i++) {
        slot->urb_zc_bytes[i] = 0U;
        slot->urb_zc_frames[i] = 0U;
    }

    /* Temporarily bump stop_threshold by +1 across 6.x snd_usb_pcm_prepare so
     * in_free_wheeling_mode(runtime) disables lowlatency_playback & starts endpoints
     * autonomously (eliminating any need for .ack SYNC_PTR calls under mmap_sync). */
    u64 orig_stop = *(u64 *)((u8 *)runtime + g_off.rt_stop_threshold);
    u64 buf_sz = *(u64 *)((u8 *)runtime + g_off.rt_buffer_size);
    bool bumped_stop = false;
    if ((can_zc || slot->mmap_sync_armed) && g_off.is_6x_usb &&
        !slot->is_implicit_fb && orig_stop == buf_sz) {
        *(u64 *)((u8 *)runtime + g_off.rt_stop_threshold) = buf_sz + 1ULL;
        bumped_stop = true;
    } else if (g_off.is_6x_usb && !slot->is_implicit_fb && orig_stop < buf_sz) {
        slot->mmap_sync_armed = 0U;
    }

    slot->preparing = 1U;
    int rc = orig_snd_usb_pcm_prepare(substream);
    slot->preparing = 0U;

    if (bumped_stop)
        *(u64 *)((u8 *)runtime + g_off.rt_stop_threshold) = orig_stop;

    if (rc < 0 || !can_zc) {
        slot->zc_active = 0U;
        return rc;
    }

    /* Snapshot verified post-prepare endpoint & runtime invariants into slot cache line 0/1 */
    void *ep = *(void **)((u8 *)subs + g_off.subs_data_ep);
    void *sync_ep = *(void **)((u8 *)subs + g_off.subs_sync_ep);
    if (!ep) {
        slot->zc_active = 0U;
        return rc;
    }
    if (g_off.is_6x_usb && (*(u8 *)((u8 *)ep + g_off.ep_implicit_fb) != 0U))
        slot->is_implicit_fb = 1U;

    u32 frame_bits = *(u32 *)((u8 *)runtime + g_off.rt_frame_bits);
    u32 stride = *(u32 *)((u8 *)ep + g_off.ep_stride);
    if (stride == 0U || stride != (frame_bits >> 3)) {
        slot->zc_active = 0U;
        return rc;
    }

    u64 rt_buf_frames = *(u64 *)((u8 *)runtime + g_off.rt_buffer_size);
    u64 rt_per_frames = *(u64 *)((u8 *)runtime + g_off.rt_period_size);
    u64 buf_bytes64 = rt_buf_frames * (u64)stride;
    u32 maxframes = *(u32 *)((u8 *)ep + g_off.ep_maxframesize);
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
    slot->sample_rem   = *(u32 *)((u8 *)ep + g_off.ep_sample_rem);
    slot->pps          = *(u32 *)((u8 *)ep + g_off.ep_pps);
    slot->packsize0    = *(u32 *)((u8 *)ep + g_off.ep_packsize0);
    slot->packsize1    = *(u32 *)((u8 *)ep + g_off.ep_packsize1);
    slot->maxframesize = *(u32 *)((u8 *)ep + g_off.ep_maxframesize);
    slot->datainterval = (u8)(*(u32 *)((u8 *)ep + g_off.ep_datainterval));
    slot->fill_max     = (*(u8 *)((u8 *)ep + g_off.ep_fill_max_byte)) & 1U;
    void *ep_sync_src  = *(void **)((u8 *)ep + g_off.ep_sync_ptr);
    slot->has_sync     = (ep_sync_src != NULL && !slot->is_implicit_fb) ? 1U : 0U;

    if (slot->data_nurbs == 0U)
        slot->data_nurbs = *(u32 *)((u8 *)ep + g_off.ep_nurbs);
    if (slot->zc_urb_packs == 0U) {
        u8 *urbs_base = (u8 *)ep + g_off.ep_urbs;
        slot->zc_urb_packs = *(u32 *)(urbs_base + g_off.ctx_packets);
    }

    u32 rate = *(u32 *)((u8 *)runtime + g_off.rt_rate);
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

/*
 * Hook 7: snd_pcm_lib_malloc_pages — Allocates one contiguous DMA-coherent ring
 * plus 1 extra coherent tail page via SNDRV_DMA_TYPE_DEV on the USB controller's
 * sysdev (dwc3/xhci SMMU), eliminating the wasted stock vmalloc buffer and page faults.
 */
static ATTR_COLD int hook_snd_pcm_lib_malloc_pages(void *substream, size_t size)
{
    struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
    if (!slot || !slot->sysdev || size == 0UL)
        return orig_snd_pcm_lib_malloc_pages(substream, size);

    void *runtime = *(void **)((u8 *)substream + g_off.substream_runtime);
    if (!runtime)
        return orig_snd_pcm_lib_malloc_pages(substream, size);

    s32 orig_type = *(s32 *)((u8 *)substream + g_off.substream_dmab_type);
    void *orig_dev = *(void **)((u8 *)substream + g_off.substream_dmab_dev);

    size_t pg = (size_t)g_off.page_size;
    size_t aligned_ring = (size + pg - 1UL) & ~(pg - 1UL);
    size_t alloc_bytes = aligned_ring + pg;

    *(s32 *)((u8 *)substream + g_off.substream_dmab_type) = SNDRV_DMA_TYPE_DEV_VAL;
    *(void **)((u8 *)substream + g_off.substream_dmab_dev) = slot->sysdev;

    int rc = orig_snd_pcm_lib_malloc_pages(substream, alloc_bytes);

    /* Immediately restore persistent substream->dma_buffer.dev (runtime->dma_buffer_p
     * already copied SNDRV_DMA_TYPE_DEV + sysdev for mmap and free_pages). */
    *(s32 *)((u8 *)substream + g_off.substream_dmab_type) = orig_type;
    *(void **)((u8 *)substream + g_off.substream_dmab_dev) = orig_dev;

    if (unlikely(rc < 0)) {
        /* Fail-closed automatic fallback to stock vmalloc allocator */
        slot->coherent_ok = 0U;
        slot->ring_vaddr = NULL;
        slot->ring_dma = 0ULL;
        slot->ring_alloc_bytes = 0UL;
        return orig_snd_pcm_lib_malloc_pages(substream, size);
    }

    /* Expose exact requested PCM ring size to snd_pcm_mmap_data while dmab->bytes
     * retains alloc_bytes so snd_pcm_lib_free_pages frees ring + tail page cleanly */
    *(size_t *)((u8 *)runtime + g_off.rt_dma_bytes) = size;

    u8 *area = *(u8 **)((u8 *)runtime + g_off.rt_dma_area);
    dma_addr_t dma = *(dma_addr_t *)((u8 *)runtime + g_off.rt_dma_addr);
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
    bool tr_ok = kpm_translate_el1_va(area, g_off.page_shift, &pfn, &attr);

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
    if (READ_ONCE(g_active_slots) != 0U && file != NULL && vma != NULL) {
        void *pcm_file = *(void **)((u8 *)file + g_off.file_private_data);
        void *substream = pcm_file ? *(void **)((u8 *)pcm_file + g_off.pcm_file_substream) : NULL;
        struct kpm_zc_slot *slot = substream ? kpm_find_slot_by_substream(substream) : NULL;

        if (slot && slot->mmap_sync_armed) {
            u64 pgoff = *(u64 *)((u8 *)vma + g_off.vma_pgoff);
            u64 byte_off = pgoff << g_off.page_shift;

            if (byte_off == SNDRV_PCM_MMAP_OFFSET_STATUS_NEW ||
                byte_off == SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW) {
                bool is_status = (byte_off == SNDRV_PCM_MMAP_OFFSET_STATUS_NEW);
                u64 vm_start = *(u64 *)((u8 *)vma + 0x0U);
                u64 vm_end   = *(u64 *)((u8 *)vma + 0x8U);
                u64 vm_flags = *(u64 *)((u8 *)vma + g_off.vma_flags);
                u64 vm_prot  = *(u64 *)((u8 *)vma + g_off.vma_page_prot);

                if ((vm_end - vm_start) != (u64)g_off.page_size)
                    return -EINVAL;
                if (!(vm_flags & VM_READ_BIT) || !(vm_flags & VM_SHARED_BIT))
                    return -EINVAL;
                if (is_status && (vm_flags & VM_WRITE_BIT))
                    return -EINVAL;

                u64 pfn = is_status ? slot->status_pfn : slot->control_pfn;
                int rc = fn_remap_pfn_range(vma, vm_start, pfn, g_off.page_size, vm_prot);
                if (rc == 0 && is_status) {
                    /* VMA is write-locked by remap_pfn_range; block future mprotect(PROT_WRITE) */
                    *(u64 *)((u8 *)vma + g_off.vma_flags) &= ~VM_MAYWRITE_BIT;
                }
                return rc;
            }
        }
    }
    return orig_snd_pcm_mmap(file, vma);
}

/*
 * Restores cached chip->ep_list DATA & SYNC URBs back to genuine stock buffers/descriptors
 * at PCM close() (after hw_free has stopped all URBs and freed slot->ring_vaddr/ring_dma),
 * guaranteeing zero dangling pointers across 6.x need_setup==false reopens or KPM unload.
 */
static ATTR_COLD void kpm_restore_ep_urbs(struct kpm_zc_slot *slot)
{
    void *data_ep = slot->data_ep;
    if (data_ep != NULL && *(u64 *)((u8 *)data_ep + g_off.ep_active_mask) == 0ULL) {
        u8 *urbs_base = (u8 *)data_ep + g_off.ep_urbs;
        for (u32 i = 0; i < KPM_MAX_URBS; i++) {
            void *u = slot->zc_data_urb[i];
            if (!u)
                continue;
            u8 *ctx = urbs_base + (size_t)i * g_off.urb_ctx_size;
            if (*(void **)(ctx + g_off.ctx_urb) == u) {
                if (slot->orig_urb_dma[i] != 0ULL)
                    *(dma_addr_t *)((u8 *)u + g_off.urb_transfer_dma) = slot->orig_urb_dma[i];
                if (slot->orig_urb_buf[i] != NULL)
                    *(void **)((u8 *)u + g_off.urb_transfer_buffer) = slot->orig_urb_buf[i];
                u32 spacks = *(u32 *)(ctx + g_off.ctx_packets);
                if (spacks > 0U)
                    *(u32 *)((u8 *)u + g_off.urb_number_of_packets) = spacks;
            }
        }
    }

    void *sync_ep = slot->sync_ep;
    if (sync_ep != NULL && sync_ep != data_ep &&
        *(u64 *)((u8 *)sync_ep + g_off.ep_active_mask) == 0ULL) {
        u8 *urbs_base = (u8 *)sync_ep + g_off.ep_urbs;
        u32 slen = (slot->sync_pkt_len >= 3U && slot->sync_pkt_len <= 4U)
            ? (u32)slot->sync_pkt_len
            : 4U;
        for (u32 u = 0; u < KPM_ZC_SYNC_NURBS; u++) {
            void *su = slot->zc_sync_urb[u];
            if (!su || !slot->orig_sync_buf[u])
                continue;
            u8 *ctx = urbs_base + (size_t)u * g_off.urb_ctx_size;
            if (*(void **)(ctx + g_off.ctx_urb) == su) {
                *(void **)((u8 *)su + g_off.urb_transfer_buffer) = slot->orig_sync_buf[u];
                *(dma_addr_t *)((u8 *)su + g_off.urb_transfer_dma) = slot->orig_sync_dma[u];
                *(u32 *)((u8 *)su + g_off.urb_transfer_buffer_length) =
                    slot->orig_sync_len[u] ? slot->orig_sync_len[u] : 4U;
                *(u32 *)((u8 *)su + g_off.urb_number_of_packets) = 1U;
                *(u32 *)(ctx + g_off.ctx_packets) = 1U;
                struct usb_iso_pkt_desc *desc =
                    (struct usb_iso_pkt_desc *)((u8 *)su + g_off.urb_iso_frame_desc);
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
 * restores cached endpoint URBs, folds slot stats into global telemetry, and releases the slot.
 */
static ATTR_COLD int hook_snd_usb_pcm_close(void *substream)
{
    int rc = orig_snd_usb_pcm_close(substream);

    struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
    if (slot) {
        kpm_restore_ep_urbs(slot);

        void *runtime = *(void **)((u8 *)substream + g_off.substream_runtime);
        if (runtime) {
            if (slot->orig_status)
                *(void **)((u8 *)runtime + g_off.rt_status) = slot->orig_status;
            if (slot->orig_control)
                *(void **)((u8 *)runtime + g_off.rt_control) = slot->orig_control;
        }

        unsigned long daif = kpm_slot_lock_irqsave();
        __atomic_fetch_add(&g_total_zc_urbs, slot->stat_zc_urbs, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_total_zc_bytes, slot->stat_zc_bytes, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_total_splices, slot->stat_wrap_splices, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_total_sync_urbs, slot->stat_sync_urbs, __ATOMIC_RELAXED);

        void *keep_st = slot->kpm_status;
        void *keep_ct = slot->kpm_control;
        u64 keep_st_pfn = slot->status_pfn;
        u64 keep_ct_pfn = slot->control_pfn;

        kpm_memzero(slot, sizeof(*slot));
        slot->kpm_status = keep_st;
        slot->kpm_control = keep_ct;
        slot->status_pfn = keep_st_pfn;
        slot->control_pfn = keep_ct_pfn;

        __atomic_sub_fetch(&g_active_slots, 1U, __ATOMIC_RELEASE);
        kpm_slot_unlock_irqrestore(daif);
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
    if (target_snd_usb_playback_ops != NULL && ops == target_snd_usb_playback_ops)
        return true;

    uintptr_t raw_close = *(const uintptr_t *)((const u8 *)ops + 0x08U);
    uintptr_t raw_prep  = *(const uintptr_t *)((const u8 *)ops + 0x28U);

    bool ok_close = (raw_close == (uintptr_t)target_snd_usb_pcm_close) ||
                    (cfi_snd_usb_pcm_close != 0UL && raw_close == cfi_snd_usb_pcm_close) ||
                    (kpm_unwrap_cfi_branch(raw_close) == body_snd_usb_pcm_close);
    bool ok_prep  = (raw_prep == (uintptr_t)target_snd_usb_pcm_prepare) ||
                    (cfi_snd_usb_pcm_prepare != 0UL && raw_prep == cfi_snd_usb_pcm_prepare) ||
                    (kpm_unwrap_cfi_branch(raw_prep) == body_snd_usb_pcm_prepare);
    return ok_close && ok_prep;
}

static ATTR_COLD long kpm_reject_zc_ioctl(u32 step, long err)
{
    __atomic_fetch_add(&g_total_rejects, 1ULL, __ATOMIC_RELAXED);
    WRITE_ONCE(g_last_reject_step, step);
    return err;
}

static ATTR_COLD long kpm_handle_zc_ioctl(void *substream, unsigned long arg)
{
    if (!substream || !arg || !READ_ONCE(g_ready))
        return -ENOTTY;

    struct snd_kpm_zc_info *ubuf =
        (struct snd_kpm_zc_info *)fn_memdup_user((const void *)arg, sizeof(struct snd_kpm_zc_info));
    if (IS_ERR(ubuf))
        return PTR_ERR(ubuf);

    struct snd_kpm_zc_info req = *ubuf;
    fn_kfree(ubuf);

    if (req.magic != KPM_ZC_MAGIC || req.abi_version != KPM_ZC_ABI_VERSION)
        return kpm_reject_zc_ioctl(1U, -EINVAL);

    u32 stream_dir = *(u32 *)((u8 *)substream + g_off.substream_stream);
    if (stream_dir != 0U)
        return kpm_reject_zc_ioctl(2U, -ENOTTY); /* Playback only */

    void *runtime = *(void **)((u8 *)substream + g_off.substream_runtime);
    void *ops = *(void **)((u8 *)substream + (g_off.substream_runtime - 8U));
    if (!runtime || !ops)
        return kpm_reject_zc_ioctl(3U, -ENXIO);

    /* Prove mathematically that substream->ops is snd_usb_playback_ops (rejects I2S/ADSP cards) */
    if (!kpm_match_usb_playback_ops(ops))
        return kpm_reject_zc_ioctl(4U, -ENOTTY);

    struct snd_kpm_zc_info resp;
    kpm_memzero(&resp, sizeof(resp));
    resp.magic = KPM_ZC_MAGIC;
    resp.abi_version = KPM_ZC_ABI_VERSION;
    resp.op = req.op;
    resp.page_size = g_off.page_size;

    if (req.op == KPM_ZC_OP_INIT) {
        void *subs = *(void **)((u8 *)runtime + g_off.rt_private_data);
        if (!subs || *(void **)((u8 *)subs + g_off.subs_pcm_substream) != substream ||
            *(u32 *)((u8 *)subs + g_off.subs_direction) != 0U)
            return kpm_reject_zc_ioctl(5U, -ENXIO);

        void *udev = *(void **)((u8 *)subs + g_off.subs_dev);
        void *bus  = udev ? *(void **)((u8 *)udev + g_off.udev_bus) : NULL;
        void *sdev = bus  ? *(void **)((u8 *)bus + g_off.ubus_sysdev) : NULL;
        if (!sdev)
            return kpm_reject_zc_ioctl(6U, -ENODEV);

        unsigned long daif = kpm_slot_lock_irqsave();
        struct kpm_zc_slot *slot = NULL;
        for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
            if (g_slots[i].substream == substream) {
                slot = &g_slots[i];
                break;
            }
        }
        if (!slot) {
            for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
                if (g_slots[i].substream == NULL) {
                    slot = &g_slots[i];
                    void *keep_st = slot->kpm_status;
                    void *keep_ct = slot->kpm_control;
                    u64 keep_st_pfn = slot->status_pfn;
                    u64 keep_ct_pfn = slot->control_pfn;
                    kpm_memzero(slot, sizeof(*slot));
                    slot->kpm_status = keep_st;
                    slot->kpm_control = keep_ct;
                    slot->status_pfn = keep_st_pfn;
                    slot->control_pfn = keep_ct_pfn;

                    slot->orig_status  = *(void **)((u8 *)runtime + g_off.rt_status);
                    slot->orig_control = *(void **)((u8 *)runtime + g_off.rt_control);
                    kpm_memzero(slot->kpm_status, g_off.page_size);
                    kpm_memzero(slot->kpm_control, g_off.page_size);
                    if (slot->orig_status)
                        kpm_memcpy(slot->kpm_status, slot->orig_status, 64UL);
                    if (slot->orig_control)
                        kpm_memcpy(slot->kpm_control, slot->orig_control, 16UL);

                    *(void **)((u8 *)runtime + g_off.rt_status)  = slot->kpm_status;
                    *(void **)((u8 *)runtime + g_off.rt_control) = slot->kpm_control;

                    slot->subs = subs;
                    slot->sysdev = sdev;
                    slot->mmap_sync_armed = 1U;
                    WRITE_ONCE(slot->substream, substream);
                    __atomic_add_fetch(&g_active_slots, 1U, __ATOMIC_RELEASE);
                    __atomic_fetch_add(&g_total_opens, 1ULL, __ATOMIC_RELAXED);
                    break;
                }
            }
        }
        kpm_slot_unlock_irqrestore(daif);

        if (!slot)
            return -EBUSY;

        resp.flags = KPM_ZC_FLAG_ARMED | KPM_ZC_FLAG_MMAP_SYNC;
    } else if (req.op == KPM_ZC_OP_QUERY) {
        struct kpm_zc_slot *slot = kpm_find_slot_by_substream(substream);
        if (!slot)
            return -ENXIO;

        u32 flags = KPM_ZC_FLAG_ARMED;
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
            if (slot->erst_segs > 1U)
                flags |= KPM_ZC_FLAG_ERST_DEEP;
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

    if (compat_copy_to_user((void *)arg, &resp, (int)sizeof(resp)) != (int)sizeof(resp))
        return -EFAULT;
    return 0;
}

static long hook_snd_pcm_common_ioctl(void *file, void *substream, unsigned int cmd, unsigned long arg)
{
    if (unlikely(cmd == (unsigned int)SNDRV_PCM_IOCTL_KPM_ZC))
        return kpm_handle_zc_ioctl(substream, arg);
    return orig_snd_pcm_common_ioctl(file, substream, cmd, arg);
}

/* Hook installation table for clean transactional rollback */
struct kpm_hook_entry {
    void **target;
    void *replace;
    void **backup;
    bool installed;
    bool optional;
};

static struct kpm_hook_entry g_hooks[] = {
    { &target_usb_free_urb,             (void *)hook_usb_free_urb,             (void **)&orig_usb_free_urb,             false, false },
    { &target_usb_free_coherent,        (void *)hook_usb_free_coherent,        (void **)&orig_usb_free_coherent,        false, false },
    { &target_snd_complete_urb,         (void *)hook_snd_complete_urb,         (void **)&orig_snd_complete_urb,         false, false },
    { &target_retire_playback_urb,      (void *)hook_retire_playback_urb,      (void **)&orig_retire_playback_urb,      false, false },
    { &target_prepare_playback_urb,     (void *)hook_prepare_playback_urb,     (void **)&orig_prepare_playback_urb,     false, false },
    { &target_snd_usb_endpoint_start,   (void *)hook_snd_usb_endpoint_start,   (void **)&orig_snd_usb_endpoint_start,   false, false },
    { &target_snd_usb_pcm_prepare,      (void *)hook_snd_usb_pcm_prepare,      (void **)&orig_snd_usb_pcm_prepare,      false, false },
    { &target_snd_usb_pcm_close,        (void *)hook_snd_usb_pcm_close,        (void **)&orig_snd_usb_pcm_close,        false, false },
    { &target_snd_pcm_lib_malloc_pages, (void *)hook_snd_pcm_lib_malloc_pages, (void **)&orig_snd_pcm_lib_malloc_pages, false, false },
    { &target_snd_pcm_mmap,             (void *)hook_snd_pcm_mmap,             (void **)&orig_snd_pcm_mmap,             false, false },
    { &target_snd_pcm_common_ioctl,     (void *)hook_snd_pcm_common_ioctl,     (void **)&orig_snd_pcm_common_ioctl,     false, false },
    /* Optional multi-segment xHCI Event Ring hooks (armed according to g_off.xhci_erst_mode) */
    { &target_xhci_mem_cleanup,         (void *)hook_xhci_mem_cleanup,         (void **)&orig_xhci_mem_cleanup,         false, true  },
    { &target_xhci_update_erst_dequeue, (void *)hook_xhci_update_erst_dequeue, (void **)&orig_xhci_update_erst_dequeue, false, true  },
    { &target_xhci_ring_alloc,          (void *)hook_xhci_ring_alloc,          (void **)&orig_xhci_ring_alloc,          false, true  },
    { &target_xhci_mem_init,            (void *)hook_xhci_mem_init,            (void **)&orig_xhci_mem_init,            false, true  },
    { &target_xhci_alloc_interrupter,   (void *)hook_xhci_alloc_interrupter,   (void **)&orig_xhci_alloc_interrupter,   false, true  },
};

static ATTR_COLD void kpm_uninstall_all_hooks(void)
{
    for (s32 i = (s32)(sizeof(g_hooks) / sizeof(g_hooks[0])) - 1; i >= 0; i--) {
        if (g_hooks[i].installed && *g_hooks[i].target) {
            unhook(*g_hooks[i].target);
            g_hooks[i].installed = false;
        }
    }
}

static ATTR_COLD void *kpm_lookup_sym(const char *name)
{
    unsigned long addr = g_kallsyms_lookup(name);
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

static ATTR_COLD long usb_audio_zc_init(const char *args, const char *event, void *reserved)
{
    (void)args;
    (void)event;
    (void)reserved;

    g_kallsyms_lookup = (kp_kallsyms_lookup_fn_t)kp_resolve_dual_sym(&kallsyms_lookup_name);
    g_printk = (kp_printk_fn_t)kp_resolve_dual_sym(&printk);
    if (!g_kallsyms_lookup)
        return -ENOENT;

    /* 1. Resolve kernel helpers (handle 6.10+ _noprof allocator rename seamlessly) */
    fn_alloc_pages_exact = (fn_alloc_pages_exact_t)kpm_lookup_sym("alloc_pages_exact");
    if (!fn_alloc_pages_exact)
        fn_alloc_pages_exact = (fn_alloc_pages_exact_t)kpm_lookup_sym("alloc_pages_exact_noprof");
    fn_free_pages_exact          = (fn_free_pages_exact_t)kpm_lookup_sym("free_pages_exact");
    fn_remap_pfn_range           = (fn_remap_pfn_range_t)kpm_lookup_sym("remap_pfn_range");
    fn_memdup_user               = (fn_memdup_user_t)kpm_lookup_sym("memdup_user");
    if (!fn_memdup_user)
        fn_memdup_user           = (fn_memdup_user_t)kpm_lookup_sym("memdup_user_noprof");
    fn_kfree                     = (fn_kfree_t)kpm_lookup_sym("kfree");
    fn_usb_alloc_urb             = (fn_usb_alloc_urb_t)kpm_lookup_sym("usb_alloc_urb");
    if (!fn_usb_alloc_urb)
        fn_usb_alloc_urb         = (fn_usb_alloc_urb_t)kpm_lookup_sym("usb_alloc_urb_noprof");
    target_usb_free_urb          = kpm_lookup_sym("usb_free_urb");
    fn_snd_pcm_period_elapsed    = (fn_snd_pcm_period_elapsed_t)kpm_lookup_sym("snd_pcm_period_elapsed");
    fn_raw_spin_lock_irqsave     = (fn_raw_spin_lock_irqsave_t)kpm_lookup_sym("_raw_spin_lock_irqsave");
    fn_raw_spin_unlock_irqrestore= (fn_raw_spin_unlock_irqrestore_t)kpm_lookup_sym("_raw_spin_unlock_irqrestore");

    if (!fn_alloc_pages_exact || !fn_free_pages_exact || !fn_remap_pfn_range ||
        !fn_memdup_user || !fn_kfree || !fn_usb_alloc_urb || !target_usb_free_urb ||
        !fn_snd_pcm_period_elapsed || !fn_raw_spin_lock_irqsave || !fn_raw_spin_unlock_irqrestore) {
        if (g_printk)
            g_printk("usb_audio_zc: missing core kernel helper symbol\n");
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
    target_snd_usb_playback_ops     = (void *)g_kallsyms_lookup("snd_usb_playback_ops");
    cfi_snd_usb_pcm_prepare         = (uintptr_t)g_kallsyms_lookup("snd_usb_pcm_prepare.cfi_jt");
    cfi_snd_usb_pcm_close           = (uintptr_t)g_kallsyms_lookup("snd_usb_pcm_close.cfi_jt");

    target_xhci_mem_init            = kpm_lookup_sym("xhci_mem_init");
    target_xhci_mem_cleanup         = kpm_lookup_sym("xhci_mem_cleanup");
    target_xhci_ring_alloc          = kpm_lookup_sym("xhci_ring_alloc");
    target_xhci_update_erst_dequeue = kpm_lookup_sym("xhci_update_erst_dequeue");
    target_xhci_alloc_interrupter   = kpm_lookup_sym("xhci_alloc_interrupter");

    struct kpm_scan_inputs scan_in = {
        .snd_pcm_mmap               = (const u32 *)target_snd_pcm_mmap,
        .snd_pcm_mmap_data          = (const u32 *)kpm_lookup_sym("snd_pcm_mmap_data"),
        .snd_pcm_lib_default_mmap   = (const u32 *)kpm_lookup_sym("snd_pcm_lib_default_mmap"),
        .snd_pcm_lib_malloc_pages   = (const u32 *)target_snd_pcm_lib_malloc_pages,
        .snd_pcm_sync_ptr           = (const u32 *)kpm_lookup_sym("snd_pcm_sync_ptr"),
        .snd_pcm_common_ioctl       = (const u32 *)target_snd_pcm_common_ioctl,
        .usb_free_coherent          = (const u32 *)target_usb_free_coherent,
        .usb_alloc_urb              = (const u32 *)fn_usb_alloc_urb,
        .snd_usb_preallocate_buffer = (const u32 *)kpm_lookup_sym("snd_usb_preallocate_buffer"),
        .snd_usb_pcm_pointer        = (const u32 *)kpm_lookup_sym("snd_usb_pcm_pointer"),
        .snd_usb_pcm_prepare        = (const u32 *)target_snd_usb_pcm_prepare,
        .prepare_playback_urb       = (const u32 *)target_prepare_playback_urb,
        .copy_to_urb                = (const u32 *)kpm_lookup_sym("copy_to_urb"),
        .retire_playback_urb        = (const u32 *)target_retire_playback_urb,
        .snd_usb_endpoint_set_params = (const u32 *)kpm_lookup_sym("snd_usb_endpoint_set_params"),
        .snd_complete_urb           = (const u32 *)target_snd_complete_urb,
        .xhci_mem_init              = (const u32 *)target_xhci_mem_init,
        .xhci_mem_cleanup           = (const u32 *)target_xhci_mem_cleanup,
        .xhci_ring_alloc            = (const u32 *)target_xhci_ring_alloc,
        .xhci_update_erst_dequeue   = (const u32 *)target_xhci_update_erst_dequeue,
        .xhci_alloc_interrupter     = (const u32 *)target_xhci_alloc_interrupter,
    };

    if (!target_snd_usb_pcm_close || !target_snd_usb_endpoint_start) {
        if (g_printk)
            g_printk("usb_audio_zc: missing snd-usb-audio target symbol\n");
        return -ENOENT;
    }

    int err_step = 0;
    if (!kpm_scan_all_offsets(&scan_in, &g_off, &err_step)) {
        if (g_printk)
            g_printk("usb_audio_zc: offset scanner failed closed at step %d\n", err_step);
        return -EINVAL;
    }

    /* Cross-check decoded PAGE_SHIFT against hardware TCR_EL1.TG1 */
    u64 tcr_el1;
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr_el1));
    u32 tg1 = (u32)((tcr_el1 >> 30) & 3U);
    u32 hw_shift = (tg1 == 2U) ? 12U : ((tg1 == 1U) ? 14U : ((tg1 == 3U) ? 16U : 0U));
    if (hw_shift != g_off.page_shift) {
        if (g_printk)
            g_printk("usb_audio_zc: PAGE_SHIFT mismatch (insn=%u vs TCR_EL1=%u)\n",
                     g_off.page_shift, hw_shift);
        return -EINVAL;
    }

    body_snd_usb_pcm_prepare = kpm_unwrap_cfi_branch((uintptr_t)target_snd_usb_pcm_prepare);
    body_snd_usb_pcm_close   = kpm_unwrap_cfi_branch((uintptr_t)target_snd_usb_pcm_close);

    /* Arm only the xHCI hooks matching the verified kernel ERST mode */
    if (g_off.xhci_erst_mode == 1U) {
        target_xhci_alloc_interrupter = NULL;
    } else if (g_off.xhci_erst_mode == 2U) {
        target_xhci_mem_init = NULL;
        target_xhci_ring_alloc = NULL;
        target_xhci_update_erst_dequeue = NULL;
    } else {
        target_xhci_mem_cleanup = NULL;
        target_xhci_mem_init = NULL;
        target_xhci_ring_alloc = NULL;
        target_xhci_update_erst_dequeue = NULL;
        target_xhci_alloc_interrupter = NULL;
    }

    /* 3. Preallocate persistent Zero-UAF STATUS_NEW / CONTROL_NEW pages for all slots */
    kpm_memzero(g_slots, sizeof(g_slots));
    kpm_memzero(g_xhci_hosts, sizeof(g_xhci_hosts));
    g_shared_pages_bytes = (size_t)KPM_MAX_SLOTS * 2UL * (size_t)g_off.page_size;
    g_shared_pages_base = fn_alloc_pages_exact(g_shared_pages_bytes, GFP_KERNEL_VAL | __GFP_ZERO_VAL);
    if (!g_shared_pages_base)
        return -ENOMEM;

    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        u8 *st_va = (u8 *)g_shared_pages_base + ((size_t)(i * 2U) * g_off.page_size);
        u8 *ct_va = st_va + g_off.page_size;
        u64 st_pfn = 0ULL, ct_pfn = 0ULL;
        if (!kpm_translate_el1_va(st_va, g_off.page_shift, &st_pfn, NULL) ||
            !kpm_translate_el1_va(ct_va, g_off.page_shift, &ct_pfn, NULL)) {
            fn_free_pages_exact(g_shared_pages_base, g_shared_pages_bytes);
            g_shared_pages_base = NULL;
            return -EFAULT;
        }
        g_slots[i].kpm_status  = st_va;
        g_slots[i].kpm_control = ct_va;
        g_slots[i].status_pfn  = st_pfn;
        g_slots[i].control_pfn = ct_pfn;
    }

    /* 4. Install EL1 inline hooks transactionally */
    for (size_t i = 0; i < sizeof(g_hooks) / sizeof(g_hooks[0]); i++) {
        if (g_hooks[i].optional && *g_hooks[i].target == NULL)
            continue;
        hook_err_t herr = hook(*g_hooks[i].target, g_hooks[i].replace, g_hooks[i].backup);
        if (herr != HOOK_NO_ERR) {
            if (g_hooks[i].optional) {
                /* Fail-open to 15 ms BEI if any optional xHCI hook cannot attach */
                for (size_t j = 0; j < sizeof(g_hooks) / sizeof(g_hooks[0]); j++) {
                    if (g_hooks[j].optional && g_hooks[j].installed && *g_hooks[j].target) {
                        unhook(*g_hooks[j].target);
                        g_hooks[j].installed = false;
                    }
                }
                g_off.xhci_erst_mode = 0U;
                break;
            }
            if (g_printk)
                g_printk("usb_audio_zc: hook %zu failed (err=%d)\n", i, (int)herr);
            kpm_uninstall_all_hooks();
            fn_free_pages_exact(g_shared_pages_base, g_shared_pages_bytes);
            g_shared_pages_base = NULL;
            return -EIO;
        }
        g_hooks[i].installed = true;
    }

    WRITE_ONCE(g_ready, 1U);
    if (g_printk) {
        g_printk("usb_audio_zc: ready (6x=%u page=%u erst_mode=%u rt_dma=%x ep_pipe=%x)\n",
                 g_off.is_6x_usb, g_off.page_size, g_off.xhci_erst_mode,
                 g_off.rt_dma_area, g_off.ep_pipe);
    }
    return 0;
}

static ATTR_COLD long usb_audio_zc_ctl0(const char *ctl_args, char *out_msg, int outlen)
{
    if (!out_msg || outlen <= 1)
        return -EINVAL;

    if (ctl_args != NULL && ctl_args[0] == 'm' && ctl_args[1] == 's' && ctl_args[2] == '=') {
        const char *p = ctl_args + 3;
        if (p[0] == 'a' || p[0] == '0') {
            WRITE_ONCE(g_target_ms_override, 0U);
        } else {
            u32 v = 0U;
            while (*p >= '0' && *p <= '9') {
                v = v * 10U + (u32)(*p - '0');
                p++;
            }
            if (v >= 6U && v <= KPM_ZC_MAX_TARGET_MS)
                WRITE_ONCE(g_target_ms_override, v);
        }
    }

    char msg[512];
    struct kpm_sbuf sb = { .buf = msg, .cap = sizeof(msg), .len = 0 };

    u64 zc_urbs = READ_ONCE(g_total_zc_urbs);
    u64 zc_bytes = READ_ONCE(g_total_zc_bytes);
    u64 splices = READ_ONCE(g_total_splices);
    u64 sync_urbs = READ_ONCE(g_total_sync_urbs);
    u32 active = READ_ONCE(g_active_slots);

    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        if (READ_ONCE(g_slots[i].substream)) {
            zc_urbs   += g_slots[i].stat_zc_urbs;
            zc_bytes  += g_slots[i].stat_zc_bytes;
            splices   += g_slots[i].stat_wrap_splices;
            sync_urbs += g_slots[i].stat_sync_urbs;
        }
    }

    sbuf_puts(&sb, "usb_audio_zc v1.0.3: ready=");
    sbuf_putu(&sb, READ_ONCE(g_ready));
    sbuf_puts(&sb, " active=");
    sbuf_putu(&sb, active);
    sbuf_puts(&sb, " opens=");
    sbuf_putu(&sb, READ_ONCE(g_total_opens));
    sbuf_puts(&sb, " page=");
    sbuf_putu(&sb, g_off.page_size);
    sbuf_puts(&sb, " erst_mode=");
    sbuf_putu(&sb, g_off.xhci_erst_mode);
    sbuf_puts(&sb, " erst_segs=");
    sbuf_putu(&sb, READ_ONCE(g_max_erst_segs_seen));
    sbuf_puts(&sb, " target_ms=");
    u32 ov_ms = READ_ONCE(g_target_ms_override);
    if (ov_ms == 0U)
        sbuf_puts(&sb, "auto");
    else
        sbuf_putu(&sb, ov_ms);
    u64 rejects = READ_ONCE(g_total_rejects);
    if (rejects != 0ULL) {
        sbuf_puts(&sb, " rejects=");
        sbuf_putu(&sb, rejects);
        sbuf_puts(&sb, "@");
        sbuf_putu(&sb, READ_ONCE(g_last_reject_step));
    }
    sbuf_puts(&sb, "\nzc_urbs=");
    sbuf_putu(&sb, zc_urbs);
    sbuf_puts(&sb, " zc_bytes=");
    sbuf_putu(&sb, zc_bytes);
    sbuf_puts(&sb, " wrap_splices=");
    sbuf_putu(&sb, splices);
    sbuf_puts(&sb, " sync_urbs=");
    sbuf_putu(&sb, sync_urbs);

    for (u32 i = 0; i < KPM_MAX_SLOTS; i++) {
        if (READ_ONCE(g_slots[i].substream)) {
            sbuf_puts(&sb, "\nslot[");
            sbuf_putu(&sb, i);
            sbuf_puts(&sb, "]: zc=");
            sbuf_putu(&sb, g_slots[i].zc_active);
            sbuf_puts(&sb, " coh=");
            sbuf_putu(&sb, g_slots[i].is_hw_coherent);
            sbuf_puts(&sb, " attr=");
            sbuf_putx(&sb, g_slots[i].par_attr);
            sbuf_puts(&sb, " erst=");
            sbuf_putu(&sb, g_slots[i].erst_segs);
            sbuf_puts(&sb, " ms=");
            sbuf_putu(&sb, g_slots[i].target_ms_used);
            sbuf_puts(&sb, " data=");
            sbuf_putu(&sb, g_slots[i].data_nurbs);
            sbuf_putc(&sb, 'x');
            sbuf_putu(&sb, g_slots[i].zc_urb_packs);
            sbuf_puts(&sb, " sync=");
            sbuf_putu(&sb, g_slots[i].sync_nurbs);
            sbuf_putc(&sb, 'x');
            sbuf_putu(&sb, g_slots[i].sync_urb_packets);
        }
    }
    sbuf_putc(&sb, '\n');
    msg[sb.len] = '\0';

    int copy_len = (int)(sb.len + 1UL);
    if (copy_len > outlen) {
        copy_len = outlen;
        msg[copy_len - 1] = '\0';
    }
    return (compat_copy_to_user(out_msg, msg, copy_len) == copy_len) ? 0 : -EFAULT;
}

static ATTR_COLD long usb_audio_zc_exit(void *reserved)
{
    (void)reserved;
    if (READ_ONCE(g_active_slots) != 0U || kpm_has_live_5x_erst_hosts())
        return -EBUSY;

    WRITE_ONCE(g_ready, 0U);
    kpm_uninstall_all_hooks();

    if (g_shared_pages_base) {
        fn_free_pages_exact(g_shared_pages_base, g_shared_pages_bytes);
        g_shared_pages_base = NULL;
        g_shared_pages_bytes = 0UL;
    }
    if (g_printk)
        g_printk("usb_audio_zc: unloaded cleanly\n");
    return 0;
}

KPM_INIT(usb_audio_zc_init);
KPM_CTL0(usb_audio_zc_ctl0);
KPM_EXIT(usb_audio_zc_exit);
