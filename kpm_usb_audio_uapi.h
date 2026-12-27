/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Shared UAPI contract between usb_audio_zc (.kpm / .ko, EL1) and userspace players (EL0).
 * Pure fixed-width layout: identical across LP64 userspace and ARM64 EL1.
 */
#ifndef KPM_USB_AUDIO_UAPI_H
#define KPM_USB_AUDIO_UAPI_H

#if defined(__KERNEL__) || defined(KPM_FREESTANDING)
typedef unsigned int kpm_zc_u32;
typedef unsigned long kpm_zc_u64;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t kpm_zc_u32;
typedef uint64_t kpm_zc_u64;
#endif

#ifndef _IOC
#define _IOC_NRBITS     8
#define _IOC_TYPEBITS   8
#define _IOC_SIZEBITS   14
#define _IOC_DIRBITS    2
#define _IOC_NRSHIFT    0
#define _IOC_TYPESHIFT  (_IOC_NRSHIFT + _IOC_NRBITS)
#define _IOC_SIZESHIFT  (_IOC_TYPESHIFT + _IOC_TYPEBITS)
#define _IOC_DIRSHIFT   (_IOC_SIZESHIFT + _IOC_SIZEBITS)
#define _IOC_WRITE      1U
#define _IOC_READ       2U
#define _IOC(dir, type, nr, size) \
    (((dir) << _IOC_DIRSHIFT) | ((type) << _IOC_TYPESHIFT) | \
     ((nr) << _IOC_NRSHIFT) | ((size) << _IOC_SIZESHIFT))
#define _IOWR(type, nr, size) _IOC(_IOC_READ | _IOC_WRITE, (type), (nr), sizeof(size))
#endif

/* ALSA 64-bit status/control mmap page offsets (sound/core/pcm_native.c) */
#ifndef SNDRV_PCM_MMAP_OFFSET_STATUS_NEW
#define SNDRV_PCM_MMAP_OFFSET_STATUS_NEW   0x82000000UL
#endif
#ifndef SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW
#define SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW  0x83000000UL
#endif

#define KPM_ZC_MAGIC                0x55415a43U /* "UAZC" */
#define KPM_ZC_ABI_VERSION          1U

/* Handshake operations */
#define KPM_ZC_OP_INIT              1U /* Call after snd_pcm_open(), before hw_params() */
#define KPM_ZC_OP_QUERY             2U /* Call after snd_pcm_prepare() to query & arm mmap */

/* Capability & active-state flags returned in snd_kpm_zc_info.flags */
#define KPM_ZC_FLAG_ARMED           (1U << 0) /* Slot bound; coherent DMA ring armed */
#define KPM_ZC_FLAG_ACTIVE          (1U << 1) /* Zero-Copy Isochronous DMA active */
#define KPM_ZC_FLAG_COHERENT        (1U << 2) /* Hardware cache-coherent DMA (PAR_EL1 WB) */
#define KPM_ZC_FLAG_MMAP_SYNC       (1U << 3) /* STATUS_NEW & CONTROL_NEW mmap enabled */
#define KPM_ZC_FLAG_BEI_DEEP        (1U << 4) /* Deep xHCI BEI DATA URB queue active */
#define KPM_ZC_FLAG_SYNC_DEEP       (1U << 5) /* Coalesced xHCI BEI SYNC feedback active */
#define KPM_ZC_FLAG_ERST_DEEP       (1U << 6) /* Multi-segment xHCI Event Ring (2048 TRBs) active */
#define KPM_ZC_FLAG_LKM             (1U << 7) /* Loaded as Linux LKM (.ko); 0 = KPM (.kpm) */

struct snd_kpm_zc_info {
    kpm_zc_u32 magic;               /* IN/OUT: KPM_ZC_MAGIC */
    kpm_zc_u32 abi_version;         /* IN/OUT: KPM_ZC_ABI_VERSION */
    kpm_zc_u32 op;                  /* IN: KPM_ZC_OP_INIT or KPM_ZC_OP_QUERY */
    kpm_zc_u32 flags;               /* OUT: KPM_ZC_FLAG_* bitmask */
    kpm_zc_u32 page_size;           /* OUT: kernel PAGE_SIZE (4096 / 16384) */
    kpm_zc_u32 par_attr;            /* OUT: PAR_EL1 MAIR attr byte (0xff = WB, 0x44 = NC) */
    kpm_zc_u32 data_nurbs;          /* OUT: active DATA OUT URBs */
    kpm_zc_u32 data_urb_packets;    /* OUT: Isochronous packets per DATA URB */
    kpm_zc_u32 sync_nurbs;          /* OUT: active SYNC IN URBs (0 if none) */
    kpm_zc_u32 sync_urb_packets;    /* OUT: Isochronous packets per SYNC URB */
    kpm_zc_u32 queue_frames;        /* OUT: max queued in-flight PCM frames */
    kpm_zc_u32 rewind_guard_frames; /* OUT: minimum safe dma_rewind_guard in frames */
};

#define SNDRV_PCM_IOCTL_KPM_ZC      _IOWR('A', 0x7e, struct snd_kpm_zc_info)

#endif /* KPM_USB_AUDIO_UAPI_H */
