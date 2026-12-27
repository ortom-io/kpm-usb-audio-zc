/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Minimal universal freestanding KernelPatch Module (KPM) ABI header.
 * Binary-compatible without rebuild across:
 *   - KPatch-Next (kpimg)
 *   - KernelPatch 0.11.x .. 0.14.x / APatch (kpimg & kpm-lkm)
 *   - SukiSU-Ultra / ReSukiSU (kpimg, kpm-lkm & legacy compact bridge)
 */
#ifndef KPM_USB_AUDIO_KP_SDK_H
#define KPM_USB_AUDIO_KP_SDK_H

typedef unsigned char u8;
typedef signed char s8;
typedef unsigned short u16;
typedef signed short s16;
typedef unsigned int u32;
typedef signed int s32;
typedef unsigned long u64;
typedef signed long s64;
typedef unsigned long uintptr_t;
typedef unsigned long size_t;
typedef signed long ssize_t;
typedef u64 dma_addr_t;
typedef u32 gfp_t;
typedef _Bool bool;

#ifndef true
#define true  1
#endif
#ifndef false
#define false 0
#endif
#ifndef NULL
#define NULL  ((void *)0)
#endif

#ifndef likely
#define likely(x)       __builtin_expect(!!(x), 1)
#endif
#ifndef unlikely
#define unlikely(x)     __builtin_expect(!!(x), 0)
#endif

#define ATTR_COLD       __attribute__((__cold__, __section__(".text.cold")))
#define ATTR_HOT        __attribute__((__hot__, __section__(".text.hot")))
#define ATTR_NOINLINE   __attribute__((__noinline__))
#define ATTR_INLINE     __attribute__((__always_inline__)) inline
#define ATTR_ALIGNED(n) __attribute__((__aligned__(n)))
#define ATTR_MAY_ALIAS  __attribute__((__may_alias__))

#ifndef READ_ONCE
#define READ_ONCE(x)    (*(const volatile __typeof__(x) *)&(x))
#endif
#ifndef WRITE_ONCE
#define WRITE_ONCE(x,v) (*(volatile __typeof__(x) *)&(x) = (v))
#endif

/* Standard Linux errno values */
#define EPERM       1
#define ENOENT      2
#define EIO         5
#define ENXIO       6
#define EAGAIN      11
#define ENOMEM      12
#define EFAULT      14
#define EBUSY       16
#define ENODEV      19
#define EINVAL      22
#define ENOSPC      28
#define EPIPE       32
#define ENOTTY      25
#define EPROTO      71
#define EBADFD      77
#define ECONNRESET  104
#define ESHUTDOWN   108

#ifndef MAX_ERRNO
#define MAX_ERRNO   4095UL
#endif
#ifndef IS_ERR_VALUE
#define IS_ERR_VALUE(x) unlikely((unsigned long)(void *)(x) >= (unsigned long)-MAX_ERRNO)
#endif
static ATTR_INLINE bool IS_ERR(const void *ptr)
{
    return IS_ERR_VALUE((unsigned long)ptr);
}
static ATTR_INLINE long PTR_ERR(const void *ptr)
{
    return (long)ptr;
}

typedef unsigned long (*kp_kallsyms_lookup_fn_t)(const char *name);

#ifndef ZC_BUILD_LKM
/* KernelPatch module info & lifecycle sections (SukiSU INFO cap <= 256B, version <= 11B) */
#define KPM_INFO(name, info, limit) \
    _Static_assert(sizeof(info) <= (limit), "KPM info field exceeds loader limit"); \
    static const char __kpm_info_##name[] __attribute__((__used__, section(".kpm.info"), aligned(1))) = #name "=" info

#define KPM_NAME(x)        KPM_INFO(name, x, 32)
#define KPM_VERSION(x)     KPM_INFO(version, x, 12)
#define KPM_LICENSE(x)     KPM_INFO(license, x, 32)
#define KPM_AUTHOR(x)      KPM_INFO(author, x, 32)
#define KPM_DESCRIPTION(x) KPM_INFO(description, x, 128)

typedef long (*mod_initcall_t)(const char *args, const char *event, void *reserved);
typedef long (*mod_ctl0call_t)(const char *ctl_args, char *out_msg, int outlen);
typedef long (*mod_exitcall_t)(void *reserved);

#define KPM_INIT(fn) \
    static mod_initcall_t __kpm_initcall_##fn __attribute__((__used__, section(".kpm.init"))) = (fn)
#define KPM_CTL0(fn) \
    static mod_ctl0call_t __kpm_ctl0call_##fn __attribute__((__used__, section(".kpm.ctl0"))) = (fn)
#define KPM_EXIT(fn) \
    static mod_exitcall_t __kpm_exitcall_##fn __attribute__((__used__, section(".kpm.exit"))) = (fn)

/* Universal KernelPatch exported symbols */
typedef enum {
    HOOK_NO_ERR = 0,
    HOOK_BAD_ADDRESS = 4095,
    HOOK_DUPLICATED = 4094,
    HOOK_NO_MEM = 4093,
    HOOK_BAD_RELO = 4092,
    HOOK_TRANSIT_NO_MEM = 4091,
    HOOK_CHAIN_FULL = 4090,
} hook_err_t;

extern hook_err_t hook(void *func, void *replace, void **backup);
extern void unhook(void *func);
extern int compat_copy_to_user(void *to, const void *from, int len);

/*
 * Dual-mode symbol resolver for kallsyms_lookup_name:
 * - Standard kpimg & kpm-lkm export it as a writable function-pointer variable
 *   whose 64-bit content is a canonical EL1 address (0xffff............).
 * - Legacy direct-symbol bridges may bind the symbol directly to the function's
 *   code entry, where two AArch64 prologue instructions never have bits[63:48]==0xffff
 *   (0xffffXXXX is permanently unallocated/UDF in AArch64).
 */
extern const u64 kallsyms_lookup_name;

static ATTR_INLINE uintptr_t kp_resolve_dual_sym(const volatile u64 *sym_slot)
{
    uintptr_t raw = (uintptr_t)sym_slot;
    if (!raw)
        return 0;
    u64 deref = *sym_slot;
    if ((deref & 0xffff000000000000ULL) == 0xffff000000000000ULL && (deref & 3ULL) == 0)
        return (uintptr_t)deref;
    return raw;
}
#endif /* !ZC_BUILD_LKM */

#endif /* KPM_USB_AUDIO_KP_SDK_H */
