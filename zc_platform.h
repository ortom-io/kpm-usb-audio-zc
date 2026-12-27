/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Minimal 7-primitive EL1 platform abstraction for usb_audio_zc_core.c.
 * Selects either KernelPatch Module (KPM) or Linux Loadable Kernel Module (LKM)
 * at compile time with zero indirect dispatch overhead in .text.hot.
 */
#ifndef USB_AUDIO_ZC_PLATFORM_H
#define USB_AUDIO_ZC_PLATFORM_H

#include "kp_sdk.h"

#define ZC_MODULE_VERSION "1.3.2"

#ifdef ZC_BUILD_LKM

#define ZC_BUILD_MODE "lkm"
#define ZC_BUILD_FLAG KPM_ZC_FLAG_LKM

/* Implemented in lkm_core.c (inline hook + weak kallsyms) and lkm_entry.c (kernel ABI) */
kp_kallsyms_lookup_fn_t zc_plat_resolve_kallsyms(void);
int  zc_plat_hook_init(kp_kallsyms_lookup_fn_t lookup);
int  zc_plat_hook(void *target, void *replace, void **backup);
void zc_plat_unhook(void *target);
int  zc_plat_copy_to_user(void *to, const void *from, int len);
bool zc_plat_slot_try_get(void);
void zc_plat_slot_put(void);
void zc_plat_sync_after_unhook(void);

#else /* KPM build */

#define ZC_BUILD_MODE "kpm"
#define ZC_BUILD_FLAG 0U

static ATTR_INLINE kp_kallsyms_lookup_fn_t zc_plat_resolve_kallsyms(void)
{
    return (kp_kallsyms_lookup_fn_t)kp_resolve_dual_sym(&kallsyms_lookup_name);
}

static ATTR_INLINE int zc_plat_hook_init(kp_kallsyms_lookup_fn_t lookup)
{
    (void)lookup;
    return 0;
}

static ATTR_INLINE int zc_plat_hook(void *target, void *replace, void **backup)
{
    return (hook(target, replace, backup) == HOOK_NO_ERR) ? 0 : -EIO;
}

static ATTR_INLINE void zc_plat_unhook(void *target)
{
    unhook(target);
}

static ATTR_INLINE int zc_plat_copy_to_user(void *to, const void *from, int len)
{
    return compat_copy_to_user(to, from, len);
}

static ATTR_INLINE bool zc_plat_slot_try_get(void)
{
    return true;
}

static ATTR_INLINE void zc_plat_slot_put(void)
{
}

static ATTR_INLINE void zc_plat_sync_after_unhook(void)
{
}

#endif /* ZC_BUILD_LKM */

#endif /* USB_AUDIO_ZC_PLATFORM_H */
