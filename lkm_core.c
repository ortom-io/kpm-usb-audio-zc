/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * usb_audio_zc.ko — Freestanding LKM core translation unit.
 *
 * Compiled WITHOUT -fsanitize=cfi / -fsanitize=kcfi (via CFLAGS_REMOVE_lkm_core.o)
 * while retaining Shadow Call Stack (-fsanitize=shadow-call-stack) and
 * -mgeneral-regs-only, so indirect calls to relocated prologue trampolines
 * (g_rt.orig_*) and opaque kernel helpers (g_rt.fn_*) execute cleanly on both
 * Clang LTO-CFI (5.10/5.15) and kCFI (6.1/6.6/6.12+) kernels.
 *
 * All kernel-facing CFI-checked entry points (module_init, module_exit,
 * sysfs param_ops) live in lkm_entry.c, which is compiled WITH target CFI.
 */
#define ZC_BUILD_LKM 1
#define KPM_FREESTANDING 1

#include "zc_platform.h"
#include "lkm_inline_hook.h"

/* Direct kernel-ABI helpers implemented in lkm_entry.c (direct BL = no CFI check) */
extern int  zc_lkm_abi_copy_to_user(void *to, const void *from, int len);
extern bool zc_lkm_abi_slot_try_get(void);
extern void zc_lkm_abi_slot_put(void);
extern void zc_lkm_abi_sync_after_unhook(void);
extern unsigned long zc_lkm_abi_kprobe_lookup_kallsyms(void);

/*
 * Weak undefined symbol for lkmloader / ksud insmod SHN_ABS pre-resolution.
 * Kept in writable .data (non-const volatile) so Clang emits a pure
 * R_AARCH64_ABS64 data relocation rather than R_AARCH64_ADR_GOT_PAGE
 * (which Linux arch/arm64/kernel/module.c rejects with -ENOEXEC).
 * Silently resolves to NULL under plain insmod (triggering kprobe fallback).
 */
extern unsigned long kallsyms_lookup_name(const char *name) __attribute__((weak));
static kp_kallsyms_lookup_fn_t volatile g_lkm_weak_kallsyms = kallsyms_lookup_name;
static unsigned long g_lkm_kallsyms_override;

kp_kallsyms_lookup_fn_t zc_plat_resolve_kallsyms(void)
{
    if (g_lkm_kallsyms_override != 0UL)
        return (kp_kallsyms_lookup_fn_t)(uintptr_t)g_lkm_kallsyms_override;
    kp_kallsyms_lookup_fn_t weak_fn = g_lkm_weak_kallsyms;
    if (weak_fn != NULL)
        return weak_fn;
    unsigned long kp_addr = zc_lkm_abi_kprobe_lookup_kallsyms();
    return kp_addr ? (kp_kallsyms_lookup_fn_t)(uintptr_t)kp_addr : NULL;
}

int zc_plat_hook_init(kp_kallsyms_lookup_fn_t lookup)
{
    unsigned long raw = lookup ? lookup("aarch64_insn_patch_text") : 0UL;
    if (!raw)
        return -ENOENT;
    /* Unwrap any Clang 12 .cfi_jt jump table stub to the real function body */
    uintptr_t addr = (uintptr_t)raw;
    for (u32 k = 0; k < 3U; k++) {
        uintptr_t pc = addr + ((uintptr_t)k << 2);
        u32 insn = *(const u32 *)pc;
        if (insn == LKM_ARM64_NOP || (insn & 0xffffff3fU) == 0xd503241fU)
            continue;
        if ((insn & 0xfc000000U) == 0x14000000U) {
            addr = (uintptr_t)(pc + lkm_sext64((u64)(insn & 0x03ffffffU) << 2, 28));
        }
        break;
    }
    return lkm_inline_hook_init((lkm_patch_text_fn_t)addr);
}

int zc_plat_hook(void *target, void *replace, void **backup)
{
    return lkm_inline_hook(target, replace, backup);
}

void zc_plat_unhook(void *target)
{
    lkm_inline_unhook(target);
}

int zc_plat_copy_to_user(void *to, const void *from, int len)
{
    return zc_lkm_abi_copy_to_user(to, from, len);
}

bool zc_plat_slot_try_get(void)
{
    return zc_lkm_abi_slot_try_get();
}

void zc_plat_slot_put(void)
{
    zc_lkm_abi_slot_put();
}

void zc_plat_sync_after_unhook(void)
{
    zc_lkm_abi_sync_after_unhook();
}

/* Shared Zero-Copy USB Audio EL1 engine (zero duplication with .kpm build) */
#include "usb_audio_zc_core.c"

/* Exported direct-call entry points invoked by lkm_entry.c */
long zc_lkm_core_init(unsigned long kallsyms_override, int *err_step_out);
int  zc_lkm_core_set_target_ms(const char *val);
int  zc_lkm_core_format_status(char *buf, unsigned long cap);
long zc_lkm_core_exit(void);

ATTR_COLD ATTR_NOINLINE long zc_lkm_core_init(unsigned long kallsyms_override, int *err_step_out)
{
    g_lkm_kallsyms_override = kallsyms_override;
    return usb_audio_zc_core_init(err_step_out);
}

ATTR_COLD ATTR_NOINLINE int zc_lkm_core_set_target_ms(const char *val)
{
    return usb_audio_zc_core_set_target_ms(val);
}

ATTR_COLD ATTR_NOINLINE int zc_lkm_core_format_status(char *buf, unsigned long cap)
{
    return usb_audio_zc_core_format_status(buf, (size_t)cap);
}

ATTR_COLD ATTR_NOINLINE long zc_lkm_core_exit(void)
{
    return usb_audio_zc_core_exit();
}
