/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * usb_audio_zc.ko — Linux Loadable Kernel Module (LKM) ABI entry point.
 *
 * Compiled WITH the target kernel's full hardening flags (CFI/kCFI, LTO, SCS, BTI)
 * so kernel indirect calls into module_init, module_exit, and sysfs param_ops pass
 * CFI verification natively on Android GKI 5.10 / 5.15 / 6.1 / 6.6 / 6.12+.
 *
 * Loading:
 *   - Recommended (zero kprobes, bypasses vermagic/MODVERSIONS): lkmloader / ksud insmod
 *   - Standard insmod (on CONFIG_KPROBES=y): automatic 1-shot kallsyms lookup
 *   - Standard insmod (on CONFIG_KPROBES=n): insmod usb_audio_zc.ko kallsyms_addr=0x...
 *
 * Runtime telemetry & tuning (exact parity with KPM ctl0):
 *   cat /sys/module/usb_audio_zc/parameters/status
 *   echo 12 > /sys/module/usb_audio_zc/parameters/target_ms   # or "auto"
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#ifdef CONFIG_KPROBES
#include <linux/kprobes.h>
#endif

/* Direct-call interface into freestanding lkm_core.c (zero CFI check on direct BL) */
extern long zc_lkm_core_init(unsigned long kallsyms_override, int *err_step_out);
extern int  zc_lkm_core_set_target_ms(const char *val);
extern int  zc_lkm_core_format_status(char *buf, unsigned long cap);
extern long zc_lkm_core_exit(void);

/* Prototypes for kernel-ABI helpers called directly from lkm_core.c */
int  zc_lkm_abi_copy_to_user(void *to, const void *from, int len);
bool zc_lkm_abi_slot_try_get(void);
void zc_lkm_abi_slot_put(void);
void zc_lkm_abi_sync_after_unhook(void);
unsigned long zc_lkm_abi_kprobe_lookup_kallsyms(void);

static unsigned long kallsyms_addr;
module_param(kallsyms_addr, ulong, 0400);
MODULE_PARM_DESC(kallsyms_addr, "Optional hex address of kallsyms_lookup_name");

int zc_lkm_abi_copy_to_user(void *to, const void *from, int len)
{
    if (len < 0)
        return -EINVAL;
    return (copy_to_user((void __user *)to, from, (unsigned long)len) == 0UL) ? len : -EFAULT;
}

bool zc_lkm_abi_slot_try_get(void)
{
    return try_module_get(THIS_MODULE);
}

void zc_lkm_abi_slot_put(void)
{
    module_put(THIS_MODULE);
}

void zc_lkm_abi_sync_after_unhook(void)
{
    synchronize_rcu();
}

unsigned long zc_lkm_abi_kprobe_lookup_kallsyms(void)
{
#ifdef CONFIG_KPROBES
    struct kprobe kp = {
        .symbol_name = "kallsyms_lookup_name",
    };
    unsigned long addr = 0UL;

    if (register_kprobe(&kp) == 0) {
        addr = (unsigned long)kp.addr;
        unregister_kprobe(&kp);
    }
    return addr;
#else
    return 0UL;
#endif
}

static int zc_param_status_get(char *buffer, const struct kernel_param *kp)
{
    (void)kp;
    int n = zc_lkm_core_format_status(buffer, PAGE_SIZE);
    return (n < 0) ? 0 : n;
}

static const struct kernel_param_ops zc_status_ops = {
    .get = zc_param_status_get,
};
module_param_cb(status, &zc_status_ops, NULL, 0444);
MODULE_PARM_DESC(status, "Read-only Zero-Copy USB Audio status and active stream telemetry");

static int zc_param_target_ms_set(const char *val, const struct kernel_param *kp)
{
    (void)kp;
    return zc_lkm_core_set_target_ms(val);
}

static int zc_param_target_ms_get(char *buffer, const struct kernel_param *kp)
{
    return zc_param_status_get(buffer, kp);
}

static const struct kernel_param_ops zc_target_ms_ops = {
    .set = zc_param_target_ms_set,
    .get = zc_param_target_ms_get,
};
module_param_cb(target_ms, &zc_target_ms_ops, NULL, 0644);
MODULE_PARM_DESC(target_ms, "BEI target URB window in ms (6..15 or auto)");

static int __init usb_audio_zc_lkm_init(void)
{
    int step = 0;
    long rc = zc_lkm_core_init(kallsyms_addr, &step);
    if (rc != 0L) {
        pr_err("usb_audio_zc: LKM init failed (rc=%ld step=%d)\n", rc, step);
        return (int)rc;
    }
    pr_info("usb_audio_zc: LKM v1.3.2 active (Zero-Copy USB Audio + MMAP Sync + BEI)\n");
    return 0;
}

static void __exit usb_audio_zc_lkm_exit(void)
{
    (void)zc_lkm_core_exit();
    pr_info("usb_audio_zc: LKM unloaded cleanly\n");
}

module_init(usb_audio_zc_lkm_init);
module_exit(usb_audio_zc_lkm_exit);

MODULE_LICENSE("GPL");
MODULE_VERSION("1.3.2");
MODULE_AUTHOR("NLPlayer");
MODULE_DESCRIPTION("Hardware Zero-Copy USB Audio, Lock-Free Mmap Sync & Telescoping BEI");
