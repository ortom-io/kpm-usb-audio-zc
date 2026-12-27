/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * usb_audio_zc.kpm — KernelPatch Module (KPM) entry point.
 *
 * Compiles the shared Zero-Copy USB Audio core as a single freestanding EL1
 * relocatable object compatible without rebuild across KPatch-Next, APatch /
 * KernelPatch 0.11..0.14, and SukiSU-Ultra / ReSukiSU.
 */
#include "usb_audio_zc_core.c"

KPM_NAME("usb_audio_zc");
KPM_VERSION(ZC_MODULE_VERSION);
KPM_LICENSE("GPL v2");
KPM_AUTHOR("NLPlayer");
KPM_DESCRIPTION("Hardware Zero-Copy USB Audio, Lock-Free Mmap Sync & Telescoping BEI");

static ATTR_COLD long usb_audio_zc_init(const char *args, const char *event, void *reserved)
{
    (void)args;
    (void)event;
    (void)reserved;
    return usb_audio_zc_core_init(NULL);
}

static ATTR_COLD long usb_audio_zc_ctl0(const char *ctl_args, char *out_msg, int outlen)
{
    if (!out_msg || outlen <= 1)
        return -EINVAL;

    if (ctl_args != NULL && ctl_args[0] == 'm' && ctl_args[1] == 's' && ctl_args[2] == '=')
        (void)usb_audio_zc_core_set_target_ms(ctl_args);

    char msg[384];
    int n = usb_audio_zc_core_format_status(msg, sizeof(msg));
    if (n < 0)
        return n;

    int copy_len = n + 1;
    if (copy_len > outlen) {
        copy_len = outlen;
        msg[copy_len - 1] = '\0';
    }
    return (compat_copy_to_user(out_msg, msg, copy_len) == copy_len) ? 0 : -EFAULT;
}

static ATTR_COLD long usb_audio_zc_exit(void *reserved)
{
    (void)reserved;
    return usb_audio_zc_core_exit();
}

KPM_INIT(usb_audio_zc_init);
KPM_CTL0(usb_audio_zc_ctl0);
KPM_EXIT(usb_audio_zc_exit);
