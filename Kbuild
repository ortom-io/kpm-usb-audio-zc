# SPDX-License-Identifier: GPL-2.0-or-later
# Linux Kbuild file for usb_audio_zc.ko (Android GKI 5.10 / 5.15 / 6.1 / 6.6 / 6.12+)
#
# Dual-TU CFI split:
#   - lkm_entry.o keeps full kernel hardening (CFI/kCFI, LTO, SCS, BTI) so module_init,
#     module_exit, and sysfs param_ops pass kernel CFI checks natively.
#   - lkm_core.o removes CFI instrumentation on indirect calls into relocated prologue
#     trampolines and opaque void* kernel helpers while keeping SCS and -mgeneral-regs-only.

obj-m := usb_audio_zc.o
usb_audio_zc-y := lkm_entry.o lkm_core.o

ccflags-y += -std=gnu11 -Wno-declaration-after-statement -O3 -fno-stack-protector
CFLAGS_lkm_core.o += -fno-builtin -Wno-unused-function
CFLAGS_REMOVE_lkm_core.o := $(CC_FLAGS_CFI) \
	-fsanitize=cfi \
	-fsanitize=cfi-icall \
	-fsanitize=kcfi \
	-fsanitize-cfi-icall-generalize-pointers \
	-fsanitize-recover=cfi \
	-ftrap-function=__ubsan_handle_cfi_check_fail_abort
