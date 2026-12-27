# Dual-target build system for usb_audio_zc:
#   1. Default (`make` / `make kpm`): standalone universal NDK Clang build of usb_audio_zc.kpm
#      (single binary for KPatch-Next, APatch / KernelPatch 0.11..0.14, SukiSU-Ultra / ReSukiSU).
#   2. LKM (`make lkm KDIR=/path/to/kernel/out`): standard Linux Loadable Kernel Module
#      usb_audio_zc.ko for Android GKI 5.10..6.12+ (temp-root, KernelSU LKM, Magisk + lkmloader).
#   3. Host verification (`make test`): 4-kernel ELF scanner, AArch64 inline-hook relocator,
#      and bit-exact Zero-Copy USB Audio ring simulation tests.

NDK_PATH ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT),$(shell find "$$HOME/Android/Sdk/ndk" /opt /usr/local -maxdepth 3 -type f -name "ndk-build" 2>/dev/null | sort -V | tail -n 1 | xargs -r dirname))

KPM_TARGET     := usb_audio_zc.kpm
KPM_OBJ        := kpm_usb_audio.o
LKM_TARGET     := usb_audio_zc.ko

CORE_DEPS      := usb_audio_zc_core.c zc_platform.h kp_sdk.h kpm_scanner.h kpm_usb_audio_uapi.h

KPM_CFLAGS := \
	-std=gnu11 -O3 -Wall -Wextra -Werror \
	-ffreestanding -fno-builtin -fno-strict-aliasing -fno-PIC -fno-PIE -fno-common \
	-fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
	-fno-jump-tables -fno-semantic-interposition -fvisibility=hidden \
	-ffixed-x18 -mgeneral-regs-only -mno-outline-atomics -mbranch-protection=none \
	-U_FORTIFY_SOURCE

.PHONY: all kpm lkm check test clean lkm-clean

all: kpm

kpm: $(KPM_TARGET)

$(KPM_OBJ): kpm_usb_audio.c $(CORE_DEPS)
	@if [ -z "$(strip $(NDK_PATH))" ]; then echo "Error: set NDK_PATH or ANDROID_NDK_HOME" >&2; exit 1; fi
	$(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang $(KPM_CFLAGS) -c kpm_usb_audio.c -o $(KPM_OBJ)

$(KPM_TARGET): $(KPM_OBJ) kpm_usb_audio.lds
	@if [ -z "$(strip $(NDK_PATH))" ]; then echo "Error: set NDK_PATH or ANDROID_NDK_HOME" >&2; exit 1; fi
	$(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64/bin/ld.lld -r -T kpm_usb_audio.lds -o $(KPM_TARGET) $(KPM_OBJ)
	$(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip --strip-debug --remove-section=.comment --remove-section=.note.GNU-stack $(KPM_TARGET)

lkm:
	@if [ -z "$(strip $(KDIR))" ]; then echo "Usage: make lkm KDIR=/path/to/kernel/build [CROSS_COMPILE=aarch64-linux-gnu-]" >&2; exit 1; fi
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE="$(or $(CROSS_COMPILE),aarch64-linux-gnu-)" modules

check: $(KPM_TARGET)
	$(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf -h -S -r -s $(KPM_TARGET)

test:
	cc -O3 -fno-strict-aliasing -Wall -Wextra -Werror test_scanner.c -o /tmp/test_kpm_scanner
	/tmp/test_kpm_scanner
	rm -f /tmp/test_kpm_scanner

lkm-clean:
	rm -f $(LKM_TARGET) lkm_entry.o lkm_core.o usb_audio_zc.o usb_audio_zc.lto.o usb_audio_zc.lds \
	      usb_audio_zc.mod usb_audio_zc.mod.c usb_audio_zc.mod.o \
	      modules.order Module.symvers .*.cmd .*.d
	rm -rf .tmp_versions

clean: lkm-clean
	rm -f $(KPM_OBJ) $(KPM_TARGET)
