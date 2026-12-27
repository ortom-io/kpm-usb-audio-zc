# Standalone universal NDK r28c Clang build for usb_audio_zc.kpm
# Single output binary works without rebuild across KPatch-Next, KernelPatch 0.11..0.14 / APatch,
# and SukiSU-Ultra / ReSukiSU (kpimg & kpm-lkm).

NDK_PATH ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT),$(shell find "$$HOME/Android/Sdk/ndk" /opt /usr/local -maxdepth 3 -type f -name "ndk-build" 2>/dev/null | sort -V | tail -n 1 | xargs -r dirname))
ifeq ($(strip $(NDK_PATH)),)
$(error Could not locate Android NDK. Set NDK_PATH or ANDROID_NDK_HOME)
endif
LLVM_BIN       := $(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64/bin
CC             := $(LLVM_BIN)/aarch64-linux-android31-clang
LD             := $(LLVM_BIN)/ld.lld
STRIP          := $(LLVM_BIN)/llvm-strip
READELF        := $(LLVM_BIN)/llvm-readelf
OBJDUMP        := $(LLVM_BIN)/llvm-objdump

TARGET         := usb_audio_zc.kpm
OBJ            := kpm_usb_audio.o

CFLAGS := \
	-std=gnu11 -O3 -Wall -Wextra -Werror \
	-ffreestanding -fno-builtin -fno-strict-aliasing -fno-PIC -fno-PIE -fno-common \
	-fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
	-fno-jump-tables -fno-semantic-interposition -fvisibility=hidden \
	-ffixed-x18 -mgeneral-regs-only -mno-outline-atomics -mbranch-protection=none \
	-U_FORTIFY_SOURCE

.PHONY: all clean check test

all: $(TARGET)

$(OBJ): kpm_usb_audio.c kp_sdk.h kpm_scanner.h kpm_usb_audio_uapi.h
	$(CC) $(CFLAGS) -c kpm_usb_audio.c -o $(OBJ)

$(TARGET): $(OBJ) kpm_usb_audio.lds
	$(LD) -r -T kpm_usb_audio.lds -o $(TARGET) $(OBJ)
	$(STRIP) --strip-debug --remove-section=.comment --remove-section=.note.GNU-stack $(TARGET)

check: $(TARGET)
	$(READELF) -h -S -r -s $(TARGET)

test: $(TARGET)
	cc -O3 -fno-strict-aliasing -Wall -Wextra -Werror test_scanner.c -o /tmp/test_kpm_scanner
	/tmp/test_kpm_scanner
	rm -f /tmp/test_kpm_scanner

clean:
	rm -f $(OBJ) $(TARGET)
