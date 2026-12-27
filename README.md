<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="usb_audio_zc (KPM &amp; LKM)" src="assets/banner-dark.svg" width="100%">
</picture>

<br>

[![Release](https://img.shields.io/github/v/release/ortom-io/kpm-usb-audio-zc?style=flat-square&logo=github&color=238636)](https://github.com/ortom-io/kpm-usb-audio-zc/releases/latest)
[![Arch](https://img.shields.io/badge/arch-ARM64-1f6feb?style=flat-square&logo=arm&logoColor=white)](#compatibility)
[![Kernel](https://img.shields.io/badge/linux-5.10%20--%206.18%2B-8957e5?style=flat-square&logo=linux&logoColor=white)](#compatibility)
[![Loaders](https://img.shields.io/badge/Formats-KPM%20%C2%B7%20LKM%20(.ko)-0e7490?style=flat-square)](#installation)
[![License](https://img.shields.io/badge/license-GPL--2.0-d29922?style=flat-square)](LICENSE)

**Zero-copy USB DAC audio, lock-free ALSA mmap, and xHCI interrupt coalescing for Android.**

[Overview](#overview) · [Architecture](#architecture) · [Compatibility](#compatibility) · [Installation](#installation) · [Userspace API](#userspace-api) · [Building](#building)

</div>

---

> [!NOTE]
> **Opt-In & Fail-Closed:** `usb_audio_zc` (both `.kpm` and `.ko`) activates only for playback streams that perform the `SNDRV_PCM_IOCTL_KPM_ZC` handshake (e.g. [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine)). System Android audio, voice calls, capture streams, ADSP offload, and internal codecs remain untouched.

---

## Overview

On stock Android GKI kernels, `snd-usb-audio` allocates `runtime->dma_area` via `vmalloc_user()`, disables `STATUS_NEW` / `CONTROL_NEW` mmap on ARM64, and splits transfers into small `1–6 ms` URBs. Even if a userspace player sleeps for several seconds per ALSA period, the kernel still copies every PCM frame in softirq (`copy_to_urb()`) and wakes the CPU hundreds to thousands of times per second.

`usb_audio_zc` removes these kernel bottlenecks in EL1 without rebuilding the kernel — shipped from one shared core as both a **universal single-binary KPM (`.kpm`)** and **native Android GKI LKMs (`.ko`)**:

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-light.svg">
  <img alt="Stock snd-usb-audio vs usb_audio_zc" src="assets/pipeline-dark.svg" width="100%">
</picture>
</div>

* **Zero-Copy Isochronous DMA:** Allocates the ALSA ring buffer as a contiguous SMMU/IOMMU-mapped coherent region (`SNDRV_DMA_TYPE_DEV`) plus one trailing splice page. xHCI reads Isochronous TRBs directly from the mmap ring with zero softirq PCM `memcpy`.
* **Lock-Free ALSA Pointer Sync:** Enables coherent `STATUS_NEW` (read-only) and `CONTROL_NEW` (read-write) mmap on ARM64 so userspace updates `appl_ptr` and reads `hw_ptr` via `stlr` / `ldar` without `SNDRV_PCM_IOCTL_SYNC_PTR` syscalls or stream spinlocks.
* **xHCI `TRB_BEI` Interrupt Coalescing:** Replaces small `1–6 ms` URB bursts with a rate-adaptive `2 × (10–15 ms)` hardware-coalesced ping-pong queue within a single native 4 KB xHCI ring segment, synchronized `1:1` with explicit UAC2 feedback intervals.
* **Dual-Target (`KPM` + `LKM`) & Live Offset Decoder:** Decodes all 48 kernel struct offsets directly from running AArch64 machine code at load time — no BTF, DWARF, or kernel-header struct drift. Available both as 1 portable `.kpm` binary and as zero-overhead GKI `.ko` modules (no `boot.img` patching required for temp-root / locked bootloaders).

---

## Architecture

### 1. Coherent DMA Ring & Wrap-Boundary Splice
In `xhci_queue_isoc_tx()`, the host controller builds each microframe TRB from `urb->transfer_dma + iso_frame_desc[i].offset`. When armed prior to `hw_params`, the module allocates `ALIGN_PAGE(buffer_bytes) + PAGE_SIZE` on the USB controller's `sysdev` and points `urb->transfer_dma` directly at the ring's DMA address:

* On hardware cache-coherent SoCs (verified at runtime via `AT S1E1R` → `PAR_EL1`), xHCI snoops PCM data directly from CPU cache/DRAM. On non-coherent SoCs, `dma_mmap_coherent` maps Write-Combining (`Normal-NC`) memory transparently.
* Only the single `< 1 KB` packet crossing the ring wrap boundary is copied into the trailing coherent page, followed by `dmb oshst`.
* `hwptr_done` and `snd_pcm_period_elapsed()` advance on URB retirement rather than submission, preventing premature ring overwrites and uncached MMIO `MFINDEX` reads.

### 2. Persistent `STATUS_NEW` / `CONTROL_NEW` Mmap
Preallocates persistent page-aligned status and control pages per stream slot and maps them via `remap_pfn_range` (`VM_MAYWRITE` cleared on `STATUS_NEW`). On Linux `6.1+`, `lowlatency_playback` is bypassed cleanly during `snd_usb_pcm_prepare()` so URB resubmission stays autonomous in softirq without `.ack` syscalls.

### 3. Rate-Adaptive BEI & Telescoping UAC2 Feedback
To stay strictly inside standard single-segment (256-TRB) xHCI Transfer and Event Rings without hooking `xhci_irq` hardirq handlers, URB duration scales automatically with sample rate (and clamps gracefully on smaller ALSA buffers):

| Sample Rate | Target URB Window | `DATA OUT` Queue (HS `125 µs`) | Purpose |
| :--- | :--- | :--- | :--- |
| **`≤ 96 kHz`** | **`15 ms`** | `2 × 120` packets | Minimizes CPU/VBUS wakeups; keeps Fractional-PLL USB bridges inside static deadband |
| **`176.4 – 192 kHz`** | **`12 ms`** | `2 × 96` packets | Matches `2×` faster DAC FIFO drain |
| **`≥ 352.8 kHz`** | **`10 ms`** | `2 × 80` packets | Matches `4×–8×` faster DAC FIFO drain |

When an explicit UAC2 feedback endpoint (`SYNC IN`) is present, packet counts snap to an exact multiple of `1 << syncinterval`, and all coalesced feedback packets are averaged around a branchless `median-of-3` anchor with remainder carry—filtering single-packet bus glitches while preserving zero cumulative clock drift.

### 4. Live AArch64 Instruction Scanner
[`kpm_scanner.h`](kpm_scanner.h) disassembles 17 target functions in memory during initialization (`KPM_INIT` / `module_init`), unwraps Clang KCFI/CFI stubs (`.cfi_jt`) and ARMv8.5 `BTI` pads, handles `6.10+` `*_noprof` allocators and `6.14+` `ep->max_urb_packs` layout shifts, and cross-checks `PAGE_SHIFT` against `TCR_EL1.TG1`. If any offset cannot be proven, module initialization aborts safely (`-EINVAL`).

### 5. Dual-Target KPM & Native Inline-Hook LKM
Both targets share the exact same [`usb_audio_zc_core.c`](usb_audio_zc_core.c) engine behind [`zc_platform.h`](zc_platform.h):

* **Zero `kprobes` in the Audio Hot Path:** Unlike `kprobes`-based LKMs (which trigger an EL1 `BRK` exception on every URB interrupt), [`lkm_inline_hook.h`](lkm_inline_hook.h) patches prologues directly via stock `aarch64_insn_patch_text()` (`fixmap` + `stop_machine`) into a static 4 KB `.text` trampoline pool — using atomic 1/2-instruction `B <rel26>` patches when within `±128 MiB` and `BTI c/jc` + `RET X17` fallbacks for wider splits, producing a **bit-identical EL1 hot path** to KPM.
* **Dual-TU CFI / kCFI Isolation:** [`lkm_entry.c`](lkm_entry.c) builds with full target kernel hardening (`CFI`/`kCFI`, `LTO`, `SCS`, `BTI`) so `module_init`, `module_exit`, and sysfs `param_ops` pass kernel CFI checks natively, while [`lkm_core.c`](lkm_core.c) strips CFI checks on indirect calls into relocated trampolines and opaque kernel helpers.
* **Safe Unload & Collision Guard:** Active playback streams hold `try_module_get(THIS_MODULE)` (so `rmmod` cleanly returns `-EBUSY` while audio is playing) followed by `synchronize_rcu()` on teardown; loading LKM on top of an active KPM fails closed with `-EBUSY`.

<details>
<summary><b>Example Reference Measurement (Snapdragon 7s Gen 2 + MOONDROP Dawn Pro)</b></summary>

<br>

> Exact interrupt rates depend on the SoC USB controller, sample rate, ALSA buffer size, and the DAC's USB Audio Class feedback descriptor (`bRefresh`). Below is one measured reference configuration (`Linux 5.10.226`, `44.1 kHz` / `16-bit` UAC2 Asynchronous, `bRefresh = 1 ms`, `1 MiB` ring):

| Metric | Stock Kernel | With `usb_audio_zc` (KPM / LKM) |
| :--- | :--- | :--- |
| **Kernel `copy_to_urb()` PCM copy** | `100%` of stream | **`0 B`** steady-state (wrap splice once per `~5.9 s`) |
| **Steady-state `IOCTL_SYNC_PTR`** | `1` per period | **`0`** (`stlr` / `ldar` shared pages) |
| **`xhci-hcd` GICv3 interrupts** | `~2,070 IRQ/s` | **`133.3 IRQ/s`** (`66.7 Hz` DATA + `66.7 Hz` SYNC) |
| **Seek / pause rewind guard** | Stock ring | **`~46 ms`** (`2,048` frames) |

</details>

---

## Compatibility

| Component | Supported Environments |
| :--- | :--- |
| **KPM Format (`.kpm`)** | **KPatch-Next**, **APatch**, **KernelPatch `0.11` – `0.14+`**, **SukiSU-Ultra**, **ReSukiSU** (1 single binary across all kernels; works even under `MODULE_SIG_FORCE=y`) |
| **LKM Format (`.ko`)** | **Temp-root (locked bootloader)**, **KernelSU LKM**, **Magisk** without patching `boot.img` — loaded via [`lkmloader`](https://github.com/maxsteeel/lkmloader), `ksud insmod`, or standard `insmod` (per-KMI builds for `5.10` – `6.18+`; uses native `aarch64_insn_patch_text` inline hooks — zero `kprobes` overhead in audio softirq, bit-identical hot path to KPM) |
| **Linux Kernels** | Android GKI & custom ARM64 **`5.10`**, **`5.15`**, **`6.1`**, **`6.6`**, **`6.12`**, **`6.14 – 6.18+`** (`4 KB` & `16 KB` pages) |
| **Kernel Security** | Clang CFI / KCFI, Full LTO, ARMv8.5 BTI, Shadow Call Stack (`x18`), `MODVERSIONS`, `STRICT_KERNEL_RWX` |
| **USB Controllers** | **xHCI (`xhci-hcd` / DWC3):** Zero-Copy + Mmap Sync + BEI Coalescing.<br>**Legacy HCDs (`dwc2`, `musb`, `ehci`):** Zero-Copy + Mmap Sync (retains stock power-of-two URB packet counts). |
| **USB DAC Modes** | UAC1 / UAC2 Asynchronous (`16.16` & `10.14`), Adaptive, Synchronous, Implicit Feedback. Automatically falls back to stock path on DSD DoP / bit-reverse, UAC Format Type II, `tx_length_quirk`, or vendor DSP offload. |

---

## Installation

Choose **either** KPM (`usb_audio_zc.kpm`) **or** LKM (`usb_audio_zc-<kmi>.ko`) from [**Releases**](https://github.com/ortom-io/kpm-usb-audio-zc/releases/latest) — do not load both simultaneously (if a target is already inline-hooked, LKM fails closed with `-EBUSY`).

### Option A: KPM (Universal Single Binary)

#### KPatch-Next (KernelSU-Next / Magisk)

```sh
# Persistent load on boot
su -c 'mkdir -p /data/adb/kp-next/kpm && \
       cp usb_audio_zc.kpm /data/adb/kp-next/kpm/usb_audio_zc.kpm && \
       chmod 0644 /data/adb/kp-next/kpm/usb_audio_zc.kpm'

# Hot-load immediately
KPATCH=/data/adb/modules/KPatch-Next/bin/kpatch
su -c "$KPATCH kpm load /data/adb/kp-next/kpm/usb_audio_zc.kpm"
su -c "$KPATCH kpm ctl0 usb_audio_zc status"
```

#### APatch / SukiSU-Ultra / ReSukiSU

* **Manager UI:** Open the **KPM** tab → **Load** (or **Embed**) → select `usb_audio_zc.kpm`.
* **CLI:**
  ```sh
  su -c "/data/adb/ap/bin/kpatch <SUPERKEY> kpm load /path/to/usb_audio_zc.kpm"
  su -c "/data/adb/ap/bin/kpatch <SUPERKEY> kpm ctl0 usb_audio_zc status"
  ```

#### Runtime Control (`ctl0`)

```sh
# Query module & active slot state
kpatch kpm ctl0 usb_audio_zc status

# Override BEI URB window (6..15 ms) or reset to rate-adaptive auto (15/12/10 ms)
kpatch kpm ctl0 usb_audio_zc ms=12
kpatch kpm ctl0 usb_audio_zc ms=auto
```

### Option B: LKM (`.ko`, No `boot.img` Patching — Temp-Root / KSU LKM / Magisk)

Pick the `.ko` matching your kernel KMI (`uname -r`, e.g. `android14-6.1` for `6.1.*-android14-*`):

> [!NOTE]
> Standard Google GKI 2.0 kernels disable `CONFIG_MODULE_SIG_FORCE`, allowing unsigned `.ko` modules to load on stock kernels (including temp-root with a locked bootloader). If your OEM kernel enforces `CONFIG_MODULE_SIG_FORCE=y`, use Option A (KPM).

```sh
# Recommended: lkmloader (auto-patches vermagic & pre-resolves kallsyms, works even without kprobes)
su -c "/path/to/lkmloader /path/to/usb_audio_zc-android14-6.1.ko"

# Or via KernelSU / APatch built-in insmod
su -c "ksud insmod /path/to/usb_audio_zc-android14-6.1.ko"

# Or standard insmod (on matching vermagic + CONFIG_KPROBES=y; or pass kallsyms_addr=0x...)
su -c "insmod /path/to/usb_audio_zc.ko"
```

#### Runtime Control (`/sys/module/usb_audio_zc/parameters/`)

```sh
# Query module & active slot state (exact parity with KPM ctl0)
su -c "cat /sys/module/usb_audio_zc/parameters/status"

# Override BEI URB window (6..15 ms) or reset to rate-adaptive auto (15/12/10 ms)
su -c "echo 12 > /sys/module/usb_audio_zc/parameters/target_ms"
su -c "echo auto > /sys/module/usb_audio_zc/parameters/target_ms"

# Unload cleanly (refuses with -EBUSY while an audio stream is active)
su -c "rmmod usb_audio_zc"
```

---

## Userspace API

Include [`kpm_usb_audio_uapi.h`](kpm_usb_audio_uapi.h) and perform a two-step handshake on the `/dev/snd/pcmC*D*p` descriptor:

```c
#include "kpm_usb_audio_uapi.h"

/* 1. Before SNDRV_PCM_IOCTL_HW_PARAMS: arm coherent ring allocation */
struct snd_kpm_zc_info zc = {
    .magic       = KPM_ZC_MAGIC,
    .abi_version = KPM_ZC_ABI_VERSION,
    .op          = KPM_ZC_OP_INIT,
};
bool armed = (ioctl(pcm_fd, SNDRV_PCM_IOCTL_KPM_ZC, &zc) == 0) &&
             (zc.flags & KPM_ZC_FLAG_ARMED);

/* ... set HW_PARAMS, SW_PARAMS, mmap DATA, and call PREPARE ... */

/* 2. After SNDRV_PCM_IOCTL_PREPARE: query active flags & map status/control */
if (armed) {
    zc.op = KPM_ZC_OP_QUERY;
    if (ioctl(pcm_fd, SNDRV_PCM_IOCTL_KPM_ZC, &zc) == 0 &&
        (zc.flags & KPM_ZC_FLAG_MMAP_SYNC)) {
        const volatile struct snd_pcm_mmap_status *st =
            mmap(NULL, zc.page_size, PROT_READ, MAP_SHARED,
                 pcm_fd, SNDRV_PCM_MMAP_OFFSET_STATUS_NEW);
        volatile struct snd_pcm_mmap_control *ct =
            mmap(NULL, zc.page_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                 pcm_fd, SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW);
    }
}
```

<details>
<summary><b>UAPI Flags &amp; Fields (<code>kpm_usb_audio_uapi.h</code>)</b></summary>

<br>

| Identifier | Description |
| :--- | :--- |
| `KPM_ZC_FLAG_ARMED` | Slot bound; coherent `SNDRV_DMA_TYPE_DEV` allocator armed |
| `KPM_ZC_FLAG_ACTIVE` | Hardware Zero-Copy Isochronous TRB engine active |
| `KPM_ZC_FLAG_COHERENT` | Hardware cache-coherent DMA verified via `PAR_EL1` |
| `KPM_ZC_FLAG_MMAP_SYNC` | `STATUS_NEW` & `CONTROL_NEW` shared pages available for `mmap` |
| `KPM_ZC_FLAG_BEI_DEEP` | Coalesced `DATA OUT` xHCI `TRB_BEI` queue active |
| `KPM_ZC_FLAG_SYNC_DEEP` | Coalesced `SYNC IN` telescoping UAC2 feedback active |
| `KPM_ZC_FLAG_LKM` | Loaded via Linux LKM (`.ko`); cleared when loaded via KPM (`.kpm`) |
| `page_size` | Kernel `PAGE_SIZE` (`4096` or `16384`) |
| `queue_frames` | Maximum in-flight PCM frames across active `DATA OUT` URBs |
| `rewind_guard_frames` | Recommended minimum `SNDRV_PCM_IOCTL_REWIND` guard (`3 × URB`) |

</details>

---

## Building

Both targets compile from the exact same shared core (`usb_audio_zc_core.c` + `kpm_scanner.h`):

```bash
# 1. Universal KPM (requires Android NDK r26+/r28c)
make          # Build freestanding usb_audio_zc.kpm
make check    # Inspect ELF sections, relocations & undefined KP symbols

# 2. Linux LKM (.ko, requires matching kernel build tree or DDK container)
make lkm KDIR=/path/to/kernel/out

# 3. Host verification suite (4-kernel scanner, AArch64 inline-hook relocator & Zero-Copy sim)
make test
```

## Repository Layout

| File | Role |
| :--- | :--- |
| [`usb_audio_zc_core.c`](usb_audio_zc_core.c) | Shared EL1 Zero-Copy DMA, Lock-Free Mmap Sync & BEI engine (platform-agnostic) |
| [`kpm_scanner.h`](kpm_scanner.h) | Self-verifying AArch64 live-kernel struct offset decoder & `AT S1E1R` translator |
| [`kpm_usb_audio_uapi.h`](kpm_usb_audio_uapi.h) | Shared EL0/EL1 `SNDRV_PCM_IOCTL_KPM_ZC` UAPI contract |
| [`zc_platform.h`](zc_platform.h) | 7-primitive compile-time platform interface (`KPM` vs `LKM`) |
| [`kpm_usb_audio.c`](kpm_usb_audio.c) / [`kp_sdk.h`](kp_sdk.h) / [`kpm_usb_audio.lds`](kpm_usb_audio.lds) | Universal freestanding `.kpm` entry & linker script |
| [`lkm_entry.c`](lkm_entry.c) / [`lkm_core.c`](lkm_core.c) / [`lkm_inline_hook.h`](lkm_inline_hook.h) / [`Kbuild`](Kbuild) | Dual-TU CFI-safe `.ko` adapter & native `aarch64_insn_patch_text` inline hook |
| [`test_scanner.c`](test_scanner.c) | Host 4-kernel ELF scanner, 88-prologue inline-hook & Zero-Copy simulation suite |
| [`.github/workflows/build.yml`](.github/workflows/build.yml) | Dual CI building universal `.kpm` + Android GKI `5.10`–`6.18` `.ko` matrix |

## License

[GNU General Public License v2.0](LICENSE)
