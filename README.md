<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="usb_audio_zc.kpm — Hardware Zero-Copy USB Audio, Lock-Free ALSA Mmap & Telescoping xHCI BEI" src="assets/banner-dark.svg" width="100%">
</picture>

<br>

[![Latest Release](https://img.shields.io/github/v/release/ortom-io/kpm-usb-audio-zc?style=flat-square&logo=github&label=release&color=238636)](https://github.com/ortom-io/kpm-usb-audio-zc/releases/latest)
[![Architecture](https://img.shields.io/badge/arch-ARM64%20EL1-1f6feb?style=flat-square&logo=arm&logoColor=white)](#compatibility-matrix)
[![Linux Kernels](https://img.shields.io/badge/kernel-5.10%20--%206.18%2B%20(4K%20%2F%2016K)-8957e5?style=flat-square&logo=linux&logoColor=white)](#4-self-verifying-live-aarch64-instruction-decoder)
[![Loaders](https://img.shields.io/badge/KPM-KPatch--Next%20%C2%B7%20APatch%20%C2%B7%20SukiSU-0e7490?style=flat-square)](#quick-start--installation)
[![License](https://img.shields.io/badge/license-GPL--2.0-d29922?style=flat-square)](LICENSE)

**Freestanding ARM64 EL1 KernelPatch Module (`.kpm`) that eliminates kernel PCM copying, steady-state ALSA syscalls, and audible-band USB interrupt storms for bit-perfect USB DAC playback on Android.**

[Why It Exists](#why-it-exists) · [Telemetry](#measured-telemetry) · [Architecture](#core-el1-architecture) · [Compatibility](#compatibility-matrix) · [Quick Start](#quick-start--installation) · [Userspace ABI](#userspace-integration-uapi) · [Build & Verify](#building--verification)

</div>

---

> [!IMPORTANT]
> **Strictly Opt-In, Fail-Closed & Zero System Side Effects**
> `usb_audio_zc.kpm` activates **only** for USB playback substreams that perform an explicit `SNDRV_PCM_IOCTL_KPM_ZC` handshake (such as [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine)). Standard Android `AudioFlinger` streams, voice calls, Qualcomm ADSP secondary USB offload (`xhci-sec`), capture devices, and internal I2S codecs pass straight through untouched in `0` stack bytes. One prebuilt `.kpm` binary runs without recompilation across **Linux `5.10` – `6.18+`** (`4 KB` and `16 KB` pages).

---

## Why It Exists

Even when an audiophile userspace player pins a dedicated CPU core, locks memory, and sleeps in multi-second ALSA periods, stock Linux `snd-usb-audio` + `xhci-hcd` on Android GKI remains bottlenecked inside EL1 by three structural limitations:

1. **Double-Buffered `vmalloc` + `HI_SOFTIRQ` `memcpy`:** `snd_usb_use_vmalloc = true` allocates `runtime->dma_area` via `vmalloc_user()` with no contiguous DMA address, forcing `prepare_playback_urb()` to copy 100% of the PCM stream via `copy_to_urb()` into separate `usb_alloc_coherent` URB buffers every 1–6 ms.
2. **Disabled `STATUS_NEW` / `CONTROL_NEW` Mmap on ARM64:** `snd_pcm_mmap()` returns `-ENXIO` for ALSA status/control pages on non-x86 kernels, forcing userspace to issue `SNDRV_PCM_IOCTL_SYNC_PTR` syscalls and contend on `snd_pcm_stream_lock_irq`.
3. **Audible-Band `1–2 kHz` xHCI Interrupt Storm:** `sound/usb/card.h` clamps `MAX_PACKS_HS = 48` (6 ms) and `1 << syncinterval` (1–4 ms), firing `~2,070` GICv3 interrupts/sec directly inside the human hearing sensitivity peak and injecting CPU wakeup rail ripple onto shared USB Type-C `VBUS`/`GND` lines of bus-powered DACs.

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-light.svg">
  <img alt="Stock Android GKI vs usb_audio_zc.kpm Data Path" src="assets/pipeline-dark.svg" width="100%">
</picture>
</div>

---

## Measured Telemetry

Verified on live hardware (**Qualcomm Snapdragon 7s Gen 2 / SM7435**, Android GKI `5.10.226`, DWC3 + `qcom,iommu-dma` coherent SMMU) driving a bus-powered **MOONDROP Dawn Pro** (ComTrue CT7601 USB bridge + dual Cirrus Logic CS43131, UAC2 Asynchronous `16.16` feedback), and cross-validated across **32.14M simulated packets** and **4 real Android `vmlinux` images (`5.10` – `6.12`)**:

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/telemetry-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/telemetry-light.svg">
  <img alt="Measured Hardware Telemetry" src="assets/telemetry-dark.svg" width="100%">
</picture>
</div>

| Metric | Stock Android GKI | With `usb_audio_zc.kpm` | Impact |
| :--- | :--- | :--- | :--- |
| **`HI_SOFTIRQ` PCM `copy_to_urb()`** | `100%` of audio bytes copied | **`0 Bytes`** steady-state (`< 40 B` once per `~5.94 s` wrap) | **Zero kernel PCM `memcpy`** |
| **Steady-State `IOCTL_SYNC_PTR`** | Every period wakeup | **`0 Syscalls`** (single user `stlr` / `ldar`) | **Lock-free EL0 ↔ EL1 sync** |
| **`GICv3: xhci-hcd` Interrupt Rate** | `~2,070 IRQ/s` (`480 µs` cadence) | **`133.33 IRQ/s`** (`66.67 Hz` DATA + `66.67 Hz` SYNC) | **`15.5×` fewer wakeups (`99.93%` WFI)** |
| **UAC2 `16.16` `freqm` Jitter** | Raw `1 ms` SOF edge noise (`1.00×`) | **15-pkt telescoping boxcar + `median-of-3`** | **`14.8×` lower jitter · `0.000`-bit drift** |
| **EL1 120-Packet TRB Builder** | 120 spinlocks + `memcpy` + MMIO `MFINDEX` | **`56.8 ns` / `15 ms` URB** (`7.5` insns & `0.5` br/pkt) | **`0.00038%` of one CPU core** |
| **EL1 Hot Code & Data Footprint** | Scattered across kernel pages | **`3,000 B` `.text.hot` (`1` iTLB page) · `320 B` (`5` L1D lines)** | **Zero iTLB / false-sharing stalls** |
| **Seek / Pause Rewind Horizon** | Stock buffer | **`~46.4 ms`** (`2,048` frames @ `44.1 kHz`) | **Instant click-free crossfade seek** |

---

## Core EL1 Architecture

### 1. Hardware Zero-Copy Coherent Isochronous Ring
During `snd_pcm_lib_malloc_pages()`, `usb_audio_zc.kpm` transparently upgrades armed playback substreams from `vmalloc_user()` to a contiguous SMMU/IOMMU-mapped `SNDRV_DMA_TYPE_DEV` allocation (`ALIGN_PAGE(buffer_bytes) + PAGE_SIZE`) bound to the USB host controller's `sysdev`:

* **Direct Isochronous TRB Addressing:** `xhci_queue_isoc_tx()` never dereferences `urb->transfer_buffer`; it programs hardware Transfer TRBs directly from `urb->transfer_dma + iso_frame_desc[i].offset`. Our `prepare_playback_urb` hook binds `urb->transfer_dma = slot->ring_dma` (and mirrors `urb->transfer_buffer = slot->ring_vaddr` for `usbmon` / PIO parity) while advancing per-microframe offsets in registers.
* **Hardware Stage-1 MMU Coherence Proof (`AT S1E1R` → `PAR_EL1`):** Queries the ARMv8 hardware MMU directly (including 52-bit `ARMv8.2-LPA` physical addresses) to verify the allocated ring's `MAIR_EL1` memory attributes (`Inner/Outer Write-Back` cache-coherent SMMU snoop vs `Normal-NC` Write-Combining).
* **4 KB Coherent Wrap-Tail Splice:** Only the single `< 1 KB` 125-µs microframe straddling the end of the ring buffer (once every ~6 seconds on a 1 MiB ring) is spliced into the dedicated trailing coherent page (`ring_vaddr + buffer_bytes`), followed by an Outer-Shareable store barrier (`dmb oshst`).
* **Retirement-Driven `hw_ptr` Accounting:** `retire_playback_urb` advances `subs->hwptr_done` and triggers `snd_pcm_period_elapsed()` strictly *after* xHCI completes DMA transmission of the URB, preventing premature period overwrites and eliminating uncached PCIe/AXI `MFINDEX` register reads.

### 2. Lock-Free `STATUS_NEW` / `CONTROL_NEW` Coherent Mmap
* Preallocates persistent, zero-UAF page-aligned `snd_pcm_mmap_status` and `snd_pcm_mmap_control` pages per slot at module load and maps them via `remap_pfn_range` (`STATUS_NEW` strictly Read-Only with `VM_MAYWRITE` cleared to block `mprotect(PROT_WRITE)`; `CONTROL_NEW` Read-Write).
* Userspace publishes `appl_ptr` via one `stlr` instruction and reads `state` / `hw_ptr` via `ldar`—zero `SNDRV_PCM_IOCTL_SYNC_PTR` syscalls and zero `snd_pcm_stream_lock_irq` acquisitions across multi-hour playback.
* On Linux `6.1+`, neutralizes `lowlatency_playback` without struct-offset assumptions by temporarily bumping `stop_threshold` by `+1` across `snd_usb_pcm_prepare()` (`in_free_wheeling_mode()`), keeping `HI_SOFTIRQ` URB resubmission 100% autonomous without `.ack` syscalls.

### 3. Single-Segment-Native Rate-Adaptive BEI & Telescoping UAC2 Feedback
Standard xHCI Transfer and Event Rings allocate **256 TRBs (one 4 KB segment)** per ring. Rather than hooking `xhci_irq` hardirq handlers or mutating live controller ERST tables, `usb_audio_zc.kpm` operates at the exact mathematical ceiling of native single-segment xHCI hardware **`TRB_BEI` (Block Event Interrupt)** coalescing:

| Sample Rate Tier | URB Window | Ping-Pong Queue (`DATA OUT`) | Total xHCI Wakeup Rate | Physical Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **`44.1 – 96 kHz`** | **`15.0 ms`** | `2 × 120` pkts (`240 < 255` TRBs) | **`133.33 IRQ/s`** (`66.67 Hz` × 2) | Holds single-crystal Fractional-PLL bridges (CT7601, SA9312) inside static-PLL zero-jitter deadband |
| **`176.4 – 192 kHz`** | **`12.0 ms`** | `2 × 96` pkts (`192 < 255` TRBs) | **`166.67 IRQ/s`** (`83.33 Hz` × 2) | Scales with `2×` faster on-chip DAC SRAM FIFO drain |
| **`352.8 – 768 kHz`** | **`10.0 ms`** | `2 × 80` pkts (`160 < 255` TRBs) | **`200.00 IRQ/s`** (`100.0 Hz` × 2) | Scales with `4×–8×` faster DAC SRAM FIFO drain (`0/0` underruns down to `1.0 ms` FIFOs at `±500 ppm`) |

* **1:1 `syncinterval` Microframe Lockstep:** Snaps `DATA` packet count to an exact integer multiple of `1 << (syncinterval - datainterval)` across `bRefresh = 1..6` (`0.25–8 ms`), eliminating asynchronous `DATA`/`SYNC` beat-frequency intermodulation on shared `VBUS`/`GND` rails.
* **Outlier-Immune Telescoping `16.16` Integrator:** Coalesces inbound explicit UAC2 feedback packets into `2 × 256 B` slices at the top of the kernel-only tail page. On completion, anchors a branchless 6-instruction **`median-of-3`** reference (rejecting single-packet EMI / Tenor `±0x10000` spikes even on the final packet `k = N - 1`), integrates all valid in-window packets, and carries `(sum + rem) % cnt` into the next URB—canceling telescoping USB 2.0 SOF edge jitter `(δ_N - δ_0)` and `.2`-LSB `44.1 kHz` (`0x58333.33..`) truncation drift to **exact `0.000`-bit cumulative phase error**.

### 4. Self-Verifying Live AArch64 Instruction Decoder
Android vendor kernels frequently alter `struct snd_pcm_substream`, `struct snd_pcm_runtime`, `struct snd_usb_substream`, and `struct snd_usb_endpoint` via `ANDROID_VENDOR_DATA` padding, KCFI jump tables, and LTS backports (such as Linux `6.14+` inserting `ep->max_urb_packs`).

[`kpm_scanner.h`](kpm_scanner.h) contains **zero hardcoded struct definitions and requires neither BTF nor DWARF**:
* Disassembles 17 live kernel functions at `KPM_INIT` (`snd_pcm_mmap`, `copy_to_urb`, `prepare_playback_urb`, `retire_playback_urb`, `snd_usb_endpoint_set_params`, `usb_hcd_get_frame_number`, etc.), tracking register dataflow and decoding `ldr`/`str`/`add`/`ubfx` immediates directly from running `.text`.
* Transparently unwraps Clang CFI jump-table stubs (`.cfi_jt`) and ARMv8.5 `BTI c/j/jc` landing pads, handles Linux `6.10+` `*_noprof` allocator renames, and cross-checks decoded `PAGE_SHIFT` against hardware `TCR_EL1.TG1`.
* If any of the 48 structural invariants cannot be proven 100%, `usb_audio_zc_init()` aborts cleanly (`-EINVAL`) before installing a single hook.

### 5. Microarchitectural EL1 Assembly & Cache-Line Engineering

<details>
<summary><b>View EL1 Hot-Path Memory Map, Disassembly Metrics & C11 Aliasing Guarantees</b></summary>

<br>

* **Single-Page `.text.hot` Packing (`3,000 B` ≤ `4,096 B`):** Custom linker script ([`kpm_usb_audio.lds`](kpm_usb_audio.lds)) packs all steady-state `HI_SOFTIRQ` entry points at 64B alignment into the first `3,000 B` of `.text` (**1 single `4 KB` iTLB entry**), isolating cold scanner, `ioctl`, `prepare`, `close`, and `ctl0` code (`> 22 KB`) completely out of hot instruction cache lines:
  * `hook_usb_free_urb` (`44 B`, `< 1` L1I line): 8-instruction frameless (`0`-stack) `kref > 1` fast pass-through for system-wide `usb_put_urb()` calls; `kref == 1` teardown is cold-split into `kpm_free_urb_final`.
  * `hook_prepare_playback_urb` (`116 B`), `hook_retire_playback_urb` (`108 B`), `hook_snd_complete_urb` (`308 B`): frameless (`0`-stack) dispatchers that tail-call `_zc` workers (`br`) without saving/restoring callee-saved registers on non-KPM streams.
* **Unswitched `2×`-Unrolled Register-Only Async TRB Loop (`60 B`, `< 1` L1I line):** Pre-verifies ring non-wrap once per URB (`99.75%` hit rate = `395/396` URBs on a 1 MiB ring) and emits 120 Isochronous packet descriptors in **15 AArch64 instructions** (`7.5` insns & `0.5` branches/packet, `0` stack spills, `1.83×` faster than general per-packet branching).
* **`5`-Cache-Line (`320 B`) `HI_SOFTIRQ` L1D Working Set & Zero False Sharing:**
  * `g_rt` Line 0 (`64 B`): `active_slots`, `ready`, and all 7 hot `HI_SOFTIRQ` function pointers—addressed via a single `[xRt, #uimm12]` base pointer (`0` per-field `ET_REL` `adrp` relocations inside `_zc` workers).
  * `g_rt.off` Line 0 (`64 B`): all 16 steady-state Async `HI_SOFTIRQ` decoded struct offsets.
  * `slot` Lines 0–2 (`192 B`): stream invariants + 32-byte power-of-two AoS `struct kpm_urb_state` (`lsl #5` indexing) packing both ping-pong BEI URBs (`data_urbs[0..1]`) into one 64B cache line, while `slot_lock` and `target_ms_override` sit on an isolated cold 64B line (`0x280`).
* **Strict Kernel ABI & C11 Hardening:** Compiled with `-ffreestanding -fno-builtin -fno-strict-aliasing -ffixed-x18 -mgeneral-regs-only -mno-outline-atomics`, `__attribute__((__may_alias__))` word primitives, clean non-overlapping `__restrict__` provenance, `0` `x18` (Shadow Call Stack) or FP/NEON register touches verified by `llvm-objdump -d`, and `0` findings under `-fsanitize=address,undefined`.

</details>

---

## Compatibility Matrix

| Layer | Verified Support |
| :--- | :--- |
| **KPM Loaders** | **KPatch-Next** (standalone or with KernelSU-Next / Magisk), **APatch**, **KernelPatch `0.11` – `0.14+`**, **SukiSU-Ultra**, **ReSukiSU** (supports both pointer-variable and direct-symbol `kallsyms_lookup_name` bridges) |
| **Kernel Versions** | Android GKI & custom OSS ARM64 **`5.10`**, **`5.15`**, **`6.1`**, **`6.6`**, **`6.12`**, **`6.14 – 6.18+`** |
| **Page Granularity** | **`4 KB`** (`TG1 = 2`) and **`16 KB`** (`TG1 = 1`) kernels (hardware-verified against `TCR_EL1.TG1`) |
| **Kernel Hardening** | Clang **CFI / KCFI** (`.cfi_jt`), **Full LTO**, **ARMv8.5 BTI**, **Shadow Call Stack** (`x18`), `CONFIG_MODVERSIONS`, `CONFIG_MODULE_SIG_FORCE`, `CONFIG_TRIM_UNUSED_KSYMS` |
| **USB Host Controllers** | **xHCI (`xhci-hcd` / DWC3 / SMMU):** full Zero-Copy + Mmap Sync + BEI Coalescing.<br>**Legacy HCDs (`dwc2`, `musb`, `ehci`):** auto-detected via `usb_hcd->driver`; enables Zero-Copy + Mmap Sync while preserving stock power-of-two URB packet counts. |
| **USB DAC Topologies** | UAC1 / UAC2 **Asynchronous** (`16.16` & `10.14` feedback, `bRefresh = 1..6`), **Adaptive**, **Synchronous**, **Implicit Feedback**, `skip_packets` startup quirks (e.g. Playback Design), Tenor outlier rejection, and `usbmon` capture. Automatically fails closed to stock path on DSD DoP / bit-reverse, UAC Format Type II, `tx_length_quirk`, or vendor DSP offload (e.g. Exynos ABOX). |

---

## Quick Start & Installation

Download the prebuilt universal `usb_audio_zc.kpm` binary from [**Latest Releases**](https://github.com/ortom-io/kpm-usb-audio-zc/releases/latest) (or [build from source](#building--verification)).

### Option A — KPatch-Next (KernelSU-Next / Magisk)

```sh
# 1. Install for persistent boot auto-load
su -c 'mkdir -p /data/adb/kp-next/kpm && \
       cp usb_audio_zc.kpm /data/adb/kp-next/kpm/usb_audio_zc.kpm && \
       chmod 0644 /data/adb/kp-next/kpm/usb_audio_zc.kpm'

# 2. Hot-load immediately without rebooting
KPATCH=/data/adb/modules/KPatch-Next/bin/kpatch
su -c "$KPATCH kpm load /data/adb/kp-next/kpm/usb_audio_zc.kpm"
su -c "$KPATCH kpm ctl0 usb_audio_zc status"
```

### Option B — APatch / SukiSU-Ultra / ReSukiSU

* **Manager UI:** Open **APatch** or **SukiSU-Ultra / ReSukiSU** → **KPM** tab → tap **Load** (or **Embed** for boot persistence) → select `usb_audio_zc.kpm`.
* **CLI (`kpatch`):**
  ```sh
  su -c "/data/adb/ap/bin/kpatch <SUPERKEY> kpm load /path/to/usb_audio_zc.kpm"
  su -c "/data/adb/ap/bin/kpatch <SUPERKEY> kpm ctl0 usb_audio_zc status"
  ```

### Live Telemetry & Runtime Control (`ctl0`)

Query active stream state or override the BEI coalescing window at runtime (`auto` = rate-adaptive `15 / 12 / 10 ms`, or explicit `6..15` ms; takes effect on the next `snd_pcm_prepare()` / track start):

```sh
# Inspect live module & active stream telemetry
kpatch kpm ctl0 usb_audio_zc status
# -> usb_audio_zc v1.2.4: ready=1 active=1 page=4096 target_ms=auto
# -> slot[0]: zc=1 coh=1 attr=0xff ms=15 data=2x120 sync=2x15

# Override URB BEI duration (6..15 ms) or restore rate-adaptive auto mode
kpatch kpm ctl0 usb_audio_zc ms=12
kpatch kpm ctl0 usb_audio_zc ms=auto
```

| `ctl0` Field | Meaning |
| :--- | :--- |
| `zc=1` | Hardware Zero-Copy Isochronous TRB engine active on this substream |
| `coh=1` (`attr=0xff`) | `PAR_EL1` verified Inner/Outer Write-Back hardware cache-coherent SMMU mapping (`0x44` = Write-Combining `Normal-NC`) |
| `ms=15` | Active URB BEI coalescing window in milliseconds (`15`, `12`, or `10` ms in `auto` mode) |
| `data=2x120` | `2` ping-pong `DATA OUT` URBs × `120` Isochronous microframes (`15.0 ms` each) |
| `sync=2x15` | `2` ping-pong `SYNC IN` feedback URBs × `15` packets (`1:1` lockstep with `DATA OUT`) |

> [!TIP]
> `kpm unload usb_audio_zc` transactionally restores all 11 inline hooks and frees persistent pages whenever no armed playback stream is open (`active=0`), even while a USB-C DAC remains plugged in.

---

## Userspace Integration (UAPI)

Audio engines integrate by including the self-contained header [`kpm_usb_audio_uapi.h`](kpm_usb_audio_uapi.h) and performing a two-phase handshake on the raw `/dev/snd/pcmC*D*p` file descriptor:

```c
#include "kpm_usb_audio_uapi.h"

/* 1. After open("/dev/snd/pcmC*D*p"), BEFORE SNDRV_PCM_IOCTL_HW_PARAMS:
 *    Arms SNDRV_DMA_TYPE_DEV coherent ring + tail-page allocation. */
struct snd_kpm_zc_info zc = {
    .magic       = KPM_ZC_MAGIC,
    .abi_version = KPM_ZC_ABI_VERSION,
    .op          = KPM_ZC_OP_INIT,
};
bool kpm_armed = (ioctl(pcm_fd, SNDRV_PCM_IOCTL_KPM_ZC, &zc) == 0) &&
                 (zc.flags & KPM_ZC_FLAG_ARMED);

/* ... configure SNDRV_PCM_IOCTL_HW_PARAMS, SW_PARAMS, mmap DATA, and PREPARE ... */

/* 2. AFTER SNDRV_PCM_IOCTL_PREPARE:
 *    Query active Zero-Copy / BEI parameters & map lock-free status/control pages. */
if (kpm_armed) {
    zc.op = KPM_ZC_OP_QUERY;
    if (ioctl(pcm_fd, SNDRV_PCM_IOCTL_KPM_ZC, &zc) == 0 &&
        (zc.flags & KPM_ZC_FLAG_MMAP_SYNC)) {
        const volatile struct snd_pcm_mmap_status *st =
            mmap(NULL, zc.page_size, PROT_READ, MAP_SHARED,
                 pcm_fd, SNDRV_PCM_MMAP_OFFSET_STATUS_NEW);
        volatile struct snd_pcm_mmap_control *ct =
            mmap(NULL, zc.page_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                 pcm_fd, SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW);

        /* Steady-state period commit (0 syscalls, 0 kernel spinlocks):
         *   __asm__ volatile("dmb oshst" ::: "memory");
         *   __atomic_store_n(&ct->appl_ptr, next_appl_ptr, __ATOMIC_RELEASE);
         *   snd_pcm_state_t state = __atomic_load_n(&st->state, __ATOMIC_ACQUIRE);
         */
    }
}
```

<details>
<summary><b>View Full <code>struct snd_kpm_zc_info</code> &amp; Flag Bitmask Reference</b></summary>

<br>

| Symbol / Field | Value / Type | Description |
| :--- | :--- | :--- |
| `SNDRV_PCM_IOCTL_KPM_ZC` | `_IOWR('A', 0x7e, ...)` | Handshake `ioctl` command (`-ENOTTY` when KPM is absent or on non-USB cards) |
| `KPM_ZC_FLAG_ARMED` | `1U << 0` | Substream bound to KPM slot; coherent ring allocator armed |
| `KPM_ZC_FLAG_ACTIVE` | `1U << 1` | Hardware Zero-Copy Isochronous TRB engine active for current `prepare` |
| `KPM_ZC_FLAG_COHERENT` | `1U << 2` | Hardware cache-coherent DMA confirmed via `PAR_EL1` (`Inner/Outer WB`) |
| `KPM_ZC_FLAG_MMAP_SYNC` | `1U << 3` | `STATUS_NEW` (`0x82000000`) & `CONTROL_NEW` (`0x83000000`) mmap enabled |
| `KPM_ZC_FLAG_BEI_DEEP` | `1U << 4` | Rate-adaptive `2 × URB` xHCI `TRB_BEI` `DATA OUT` queue active |
| `KPM_ZC_FLAG_SYNC_DEEP` | `1U << 5` | Coalesced `2 × URB` xHCI `TRB_BEI` `SYNC IN` telescoping feedback active |
| `zc.page_size` | `uint32_t` | Kernel `PAGE_SIZE` (`4096` or `16384`) for `STATUS_NEW` / `CONTROL_NEW` `mmap` |
| `zc.queue_frames` | `uint32_t` | Maximum in-flight PCM frames across queued `DATA OUT` URBs |
| `zc.rewind_guard_frames` | `uint32_t` | Minimum safe `SNDRV_PCM_IOCTL_REWIND` distance (`3 × URB` tight rate bound) |

</details>

---

## Building & Verification

### Prerequisites
* **Android NDK** (`r26+` / `r28c` recommended) — auto-detected from `NDK_PATH`, `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`, or `~/Android/Sdk/ndk`.
* Host C compiler (`cc`: GCC or Clang) for the userland multi-kernel ELF instruction scanner and closed-loop UAC2 DMA simulator.

### Commands

```bash
# Build freestanding usb_audio_zc.kpm
make

# Inspect ELF sections (.kpm.info/.init/.ctl0/.exit), RELA relocations & symbol table
make check

# Run 4-kernel AArch64 instruction scanner + 32.14M-packet Zero-Copy & telescoping SYNC test suite
make test
```

### Repository Layout

```text
kpm-usb-audio-zc/
├── assets/                # Adaptive Dark/Light vector architecture & telemetry SVGs
├── kpm_usb_audio.c        # EL1 hooks, Zero-Copy TRB engine, telescoping SYNC & ctl0 interface
├── kpm_scanner.h          # Self-verifying live AArch64 machine-code offset decoder (5.10..6.18+)
├── kpm_usb_audio_uapi.h   # Shared fixed-width EL0/EL1 ioctl & mmap ABI header
├── kp_sdk.h               # Universal freestanding KPM SDK header (KPatch-Next / APatch / SukiSU)
├── kpm_usb_audio.lds      # 64B-aligned .text.hot single-iTLB-page ET_REL linker script
├── test_scanner.c         # Multi-vmlinux DWARF verifier, UAC2 closed-loop simulator & benchmark
└── Makefile               # Reproducible NDK Clang freestanding build
```

---

## License

Released under the **GNU General Public License v2.0** ([`LICENSE`](LICENSE)), matching the Linux kernel and KernelPatch module ABI.
