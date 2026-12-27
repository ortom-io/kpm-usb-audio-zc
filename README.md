# kpm-usb-audio-zc (`usb_audio_zc.kpm`)

An optional freestanding **ARM64 EL1 KernelPatch Module (`.kpm`)** engineered for [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine) to take Android USB DAC audio playback to the physical hardware limit: **0-byte kernel PCM copying**, **0 steady-state ALSA `SYNC_PTR` syscalls**, **error-diffused telescoping UAC2 `16.16` feedback integration** (`0`-bit clock drift & `0` Fractional-PLL FIFO hunting), and **single-segment-native `133.3 IRQ/s` xHCI BEI interrupt coalescing** (`15.5×` fewer wakeups than stock Android GKI with `0` xHCI hardirq hooks).

A **single compiled `usb_audio_zc.kpm` binary** loads without recompilation across **KPatch-Next**, **APatch / KernelPatch (0.11–0.14+)**, and **SukiSU-Ultra / ReSukiSU**, and dynamically resolves kernel struct layouts at load time across Android ARM64 kernels **`5.10` / `5.15` / `6.1` / `6.6` / `6.12+`** (both `4 KB` and `16 KB` page kernels).

> **Fail-Closed & 100% Optional:** `usb_audio_zc.kpm` activates **exclusively** for playback streams that perform the explicit `SNDRV_PCM_IOCTL_KPM_ZC` handshake (such as `tinyplay` from [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine)). System Android audio, Qualcomm ADSP secondary USB offload (`xhci-sec`), capture streams, and I2S/internal codecs remain completely untouched. If the module is not loaded—or if any load-time verification check fails—userspace seamlessly falls back to standard mmap streaming with zero overhead.

---

## Technical Architecture

Stock Linux `snd-usb-audio` + `xhci-hcd` on Android GKI introduces three kernel bottlenecks even when userspace sleeps for multi-second ALSA periods:

1. **`vmalloc` double buffering + `copy_to_urb()` (`memcpy`) in `HI_SOFTIRQ`:** `snd_usb_use_vmalloc = true` forces `prepare_playback_urb()` to copy every PCM microframe out of `runtime->dma_area` into separate `usb_alloc_coherent` URB buffers every 1–6 ms.
2. **Blocked `STATUS_NEW` / `CONTROL_NEW` mmap on ARM64:** `snd_pcm_mmap()` returns `-ENXIO` for status/control pages on non-x86 architectures, forcing userspace to issue `SNDRV_PCM_IOCTL_SYNC_PTR` syscalls and acquire `snd_pcm_stream_lock_irq`.
3. **Audible-band xHCI IRQ storm (`166–2070 IRQ/s`):** `sound/usb/card.h` clamps `MAX_PACKS_HS = 48` (6 ms) and `1 << syncinterval` (1–4 ms), firing GICv3 interrupts directly inside the `1–2 kHz` audible sensitivity peak and polluting shared USB Type-C VBUS/GND rails on bus-powered DACs.

`usb_audio_zc.kpm` eliminates all three bottlenecks in EL1 through four synergistic subsystems:

* **1. Hardware Zero-Copy Coherent Isochronous DMA Ring (`SNDRV_DMA_TYPE_DEV` + 1 Tail Page):**
  Replaces the `vmalloc` buffer with a contiguous SMMU/IOMMU-mapped `dma_alloc_coherent` ring (`buffer_bytes + PAGE_SIZE`). `hook_prepare_playback_urb()` points `urb->transfer_dma` directly at `ring_dma` and computes per-microframe `iso_frame_desc[i].offset` in a register-only `16.16` UAC2 feedback phase loop while preserving continuous `ep->phase` / `ep->sample_accum` across silent → active and pause → resume transitions. On `dma-coherent` SoCs (e.g. Qualcomm DWC3 + SMMU), xHCI snoops PCM frames directly from CPU L2/L3 cache; on non-coherent SoCs, `dma_mmap_coherent` transparently maps Write-Combining (`Normal-NC`) memory. Only the single `< 1 KB` packet straddling the ring wrap boundary (once every several seconds) is spliced into the coherent tail page.
* **2. Persistent Zero-UAF `STATUS_NEW` / `CONTROL_NEW` Coherent Mmap Pages:**
  Preallocates persistent page-aligned status (RO) and control (RW) pages per slot and maps them via `remap_pfn_range`, enabling pure single-instruction ARM64 `stlr` (`appl_ptr`) and `ldar` (`hw_ptr`) synchronization with zero `SYNC_PTR` syscalls and zero stream spinlock contention.
* **3. Offset-Free 6.x `lowlatency_playback` Neutralization:**
  Keeps autonomous `HI_SOFTIRQ` URB retirement/resubmission active on 6.1+ kernels without requiring `.ack` syscall wakeups.
* **4. Single-Segment-Native Rate-Adaptive BEI + Error-Diffused Telescoping UAC2 Feedback:**
  Coalesces both `DATA OUT` and explicit `SYNC IN` UAC2 feedback URBs into a 2-URB hardware `TRB_BEI` ping-pong queue (`≤ 240` Transfer TRBs and `≤ 192` Event TRBs—fitting 100% natively inside a single 4 KB xHCI segment with **0 invasive `xhci_irq` hardirq hooks**, **0 dynamic Transfer Ring `Link TRB` expansions**, and **100% deterministic boot/hot-plug behavior**):
  * **`44.1 – 96 kHz`:** `15.0 ms` (`2 × 120` DATA packets, `66.67 Hz` DATA + `66.67 Hz` SYNC = **`133.33 IRQ/s` total**), keeping single-crystal Fractional-PLL USB bridges (e.g. ComTrue CT7601, Savitech SA9312) strictly inside their static-PLL zero-jitter SRAM FIFO deadband.
  * **`176.4 – 192 kHz`:** `12.0 ms` (`2 × 96` DATA packets = **`166.67 IRQ/s`**), matching 2× faster DAC SRAM FIFO drain.
  * **`352.8 – 768 kHz`:** `10.0 ms` (`2 × 80` DATA packets = **`200.00 IRQ/s`**), matching 4×–8× faster DAC SRAM FIFO drain.
  * **1:1 `syncinterval` Lockstep & Glitch-Immune Telescoping Integrator:** Snaps `DATA` microframe span to an exact integer multiple of `1 << syncinterval` (`0 Hz` VBUS beat-frequency intermodulation across `0.25–8 ms` `bRefresh` DACs) and integrates **all** coalesced feedback packets around a branchless `median-of-3` outlier-immune reference with sub-LSB remainder carry—rejecting single-packet USB/Tenor spikes even on the final slot while canceling USB 2.0 SOF edge jitter (`δ_N − δ_0`) and `44.1 kHz` `.2`-LSB (`0x58333.33..`) decimation aliasing to exact zero (`0.000`-bit cumulative drift).
* **5. Microarchitectural EL1 Hot-Path & Cache-Line Engineering:**
  Packs all steady-state `HI_SOFTIRQ` code into a single `3,024 B` 64B-aligned `.text.hot` region (**1 single `4 KB` iTLB page**, with frameless `0`-stack fast-exit dispatchers and a `44 B` `< 1`-cache-line `usb_put_urb` pass-through), collapses all module state into a single `[xRt, #uimm12]` base-addressed `g_rt` with a **`5`-cache-line (`320 B`) L1D `HI_SOFTIRQ` working set** and isolated cold lock line (`0` false sharing), and builds `120`-packet Async TRB descriptors in a **15-instruction (`60 B`, `< 1` L1I line) unswitched 2×-unrolled register-only loop** (`7.5` insns & `0.5` branches/packet, `0` stack accesses).

---

## Compatibility

| Layer | Supported Targets |
| :--- | :--- |
| **Root / KPM Loaders** | **KPatch-Next** (standalone or with KernelSU-Next), **APatch**, **KernelPatch `0.11`–`0.14+`**, **SukiSU-Ultra**, **ReSukiSU** |
| **Architecture & Security** | `arm64-v8a` (`EM_AARCH64` `ET_REL`), Clang **KCFI / CFI jump-tables** (`.cfi_jt`), **ARMv8.5 BTI**, **Shadow Call Stack** (`-ffixed-x18`), `-mgeneral-regs-only` |
| **Kernel Versions** | Android GKI & custom OSS ARM64 kernels **`5.10`**, **`5.15`**, **`6.1`**, **`6.6`**, **`6.12`**, **`6.14–6.18+`** (`4 KB` and `16 KB` `PAGE_SIZE`, including `6.10+` `*_noprof` allocators and `6.14+` `ep->max_urb_packs`) |
| **USB Controllers & DACs** | Auto-verifies `xhci-hcd` for hardware `TRB_BEI` (gracefully preserving stock packet counts on legacy `dwc2`/`musb`/`ehci` while keeping Zero-Copy + Mmap Sync); supports UAC1 / UAC2 Asynchronous (`16.16` / `10.14`), Adaptive, Synchronous, Implicit Feedback, `skip_packets` / Tenor quirks, and `usbmon` waveform capture |

Instead of brittle hardcoded `struct` definitions or `ANDROID_VENDOR_DATA` guesses, [`kpm_scanner.h`](kpm_scanner.h) disassembles the running kernel's own machine instructions (`snd_pcm_mmap`, `copy_to_urb`, `prepare_playback_urb`, `retire_playback_urb`, `snd_usb_endpoint_set_params`, etc.) at module init and cross-checks `PAGE_SHIFT` against hardware `TCR_EL1.TG1`. If any offset cannot be proven 100%, initialization aborts cleanly (`fail-closed`).

### Measured Hardware Results (Qualcomm SM7435 `5.10.226` + MOONDROP Dawn Pro)

| Metric | Stock Kernel | With `usb_audio_zc.kpm` |
| :--- | :--- | :--- |
| **`copy_to_urb()` PCM `memcpy` in `HI_SOFTIRQ`** | 100% of audio stream | **0 bytes** (SMMU L2/L3 cache snoop; `< 40 B` tail splice once per ~5.94 s wrap) |
| **Steady-state `SNDRV_PCM_IOCTL_SYNC_PTR`** | Every period wakeup | **0 syscalls** (single user `stlr` / `ldar` on coherent `CONTROL_NEW` / `STATUS_NEW`) |
| **`GICv3: xhci-hcd` Interrupt Rate (`44.1–96 kHz`)** | `~2,070 IRQ/s` | **`133.33 IRQ/s`** (`66.67 Hz` 1:1 DATA/SYNC lockstep, `99.93%` CPU WFI sleep, `0` hardirq hooks) |
| **UAC2 `16.16` Feedback Precision & Loop Lag** | `1 ms` raw SOF jitter | **Telescoping 15-pkt integral (`0`-bit drift, `30 ms` static-PLL deadband)** |
| **Seek / Pause Rewind Guard (`44.1 kHz` UAC2)** | Stock ring | **`~46 ms`** (`2,048` frames) |

---

## Installation & Usage

Download `usb_audio_zc.kpm` from [**Releases**](../../releases) (or build from source below).

### 1. KPatch-Next (with KernelSU-Next / Magisk)
* **Persistent auto-load on boot:** copy `usb_audio_zc.kpm` into `/data/adb/kp-next/kpm/` with `0644` permissions:
  ```sh
  su -c 'mkdir -p /data/adb/kp-next/kpm && cp usb_audio_zc.kpm /data/adb/kp-next/kpm/usb_audio_zc.kpm && chmod 0644 /data/adb/kp-next/kpm/usb_audio_zc.kpm'
  ```
* **Manual hot-load / status / unload via CLI:**
  ```sh
  KPATCH=/data/adb/modules/KPatch-Next/bin/kpatch
  su -c "$KPATCH kpm load /data/adb/kp-next/kpm/usb_audio_zc.kpm"
  su -c "$KPATCH kpm list"
  su -c "$KPATCH kpm ctl0 usb_audio_zc status"
  ```

### 2. APatch / SukiSU-Ultra / ReSukiSU
* **Via Manager UI:** Open **APatch** or **SukiSU / ReSukiSU** → **KPM (KernelPatch Modules)** tab → tap **Load / Embed** and select `usb_audio_zc.kpm`.
* **Via `kpatch` CLI (using your SuperKey):**
  ```sh
  su -c "/data/adb/ap/bin/kpatch <SUPERKEY> kpm load /path/to/usb_audio_zc.kpm"
  su -c "/data/adb/ap/bin/kpatch <SUPERKEY> kpm ctl0 usb_audio_zc status"
  ```

### 3. Runtime Control (`ctl0`)
Query live state or override the BEI coalescing window (`auto` = rate-adaptive `15/12/10 ms`, or explicit `6..15` ms; takes effect on the next `snd_pcm_prepare` / track start):

```sh
# Query module & active slot configuration
kpatch kpm ctl0 usb_audio_zc status

# Force a specific URB BEI duration in milliseconds (6..15)
kpatch kpm ctl0 usb_audio_zc ms=12

# Restore default rate-adaptive profile (15 ms <=96k, 12 ms <=192k, 10 ms >192k)
kpatch kpm ctl0 usb_audio_zc ms=auto
```

> **Safe Unload Note:** `kpm unload usb_audio_zc` succeeds cleanly whenever no audio stream is actively open (`active == 0`), regardless of whether a USB OTG DAC is currently connected.

---

## Userspace Integration (`kpm_usb_audio_uapi.h`)

Userspace players (such as [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine)) include [`kpm_usb_audio_uapi.h`](kpm_usb_audio_uapi.h) and execute a 2-step handshake on the open ALSA `/dev/snd/pcmC*D*p` file descriptor:

1. **Before `SNDRV_PCM_IOCTL_HW_PARAMS` (`KPM_ZC_OP_INIT`):**
   ```c
   struct snd_kpm_zc_info zc = {
       .magic = KPM_ZC_MAGIC,
       .abi_version = KPM_ZC_ABI_VERSION,
       .op = KPM_ZC_OP_INIT,
   };
   if (ioctl(pcm_fd, SNDRV_PCM_IOCTL_KPM_ZC, &zc) == 0 &&
       (zc.flags & KPM_ZC_FLAG_ARMED)) {
       /* Optional: mmap SNDRV_PCM_MMAP_OFFSET_STATUS_NEW (PROT_READ)
        * and SNDRV_PCM_MMAP_OFFSET_CONTROL_NEW (PROT_READ | PROT_WRITE)
        * of length zc.page_size for syscall-free stlr/ldar pointer sync. */
   }
   ```
   When armed, `hw_params` automatically allocates a coherent `SNDRV_DMA_TYPE_DEV` ring + tail page, mapped into userspace via normal `SNDRV_PCM_MMAP_OFFSET_DATA`.
2. **After `SNDRV_PCM_IOCTL_PREPARE` (`KPM_ZC_OP_QUERY`):**
   Queries `zc.flags` (`KPM_ZC_FLAG_ACTIVE`, `KPM_ZC_FLAG_COHERENT`, `KPM_ZC_FLAG_MMAP_SYNC`, `KPM_ZC_FLAG_BEI_DEEP`, `KPM_ZC_FLAG_SYNC_DEEP`) along with `zc.queue_frames` and `zc.rewind_guard_frames` (`3 × URB` DMA safety horizon for `SNDRV_PCM_IOCTL_REWIND` / fade-out).

---

## Building & Multi-Kernel Verification

### Prerequisites
* **Android NDK** (`r26+` / `r28c` recommended) — auto-detected from `NDK_PATH`, `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`, or standard SDK paths (`~/Android/Sdk/ndk`, `/opt/android-ndk*`).
* Host `cc` (GCC or Clang) for the userland AArch64 scanner & DMA/ERST simulator test suite.

### Build Commands
```bash
# Compile freestanding usb_audio_zc.kpm
make

# Inspect ELF sections, relocations, and undefined KP symbols
make check

# Run multi-kernel AArch64 instruction scanner + Zero-Copy DMA & telescoping SYNC simulator
make test
```

---

## License

Licensed under the **GNU General Public License v2.0** ([`LICENSE`](LICENSE)), matching the Linux kernel and KernelPatch module ABI.
