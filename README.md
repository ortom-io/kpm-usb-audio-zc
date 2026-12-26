# kpm-usb-audio-zc (`usb_audio_zc.kpm`)

An optional freestanding **ARM64 EL1 KernelPatch Module (`.kpm`)** engineered for [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine) to take Android USB DAC audio playback to the physical hardware limit: **0-byte kernel PCM copying**, **0 steady-state ALSA `SYNC_PTR` syscalls**, and **sub-audible 50 IRQ/s xHCI hardware interrupt coalescing** (`41.4×` fewer wakeups than stock Android GKI).

A **single compiled `usb_audio_zc.kpm` binary** loads without recompilation across **KPatch-Next**, **APatch / KernelPatch (0.11–0.14+)**, and **SukiSU-Ultra / ReSukiSU**, and dynamically resolves kernel struct layouts at load time across Android ARM64 kernels **`5.10` / `5.15` / `6.1` / `6.6` / `6.12+`** (both `4 KB` and `16 KB` page kernels).

> **Fail-Closed & 100% Optional:** `usb_audio_zc.kpm` activates **exclusively** for playback streams that perform the explicit `SNDRV_PCM_IOCTL_KPM_ZC` handshake (such as `tinyplay` from [`nlplayer-engine`](https://github.com/ortom-io/nlplayer-engine)). System Android audio, Qualcomm ADSP secondary USB offload (`xhci-sec`), capture streams, and I2S/internal codecs remain completely untouched. If the module is not loaded—or if any load-time verification check fails—userspace seamlessly falls back to standard mmap streaming with zero overhead.

---

## Technical Architecture

Stock Linux `snd-usb-audio` + `xhci-hcd` on Android GKI introduces three kernel bottlenecks even when userspace sleeps for multi-second ALSA periods:

1. **`vmalloc` double buffering + `copy_to_urb()` (`memcpy`) in `HI_SOFTIRQ`:** `snd_usb_use_vmalloc = true` forces `prepare_playback_urb()` to copy every PCM microframe out of `runtime->dma_area` into separate `usb_alloc_coherent` URB buffers every 1–6 ms.
2. **Blocked `STATUS_NEW` / `CONTROL_NEW` mmap on ARM64:** `snd_pcm_mmap()` returns `-ENXIO` for status/control pages on non-x86 architectures, forcing userspace to issue `SNDRV_PCM_IOCTL_SYNC_PTR` syscalls and acquire `snd_pcm_stream_lock_irq`.
3. **Audible-band xHCI IRQ storm (`166–2070 IRQ/s`) & 1-segment Event Ring ceiling:** `sound/usb/card.h` clamps `MAX_PACKS_HS = 48` (6 ms) and `1 << syncinterval` (1–4 ms), firing GICv3 interrupts directly inside the audible frequency band and polluting shared USB Type-C VBUS/GND rails on bus-powered DACs. Meanwhile, 5.10/6.1 xHCI allocates only a 1-segment (`256`-TRB) primary Event Ring, hitting `COMP_EVENT_RING_FULL_ERROR` past ~20 ms of BEI coalescing.

`usb_audio_zc.kpm` eliminates all three bottlenecks in EL1 through five synergistic subsystems:

* **1. Hardware Zero-Copy Coherent Isochronous DMA Ring (`SNDRV_DMA_TYPE_DEV` + 1 Tail Page):**
  Replaces the `vmalloc` buffer with a contiguous SMMU/IOMMU-mapped `dma_alloc_coherent` ring (`buffer_bytes + PAGE_SIZE`). `hook_prepare_playback_urb()` points `urb->transfer_dma` directly at `ring_dma` and computes per-microframe `iso_frame_desc[i].offset` in a 14-instruction register-only `16.16` UAC2 feedback phase loop. On `dma-coherent` SoCs (e.g. Qualcomm DWC3 + SMMU), xHCI snoops PCM frames directly from CPU L2/L3 cache; on non-coherent SoCs, `dma_mmap_coherent` transparently maps Write-Combining (`Normal-NC`) memory. Only the single `< 1 KB` packet straddling the ring wrap boundary (once every several seconds) is spliced into the coherent tail page.
* **2. Persistent Zero-UAF `STATUS_NEW` / `CONTROL_NEW` Coherent Mmap Pages:**
  Preallocates persistent page-aligned status (RO) and control (RW) pages per slot and maps them via `remap_pfn_range`, enabling pure single-instruction ARM64 `stlr` (`appl_ptr`) and `ldar` (`hw_ptr`) synchronization with zero `SYNC_PTR` syscalls and zero stream spinlock contention.
* **3. Offset-Free 6.x `lowlatency_playback` Neutralization:**
  Keeps autonomous `HI_SOFTIRQ` URB retirement/resubmission active on 6.1+ kernels without requiring `.ack` syscall wakeups.
* **4. Multi-Segment xHCI Primary Event Ring Expander (`8 × 256 = 2048` Event TRBs):**
  Expands the primary Interrupter 0 Event Ring from `1` segment (`5.10`–`6.4`, programming `ERSTSZ`, `ERSTBA`, and 3-bit `ERDP.DESI` segment index `0..7`) or `2` segments (`6.5+` via `xhci_alloc_interrupter`) up to `min(1 << HCSPARAMS2.ERST_MAX, 8)` segments (`2048` TRBs). Strictly scoped to primary host initialization so Qualcomm ADSP secondary USB offload interrupters (`xhci-sec.c`) remain untouched.
* **5. Rate-Adaptive Sub-Audible xHCI BEI Coalescing (`50.0 IRQ/s` @ `≤ 96 kHz`):**
  Coalesces both `DATA OUT` and explicit `SYNC IN` UAC2 feedback URBs into a 2-URB hardware `TRB_BEI` ping-pong queue bounded strictly within Linux's lockless per-CPU page allocator ceiling (`PAGE_ALLOC_COSTLY_ORDER = 3`, `urb_priv = 30,728 B ≤ 32,768 B`):
  * **`44.1 – 96 kHz`:** `40.0 ms` (`2 × 320` DATA packets, `25.00 Hz` DATA + `25.00 Hz` SYNC = **`50.00 IRQ/s` total**).
  * **`176.4 – 192 kHz`:** `20.0 ms` (`2 × 160` DATA packets = **`100.0 IRQ/s`**), matching 4× faster DAC SRAM FIFO drain.
  * **`352.8 – 768 kHz`:** `15.0 ms` (`2 × 120` DATA packets = **`133.3 IRQ/s`**) for tight high-rate UAC2 feedback agility.
  * Automatically clamps to `15.0 ms` (`120` packets) if a USB DAC was already plugged in *before* the `.kpm` was hot-loaded (`erst_segs == 1`), upgrading automatically to `8` segments / `40.0 ms` on the next OTG plug cycle.

---

## Compatibility

| Layer | Supported Targets |
| :--- | :--- |
| **Root / KPM Loaders** | **KPatch-Next** (standalone or with KernelSU-Next), **APatch**, **KernelPatch `0.11`–`0.14+`**, **SukiSU-Ultra**, **ReSukiSU** |
| **Architecture & Security** | `arm64-v8a` (`EM_AARCH64` `ET_REL`), Clang **KCFI / CFI jump-tables** (`.cfi_jt`), **ARMv8.5 BTI**, **Shadow Call Stack** (`-ffixed-x18`), `-mgeneral-regs-only` |
| **Kernel Versions** | Android GKI & custom OSS ARM64 kernels **`5.10`**, **`5.15`**, **`6.1`**, **`6.6`**, **`6.12+`** (`4 KB` and `16 KB` `PAGE_SIZE`, including `6.10+` `*_noprof` allocators) |
| **USB Audio Devices** | UAC1 / UAC2 Asynchronous (explicit `16.16` / `10.14` feedback), Adaptive, and Synchronous DACs; Zero-Copy + Mmap Sync also active on Implicit Feedback interfaces (with stock URB sizing preserved) |

Instead of brittle hardcoded `struct` definitions or `ANDROID_VENDOR_DATA` guesses, [`kpm_scanner.h`](kpm_scanner.h) disassembles the running kernel's own machine instructions (`snd_pcm_mmap`, `copy_to_urb`, `prepare_playback_urb`, `retire_playback_urb`, `snd_usb_endpoint_set_params`, `xhci_mem_init`, `xhci_alloc_interrupter`, etc.) at module init and cross-checks `PAGE_SHIFT` against hardware `TCR_EL1.TG1`. If any offset cannot be proven 100%, initialization aborts cleanly (`fail-closed`).

### Measured Hardware Results (Qualcomm SM7435 `5.10.226` + MOONDROP Dawn Pro)

| Metric | Stock Kernel | With `usb_audio_zc.kpm` |
| :--- | :--- | :--- |
| **`copy_to_urb()` PCM `memcpy` in `HI_SOFTIRQ`** | 100% of audio stream | **0 bytes** (SMMU L2/L3 cache snoop; `< 40 B` tail splice once per ~5.94 s wrap) |
| **Steady-state `SNDRV_PCM_IOCTL_SYNC_PTR`** | Every period wakeup | **0 syscalls** (single user `stlr` / `ldar` on coherent `CONTROL_NEW` / `STATUS_NEW`) |
| **`GICv3: xhci-hcd` Interrupt Rate (`44.1–96 kHz`)** | `~2,070 IRQ/s` | **`50.00 IRQ/s`** (`133.33 IRQ/s` before first OTG replug if hot-loaded mid-session) |
| **Seek / Pause Rewind Guard (`44.1 kHz` UAC2)** | Stock ring | **`~122 ms`** (`40 ms` BEI) / **`~46 ms`** (`15 ms` BEI) |

---

## Installation & Usage

Download `usb_audio_zc.kpm` from [**Releases**](../../releases) (or build from source below).

> **Tip:** Load `usb_audio_zc.kpm` at boot (or while your USB DAC is unplugged) so `xhci_mem_init` / `xhci_alloc_interrupter` expands the primary xHCI Event Ring to `8` segments (`2048` TRBs) as soon as OTG host mode starts.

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
Query live state or override the BEI coalescing window (`auto` = rate-adaptive `40/20/15 ms`, or explicit `6..42` ms for testing/quirky DACs; takes effect on the next `snd_pcm_prepare` / track start):

```sh
# Query module & active slot configuration
kpatch kpm ctl0 usb_audio_zc status

# Force a specific URB BEI duration in milliseconds (6..42)
kpatch kpm ctl0 usb_audio_zc ms=20

# Restore default rate-adaptive profile (40 ms <=96k, 20 ms <=192k, 15 ms >192k)
kpatch kpm ctl0 usb_audio_zc ms=auto
```

> **Safe Unload Note:** `kpm unload usb_audio_zc` returns `-EBUSY` while an audio stream is active (`active > 0`) or, on `5.10`–`6.4` (`erst_mode=1`), while an OTG host with an active 8-segment Event Ring is still mounted. Unplug the OTG DAC first before unloading the module at runtime.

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
   Queries `zc.flags` (`KPM_ZC_FLAG_ACTIVE`, `KPM_ZC_FLAG_COHERENT`, `KPM_ZC_FLAG_MMAP_SYNC`, `KPM_ZC_FLAG_BEI_DEEP`, `KPM_ZC_FLAG_SYNC_DEEP`, `KPM_ZC_FLAG_ERST_DEEP`) along with `zc.queue_frames` and `zc.rewind_guard_frames` (`3 × URB` DMA safety horizon for `SNDRV_PCM_IOCTL_REWIND` / fade-out).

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

# Run multi-kernel AArch64 instruction scanner + Zero-Copy DMA & 8-seg ERST simulator
make test
```

---

## License

Licensed under the **GNU General Public License v2.0** ([`LICENSE`](LICENSE)), matching the Linux kernel and KernelPatch module ABI.
