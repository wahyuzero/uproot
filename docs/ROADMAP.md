<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# uProot Public Roadmap

Focused engineering milestones for `uProot` (`MPL-2.0`, freestanding `src/` core with zero `libc`/runtime dependencies + optional out-of-process `gpu/` sidecar).

## Completed Foundations
- **Freestanding Core Engine (`src/`):** Seccomp-BPF primary interception + AArch64 `svc #0` W^X fast-path (`0` NEON/FP instructions, `--no-fast-svc` fallback), `aarch64` / `x86_64` / `armv7l` support, live non-root `/proc/stat` telemetry, and `glibc` / `musl` compatibility.
- **Core Scale & Multi-Layer OverlayFS:** Dynamic high-FD band, stackable `--lower` read-only layers, `--upper` CoW writes, native `--ephemeral`, `--diff`, and `--export-diff` OCI layer export.
- **Virtual Namespaces & Sandboxing:** Virtual `CLONE_NEWUSER` / `PID` / `MNT` / `NET` namespaces, virtual `chroot`, and stacked guest seccomp-BPF chaining (running stock Chromium and Firefox without `--no-sandbox`).
- **Matryoshka Mounts & Resource Controls:** Dynamic in-guest `mount` / `umount2` / `pivot_root`, plus `--anti-lmkd`, `--fake-ram` / `--hard-ram`, `--fake-cpus`, `--cpu-pin`, and `--max-procs`.
- **Experimental GPU Acceleration Sidecar (`gpu/`):** Out-of-process `uproot-gpud` + guest ICDs (`glibc`, `musl`, `Bionic`) for EGL/GLES 3.2, Vulkan 1.1+, Mesa Zink Desktop OpenGL, X11 & Wayland WSI, virtual `/dev/dri/renderD128` (`--gpu=drm`/`venus`), and VA-API / `AMediaCodec` hardware video *(verified on 2 ARM Mali GPUs so far)*.

## Upcoming Milestones
1. **Cross-Vendor GPU Verification (Snapdragon / Adreno):** Hardware verification of `--gpu`, `--gpu=memfd`, and native SoC bypass paths on Qualcomm Snapdragon / Adreno devices (currently only verified on Mali-G52 MC2 & Mali-G76 MP12).
2. **`uproot-gpu` Wrapper & Diagnostics:** Standalone prefix wrapper (`uproot-gpu <cmd>`) and `doctor` compatibility checker for Termux Native Bionic and `proot-distro` users.
3. **CLI Parity Phase 2+:** High-count bind mounts (`>32`), `-R`/`-S` presets, host relocation (`-r /`), and `termux-chroot` parity.
4. **Broad Distro & Hardware Verification:**
   - Physical device checks across **`Android <= 11` (`Linux 3.5–4.9` & native 32-bit `armv7l`)**, **`Android 15–16` (`16 KB` kernel pages)**, **`ARMv9` BTI hardware**, and **`48-bit` user VA ARM64 kernels** (see [Tested Environments](TESTED.md)).
   - RPM / Fedora (`dnf` / `rpm`) ecosystem validation.

See [Architecture](ARCHITECTURE.md) for the high-level layout and [Tested Environments](TESTED.md) for current verification coverage.
