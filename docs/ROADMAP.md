<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# uProot Roadmap

Focused milestones for `uProot` (`MPL-2.0`): a tiny freestanding core (`src/`) plus an optional, modular GPU sidecar (`gpu/`).

## Completed
- **Hardened Core Runtime (`src/`):** Rootless userspace Linux runtime for `aarch64`, `x86_64`, and `armv7l` (`glibc` & `musl`), with fault-safe guest memory access (`src/uaccess.c`), live non-root CPU telemetry, hardened seccomp/ELF/signal handling, and zero runtime dependencies.
- **Unified Storage, Mounts & Sandboxing:** Unified multi-layer OverlayFS engine (`--lower`, `--upper`, `--ephemeral`, `--diff`), dynamic mounts, virtual `pivot_root` (`bwrap` / container tooling compatibility), browser sandbox support (stock Chromium & Firefox), and resource controls.
- **Distro Manager & Tooling (`uproot-distro`, `install.sh`, `uproot-bench`):** One-command installs (`--minimal` / `--complete`), non-root `--user`, direct `--from-proot-distro` container reuse (incl. `.l2s` links), and hardened checksum/download verification.
- **Experimental GPU Sidecar (`gpu/`) & Virtual KGSL DRM:** Optional out-of-process OpenGL ES 3.2, Vulkan 1.1+, desktop OpenGL (Zink / VirGL `--gpu=drm`), sidecar-less virtual KGSL DRM render node (`--gpu=kgsl`), hardware video (`AMediaCodec` / VA-API with DMA-BUF export) for `glibc`, `musl`, and Termux Bionic, plus standalone C unit tests *(sidecar verified on ARM Mali G52/G76 and Qualcomm Adreno 610; direct Turnip KGSL verified on Adreno 730)*.

## Next Up
1. **Broader GPU Hardware Testing:** Test newer Adreno (incl. Turnip / `--gpu=kgsl`), newer Mali, PowerVR, and Xclipse devices.
2. **Standalone `uproot-gpu` Helper:** Simple wrapper (`uproot-gpu <cmd>`) and diagnostic check for Termux Bionic and `proot-distro` users.
3. **CLI Parity Phase 2:** High-count bind mounts (`>32`), `-R`/`-S` presets, host relocation (`-r /`), and `termux-chroot` parity.
4. **Core Modularization:** Continue splitting large source modules into smaller, focused translation units with zero ABI or performance regressions.
5. **Device & Distro Coverage:** Physical checks on `Android <= 10` (`Linux 3.5–4.3`) / `armv7l`, `Android 15–16` (`16 KB` pages), `ARMv9`, and RPM/Fedora (`dnf`).

See [Architecture](ARCHITECTURE.md), [Tested Environments](TESTED.md), and [Standalone GPU Guide](STANDALONE_GPU_GUIDE.md).
