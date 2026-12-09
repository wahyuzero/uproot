# uProot

[![CI](https://github.com/wahyuzero/uproot/actions/workflows/ci.yml/badge.svg)](https://github.com/wahyuzero/uproot/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-blue.svg)](LICENSE)

Fast, rootless Linux containers on Android/Termux and unprivileged Linux — **without `ptrace`, Python, or `libc`**.

`uProot` compiles to a single **`~770 KB`** static ELF (`aarch64`, `x86_64`, `armv7l`) and runs real distributions (`Debian`, `Ubuntu`, `Kali`, `Alpine`, `Arch`), toolchains (`GCC`, `Go`, `Rust`, `Node`), desktops (`XFCE4`, `LXQt`, `Wayland`), and browsers (`Firefox`, `Chromium` without `--no-sandbox`) directly in userspace.

> Actively developed on everyday Android devices (Termux) — see [Tested Environments](docs/TESTED.md) & [Roadmap](docs/ROADMAP.md).

## Why uProot?

- **Zero `ptrace` bottleneck:** In-process syscall virtualization with AArch64 fast-path; hot kernel I/O (`read`, `write`, `futex`, `epoll`, `mmap`) stays native.
- **Tiny & freestanding core:** Single `~770 KB` static binary (`0` runtime deps, **MPL-2.0**).
- **Multi-layer OverlayFS & snapshots:** Stackable `--lower` layers, `--upper` CoW writes, `--ephemeral` disposable sandboxes, `--diff` / `--export-diff` OCI layer export, `/sdcard` `noexec` execution, and shared-inode hardlinks.
- **Browser & container sandboxing:** Virtual `user`/`pid`/`mnt`/`net` namespaces, stacked guest seccomp-BPF chaining (runs stock Chromium & Firefox without disabling their sandboxes), dynamic mounts/`pivot_root`, and resource controls (`--anti-lmkd`, `--fake-ram`, `--fake-cpus`, `--cpu-pin`, `--max-procs`).
- **Live non-root CPU telemetry:** Real-time per-core `/proc/stat` on SELinux-locked Android (`htop`, GNU `top`, `busybox top`).
- **Optional Hardware GPU Acceleration (`--gpu`, Experimental):** Out-of-process host sidecar (`gpu/`) providing EGL/GLES 3.2, Vulkan 1.1+, Mesa Zink Desktop OpenGL (4.2 default / 4.3 opt-in), X11 & Wayland WSI, virtual `/dev/dri/renderD128` (`--gpu=drm`/`venus`), and VA-API / `AMediaCodec` hardware video for `glibc`, `musl` (Alpine), and Termux `Bionic`.
- **Drop-in `uproot-distro` UX:** One-command rootfs setup, non-root `--user`, or reuse existing `proot-distro` containers via `--from-proot-distro`.

> [!NOTE]
> **Development Status & Modular GPU (Experimental):** Many core runtime edge cases are still unfinished because recent work prioritized getting GPU acceleration working first. By design, the GPU stack (`gpu/`) is **strictly modular and optional**—completely decoupled from the freestanding core binary (`src/`) and distributed separately—so core-only users stay lightweight and unaffected. `--gpu` (both default and `--gpu=memfd` modes) has currently been tested **only on 2 ARM Mali GPUs (`Mali-G52 MC2` and `Mali-G76 MP12`)**. **Qualcomm Snapdragon / Adreno GPUs have not yet been tested** — community test reports are welcome. GPU benchmarks are intentionally omitted until cross-vendor testing is complete.

> [!CAUTION]
> **Early experimental software & not a security sandbox:** `uProot` is still early/experimental and has only been hardware-tested on a few devices. Like PRoot, `-0` is a userspace fake root (never real Android root, always bounded by Android's unprivileged app sandbox), **not** a hard VM or isolation boundary — processes run in-process and share Termux/host user permissions, so do not run untrusted code or expose public-facing services alongside sensitive `$HOME` or `/sdcard` data.

## Quick Start

> **Fresh Termux (F-Droid / GitHub build):** No extra `pkg install` is needed for prebuilt `install.sh`, `uproot-distro`, or the default benchmark (`curl`, `tar`, `gzip`, `xz`, `awk` are already preinstalled). **`termux-setup-storage` is NOT required** (only optional if you want to bind `-b /sdcard:/sdcard`).

Install prebuilt binaries (no compiler required):

```sh
curl -fsSL https://raw.githubusercontent.com/wahyuzero/uproot/main/install.sh | sh
```

Boot a quick ~3 MB Alpine demo in an ephemeral OverlayFS sandbox (or `debian`, `ubuntu-26`, `kali`):

```sh
uproot-distro install alpine
uproot-distro login alpine --ephemeral
```

Or build from source (`clang`, `lld`, `make` — Termux: `pkg install clang lld make`):

```sh
./install.sh --build
./uproot -r ./rootfs -0 -- /bin/sh
./uproot -r ./rootfs -0 --upper=/tmp/ovl -b /host:/mnt:ro -- /bin/sh
```

Cross-compile release binaries: `make ARCH=aarch64|x86_64|armv7l` or `make prebuilt`.

### Optional Modular GPU Sidecar (`--gpu`, Experimental — ARM Mali Tested Only)

The GPU sidecar (`uproot-gpud` + `glibc`/`musl`/`Bionic` guest ICDs) is strictly modular and not installed by default. On Android/Termux `aarch64`, install prebuilt core + GPU binaries together with `--with-gpu`:

```sh
curl -fsSL https://raw.githubusercontent.com/wahyuzero/uproot/main/install.sh | sh -s -- --with-gpu
uproot -r ./rootfs -0 --gpu -- /bin/sh
# Universal non-AHB fallback mode:
uproot -r ./rootfs -0 --gpu=memfd -- /bin/sh
```

Or build the GPU sidecar from source:

```sh
make -C gpu all bionic
make -C gpu install
```

## Core CPU Benchmark

Run a self-cleaning core runtime speed test via [`scripts/uproot-bench`](scripts/uproot-bench) (install `uproot` first via Quick Start above; pure `sh`, zero extra packages needed):

```sh
curl -fsSL https://raw.githubusercontent.com/wahyuzero/uproot/main/scripts/uproot-bench | sh
```

Optional modes on a **fresh Termux** (`--with-proot` needs `proot`; `--syscall` needs `clang` + `lld`; `termux-setup-storage` is not needed):

```sh
pkg update -y && pkg install -y proot clang lld
curl -fsSL https://raw.githubusercontent.com/wahyuzero/uproot/main/scripts/uproot-bench | sh -s -- --with-proot
curl -fsSL https://raw.githubusercontent.com/wahyuzero/uproot/main/scripts/uproot-bench | sh -s -- --syscall --with-proot
```

### Xiaomi Redmi 14C (`mt6768`, Android 14, Linux `5.10.209`, Alpine)

| Workload | Host | uProot | `--upper` | PRoot |
|---|---:|---:|---:|---:|
| **Boot x10** | - | `179ms` | `181ms` | `506ms` |
| **Spawn x80** | `1774ms` | `210ms` | `311ms` | `482ms` |
| **VFS 1K** | `282ms` | `346ms` | `526ms` | `2147ms` |
| **Tree x3** | `80.9ms` | `96.9ms` | `174ms` | `596ms` |
| **I/O 16MB** | `176ms` | `312ms` | `369ms` | `390ms` |

| Syscall (`--syscall`) | Host | uProot | `no-fast` | `--upper` | PRoot |
|---|---:|---:|---:|---:|---:|
| **uid 100K** | `72.1ms` | `6.9ms` | `376ms` | `7.5ms` | `16300ms` |
| **cwd 16K** | `22.6ms` | `2.9ms` | `59.7ms` | `1.2ms` | `3124ms` |
| **stat 16K** | `36.9ms` | `96.5ms` | `161ms` | `96.5ms` | `4991ms` |
| **open 16K** | `76.5ms` | `142ms` | `248ms` | `147ms` | `5622ms` |

### Xiaomi Redmi 10C (`Snapdragon 680`, Linux `4.19.157`, Alpine)

| Workload | Host | uProot | `--upper` | PRoot |
|---|---:|---:|---:|---:|
| **Boot x10** | - | `104ms` | `107ms` | `374ms` |
| **Spawn x80** | `917ms` | `200ms` | `266ms` | `592ms` |
| **VFS 1K** | `184ms` | `250ms` | `354ms` | `1305ms` |
| **Tree x3** | `40.7ms` | `59.7ms` | `90.7ms` | `287ms` |
| **I/O 16MB** | `89.1ms` | `261ms` | `297ms` | `273ms` |

| Syscall (`--syscall`) | Host | uProot | `no-fast` | `--upper` | PRoot |
|---|---:|---:|---:|---:|---:|
| **uid 100K** | `22.7ms` | `3.3ms` | `940ms` | `3.3ms` | `3664ms` |
| **cwd 16K** | `9.8ms` | `1.6ms` | `154ms` | `3.6ms` | `1276ms` |
| **stat 16K** | `31.0ms` | `68.7ms` | `235ms` | `74.9ms` | `1825ms` |
| **open 16K** | `55.1ms` | `96.2ms` | `300ms` | `107ms` | `1575ms` |

### Samsung Galaxy Note10+ (`Exynos 9825`, Android 12, Linux `4.14.113`, Debian 13)

| Workload | Host | uProot | `--upper` | PRoot |
|---|---:|---:|---:|---:|
| **Boot x10** | - | `186ms` | `199ms` | `524ms` |
| **Spawn x80** | `1532ms` | `721ms` | `765ms` | `722ms` |
| **VFS 1K** | `328ms` | `433ms` | `533ms` | `2505ms` |
| **Tree x3** | `782ms` | `2837ms` | `4679ms` | `22792ms` |
| **I/O 16MB** | `160ms` | `163ms` | `207ms` | `224ms` |

| Syscall (`--syscall`) | Host | uProot | `no-fast` | `--upper` | PRoot |
|---|---:|---:|---:|---:|---:|
| **uid 100K** | `44.3ms` | `3.7ms` | `470ms` | `6.0ms` | `14216ms` |
| **cwd 16K** | `12.7ms` | `1.2ms` | `73.6ms` | `2.5ms` | `2794ms` |
| **stat 16K** | `35.6ms` | `101ms` | `171ms` | `97.1ms` | `5068ms` |
| **open 16K** | `87.1ms` | `141ms` | `259ms` | `155ms` | `6507ms` |

## Platform Support

| Target | Page Size | Status |
|---|---|---|
| **Android 6–14 (`Linux 3.5–6.1`, `aarch64`)** | `4 KB` | Core live-tested (Exynos, Snapdragon, MediaTek); `--gpu` tested on **2 ARM Mali GPUs only** (`Mali-G52 MC2`, `Mali-G76 MP12`), Snapdragon/Adreno untested |
| **Android 15–16 (`Linux 6.6–6.12+`)** | `4 KB` / `16 KB` | Implemented (`16 KB` device check pending) |
| **Linux Desktop / Server (`x86_64`, `aarch64`, `armv7l`)** | `4 KB`–`64 KB` | CI-tested (`x86_64`) & live (`aarch64`) |

## Status & Docs

- **Today:** `Debian 12/13`, `Ubuntu 24/26`, `Kali`, `Alpine`, `Devuan`, `Void`, `openSUSE`, `Arch` — `apt`/`pacman`/`apk`, `GCC`/`Go`/`Rust`/`Node`, `XFCE4`/`LXQt`/`Wayland`, `Firefox`/`Chromium` (without `--no-sandbox`), multi-layer OverlayFS, Matryoshka mounts, experimental `--gpu` (2 Mali GPUs tested), & `uproot-distro`.
- **Next:** Snapdragon / Adreno GPU verification, `uproot-gpu` standalone wrapper & doctor, CLI Phase 2 (`termux-chroot`), & device checks (`Android <= 11` / `armv7l`, `Android 15+` `16 KB`, `ARMv9`).
- **Docs:** [Architecture](docs/ARCHITECTURE.md) · [Tested Environments](docs/TESTED.md) · [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md)

## Support

Independent project built on everyday Android devices. Optional support helps fund hardware testing (`Snapdragon/Adreno` GPU, `Android <= 11` / `armv7l`, `Android 15+` `16 KB`, `ARMv9`) and ongoing work:

[![GitHub Sponsors](https://img.shields.io/badge/GitHub%20Sponsors-ea4aaa?style=flat&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/wahyuzero)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-ff5e5b?style=flat&logo=ko-fi&logoColor=white)](https://ko-fi.com/frugaldev)
[![Saweria](https://img.shields.io/badge/Saweria-e08e0b?style=flat&logo=buymeacoffee&logoColor=white)](https://saweria.co/frugaldev)

## License

Licensed under the **Mozilla Public License Version 2.0** ([`LICENSE`](LICENSE)).
