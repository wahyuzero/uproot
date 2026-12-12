<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# Tested Environments

Factual record of Android/Linux hosts and guest distributions verified with `uProot`, what workloads were tested on each, and known platform limits.

---

## 1. Tested Hosts

| Host | Arch / GPU | Kernel (`uname -a` / release) | What Was Tested |
|---|---|---|---|
| **Samsung Galaxy Note10+** (`SM-N975F`, Exynos 9825, 12 GB RAM, Android 12 / SDK 31, non-root Termux) | `aarch64` (`4 KB` pages) · **ARM Mali-G76 MP12** | `Linux localhost 4.14.113-24230781 #1 SMP PREEMPT Mon May 9 19:41:47 KST 2022 aarch64 Android` | Core VFS, multi-layer OverlayFS (`--lower`/`--upper`/`--ephemeral`/`--diff`), virtual namespaces (Chromium & Firefox without `--no-sandbox`), Matryoshka mounts & Anti-LMKD/PPK, 10 distro variants, and **experimental `--gpu` & `--gpu=memfd`** (EGL/GLES 3.2, Vulkan 1.1+, Mesa Zink GL 4.2/4.3, GTK4, Weston Wayland, VA-API/`AMediaCodec`, Debian `glibc` + Alpine `musl` + Termux `Bionic`) |
| **Xiaomi Redmi 14C** (`2409BRN2CY`, MediaTek `mt6768`, ~5.6 GiB RAM, Android 14 / SDK 34, non-root Termux) | `aarch64` (`4 KB` pages) · **ARM Mali-G52 MC2** | `Linux localhost 5.10.209-android12-9-00016-g7c6bbcca33e1-ab12029497 #1 SMP PREEMPT Fri Jun 28 13:58:53 UTC 2024 aarch64 Android` | Core POSIX/VFS/signals/net, multi-layer OverlayFS, `/sdcard` `noexec` ELF/`dlopen`, `GCC`/`Rust`/`Go`/`Node`, X11/Wayland desktops & browsers, `install.sh` + `uproot-distro`, and **experimental `--gpu` & `--gpu=memfd`** (EGL/GLES 3.2, Vulkan 1.1+, Mesa Zink, GTK4, Weston Wayland, VA-API/`AMediaCodec`) |
| **Xiaomi Redmi 10C** (Qualcomm Snapdragon 680, non-root Termux) | `aarch64` (`4 KB` pages) · Qualcomm Adreno 610 *(GPU not yet tested)* | `Linux localhost 4.19.157-perf-gc9801239f692 #1 SMP PREEMPT Mon Jun 27 19:46:34 WIB 2022 aarch64 Android` | **Core runtime only:** prebuilt `install.sh`, Alpine minirootfs boot, OverlayFS `--upper`, AArch64 fast-path & `--no-fast-svc`, and `uproot-bench` (`--with-proot` + `--syscall`). **`--gpu` has not yet been tested on Snapdragon / Adreno.** |
| **Xiaomi MI 6** (`MI 6`, Snapdragon 835 / `msm8998`, Android 15 / SDK 35, non-root Termux) | `aarch64` (`4 KB` pages) · Qualcomm Adreno 540 *(GPU not tested)* | `Linux localhost 4.4.302-perf+ #1 SMP PREEMPT Fri Nov 14 12:45:16 UTC 2025 aarch64 Android` | **Core runtime on the oldest kernel tested so far:** prebuilt `install.sh` + `uproot-distro` install, Alpine 3.21 minirootfs boot (`sh`, BusyBox 1.37, `id -u`=0, `uname` aarch64), `apk --version`, OverlayFS `--ephemeral`, AArch64 fast-path & `--no-fast-svc`, and `uproot-bench` (`--with-proot` + `--syscall`). See benchmark numbers below. **`--gpu` untested on Adreno 540.** |
| **GitHub Actions CI (`ubuntu-latest`)** | `x86_64` (`4 KB` pages) | Linux `6.x` | Clean 3-arch builds (`x86_64`, `armv7l`, `aarch64`), `aarch64` NEON/`x28`/frame invariants, and native `x86_64` runtime checks |

---

## 2. Tested Guest Distributions

### Deep Workload Verification

| Distribution | Libc / Userland | What Was Tested |
|---|---|---|
| **Debian 12 (Bookworm)** | `glibc 2.36` | `apt-get` (`_apt` user drop), `dpkg-deb`, `tar`, `curl` TLS, `useradd`/`groupadd`/`su`, POSIX VFS/hardlinks/DAC/`SUID`, signals/timers, `UNIX`/`TCP`/`Netlink`/DNS, `GCC 12` (+ ASan/LSan), `Go`, `Rust`/`cargo` backtraces, `Node 18`/`npm`, `D-Bus`/`PulseAudio`/`PipeWire`, `Openbox`/`XFCE4`/`LXQt`/`Xtigervnc`/`Weston`, `GTK3`/`GTK4`/`Qt5`/`Tkinter`/`SDL2`, `Firefox-ESR`, `Chromium` WebGL, `--gpu` (on tested Mali devices), & `uproot-distro` |
| **Debian 13 (Trixie)** | `glibc 2.41` | Core VFS/credentials/signals/PTY, `apt`, multi-layer OverlayFS, virtual namespaces (Chromium & Firefox without `--no-sandbox`), `--gpu` & `--gpu=memfd` (EGL/GLES 3.2, Vulkan, Mesa Zink, GTK 4.18, Weston, VA-API on tested Mali devices), & `uproot-distro` |
| **Ubuntu 26.04.1 LTS (Resolute)** | `glibc 2.43` + Rust `uutils` | Core VFS/credentials/PTY (`TCGETS2`/`ttyname`), `openat2` + GNU `tar` `0555`, `dpkg-deb -b`, `curl` TLSv1.3, `ld.so` / `memfd` exec, & `/proc/<pid>/maps` |
| **Kali Linux Rolling (`2026.3`)** | `glibc 2.43` | Core `fd`/`/proc`/signals/PTY (`TCGETS2` & `ttyname`), `openat2` + `tar`, `nmap`, `gobuster`, & `sqlmap` smoke checks |
| **Alpine Linux (`3.21` / `3.24`)** | `musl 1.2.5` / `1.2.6` | Shell, `apk`, OverlayFS `--upper`, AArch64 fast-path & `--no-fast-svc` fallback, static `Go`, `PRoot` CLI flags, `--gpu` `musl` ICDs (EGL/Vulkan/MediaCodec on tested Mali devices), & `uproot-distro` |

### Boot & Smoke Verification

| Distribution | Libc | What Was Tested |
|---|---|---|
| **Devuan 6 (Excalibur)** | `glibc 2.41` | Boot, shell, PTY/`openat2`/OverlayFS/cgroups & cross-PID `/proc` checks on `4.14.113` |
| **Ubuntu 24.04.5 LTS (Noble)** | `glibc 2.39` | Boot, DNS, `apt-get`, toolchain, and `ldconfig` wrapper execution on `4.14.113` |
| **Void Linux** | `glibc 2.39 -> 2.41` | Boot and live in-guest `glibc` package upgrade on `4.14.113` |
| **openSUSE Tumbleweed** | `glibc 2.44` | Boot and basic command execution on `glibc 2.44` (`4.14.113`) |
| **Arch Linux ARM** | `glibc 2.43` | Boot, `pacman 7` sync with `alpm` UID switch on `4.14.113` (with `DisableSandboxFilesystem` on Linux `< 5.13`) |

---

## Benchmark: Xiaomi MI 6 (kernel 4.4.302, Alpine 3.21)

Measured with `uproot-bench --with-proot --syscall` on the Xiaomi MI 6 above (screen awake, non-root Termux).

Workload-level:

| Workload | Host | uProot | `--upper` | PRoot |
|---|---|---|---|---|
| Boot x10 | - | 204ms | 177ms | 567ms |
| Spawn x80 | 2004ms | 464ms | 594ms | 626ms |
| VFS 1K | 497ms | 527ms | 853ms | 2444ms |
| Tree x3 | 112ms | 141ms | 213ms | 426ms |
| I/O 16MB | 178ms | 469ms | 542ms | 528ms |

Syscall-level:

| Syscall | Host | uProot | `no-fast` | `--upper` | PRoot |
|---|---|---|---|---|---|
| uid 100K | 32.9ms | **8.0ms** | 930ms | 8.6ms | 10139ms |
| cwd 16K | 15.5ms | **3.0ms** | 154ms | 3.1ms | 2077ms |
| stat 16K | 56.2ms | 166ms | 354ms | 175ms | 3618ms |
| open 16K | 112ms | 234ms | 460ms | 256ms | 3984ms |

Path-based calls (`stat`/`open`) are ~17-22x faster than PRoot; non-path calls (`uid`/`cwd`) are ~690-1270x faster. Results are in line with the Redmi 14C / Note10+ measurements.

---

## 3. Known Limitations & Hardware Gaps

### Kernel & Android Host Constraints
- **Remaining core edge cases (GPU prioritized first):** Many core syscall/runtime edge cases are still being worked through because recent development prioritized bringing up the GPU stack first. The GPU layer is intentionally kept modular and decoupled from `src/` so core stability work proceeds independently.
- **GPU testing coverage (Mali-only so far):** `--gpu` and `--gpu=memfd` have only been verified on **2 ARM Mali GPUs (`Mali-G52 MC2`, `Mali-G76 MP12`)**. **Qualcomm Snapdragon / Adreno GPUs have not yet been tested.**
- **39-bit user VA (tested ARM64 phones: `4.14.113` and `5.10.209`):** `GCC 14` `libasan8` (Debian 13) hardcodes a 48-bit shadow address (`0x500000000000`) and fails with `ENOMEM` on 39-bit VA kernels. `GCC 12` ASan (Debian 12) runs fine on both 39-bit phones.
- **Linux `< 5.13` (no Landlock LSM):** Arch `pacman 7` filesystem sandboxing requires Landlock; set `DisableSandboxFilesystem` in `/etc/pacman.conf` on pre-5.13 kernels (`alpm` UID switch still works).
- **Termux rootfs unpacking:** Android blocks `link()` (`EACCES`) and Termux defaults to `umask 0077`. `uproot-distro install` handles rootfs extraction safely.
- **Unprivileged Android limits:** Real host `CAP_SYS_ADMIN` / `CAP_NET_RAW` syscalls (`mount`, real `chroot`, raw sockets, unprivileged user namespaces) remain blocked by the Android kernel.

### Not Yet Hardware-Verified
- **GPU acceleration (`--gpu`) on Qualcomm Snapdragon / Adreno (and PowerVR / Xclipse) GPUs**
- **Android <= 11 (`Linux 3.5–4.9`) & native 32-bit `armv7l` devices**
- **Android 15–16 (`16 KB` kernel page size)**
- **ARMv9 BTI hardware & `48-bit` VA ARM64 Android kernels**
- **RPM / Fedora (`dnf` / `rpm`)**
