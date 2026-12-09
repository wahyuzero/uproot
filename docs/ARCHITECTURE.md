<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# uProot Architecture

**License:** Mozilla Public License 2.0 ([`LICENSE`](../LICENSE))  
**Scope:** Freestanding userspace syscall & container runtime ([`src/`](../src/Makefile)) with an optional out-of-process GPU acceleration sidecar ([`gpu/`](../gpu/Makefile)).

---

## 1. High-Level Overview

`uProot` separates its architecture into two strictly decoupled layers so the core runtime stays tiny, portable, and zero-dependency while optional hardware graphics remain isolated out-of-process:

```mermaid
flowchart TB
    Guest["Guest Process (Linux glibc / musl or Termux Bionic)"]

    subgraph Core["Core Runtime (src/ — Freestanding Static ELF, 0 libc)"]
        direction TB
        CoreExec["Syscall Interception & ELF Loader"]
        CoreSubs["VFS · Multi-Layer OverlayFS · Virtual Namespaces · Net · /proc"]
        CoreExec --> CoreSubs
    end

    subgraph GPU["Optional Modular GPU Sidecar (gpu/ — Strictly Decoupled)"]
        direction TB
        GuestICD["Guest ICDs (EGL/GLES · Vulkan/Zink · VA-API · MediaCodec · WSI)"]
        HostSidecar["Out-of-Process Host Sidecar (uproot-gpud)"]
        GuestICD <--> HostSidecar
    end

    HostKernel["Host Linux Kernel (Unprivileged)"]
    HostGPU["Host Android GPU & Hardware Codec Drivers"]

    Guest -->|"Syscalls / VFS / NS / Net"| CoreExec
    CoreSubs --> HostKernel

    Guest -.->|"Optional (--gpu)"| GuestICD
    HostSidecar -.->|"Dynamic Runtime dlopen()"| HostGPU
```

### Design Principles
- **Freestanding core (`src/`):** Compiles to a single static ELF (`aarch64`, `x86_64`, `armv7l`) with zero `libc`, Python, or `ptrace` tracer dependencies, strict `W^X` (`0` `RWE` `PT_LOAD` segments), `64 KB` segment alignment (`4 KB` & `16 KB` kernel page compatibility), and `0` NEON/FP instructions on `aarch64`.
- **Modular separation (`src/` vs `gpu/`):** The GPU stack is intentionally decoupled and distributed separately so core-only users remain unaffected while core runtime edge-case fixes and GPU work evolve independently.
- **Clean-room MPL-2.0:** Both `src/` and `gpu/` are implemented clean-room under MPL-2.0; optional host/guest system APIs (X11/XCB, Wayland, Android NDK, Vulkan/EGL/VA-API) are loaded dynamically at runtime via `dlopen()`.
- **Fail-safe degradation:** Optional features (hardware GPU acceleration, zero-copy buffer sharing, native video codecs) probe runtime capabilities and fall back gracefully without mutating the guest rootfs.

---

## 2. Core Runtime Modules (`src/`)

| Module | Role |
|---|---|
| `src/main.c` | Standalone CLI, PRoot-compatible option parsing, `--pid1` supervisor, and optional GPU sidecar lifecycle |
| `src/seccomp_bpf.c`, `src/seccomp_chain.c` | Primary seccomp-BPF syscall filter with guest stacked seccomp chaining and emergency fallback |
| `src/sigsys.c`, `src/svc_patch.c`, `src/svc_bridge.S` | Syscall trap dispatcher, AArch64 `svc #0` W^X fast-path, credentials/capabilities, signals, and virtual namespaces |
| `src/elf_loader.c` | Freestanding ELF / `PT_INTERP` loader (`4 KB`-on-`16 KB` page alignment, `noexec` execution, 64-bit PIE placement) |
| `src/vfs.c`, `src/vfs_cache.c`, `src/vmount.c` | Path translation, multi-layer userspace OverlayFS (`--lower`/`--upper`/`--ephemeral`), dynamic mounts/`pivot_root`, hardlink emulation |
| `src/ovl_diff.c` | Ephemeral/persistent OverlayFS change inspection (`--diff`) and tar layer export (`--export-diff`) |
| `src/vproc.c`, `src/vshm.c`, `src/vnet.c` | Virtual `/proc` (incl. live `cpuidle` `/proc/stat`), `/sys`, `/dev`, cgroups, SysV IPC, sockets/DNS/port-remap/ICMP |
| `src/vdrm.c` | Optional virtual `/dev/dri/renderD128` interface for stock Mesa DRM/GBM/VirGL/Venus modes (`--gpu=drm`/`venus`) |
| `src/ulexec.h`, `src/util.c`, `start*.S`, `link*.ld` | Shared ABI definitions, freestanding helpers, entry stubs, and W^X linker scripts |

---

## 3. Optional GPU Acceleration Sidecar (`gpu/`)

The `gpu/` tree is built and distributed separately from core `src/` and is only activated when the user passes `--gpu` (or runs standalone against `uproot-gpud`):

```mermaid
flowchart LR
    Launch["uproot Launch"] --> Opt{"--gpu flag?"}
    Opt -->|"No (default)"| CoreOnly["Core Runtime Only (Zero GPU Overhead)"]
    Opt -->|"Yes"| Probe["Probe Sidecar & Host Capabilities"]

    Probe -->|"--gpu (auto)"| ZeroCopy["Default Zero-Copy Path"]
    Probe -->|"--gpu=memfd / fallback"| Memfd["Universal memfd Path"]
    Probe -->|"--gpu=drm / venus"| VDRM["Virtual /dev/dri/renderD128"]
    Probe -.->|"Sidecar missing or unavailable"| SoftFB["Graceful Software Fallback (Rootfs Untouched)"]

    ZeroCopy --> Sidecar["Out-of-Process uproot-gpud"]
    Memfd --> Sidecar
    VDRM --> Sidecar
```

| Directory | Role |
|---|---|
| `gpu/host/` | Host `uproot-gpud` sidecar executing GLES 3.x, Vulkan 1.1+ (with compressed texture emulation & desktop shims), optional VirGL/Venus DRM bridge, and Android `AMediaCodec` hardware video |
| `gpu/guest/` | Guest ICD libraries for `glibc`, `musl` (Alpine), and Android `Bionic`: EGL/GLES (`libEGL_uproot.so.0`), Vulkan (`libvulkan_uproot.so` + Auto-Zink desktop OpenGL), VA-API (`uproot_drv_video.so`), MediaCodec (`libuproot_mediacodec.so`), and X11/Wayland WSI backends |
| `gpu/common/` | Shared protocol definitions and lock-free ring transport |
| `gpu/codegen/` | Build-time dispatch table and compute-shader generators |

> **Current GPU hardware coverage:** Verified on **2 ARM Mali GPUs** (`Mali-G52 MC2` and `Mali-G76 MP12`) in both default zero-copy and `--gpu=memfd` fallback modes. **Qualcomm Snapdragon / Adreno GPUs have not yet been tested.**

---

See [`README.md`](../README.md), [Tested Environments](TESTED.md), [Roadmap](ROADMAP.md), and [`CHANGELOG.md`](../CHANGELOG.md).
