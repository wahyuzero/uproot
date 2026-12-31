<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->
# Standalone `uproot-gpud` Guide (Termux Native Bionic & Stock `proot-distro`)

`uproot-gpud` is a standalone, modular Android Bionic host GPU/media sidecar. Because its wire transport uses a standard Unix domain socket, shared `memfd` rings, and `SCM_RIGHTS` FD passing, it works **without `uproot` core** in both:
1. **Termux Native Bionic** (no root, no `libhybris`, full EGL/GLES 3.2, Vulkan 1.1+ with Mesa 26 Zink `VK_KHR_maintenance5`, and AMediaCodec VA-API).
2. **Stock `proot` / `proot-distro`** (Debian/Ubuntu/Fedora/Arch `glibc` or Alpine/Void `musl`), with zero rootfs mutation.

---

## 1. Building All Targets

On Termux, install compiler & Khronos API headers first:

```bash
pkg install clang lld make mesa-dev vulkan-headers
```

```bash
cd gpu
# Host daemon + glibc guest ICDs (pass ROOTFS=<glibc-rootfs> UPROOT=../uproot on Termux)
make host guest vk mc vaapi ROOTFS=/path/to/debian-rootfs UPROOT=../uproot

# Optional: Termux Native Bionic guest ICDs
make bionic

# Optional: universal musl guest ICDs (Alpine / Void-musl)
make guest-musl vk-musl mc-musl vaapi-musl MUSL_ROOTFS=/path/to/alpine-rootfs UPROOT=../uproot

# Install everything built into $PREFIX/{bin,lib/uproot}
# (use 'make install-bionic' if you only built Termux Bionic ICDs without a glibc ROOTFS)
make install
```

---

## 2. Usage in Termux Native Bionic

### Start the daemon (once per session)
```bash
SOCK="$PREFIX/tmp/uproot-gpu.sock"
rm -f "$SOCK"
uproot-gpud --socket="$SOCK" &
```

### Generate ICD manifests (once)
```bash
mkdir -p "$PREFIX/tmp/uproot-icd"

cat > "$PREFIX/tmp/uproot-icd/10_uproot_egl.json" <<EOF
{
  "file_format_version": "1.0.0",
  "ICD": {
    "library_path": "$PREFIX/lib/uproot/libEGL_uproot_bionic.so.0"
  }
}
EOF

cat > "$PREFIX/tmp/uproot-icd/uproot_vk.json" <<EOF
{
  "file_format_version": "1.0.0",
  "ICD": {
    "library_path": "$PREFIX/lib/uproot/libvulkan_uproot_bionic.so",
    "api_version": "1.1.0"
  }
}
EOF
```

### Run Termux Native GUI/CLI apps on Termux:X11 (`DISPLAY=:0`)
```bash
export DISPLAY=:0
export UPROOT_GPU_SOCK="$PREFIX/tmp/uproot-gpu.sock"
export __EGL_VENDOR_LIBRARY_FILENAMES="$PREFIX/tmp/uproot-icd/10_uproot_egl.json"
export VK_ICD_FILENAMES="$PREFIX/tmp/uproot-icd/uproot_vk.json"
export VK_DRIVER_FILES="$PREFIX/tmp/uproot-icd/uproot_vk.json"
export LIBVA_DRIVERS_PATH="$PREFIX/lib/uproot"
export LIBVA_DRIVER_NAME=uproot

# Native OpenGL ES 3.2 (EGL)
es2_info
es2gears_x11

# Native Vulkan 1.1+
vulkaninfo --summary
vkcube

# Desktop OpenGL via Mesa 26+ GLX Zink (requires host VK_KHR_timeline_semaphore;
# on proprietary Vulkan 1.1 drivers without timeline semaphores such as Adreno 610 V@0502.0,
# use --gpu=drm VirGL or --gpu=turnip instead)
MESA_LOADER_DRIVER_OVERRIDE=zink GALLIUM_DRIVER=zink glxinfo -B
MESA_LOADER_DRIVER_OVERRIDE=zink GALLIUM_DRIVER=zink glxgears
```

---

## 3. Usage in Stock `proot` / `proot-distro` (Zero Rootfs Mutation)

Start `uproot-gpud` on the Termux host (`$PREFIX/tmp/uproot-gpu.sock`), prepare two small JSON manifests pointing to `/usr/lib/.uproot/libEGL_uproot.so.0` and `/usr/lib/.uproot/libvulkan_uproot.so`, then launch stock `proot` / `proot-distro` with read-only binds:

```bash
SOCK="$PREFIX/tmp/uproot-gpu.sock"
ICD="$PREFIX/tmp/uproot-guest-icd"
mkdir -p "$ICD"

cat > "$ICD/10_uproot_egl.json" <<'EOF'
{ "file_format_version": "1.0.0", "ICD": { "library_path": "/usr/lib/.uproot/libEGL_uproot.so.0" } }
EOF
cat > "$ICD/uproot_vk.json" <<'EOF'
{ "file_format_version": "1.0.0", "ICD": { "library_path": "/usr/lib/.uproot/libvulkan_uproot.so", "api_version": "1.1.0" } }
EOF

proot-distro login debian --shared-tmp \
  --bind "$PREFIX/lib/uproot:/usr/lib/.uproot" \
  --bind "$ICD:/tmp/.uproot-icd" \
  -- /usr/bin/env \
    DISPLAY=:0 \
    UPROOT_GPU_SOCK=/tmp/uproot-gpu.sock \
    __EGL_VENDOR_LIBRARY_FILENAMES=/tmp/.uproot-icd/10_uproot_egl.json \
    VK_ICD_FILENAMES=/tmp/.uproot-icd/uproot_vk.json \
    VK_DRIVER_FILES=/tmp/.uproot-icd/uproot_vk.json \
    MESA_LOADER_DRIVER_OVERRIDE=zink \
    GALLIUM_DRIVER=zink \
    LIBVA_DRIVERS_PATH=/usr/lib/.uproot \
    LIBVA_DRIVER_NAME=uproot \
    glxinfo -B
```

*(For Alpine / `musl` containers, point the JSONs at `libEGL_uproot_musl.so.0` and `libvulkan_uproot_musl.so`, or `LD_PRELOAD` `libEGL_uproot_musl.so.0` if `libglvnd` is not installed.)*

---

## 4. Runtime Tuning Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `UPROOT_GPU_SPIN_US` | `40` | Hybrid SHM ring spin window in microseconds (`0`–`5000`) before `eventfd` sleep. Set `0` for minimum idle CPU/battery usage, or `40`–`100` for minimum draw/sync latency. Apply to both `uproot-gpud` and guest process. |
| `UPROOT_GPU_VSYNC` / `vblank_mode` | auto (`1` on DRI3, `0` on Xvfb) | Set `0` to unlock uncapped benchmark FPS on composited X11 displays; set `1` to enforce frame pacing. |
| `UPROOT_GPU_REFRESH_HZ` | `60` | Display refresh target (`20`–`240`) when frame pacing is active. |
| `UPROOT_GPU_DEBUG` | unset | Set `1` to log selected WSI tier (`DRI3_DMABUF` / `MIT_SHM_DMABUF` / `MIT_SHM_MEMFD` / `XCB_PUT_IMAGE`) and daemon capability probe. |
