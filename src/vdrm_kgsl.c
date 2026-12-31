/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Clean-room sidecar-less virtual KGSL DRM render node (--gpu=kgsl).
 * Inspired by @hjlee213's virtual DRM KGSL architecture proposal for Adreno
 * Wayland/GBM/KWin sessions without uproot-gpud.
 *
 * Active ONLY when (g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U.
 * Zero libc dependencies, zero ABI v3 impact, tiered buffer backing
 * (/dev/dma_heap/system -> memfd_create -> unlinked temp) with atomic latch.
 */
#include "vdrm_internal.h"
#include "vproc_internal.h"
#include "../gpu/common/vdrm_proto.h"

#define VDRM_KGSL_MAX_BOS        64
#define VDRM_KGSL_MAX_BO_BYTES   (128ULL << 20) /* 128 MiB per dumb/PRIME buffer */
#define VDRM_KGSL_MAX_TOT_BYTES  (256ULL << 20) /* 256 MiB total active across ctxs */
#define VDRM_KGSL_MMAP_BASE      0x00100000ULL  /* 1 MiB, 64 KB aligned */
#define VDRM_KGSL_MMAP_LIMIT     0x70000000ULL  /* < 2 GiB so armv7l off_t stays positive */
#define VDRM_KGSL_MMAP_ALIGN     0x00010000ULL  /* 64 KB alignment (4 KB/16 KB/64 KB safe) */

/* Linux uapi/linux/dma-heap.h: _IOWR('H', 0x0, struct dma_heap_allocation_data) */
#define VDRM_DMA_HEAP_IOCTL_ALLOC 0xC0184800UL

typedef struct {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
} u_dma_heap_alloc_t;

/* Backing tier latch: 0 = try dma_heap, 1 = memfd_create, 2 = unlinked temp. */
static volatile uint32_t g_kgsl_backing_tier = 0U;
static volatile uint32_t g_kgsl_tmp_seq = 0U;

typedef struct {
    int      in_use;
    uint32_t handle;
    uint32_t refcnt;
    int      backing_fd;
    uint64_t size;
    uint64_t mmap_offset;
    uint64_t dev;
    uint64_t ino;
} kgsl_bo_t;

typedef struct {
    uint32_t  next_handle;
    uint64_t  next_mmap_off;
    kgsl_bo_t bos[VDRM_KGSL_MAX_BOS];
} kgsl_ctx_t;

#define VDRM_KGSL_BFD_BITMAP_FDS   4096
#define VDRM_KGSL_BFD_BITMAP_WORDS (VDRM_KGSL_BFD_BITMAP_FDS / 32)

static volatile uint32_t g_kgsl_lock = 0U;
static uint64_t          g_kgsl_total_bytes = 0ULL;
static kgsl_ctx_t        g_kgsl_ctxs[VDRM_MAX_SLOTS];
static volatile uint32_t g_kgsl_bfd_active = 0U;
static volatile uint32_t g_kgsl_bfd_hi_cnt = 0U;
static volatile uint32_t g_kgsl_bfd_bits[VDRM_KGSL_BFD_BITMAP_WORDS];

/* =========================================================================
 * 1. Virtual KGSL Platform Sysfs Taxonomy (/sys/bus/platform/drivers/kgsl)
 * ========================================================================= */

typedef enum {
    KGSL_P_NONE = 0,
    KGSL_P_DEV_DRI_DIR,
    KGSL_P_DEV_RENDER,
    KGSL_P_SYS_DEV_DIR,
    KGSL_P_SYS_DEV_CHAR_DIR,
    KGSL_P_SYS_DEV_CHAR_LINK,     /* /sys/dev/char/226:128 -> ../../devices/platform/... */
    KGSL_P_SYS_CLASS_DRM_DIR,
    KGSL_P_SYS_CLASS_DRM_LINK,    /* /sys/class/drm/renderD128 -> ../../devices/platform/... */
    KGSL_P_SYS_BUS_PLAT_DIR,      /* /sys/bus/platform */
    KGSL_P_SYS_BUS_PLAT_DEVS_DIR, /* /sys/bus/platform/devices */
    KGSL_P_SYS_BUS_PLAT_DEV_LINK, /* /sys/bus/platform/devices/3d00000.kgsl */
    KGSL_P_SYS_BUS_PLAT_DRVS_DIR, /* /sys/bus/platform/drivers */
    KGSL_P_SYS_BUS_PLAT_KGSL_DIR, /* /sys/bus/platform/drivers/kgsl */
    KGSL_P_SYS_BUS_PLAT_KGSL_LNK, /* /sys/bus/platform/drivers/kgsl/3d00000.kgsl */
    KGSL_P_SYS_PLAT_ROOT_DIR,     /* /sys/devices/platform */
    KGSL_P_SYS_PLAT_SOC_DIR,      /* /sys/devices/platform/soc */
    KGSL_P_SYS_PLAT_DEV_DIR,      /* /sys/devices/platform/soc/3d00000.kgsl */
    KGSL_P_SYS_PLAT_SUBSYS_LINK,  /* .../3d00000.kgsl/subsystem -> ../../../../bus/platform */
    KGSL_P_SYS_PLAT_DRIVER_LINK,  /* .../3d00000.kgsl/driver -> ../../../../bus/platform/drivers/kgsl */
    KGSL_P_SYS_PLAT_DRM_DIR,      /* .../3d00000.kgsl/drm */
    KGSL_P_SYS_PLAT_REND_DIR,     /* .../3d00000.kgsl/drm/renderD128 */
    KGSL_P_SYS_PLAT_REND_DEV_LNK, /* .../renderD128/device -> ../../../3d00000.kgsl */
    KGSL_P_SYS_PLAT_REND_SUB_LNK, /* .../renderD128/subsystem -> ../../../../../../class/drm */
    KGSL_P_FILE_REND_DEV,         /* "226:128\n" */
    KGSL_P_FILE_REND_UEVENT,
    KGSL_P_FILE_PLAT_UEVENT,
    KGSL_P_FILE_PLAT_MODALIAS
} kgsl_path_kind_t;

static const char k_kgsl_lnk_to_rend[]     = "../../devices/platform/soc/3d00000.kgsl/drm/renderD128";
static const char k_kgsl_lnk_bus_dev[]     = "../../../devices/platform/soc/3d00000.kgsl";
static const char k_kgsl_lnk_drv_dev[]     = "../../../../devices/platform/soc/3d00000.kgsl";
static const char k_kgsl_lnk_plat_subsys[] = "../../../../bus/platform";
static const char k_kgsl_lnk_plat_driver[] = "../../../../bus/platform/drivers/kgsl";
static const char k_kgsl_lnk_rend_dev[]    = "../../../3d00000.kgsl";
static const char k_kgsl_lnk_rend_subsys[] = "../../../../../../class/drm";

static const char k_kgsl_f_rend_dev[]      = "226:128\n";
static const char k_kgsl_f_rend_uevent[]   =
    "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n";
static const char k_kgsl_f_plat_uevent[]   =
    "DRIVER=kgsl\nOF_NAME=kgsl-3d0\nOF_FULLNAME=/soc/kgsl-3d0@3d00000\n"
    "OF_COMPATIBLE_0=qcom,kgsl-3d0\nOF_COMPATIBLE_N=1\n"
    "MODALIAS=of:NkgslT<NULL>Cqcom,kgsl-3d0\n";
static const char k_kgsl_f_plat_modalias[] = "of:NkgslT<NULL>Cqcom,kgsl-3d0\n";

static const char *kgsl_strip_slash(const char *s, char *buf, size_t cap) {
    size_t n = u_strlen(s);
    while (n > 1U && s[n - 1U] == '/') n--;
    if (n + 1U > cap) return s;
    u_memcpy(buf, s, n);
    buf[n] = '\0';
    return buf;
}

/* Iterative bounded resolver for platform device & renderD128 subpaths (no recursion). */
static kgsl_path_kind_t kgsl_match_subpath(const char *rest, int in_rend) {
    for (int depth = 0; depth < 8; depth++) {
        if (!rest || rest[0] == '\0') {
            return in_rend ? KGSL_P_SYS_PLAT_REND_DIR : KGSL_P_SYS_PLAT_DEV_DIR;
        }
        if (in_rend) {
            if (u_strcmp(rest, "dev") == 0) return KGSL_P_FILE_REND_DEV;
            if (u_strcmp(rest, "uevent") == 0) return KGSL_P_FILE_REND_UEVENT;
            if (u_strcmp(rest, "device") == 0) return KGSL_P_SYS_PLAT_REND_DEV_LNK;
            if (u_strcmp(rest, "subsystem") == 0) return KGSL_P_SYS_PLAT_REND_SUB_LNK;
            if (u_strncmp(rest, "device/", 7U) == 0) {
                rest += 7U;
                in_rend = 0;
                continue;
            }
            return KGSL_P_NONE;
        }
        if (u_strcmp(rest, "subsystem") == 0) return KGSL_P_SYS_PLAT_SUBSYS_LINK;
        if (u_strcmp(rest, "driver") == 0) return KGSL_P_SYS_PLAT_DRIVER_LINK;
        if (u_strcmp(rest, "uevent") == 0) return KGSL_P_FILE_PLAT_UEVENT;
        if (u_strcmp(rest, "modalias") == 0) return KGSL_P_FILE_PLAT_MODALIAS;
        if (u_strcmp(rest, "drm") == 0) return KGSL_P_SYS_PLAT_DRM_DIR;
        if (u_strcmp(rest, "drm/renderD128") == 0) return KGSL_P_SYS_PLAT_REND_DIR;
        if (u_strncmp(rest, "drm/renderD128/", 15U) == 0) {
            rest += 15U;
            in_rend = 1;
            continue;
        }
        return KGSL_P_NONE;
    }
    return KGSL_P_NONE;
}

static int vdrm_kgsl_classify_path(const char *vpath) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) == 0U || !vpath || vpath[0] != '/') {
        return KGSL_P_NONE;
    }
    char nb[256];
    const char *p = kgsl_strip_slash(vpath, nb, sizeof(nb));

    if (p[1] == 'd') {
        if (u_strcmp(p, "/dev/dri") == 0) return KGSL_P_DEV_DRI_DIR;
        if (u_strcmp(p, "/dev/dri/renderD128") == 0) return KGSL_P_DEV_RENDER;
        return KGSL_P_NONE;
    }
    if (p[1] != 's' || u_strncmp(p, "/sys/", 5U) != 0) return KGSL_P_NONE;
    const char *s = p + 5U;

    if (u_strcmp(s, "dev") == 0) return KGSL_P_SYS_DEV_DIR;
    if (u_strcmp(s, "dev/char") == 0) return KGSL_P_SYS_DEV_CHAR_DIR;
    if (u_strcmp(s, "dev/char/226:128") == 0) return KGSL_P_SYS_DEV_CHAR_LINK;
    if (u_strncmp(s, "dev/char/226:128/", 17U) == 0) return kgsl_match_subpath(s + 17U, 1);

    if (u_strcmp(s, "class/drm") == 0) return KGSL_P_SYS_CLASS_DRM_DIR;
    if (u_strcmp(s, "class/drm/renderD128") == 0) return KGSL_P_SYS_CLASS_DRM_LINK;
    if (u_strncmp(s, "class/drm/renderD128/", 21U) == 0) return kgsl_match_subpath(s + 21U, 1);

    if (u_strcmp(s, "bus/platform") == 0) return KGSL_P_SYS_BUS_PLAT_DIR;
    if (u_strcmp(s, "bus/platform/devices") == 0) return KGSL_P_SYS_BUS_PLAT_DEVS_DIR;
    if (u_strcmp(s, "bus/platform/devices/3d00000.kgsl") == 0) return KGSL_P_SYS_BUS_PLAT_DEV_LINK;
    if (u_strncmp(s, "bus/platform/devices/3d00000.kgsl/", 34U) == 0) {
        return kgsl_match_subpath(s + 34U, 0);
    }
    if (u_strcmp(s, "bus/platform/drivers") == 0) return KGSL_P_SYS_BUS_PLAT_DRVS_DIR;
    if (u_strcmp(s, "bus/platform/drivers/kgsl") == 0) return KGSL_P_SYS_BUS_PLAT_KGSL_DIR;
    if (u_strcmp(s, "bus/platform/drivers/kgsl/3d00000.kgsl") == 0) return KGSL_P_SYS_BUS_PLAT_KGSL_LNK;
    if (u_strncmp(s, "bus/platform/drivers/kgsl/3d00000.kgsl/", 39U) == 0) {
        return kgsl_match_subpath(s + 39U, 0);
    }
    if (u_strcmp(s, "devices/platform") == 0) return KGSL_P_SYS_PLAT_ROOT_DIR;
    if (u_strcmp(s, "devices/platform/soc") == 0) return KGSL_P_SYS_PLAT_SOC_DIR;
    if (u_strcmp(s, "devices/platform/soc/3d00000.kgsl") == 0) return KGSL_P_SYS_PLAT_DEV_DIR;
    if (u_strncmp(s, "devices/platform/soc/3d00000.kgsl/", 34U) == 0) {
        return kgsl_match_subpath(s + 34U, 0);
    }
    return KGSL_P_NONE;
}

static const char *vdrm_kgsl_symlink_target(int kind) {
    switch ((kgsl_path_kind_t)kind) {
    case KGSL_P_SYS_DEV_CHAR_LINK:
    case KGSL_P_SYS_CLASS_DRM_LINK:   return k_kgsl_lnk_to_rend;
    case KGSL_P_SYS_BUS_PLAT_DEV_LINK:return k_kgsl_lnk_bus_dev;
    case KGSL_P_SYS_BUS_PLAT_KGSL_LNK:return k_kgsl_lnk_drv_dev;
    case KGSL_P_SYS_PLAT_SUBSYS_LINK: return k_kgsl_lnk_plat_subsys;
    case KGSL_P_SYS_PLAT_DRIVER_LINK: return k_kgsl_lnk_plat_driver;
    case KGSL_P_SYS_PLAT_REND_DEV_LNK:return k_kgsl_lnk_rend_dev;
    case KGSL_P_SYS_PLAT_REND_SUB_LNK:return k_kgsl_lnk_rend_subsys;
    default: return NULL;
    }
}

static int vdrm_kgsl_is_dir_kind(int kind) {
    switch ((kgsl_path_kind_t)kind) {
    case KGSL_P_DEV_DRI_DIR:
    case KGSL_P_SYS_DEV_DIR:
    case KGSL_P_SYS_DEV_CHAR_DIR:
    case KGSL_P_SYS_CLASS_DRM_DIR:
    case KGSL_P_SYS_BUS_PLAT_DIR:
    case KGSL_P_SYS_BUS_PLAT_DEVS_DIR:
    case KGSL_P_SYS_BUS_PLAT_DRVS_DIR:
    case KGSL_P_SYS_BUS_PLAT_KGSL_DIR:
    case KGSL_P_SYS_PLAT_ROOT_DIR:
    case KGSL_P_SYS_PLAT_SOC_DIR:
    case KGSL_P_SYS_PLAT_DEV_DIR:
    case KGSL_P_SYS_PLAT_DRM_DIR:
    case KGSL_P_SYS_PLAT_REND_DIR:
        return 1;
    default:
        return 0;
    }
}

static int vdrm_kgsl_file_bytes(int kind, const uint8_t **out_ptr, size_t *out_len) {
    switch ((kgsl_path_kind_t)kind) {
    case KGSL_P_FILE_REND_DEV:
        *out_ptr = (const uint8_t *)k_kgsl_f_rend_dev;
        *out_len = sizeof(k_kgsl_f_rend_dev) - 1U;
        return 1;
    case KGSL_P_FILE_REND_UEVENT:
        *out_ptr = (const uint8_t *)k_kgsl_f_rend_uevent;
        *out_len = sizeof(k_kgsl_f_rend_uevent) - 1U;
        return 1;
    case KGSL_P_FILE_PLAT_UEVENT:
        *out_ptr = (const uint8_t *)k_kgsl_f_plat_uevent;
        *out_len = sizeof(k_kgsl_f_plat_uevent) - 1U;
        return 1;
    case KGSL_P_FILE_PLAT_MODALIAS:
        *out_ptr = (const uint8_t *)k_kgsl_f_plat_modalias;
        *out_len = sizeof(k_kgsl_f_plat_modalias) - 1U;
        return 1;
    default:
        return 0;
    }
}

static void kgsl_fill_u_stat(struct u_stat *st, int kk, int nofollow) {
    u_memset(st, 0, sizeof(*st));
    uint64_t ino = (kk == KGSL_P_DEV_RENDER) ? 0x71000002ULL : (0x71001000ULL + (uint64_t)kk);
    st->st_dev = 0x0005U;
    st->st_ino = ino;
#if defined(__arm__)
    st->__st_ino = (uint32_t)ino;
#endif
    st->st_blksize = 4096;
    if (kk == KGSL_P_DEV_RENDER) {
        st->st_mode = VDRM_S_IFCHR | 0666U;
        st->st_nlink = 1U;
        st->st_rdev = ((uint64_t)UGPU_VDRM_MAJOR << 8) | (uint64_t)UGPU_VDRM_MINOR;
        return;
    }
    const char *lnk = vdrm_kgsl_symlink_target(kk);
    if (lnk != NULL) {
        st->st_mode = nofollow ? (VDRM_S_IFLNK | 0777U) : (VDRM_S_IFDIR | 0555U);
        st->st_nlink = nofollow ? 1U : 2U;
        st->st_size = nofollow ? (int64_t)u_strlen(lnk) : 0;
        return;
    }
    if (vdrm_kgsl_is_dir_kind(kk)) {
        st->st_mode = VDRM_S_IFDIR | 0555U;
        st->st_nlink = 2U;
        return;
    }
    const uint8_t *ptr = NULL;
    size_t len = 0U;
    if (vdrm_kgsl_file_bytes(kk, &ptr, &len)) {
        st->st_mode = VDRM_S_IFREG | 0444U;
        st->st_nlink = 1U;
        st->st_size = (int64_t)len;
        st->st_blocks = (int64_t)((len + 511U) / 512U);
    }
}

__attribute__((noinline))
long vdrm_kgsl_try_open(const char *vpath, int flags) {
    int kk = vdrm_kgsl_classify_path(vpath);
    if (kk == KGSL_P_NONE) return -U_ENOENT;
    if (kk == KGSL_P_DEV_RENDER) {
        if (flags & U_O_DIRECTORY) return -U_ENOTDIR;
        return vdrm_open_render_node(flags);
    }
    if (vdrm_kgsl_is_dir_kind(kk) || vdrm_kgsl_symlink_target(kk) != NULL) return -U_ENOENT;
    const uint8_t *ptr = NULL;
    size_t len = 0U;
    if (vdrm_kgsl_file_bytes(kk, &ptr, &len)) {
        if (flags & U_O_DIRECTORY) return -U_ENOTDIR;
        return vdrm_create_ro_memfd(ptr, len, flags);
    }
    return -U_ENOENT;
}

__attribute__((noinline))
long vdrm_kgsl_try_stat(const char *vpath, int nofollow, void *statbuf) {
    int kk = vdrm_kgsl_classify_path(vpath);
    if (kk == KGSL_P_NONE) return -U_ENOENT;
    if (!statbuf) return -U_EFAULT;
    struct u_stat st;
    kgsl_fill_u_stat(&st, kk, nofollow);
    return (long)u_safe_copy_to_user((uintptr_t)statbuf, &st, sizeof(st));
}

__attribute__((noinline))
long vdrm_kgsl_try_statx(const char *vpath, int nofollow, unsigned int mask, void *statxbuf) {
    (void)mask;
    int kk = vdrm_kgsl_classify_path(vpath);
    if (kk == KGSL_P_NONE) return -U_ENOENT;
    if (!statxbuf) return -U_EFAULT;
    struct u_stat st;
    u_statx_t sx;
    kgsl_fill_u_stat(&st, kk, nofollow);
    u_stat_to_statx(&st, &sx);
    return (long)u_safe_copy_to_user((uintptr_t)statxbuf, &sx, sizeof(sx));
}

__attribute__((noinline))
int vdrm_kgsl_try_readlink(const char *vpath, long buf_ptr, long bufsz, long *out_ret) {
    int kk = vdrm_kgsl_classify_path(vpath);
    if (kk == KGSL_P_NONE) return 0;
    const char *lnk = vdrm_kgsl_symlink_target(kk);
    if (!lnk) { *out_ret = -U_EINVAL; return 1; }
    if (buf_ptr == 0) { *out_ret = -U_EFAULT; return 1; }
    if (bufsz <= 0)   { *out_ret = -U_EINVAL; return 1; }
    size_t llen = u_strlen(lnk);
    size_t cp = (llen < (size_t)bufsz) ? llen : (size_t)bufsz;
    int cerr = u_safe_copy_to_user((uintptr_t)buf_ptr, lnk, cp);
    *out_ret = (cerr < 0) ? (long)cerr : (long)cp;
    return 1;
}

__attribute__((noinline))
long vdrm_kgsl_try_access(const char *vpath, int mode) {
    int kk = vdrm_kgsl_classify_path(vpath);
    if (kk == KGSL_P_NONE) return -U_ENOENT;
    if ((mode & ~(VDRM_R_OK | VDRM_W_OK | VDRM_X_OK)) != 0) return -U_EINVAL;
    if (kk == KGSL_P_DEV_RENDER) return ((mode & VDRM_X_OK) != 0) ? -U_EACCES : 0;
    if (vdrm_kgsl_is_dir_kind(kk) || vdrm_kgsl_symlink_target(kk) != NULL) {
        return ((mode & VDRM_W_OK) != 0) ? -U_EACCES : 0;
    }
    return ((mode & (VDRM_W_OK | VDRM_X_OK)) != 0) ? -U_EACCES : 0;
}

/* =========================================================================
 * 2. Virtual Directory Listing Helpers for src/vproc.c
 * ========================================================================= */

int vdrm_kgsl_vproc_classify_dir(const char *vpath) {
    int k = vdrm_kgsl_classify_path(vpath);
    switch ((kgsl_path_kind_t)k) {
    case KGSL_P_DEV_DRI_DIR:           return VPROC_VDRM_DEV_DRI_DIR;
    case KGSL_P_SYS_DEV_DIR:           return VPROC_VDRM_SYS_DEV_DIR;
    case KGSL_P_SYS_DEV_CHAR_DIR:      return VPROC_VDRM_SYS_DEV_CHAR_DIR;
    case KGSL_P_SYS_CLASS_DRM_DIR:     return VPROC_VDRM_SYS_CLASS_DRM_DIR;
    case KGSL_P_SYS_DEV_CHAR_LINK:
    case KGSL_P_SYS_CLASS_DRM_LINK:
    case KGSL_P_SYS_PLAT_REND_DIR:     return VPROC_VDRM_KGSL_REND_DIR;
    case KGSL_P_SYS_BUS_PLAT_DIR:
    case KGSL_P_SYS_PLAT_SUBSYS_LINK:  return VPROC_VDRM_KGSL_BUS_PLAT_DIR;
    case KGSL_P_SYS_BUS_PLAT_DEVS_DIR: return VPROC_VDRM_KGSL_BUS_DEVS_DIR;
    case KGSL_P_SYS_BUS_PLAT_DRVS_DIR: return VPROC_VDRM_KGSL_BUS_DRVS_DIR;
    case KGSL_P_SYS_BUS_PLAT_KGSL_DIR:
    case KGSL_P_SYS_PLAT_DRIVER_LINK:  return VPROC_VDRM_KGSL_DRV_DIR;
    case KGSL_P_SYS_PLAT_ROOT_DIR:     return VPROC_VDRM_KGSL_PLAT_ROOT_DIR;
    case KGSL_P_SYS_PLAT_SOC_DIR:      return VPROC_VDRM_KGSL_PLAT_SOC_DIR;
    case KGSL_P_SYS_BUS_PLAT_DEV_LINK:
    case KGSL_P_SYS_BUS_PLAT_KGSL_LNK:
    case KGSL_P_SYS_PLAT_REND_DEV_LNK:
    case KGSL_P_SYS_PLAT_DEV_DIR:      return VPROC_VDRM_KGSL_DEV_DIR;
    case KGSL_P_SYS_PLAT_DRM_DIR:      return VPROC_VDRM_KGSL_DRM_DIR;
    case KGSL_P_SYS_PLAT_REND_SUB_LNK: return VPROC_VDRM_SYS_CLASS_DRM_DIR;
    default:                           return VPROC_NONE;
    }
}

const char *vdrm_kgsl_vproc_dir_vpath(int kind) {
    switch ((vproc_kind_t)kind) {
    case VPROC_VDRM_KGSL_BUS_PLAT_DIR:  return "/sys/bus/platform";
    case VPROC_VDRM_KGSL_BUS_DEVS_DIR:  return "/sys/bus/platform/devices";
    case VPROC_VDRM_KGSL_BUS_DRVS_DIR:  return "/sys/bus/platform/drivers";
    case VPROC_VDRM_KGSL_DRV_DIR:       return "/sys/bus/platform/drivers/kgsl";
    case VPROC_VDRM_KGSL_PLAT_ROOT_DIR: return "/sys/devices/platform";
    case VPROC_VDRM_KGSL_PLAT_SOC_DIR:  return "/sys/devices/platform/soc";
    case VPROC_VDRM_KGSL_DEV_DIR:       return "/sys/devices/platform/soc/3d00000.kgsl";
    case VPROC_VDRM_KGSL_DRM_DIR:       return "/sys/devices/platform/soc/3d00000.kgsl/drm";
    case VPROC_VDRM_KGSL_REND_DIR:      return "/sys/devices/platform/soc/3d00000.kgsl/drm/renderD128";
    default:                            return NULL;
    }
}

int vdrm_kgsl_vproc_dir_entries(int kind, const char ***out_names, const uint8_t **out_types) {
    static const char *const k_bus_plat[] = { ".", "..", "devices", "drivers" };
    static const uint8_t k_bus_plat_t[]   = { 4, 4, 4, 4 };
    static const char *const k_bus_devs[] = { ".", "..", "3d00000.kgsl" };
    static const uint8_t k_bus_devs_t[]   = { 4, 4, 10 };
    static const char *const k_bus_drvs[] = { ".", "..", "kgsl" };
    static const uint8_t k_bus_drvs_t[]   = { 4, 4, 4 };
    static const char *const k_drv_kgsl[] = { ".", "..", "3d00000.kgsl" };
    static const uint8_t k_drv_kgsl_t[]   = { 4, 4, 10 };
    static const char *const k_plat_rt[]  = { ".", "..", "soc" };
    static const uint8_t k_plat_rt_t[]    = { 4, 4, 4 };
    static const char *const k_plat_soc[] = { ".", "..", "3d00000.kgsl" };
    static const uint8_t k_plat_soc_t[]   = { 4, 4, 4 };
    static const char *const k_dev_dir[]  = {
        ".", "..", "driver", "drm", "modalias", "subsystem", "uevent"
    };
    static const uint8_t k_dev_dir_t[]    = { 4, 4, 10, 4, 8, 10, 8 };
    static const char *const k_drm_dir[]  = { ".", "..", "renderD128" };
    static const uint8_t k_drm_dir_t[]    = { 4, 4, 4 };
    static const char *const k_rend_dir[] = { ".", "..", "dev", "device", "subsystem", "uevent" };
    static const uint8_t k_rend_dir_t[]   = { 4, 4, 8, 10, 10, 8 };

    switch ((vproc_kind_t)kind) {
    case VPROC_VDRM_KGSL_BUS_PLAT_DIR:  *out_names = (const char **)k_bus_plat; *out_types = k_bus_plat_t; return 4;
    case VPROC_VDRM_KGSL_BUS_DEVS_DIR:  *out_names = (const char **)k_bus_devs; *out_types = k_bus_devs_t; return 3;
    case VPROC_VDRM_KGSL_BUS_DRVS_DIR:  *out_names = (const char **)k_bus_drvs; *out_types = k_bus_drvs_t; return 3;
    case VPROC_VDRM_KGSL_DRV_DIR:       *out_names = (const char **)k_drv_kgsl; *out_types = k_drv_kgsl_t; return 3;
    case VPROC_VDRM_KGSL_PLAT_ROOT_DIR: *out_names = (const char **)k_plat_rt;  *out_types = k_plat_rt_t;  return 3;
    case VPROC_VDRM_KGSL_PLAT_SOC_DIR:  *out_names = (const char **)k_plat_soc; *out_types = k_plat_soc_t; return 3;
    case VPROC_VDRM_KGSL_DEV_DIR:       *out_names = (const char **)k_dev_dir;  *out_types = k_dev_dir_t;  return 7;
    case VPROC_VDRM_KGSL_DRM_DIR:       *out_names = (const char **)k_drm_dir;  *out_types = k_drm_dir_t;  return 3;
    case VPROC_VDRM_KGSL_REND_DIR:      *out_names = (const char **)k_rend_dir; *out_types = k_rend_dir_t; return 6;
    default: return 0;
    }
}

/* =========================================================================
 * 3. Tiered Buffer Backing: /dev/dma_heap/system -> memfd -> unlinked temp
 * ========================================================================= */

static long kgsl_create_unlinked_tmp(const char *tag, int open_flags) {
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;

    const char *base = g_state.cfg.shm_dir[0] ? g_state.cfg.shm_dir : NULL;
    char *p = sc->path_a;
    size_t cap = sizeof(sc->path_a);
    size_t pos = 0U;
    if (base) {
        raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)base, 0700, 0, 0, 0);
        u_strcpy_safe(p, cap, base);
        pos = u_strlen(p);
    } else {
        const char *root = vfs_overlay_active() ? g_state.cfg.upper_dir : g_state.cfg.rootfs;
        u_strcpy_safe(p, cap, root);
        pos = u_strlen(p);
        while (pos > 1U && p[pos - 1U] == '/') p[--pos] = '\0';
        if (pos + 5U < cap) {
            u_memcpy(p + pos, "/tmp", 5U);
            pos += 4U;
        }
        raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)p, 01777, 0, 0, 0);
    }
    while (pos > 1U && p[pos - 1U] == '/') p[--pos] = '\0';

    long pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
    uint32_t seq = u_atomic_inc_u32(&g_kgsl_tmp_seq);
    long oflags = U_O_RDWR | U_O_CREAT | U_O_EXCL | U_O_NOFOLLOW |
                  ((open_flags & U_O_CLOEXEC) ? U_O_CLOEXEC : 0L);
    long fd = -U_EIO;
    for (uint32_t att = 0U; att < 8U; att++) {
        size_t cur = pos;
        char nbuf[16];
        if (cur + 48U >= cap) break;
        u_memcpy(p + cur, "/.", 2U); cur += 2U;
        size_t tl = tag ? u_strlen(tag) : 0U;
        if (tl > 16U) tl = 16U;
        if (tl > 0U) { u_memcpy(p + cur, tag, tl); cur += tl; }
        p[cur++] = '_';
        u_fmt_int((int)pid, nbuf, sizeof(nbuf));
        size_t nl = u_strlen(nbuf);
        u_memcpy(p + cur, nbuf, nl); cur += nl;
        p[cur++] = '_';
        u_fmt_uint(seq + att, nbuf, sizeof(nbuf));
        nl = u_strlen(nbuf);
        u_memcpy(p + cur, nbuf, nl); cur += nl;
        p[cur] = '\0';
        fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)p, oflags, 0600, 0, 0);
        if (fd >= 0) {
            raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)p, 0, 0, 0, 0);
            break;
        }
    }
    ulexec_release_scratch(sc);
    return fd;
}

long vdrm_kgsl_create_anon_fd(const char *tag, int open_flags) {
    long mflags = (open_flags & U_O_CLOEXEC) ? 1L /* MFD_CLOEXEC */ : 0L;
    if (u_atomic_load32_acq(&g_kgsl_backing_tier) < 2U) {
        long mfd = raw_syscall(U_NR_memfd_create, (long)(uintptr_t)(tag ? tag : "vdrm"),
                               mflags, 0, 0, 0, 0);
        if (mfd >= 0) return mfd;
        if (mfd == -U_ENOSYS || mfd == -U_EPERM || mfd == -U_EACCES) {
            u_atomic_store32_rel(&g_kgsl_backing_tier, 2U);
        } else {
            return mfd;
        }
    }
    return kgsl_create_unlinked_tmp(tag ? tag : "vdrm", open_flags);
}

static long kgsl_alloc_backing_fd(uint64_t size) {
    uint32_t tier = u_atomic_load32_acq(&g_kgsl_backing_tier);
    if (tier == 0U) {
        long hfd = raw_syscall(U_NR_openat, U_AT_FDCWD,
                               (long)(uintptr_t)"/dev/dma_heap/system",
                               U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
        if (hfd >= 0) {
            u_dma_heap_alloc_t ha;
            u_memset(&ha, 0, sizeof(ha));
            ha.len = size;
            ha.fd_flags = (uint32_t)(U_O_RDWR | U_O_CLOEXEC);
            long ir;
            do {
                ir = raw_syscall(U_NR_ioctl, hfd, (long)VDRM_DMA_HEAP_IOCTL_ALLOC,
                                 (long)(uintptr_t)&ha, 0, 0, 0);
            } while (ir == -U_EINTR);
            raw_syscall(U_NR_close, hfd, 0, 0, 0, 0, 0);
            if (ir == 0 && (int32_t)ha.fd >= 0) {
                /* VERIFY-ON-DEVICE(Adreno/KGSL): confirm real /dev/dma_heap/system
                 * PRIME buffer import with Mesa Freedreno/Turnip & KWin 6.6 on Adreno. */
                return (long)(int32_t)ha.fd;
            }
            if (ir == -VDRM_ENOTTY || ir == -U_ENOSYS || ir == -U_EPERM ||
                ir == -U_EACCES || ir == -U_EINVAL) {
                u_atomic_store32_rel(&g_kgsl_backing_tier, 1U);
            } else if (ir < 0) {
                return ir;
            }
        } else if (hfd == -U_ENOENT || hfd == -U_EACCES || hfd == -U_EPERM ||
                   hfd == -U_ENODEV || hfd == -U_ENOSYS) {
            u_atomic_store32_rel(&g_kgsl_backing_tier, 1U);
        }
    }

    long fd = vdrm_kgsl_create_anon_fd("vdrm_kgsl", U_O_CLOEXEC);
    if (fd < 0) return fd;
    long tr;
    do {
        tr = raw_syscall(U_NR_ftruncate, fd, (long)size, 0, 0, 0, 0);
    } while (tr == -U_EINTR);
    if (tr < 0) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return tr;
    }
    return fd;
}

static long kgsl_dup_safe(int src_fd, long min_fd, int cloexec, int respect_virt_nofile) {
    long fcmd = cloexec ? U_F_DUPFD_CLOEXEC : U_F_DUPFD;
    long cur = (min_fd < 0L) ? 0L : min_fd;
    for (int tries = 0; tries < 64; tries++) {
        long nfd = raw_syscall(U_NR_fcntl, src_fd, fcmd, cur, 0, 0, 0);
        if (nfd < 0) return nfd;
        if (respect_virt_nofile && g_state.virt_nofile_active &&
            (uint64_t)nfd >= g_state.virt_nofile_cur) {
            raw_syscall(U_NR_close, nfd, 0, 0, 0, 0, 0);
            return -U_EMFILE;
        }
        if (!ulexec_is_internal_fd((int)nfd)) return nfd;
        raw_syscall(U_NR_close, nfd, 0, 0, 0, 0, 0);
        if (nfd >= 0x7FFFFFFEL) return -U_EMFILE;
        cur = nfd + 1L;
    }
    return -U_EMFILE;
}

/* Keep internal BO backing FDs out of low guest FD space when headroom allows. */
static int kgsl_relocate_backing_fd(int fd) {
    long target = g_state.fd_band_high ? 3200L : 512L;
    long rfd = kgsl_dup_safe(fd, target, 1, 0);
    if (rfd >= 0 && rfd < (long)ULEXEC_INO_FD_BASE) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return (int)rfd;
    }
    if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
    uint64_t rlim[2] = { 0ULL, 0ULL };
    if (raw_syscall(U_NR_prlimit64, 0, (long)U_RLIMIT_NOFILE, 0,
                    (long)(uintptr_t)rlim, 0, 0) == 0 &&
        rlim[0] >= 96ULL && rlim[0] < (uint64_t)target) {
        rfd = kgsl_dup_safe(fd, (long)(rlim[0] - 64ULL), 1, 0);
        if (rfd >= 0 && rfd < (long)ULEXEC_INO_FD_BASE) {
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            return (int)rfd;
        }
        if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
    }
    return fd;
}

static void kgsl_bfd_set_locked(int fd, int active) {
    if (fd < 0) return;
    if (fd < VDRM_KGSL_BFD_BITMAP_FDS) {
        uint32_t w = (uint32_t)fd >> 5, bit = 1U << ((uint32_t)fd & 31U);
        uint32_t cur = u_atomic_load32_acq(&g_kgsl_bfd_bits[w]);
        u_atomic_store32_rel(&g_kgsl_bfd_bits[w], active ? (cur | bit) : (cur & ~bit));
    } else {
        uint32_t hi = u_atomic_load32_acq(&g_kgsl_bfd_hi_cnt);
        if (active) u_atomic_store32_rel(&g_kgsl_bfd_hi_cnt, hi + 1U);
        else if (hi > 0U) u_atomic_store32_rel(&g_kgsl_bfd_hi_cnt, hi - 1U);
    }
    uint32_t act = u_atomic_load32_acq(&g_kgsl_bfd_active);
    if (active) u_atomic_store32_rel(&g_kgsl_bfd_active, act + 1U);
    else if (act > 0U) u_atomic_store32_rel(&g_kgsl_bfd_active, act - 1U);
}

int vdrm_kgsl_is_backing_fd(int fd) {
    if (fd < 0 || (g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) == 0U ||
        u_atomic_load32_acq(&g_kgsl_bfd_active) == 0U) {
        return 0;
    }
    if (fd < VDRM_KGSL_BFD_BITMAP_FDS) {
        uint32_t w = u_atomic_load32_acq(&g_kgsl_bfd_bits[(uint32_t)fd >> 5]);
        return (w & (1U << ((uint32_t)fd & 31U))) ? 1 : 0;
    }
    if (u_atomic_load32_acq(&g_kgsl_bfd_hi_cnt) == 0U) return 0;
    uint64_t saved_mask = 0ULL;
    int found = 0;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    for (int c = 0; c < VDRM_MAX_SLOTS && !found; c++) {
        for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
            if (g_kgsl_ctxs[c].bos[i].in_use && g_kgsl_ctxs[c].bos[i].backing_fd == fd) {
                found = 1;
                break;
            }
        }
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
    return found;
}

int vdrm_kgsl_collect_internal_fds(unsigned int first, unsigned int last,
                                   unsigned int *out_fds, int cap) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) == 0U ||
        u_atomic_load32_acq(&g_kgsl_bfd_active) == 0U ||
        !out_fds || cap <= 0 || first > last) {
        return 0;
    }
    int count = 0;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    for (int c = 0; c < VDRM_MAX_SLOTS && count < cap; c++) {
        for (int i = 0; i < VDRM_KGSL_MAX_BOS && count < cap; i++) {
            if (g_kgsl_ctxs[c].bos[i].in_use && g_kgsl_ctxs[c].bos[i].backing_fd >= 0) {
                unsigned int ufd = (unsigned int)g_kgsl_ctxs[c].bos[i].backing_fd;
                if (ufd >= first && ufd <= last) out_fds[count++] = ufd;
            }
        }
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
    return count;
}

/* =========================================================================
 * 4. Per-Context BO Table, Offset Allocator & Lifecycle
 * ========================================================================= */

static int kgsl_range_overlaps_locked(const kgsl_ctx_t *kc, uint64_t start, uint64_t len) {
    uint64_t end = start + len;
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (!kc->bos[i].in_use) continue;
        uint64_t bs = kc->bos[i].mmap_offset;
        uint64_t be = bs + kc->bos[i].size;
        if (start < be && bs < end) return 1;
    }
    return 0;
}

static uint64_t kgsl_alloc_mmap_off_locked(kgsl_ctx_t *kc, uint64_t size) {
    uint64_t pg = g_state.page_size ? (uint64_t)g_state.page_size : 4096ULL;
    uint64_t align = (pg > VDRM_KGSL_MMAP_ALIGN) ? pg : VDRM_KGSL_MMAP_ALIGN;
    uint64_t step = (size + align - 1ULL) & ~(align - 1ULL);
    if (step < align) step = align;

    uint64_t cand = kc->next_mmap_off;
    if (cand < VDRM_KGSL_MMAP_BASE || cand + step > VDRM_KGSL_MMAP_LIMIT) {
        cand = VDRM_KGSL_MMAP_BASE;
    }
    if (!kgsl_range_overlaps_locked(kc, cand, step)) {
        kc->next_mmap_off = cand + step;
        return cand;
    }
    for (uint64_t off = VDRM_KGSL_MMAP_BASE; off + step <= VDRM_KGSL_MMAP_LIMIT; off += align) {
        if (!kgsl_range_overlaps_locked(kc, off, step)) {
            kc->next_mmap_off = off + step;
            return off;
        }
    }
    return 0ULL;
}

static int kgsl_find_handle_locked(const kgsl_ctx_t *kc, uint32_t handle) {
    if (handle == 0U) return -1;
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (kc->bos[i].in_use && kc->bos[i].handle == handle) return i;
    }
    return -1;
}

static uint32_t kgsl_next_handle_locked(kgsl_ctx_t *kc) {
    for (uint32_t tries = 0U; tries < VDRM_KGSL_MAX_BOS + 2U; tries++) {
        uint32_t h = ++kc->next_handle;
        if (h == 0U) h = ++kc->next_handle;
        if (kgsl_find_handle_locked(kc, h) < 0) return h;
    }
    return 0U;
}

void vdrm_kgsl_ctx_init(int cidx) {
    if (cidx < 0 || cidx >= VDRM_MAX_SLOTS) return;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    kgsl_ctx_t *kc = &g_kgsl_ctxs[cidx];
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (kc->bos[i].in_use) {
            int bfd = kc->bos[i].backing_fd;
            if (g_kgsl_total_bytes >= kc->bos[i].size) g_kgsl_total_bytes -= kc->bos[i].size;
            else g_kgsl_total_bytes = 0ULL;
            kc->bos[i].in_use = 0;
            kc->bos[i].backing_fd = -1;
            if (bfd >= 0) {
                raw_syscall(U_NR_close, bfd, 0, 0, 0, 0, 0);
                kgsl_bfd_set_locked(bfd, 0);
            }
        }
    }
    kc->next_handle = 0U;
    kc->next_mmap_off = VDRM_KGSL_MMAP_BASE;
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
}

void vdrm_kgsl_ctx_destroy(int cidx) {
    vdrm_kgsl_ctx_init(cidx);
}

void vdrm_kgsl_on_fork_child(void) {
    g_kgsl_lock = 0U;
    g_kgsl_total_bytes = 0ULL;
    for (int c = 0; c < VDRM_MAX_SLOTS; c++) {
        kgsl_ctx_t *kc = &g_kgsl_ctxs[c];
        kc->next_handle = 0U;
        kc->next_mmap_off = VDRM_KGSL_MMAP_BASE;
        for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
            if (kc->bos[i].in_use) {
                if (kc->bos[i].backing_fd >= 0) {
                    raw_syscall(U_NR_close, kc->bos[i].backing_fd, 0, 0, 0, 0, 0);
                }
                kc->bos[i].in_use = 0;
                kc->bos[i].backing_fd = -1;
                kc->bos[i].size = 0ULL;
                kc->bos[i].handle = 0U;
                kc->bos[i].refcnt = 0U;
            }
        }
    }
    for (int w = 0; w < VDRM_KGSL_BFD_BITMAP_WORDS; w++) {
        u_atomic_store32_rel(&g_kgsl_bfd_bits[w], 0U);
    }
    u_atomic_store32_rel(&g_kgsl_bfd_hi_cnt, 0U);
    u_atomic_store32_rel(&g_kgsl_bfd_active, 0U);
}

static long kgsl_release_handle(int cidx, uint32_t handle) {
    if (handle == 0U) return -U_EINVAL;
    long ret = -U_EINVAL;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    kgsl_ctx_t *kc = &g_kgsl_ctxs[cidx];
    int idx = kgsl_find_handle_locked(kc, handle);
    if (idx >= 0) {
        ret = 0;
        if (kc->bos[idx].refcnt > 1U) {
            kc->bos[idx].refcnt--;
        } else {
            int close_fd = kc->bos[idx].backing_fd;
            if (g_kgsl_total_bytes >= kc->bos[idx].size) {
                g_kgsl_total_bytes -= kc->bos[idx].size;
            } else {
                g_kgsl_total_bytes = 0ULL;
            }
            kc->bos[idx].in_use = 0;
            kc->bos[idx].backing_fd = -1;
            kc->bos[idx].handle = 0U;
            kc->bos[idx].refcnt = 0U;
            kc->bos[idx].size = 0ULL;
            if (close_fd >= 0) {
                raw_syscall(U_NR_close, close_fd, 0, 0, 0, 0, 0);
                kgsl_bfd_set_locked(close_fd, 0);
            }
        }
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
    return ret;
}

/* =========================================================================
 * 5. Local KGSL DRM Ioctls & Dumb Buffer mmap()
 * ========================================================================= */

static long kgsl_ioctl_version(unsigned long cmd, unsigned long arg) {
    u_drm_version_t v;
    int e = vdrm_copy_ioctl_in(cmd, arg, &v, sizeof(v), sizeof(v));
    if (e < 0) return e;
    static const char k_name[] = "kgsl";
    static const char k_date[] = "20260401";
    static const char k_desc[] = "uProot virtual KGSL DRM";
    size_t n_len = sizeof(k_name) - 1U;
    size_t d_len = sizeof(k_date) - 1U;
    size_t s_len = sizeof(k_desc) - 1U;

    v.version_major = 1;
    v.version_minor = 0;
    v.version_patchlevel = 0;
    if (v.name && v.name_len > 0U &&
        u_safe_copy_to_user((uintptr_t)v.name, k_name, (v.name_len < n_len) ? v.name_len : n_len) < 0) {
        return -U_EFAULT;
    }
    v.name_len = n_len;
    if (v.date && v.date_len > 0U &&
        u_safe_copy_to_user((uintptr_t)v.date, k_date, (v.date_len < d_len) ? v.date_len : d_len) < 0) {
        return -U_EFAULT;
    }
    v.date_len = d_len;
    if (v.desc && v.desc_len > 0U &&
        u_safe_copy_to_user((uintptr_t)v.desc, k_desc, (v.desc_len < s_len) ? v.desc_len : s_len) < 0) {
        return -U_EFAULT;
    }
    v.desc_len = s_len;
    return (long)vdrm_copy_ioctl_out(cmd, arg, &v, sizeof(v));
}

static long kgsl_ioctl_get_cap(unsigned long cmd, unsigned long arg) {
    u_drm_get_cap_t c;
    int e = vdrm_copy_ioctl_in(cmd, arg, &c, sizeof(c), sizeof(c));
    if (e < 0) return e;
    switch (c.capability) {
    case 0x01ULL: c.value = 1ULL;  break; /* DRM_CAP_DUMB_BUFFER */
    case 0x03ULL: c.value = 24ULL; break; /* DRM_CAP_DUMB_PREFERRED_DEPTH */
    case 0x05ULL: c.value = 3ULL;  break; /* DRM_CAP_PRIME (IMPORT | EXPORT) */
    case 0x06ULL: c.value = 1ULL;  break; /* DRM_CAP_TIMESTAMP_MONOTONIC */
    case 0x08ULL: c.value = 64ULL; break; /* DRM_CAP_CURSOR_WIDTH */
    case 0x09ULL: c.value = 64ULL; break; /* DRM_CAP_CURSOR_HEIGHT */
    case 0x10ULL: c.value = 1ULL;  break; /* DRM_CAP_ADDFB2_MODIFIERS */
    default:      c.value = 0ULL;  break;
    }
    return (long)vdrm_copy_ioctl_out(cmd, arg, &c, sizeof(c));
}

static long kgsl_ioctl_set_client_cap(unsigned long cmd, unsigned long arg) {
    u_drm_set_client_cap_t sc;
    int e = vdrm_copy_ioctl_in(cmd, arg, &sc, sizeof(sc), sizeof(sc));
    if (e < 0) return e;
    if (sc.capability < 1ULL || sc.capability > 5ULL || sc.value > 1ULL) {
        return -U_EINVAL;
    }
    return 0;
}

static long kgsl_ioctl_create_dumb(int cidx, unsigned long cmd, unsigned long arg) {
    u_drm_mode_create_dumb_t d;
    int e = vdrm_copy_ioctl_in(cmd, arg, &d, sizeof(d), sizeof(d));
    if (e < 0) return e;
    if (d.width == 0U || d.height == 0U || d.bpp == 0U ||
        d.width > 16384U || d.height > 16384U || d.bpp > 128U) {
        return -U_EINVAL;
    }
    uint64_t cpp = (uint64_t)((d.bpp + 7U) / 8U);
    uint64_t pitch64 = ((uint64_t)d.width * cpp + 63ULL) & ~63ULL;
    if (pitch64 == 0ULL || pitch64 > 0x7FFFFFFFULL) return -U_EINVAL;
    uint64_t raw_sz = pitch64 * (uint64_t)d.height;
    uint64_t pg = g_state.page_size ? (uint64_t)g_state.page_size : 4096ULL;
    if (raw_sz == 0ULL || raw_sz > VDRM_KGSL_MAX_BO_BYTES) return -U_ENOMEM;
    uint64_t sz = (raw_sz + pg - 1ULL) & ~(pg - 1ULL);
    if (sz < raw_sz || sz > VDRM_KGSL_MAX_BO_BYTES) return -U_ENOMEM;

    /* Reserve quota & check slot availability before allocating backing FD. */
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    kgsl_ctx_t *kc = &g_kgsl_ctxs[cidx];
    int free_slot = -1;
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (!kc->bos[i].in_use) { free_slot = i; break; }
    }
    if (free_slot < 0 || g_kgsl_total_bytes + sz < g_kgsl_total_bytes ||
        g_kgsl_total_bytes + sz > VDRM_KGSL_MAX_TOT_BYTES) {
        u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
        return -U_ENOMEM;
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);

    seccomp_install_vdrm_oob_trap();
    long bfd = kgsl_alloc_backing_fd(sz);
    if (bfd < 0) return bfd;
    bfd = (long)kgsl_relocate_backing_fd((int)bfd);

    struct u_stat st;
    u_memset(&st, 0, sizeof(st));
    (void)raw_syscall(U_NR_fstat, bfd, (long)(uintptr_t)&st, 0, 0, 0, 0);

    uint32_t handle = 0U;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    free_slot = -1;
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (!kc->bos[i].in_use) { free_slot = i; break; }
    }
    uint64_t moff = 0ULL;
    if (free_slot >= 0 && g_kgsl_total_bytes + sz >= g_kgsl_total_bytes &&
        g_kgsl_total_bytes + sz <= VDRM_KGSL_MAX_TOT_BYTES) {
        handle = kgsl_next_handle_locked(kc);
        if (handle != 0U) moff = kgsl_alloc_mmap_off_locked(kc, sz);
    }
    if (free_slot < 0 || handle == 0U || moff == 0ULL) {
        u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
        raw_syscall(U_NR_close, bfd, 0, 0, 0, 0, 0);
        return -U_ENOMEM;
    }
    kc->bos[free_slot].in_use = 1;
    kc->bos[free_slot].handle = handle;
    kc->bos[free_slot].refcnt = 1U;
    kc->bos[free_slot].backing_fd = (int)bfd;
    kc->bos[free_slot].size = sz;
    kc->bos[free_slot].mmap_offset = moff;
    kc->bos[free_slot].dev = st.st_dev;
    kc->bos[free_slot].ino = st.st_ino;
    g_kgsl_total_bytes += sz;
    kgsl_bfd_set_locked((int)bfd, 1);
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);

    d.handle = handle;
    d.pitch = (uint32_t)pitch64;
    d.size = sz;
    e = vdrm_copy_ioctl_out(cmd, arg, &d, sizeof(d));
    if (e < 0) {
        (void)kgsl_release_handle(cidx, handle);
        return e;
    }
    return 0;
}

static long kgsl_ioctl_map_dumb(int cidx, unsigned long cmd, unsigned long arg) {
    u_drm_mode_map_dumb_t m;
    int e = vdrm_copy_ioctl_in(cmd, arg, &m, sizeof(m), sizeof(m));
    if (e < 0) return e;
    uint64_t off = 0ULL;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    int idx = kgsl_find_handle_locked(&g_kgsl_ctxs[cidx], m.handle);
    if (idx >= 0) off = g_kgsl_ctxs[cidx].bos[idx].mmap_offset;
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
    if (off == 0ULL) return -U_ENOENT;
    m.offset = off;
    return (long)vdrm_copy_ioctl_out(cmd, arg, &m, sizeof(m));
}

static long kgsl_ioctl_prime_handle_to_fd(int cidx, unsigned long cmd, unsigned long arg) {
    u_drm_prime_handle_t ph;
    int e = vdrm_copy_ioctl_in(cmd, arg, &ph, sizeof(ph), sizeof(ph));
    if (e < 0) return e;
    if ((ph.flags & ~((uint32_t)U_O_CLOEXEC | (uint32_t)U_O_RDWR)) != 0U) return -U_EINVAL;

    int raw_fd = -1;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    int idx = kgsl_find_handle_locked(&g_kgsl_ctxs[cidx], ph.handle);
    if (idx >= 0 && g_kgsl_ctxs[cidx].bos[idx].backing_fd >= 0) {
        raw_fd = (int)raw_syscall(U_NR_fcntl, g_kgsl_ctxs[cidx].bos[idx].backing_fd,
                                  U_F_DUPFD_CLOEXEC, 0L, 0, 0, 0);
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
    if (idx < 0) return -U_ENOENT;
    if (raw_fd < 0) return (long)raw_fd;

    int want_cloexec = (ph.flags & (uint32_t)U_O_CLOEXEC) ? 1 : 0;
    int tmp_fd = raw_fd;
    if (!want_cloexec || ulexec_is_internal_fd(raw_fd) ||
        (g_state.virt_nofile_active && (uint64_t)raw_fd >= g_state.virt_nofile_cur)) {
        tmp_fd = (int)kgsl_dup_safe(raw_fd, 0L, want_cloexec, 1);
        raw_syscall(U_NR_close, raw_fd, 0, 0, 0, 0, 0);
        if (tmp_fd < 0) return (long)tmp_fd;
    }

    ph.fd = tmp_fd;
    e = vdrm_copy_ioctl_out(cmd, arg, &ph, sizeof(ph));
    if (e < 0) {
        raw_syscall(U_NR_close, tmp_fd, 0, 0, 0, 0, 0);
        return e;
    }
    return 0;
}

static int kgsl_probe_fd_size(int fd, uint64_t *out_sz, struct u_stat *out_st) {
    u_memset(out_st, 0, sizeof(*out_st));
    long sr = raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)out_st, 0, 0, 0, 0);
    if (sr < 0) return (int)sr;
    uint32_t fmt = out_st->st_mode & VDRM_S_IFMT;
    /* Linux anon_inode:dmabuf reports st_mode S_IFMT == 0; memfd/temp report S_IFREG.
     * Reject directories, pipes, sockets, and device nodes. */
    if (fmt != 0U && fmt != VDRM_S_IFREG) return -U_EINVAL;
    uint64_t sz = 0ULL;
#if defined(__arm__)
    int64_t orig = 0, end = 0;
    if (raw_syscall(U_NR__llseek, fd, 0, 0, (long)(uintptr_t)&orig, U_SEEK_CUR, 0) == 0 &&
        raw_syscall(U_NR__llseek, fd, 0, 0, (long)(uintptr_t)&end, U_SEEK_END, 0) == 0) {
        (void)raw_syscall(U_NR__llseek, fd, (long)((uint64_t)orig >> 32),
                          (long)(uint32_t)orig, (long)(uintptr_t)&orig, U_SEEK_SET, 0);
        if (end > 0) sz = (uint64_t)end;
    }
#else
    long orig = raw_syscall(U_NR_lseek, fd, 0, U_SEEK_CUR, 0, 0, 0);
    if (orig >= 0) {
        long end = raw_syscall(U_NR_lseek, fd, 0, U_SEEK_END, 0, 0, 0);
        (void)raw_syscall(U_NR_lseek, fd, orig, U_SEEK_SET, 0, 0, 0);
        if (end > 0) sz = (uint64_t)end;
    }
#endif
    if (sz == 0ULL && out_st->st_size > 0) sz = (uint64_t)out_st->st_size;
    if (sz == 0ULL) return -U_EINVAL;
    *out_sz = sz;
    return 0;
}

static int kgsl_find_ino_locked(const kgsl_ctx_t *kc, uint64_t dev, uint64_t ino) {
    if (ino == 0ULL) return -1;
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (kc->bos[i].in_use && kc->bos[i].dev == dev && kc->bos[i].ino == ino) return i;
    }
    return -1;
}

static long kgsl_ioctl_prime_fd_to_handle(int cidx, unsigned long cmd, unsigned long arg) {
    u_drm_prime_handle_t ph;
    int e = vdrm_copy_ioctl_in(cmd, arg, &ph, sizeof(ph), sizeof(ph));
    if (e < 0) return e;
    if (ph.fd < 0 || ulexec_is_internal_fd(ph.fd)) return -U_EBADF;

    uint64_t sz = 0ULL;
    struct u_stat st;
    int pr = kgsl_probe_fd_size(ph.fd, &sz, &st);
    if (pr < 0) return (long)pr;
    if (sz > VDRM_KGSL_MAX_BO_BYTES) return -U_ENOMEM;

    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    kgsl_ctx_t *kc = &g_kgsl_ctxs[cidx];
    int dup_i = kgsl_find_ino_locked(kc, st.st_dev, st.st_ino);
    if (dup_i >= 0) {
        if (kc->bos[dup_i].refcnt < 0x7FFFFFFFU) kc->bos[dup_i].refcnt++;
        ph.handle = kc->bos[dup_i].handle;
        u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
        e = vdrm_copy_ioctl_out(cmd, arg, &ph, sizeof(ph));
        if (e < 0) { (void)kgsl_release_handle(cidx, ph.handle); return e; }
        return 0;
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);

    seccomp_install_vdrm_oob_trap();
    long bfd = kgsl_dup_safe(ph.fd, 0L, 1, 0);
    if (bfd < 0) return bfd;
    bfd = (long)kgsl_relocate_backing_fd((int)bfd);

    uint32_t handle = 0U;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    /* Re-check dedup after lock-drop to close concurrent PRIME_FD_TO_HANDLE TOCTOU. */
    dup_i = kgsl_find_ino_locked(kc, st.st_dev, st.st_ino);
    if (dup_i >= 0) {
        if (kc->bos[dup_i].refcnt < 0x7FFFFFFFU) kc->bos[dup_i].refcnt++;
        ph.handle = kc->bos[dup_i].handle;
        u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
        raw_syscall(U_NR_close, bfd, 0, 0, 0, 0, 0);
        e = vdrm_copy_ioctl_out(cmd, arg, &ph, sizeof(ph));
        if (e < 0) { (void)kgsl_release_handle(cidx, ph.handle); return e; }
        return 0;
    }
    int slot = -1;
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (!kc->bos[i].in_use) { slot = i; break; }
    }
    uint64_t moff = 0ULL;
    if (slot >= 0 && g_kgsl_total_bytes + sz >= g_kgsl_total_bytes &&
        g_kgsl_total_bytes + sz <= VDRM_KGSL_MAX_TOT_BYTES) {
        handle = kgsl_next_handle_locked(kc);
        if (handle != 0U) moff = kgsl_alloc_mmap_off_locked(kc, sz);
    }
    if (slot < 0 || handle == 0U || moff == 0ULL) {
        u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);
        raw_syscall(U_NR_close, bfd, 0, 0, 0, 0, 0);
        return -U_ENOMEM;
    }
    kc->bos[slot].in_use = 1;
    kc->bos[slot].handle = handle;
    kc->bos[slot].refcnt = 1U;
    kc->bos[slot].backing_fd = (int)bfd;
    kc->bos[slot].size = sz;
    kc->bos[slot].mmap_offset = moff;
    kc->bos[slot].dev = st.st_dev;
    kc->bos[slot].ino = st.st_ino;
    g_kgsl_total_bytes += sz;
    kgsl_bfd_set_locked((int)bfd, 1);
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);

    ph.handle = handle;
    e = vdrm_copy_ioctl_out(cmd, arg, &ph, sizeof(ph));
    if (e < 0) {
        (void)kgsl_release_handle(cidx, handle);
        return e;
    }
    return 0;
}

__attribute__((noinline))
long vdrm_kgsl_ioctl(int cidx, unsigned long cmd, unsigned long arg) {
    if (cidx < 0 || cidx >= VDRM_MAX_SLOTS) return -U_EBADF;
    uint32_t ioc_type = (uint32_t)((cmd >> 8) & 0xFFUL);
    uint32_t ioc_nr   = (uint32_t)(cmd & 0xFFUL);
    if (ioc_type != (uint32_t)'d') return -VDRM_ENOTTY;

    switch (ioc_nr) {
    case 0x00U: return kgsl_ioctl_version(cmd, arg);
    case 0x09U: {
        u_drm_gem_close_t g;
        int e = vdrm_copy_ioctl_in(cmd, arg, &g, sizeof(g), sizeof(g));
        return (e < 0) ? (long)e : kgsl_release_handle(cidx, g.handle);
    }
    case 0x0CU: return kgsl_ioctl_get_cap(cmd, arg);
    case 0x0DU: return kgsl_ioctl_set_client_cap(cmd, arg);
    case 0x2DU: return kgsl_ioctl_prime_handle_to_fd(cidx, cmd, arg);
    case 0x2EU: return kgsl_ioctl_prime_fd_to_handle(cidx, cmd, arg);
    case 0xB2U: return kgsl_ioctl_create_dumb(cidx, cmd, arg);
    case 0xB3U: return kgsl_ioctl_map_dumb(cidx, cmd, arg);
    case 0xB4U: {
        u_drm_mode_destroy_dumb_t dd;
        int e = vdrm_copy_ioctl_in(cmd, arg, &dd, sizeof(dd), sizeof(dd));
        return (e < 0) ? (long)e : kgsl_release_handle(cidx, dd.handle);
    }
    default:
        /* Unknown ioctls (including Adreno/Mesa probe 0x4020644e) return -ENOTTY. */
        return -VDRM_ENOTTY;
    }
}

__attribute__((noinline))
long vdrm_kgsl_mmap(int cidx, long addr, size_t len, long prot, long flags, uint64_t offset_bytes) {
    if (cidx < 0 || cidx >= VDRM_MAX_SLOTS) return -U_EBADF;
    if (len == 0U) return -U_EINVAL;

    int local_fd = -1;
    uint64_t rel_off = 0ULL;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_kgsl_lock, &saved_mask);
    kgsl_ctx_t *kc = &g_kgsl_ctxs[cidx];
    for (int i = 0; i < VDRM_KGSL_MAX_BOS; i++) {
        if (!kc->bos[i].in_use) continue;
        uint64_t bs = kc->bos[i].mmap_offset;
        uint64_t sz = kc->bos[i].size;
        if (offset_bytes >= bs && offset_bytes < bs + sz) {
            rel_off = offset_bytes - bs;
            if ((uint64_t)len <= sz - rel_off && kc->bos[i].backing_fd >= 0) {
                local_fd = (int)raw_syscall(U_NR_fcntl, kc->bos[i].backing_fd,
                                            U_F_DUPFD_CLOEXEC, 0L, 0, 0, 0);
            }
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_kgsl_lock, saved_mask);

    if (local_fd < 0) return -U_EINVAL;
#if defined(__arm__)
    long mr = raw_syscall(U_NR_mmap2, addr, (long)len, prot, flags, local_fd, (long)(rel_off >> 12));
#else
    long mr = raw_syscall(U_NR_mmap, addr, (long)len, prot, flags, local_fd, (long)rel_off);
#endif
    raw_syscall(U_NR_close, local_fd, 0, 0, 0, 0, 0);
    return mr;
}
