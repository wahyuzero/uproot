/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Phase 7 Endgame — Freestanding Virtual /dev/dri/renderD128 (virtio-gpu DRM)
 * + Sysfs (/sys/class/drm/renderD128, /sys/dev/char/226:128, virtual PCI 1af4:1050).
 *
 * Active ONLY when (g_state.gpu_enabled & 4U) != 0U (--gpu=drm|virgl|venus).
 * Zero libc dependencies, zero ABI impact (sizeof(ulexec_config_t) == 19036),
 * zero extra BPF instructions when disabled, and zero custom guest .so required.
 */
#include "vdrm_internal.h"
#include "../gpu/common/vdrm_proto.h"

typedef struct {
    uint64_t offset;
    uint32_t handle;
    uint32_t pad;
} u_drm_vg_map_t;

typedef struct {
    uint64_t param;
    uint64_t value;
} u_drm_vg_getparam_t;

typedef struct {
    uint32_t cap_set_id;
    uint32_t cap_set_ver;
    uint64_t addr;
    uint32_t size;
    uint32_t pad;
} u_drm_vg_get_caps_t;

typedef struct {
    uint32_t num_params;
    uint32_t pad;
    uint64_t ctx_set_params;
} u_drm_vg_ctx_init_t;

typedef struct {
    uint32_t blob_mem;
    uint32_t blob_flags;
    uint32_t bo_handle;
    uint32_t res_handle;
    uint64_t size;
    uint32_t pad;
    uint32_t cmd_size;
    uint64_t cmd;
    uint64_t blob_id;
} u_drm_vg_res_blob_t;

typedef struct {
    uint32_t flags;
    uint32_t size;
    uint64_t command;
    uint64_t bo_handles;
    uint32_t num_bo_handles;
    int32_t  fence_fd;
    uint32_t ring_idx;
    uint32_t syncobj_stride;
    uint32_t num_in_syncobjs;
    uint32_t num_out_syncobjs;
    uint64_t in_syncobjs;
    uint64_t out_syncobjs;
} u_drm_vg_execbuf_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
} u_drm_syncobj_create_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
} u_drm_syncobj_destroy_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    int32_t  fd;
    uint32_t pad;
} u_drm_syncobj_handle_t;

typedef struct {
    uint64_t handles;
    int64_t  timeout_nsec;
    uint32_t count_handles;
    uint32_t flags;
    uint32_t first_signaled;
    uint32_t pad;
    uint64_t deadline_nsec;
} u_drm_syncobj_wait_t;

typedef struct {
    uint64_t handles;
    uint64_t points;
    int64_t  timeout_nsec;
    uint32_t count_handles;
    uint32_t flags;
    uint32_t first_signaled;
    uint32_t pad;
    uint64_t deadline_nsec;
} u_drm_syncobj_timeline_wait_t;

typedef struct {
    uint64_t handles;
    uint32_t count_handles;
    uint32_t pad;
} u_drm_syncobj_array_t;

typedef struct {
    uint64_t handles;
    uint64_t points;
    uint32_t count_handles;
    uint32_t flags;
} u_drm_syncobj_timeline_array_t;

typedef struct {
    uint32_t src_handle;
    uint32_t dst_handle;
    uint64_t src_point;
    uint64_t dst_point;
    uint32_t flags;
    uint32_t pad;
} u_drm_syncobj_transfer_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    uint64_t point;
    int32_t  fd;
    uint32_t pad;
} u_drm_syncobj_eventfd_t;

typedef struct {
    void  *iov_base;
    size_t iov_len;
} vdrm_iovec_t;

typedef struct {
    void        *msg_name;
    uint32_t     msg_namelen;
#if defined(__aarch64__) || defined(__x86_64__)
    uint32_t     _pad0;
#endif
    vdrm_iovec_t *msg_iov;
    size_t       msg_iovlen;
    void        *msg_control;
    size_t       msg_controllen;
    int          msg_flags;
#if defined(__aarch64__) || defined(__x86_64__)
    int          _pad1;
#endif
} vdrm_msghdr_t;

typedef struct {
    size_t cmsg_len;
    int    cmsg_level;
    int    cmsg_type;
} vdrm_cmsghdr_t;

typedef struct {
    uint16_t sun_family;
    char     sun_path[108];
} vdrm_sockaddr_un_t;

/* Per-open-file-description context (shared across dup/F_DUPFD_CLOEXEC!) */
typedef struct {
    int               in_use;
    int               refcnt;
    uint8_t           closing;
    uint8_t           mode;         /* VDRM_CTX_MODE_VIRTIO / VAAPI / KGSL */
    int32_t           owner_pid;
    uint32_t          owner_gen;
    int               rpc_fd;       /* Internal AF_UNIX socket to uproot-gpud */
    uint32_t          ctx_id;
    uint32_t          capset_mask;
    volatile uint32_t rpc_lock;
} vdrm_ctx_t;

/* Per-guest-FD slot in [ULEXEC_VDRM_FD_BASE .. ULEXEC_VDRM_FD_END] */
typedef struct {
    int in_use;
    int fd;
    int ctx_idx;
} vdrm_fd_slot_t;

static volatile uint32_t g_vdrm_tab_lock = 0U;
static volatile uint32_t g_vdrm_oob_count = 0U;
static vdrm_ctx_t        g_vdrm_ctxs[VDRM_MAX_SLOTS];
static vdrm_fd_slot_t    g_vdrm_fds[VDRM_MAX_FD_SLOTS];

/* =========================================================================
 * 1. Virtual /dev/dri & /sys PCI/DRM Path Taxonomy
 * ========================================================================= */

typedef enum {
    VDRM_P_NONE = 0,
    VDRM_P_DEV_DRI_DIR,
    VDRM_P_DEV_RENDER,
    VDRM_P_SYS_DEV_DIR,
    VDRM_P_SYS_DEV_CHAR_DIR,
    VDRM_P_SYS_DEV_CHAR_LINK,     /* /sys/dev/char/226:128 -> ../../devices/... */
    VDRM_P_SYS_CLASS_DRM_DIR,
    VDRM_P_SYS_CLASS_DRM_LINK,    /* /sys/class/drm/renderD128 -> ../../devices/... */
    VDRM_P_SYS_BUS_PCI_DEV_LINK,  /* /sys/bus/pci/devices/0000:00:02.0 -> ../../../devices/... */
    VDRM_P_SYS_PCI_ROOT_DIR,      /* /sys/devices/pci0000:00 */
    VDRM_P_SYS_PCI_DEV_DIR,       /* /sys/devices/pci0000:00/0000:00:02.0 */
    VDRM_P_SYS_PCI_SUBSYS_LINK,   /* .../0000:00:02.0/subsystem -> ../../../bus/pci */
    VDRM_P_SYS_PCI_DRM_DIR,       /* .../0000:00:02.0/drm */
    VDRM_P_SYS_PCI_REND_DIR,      /* .../0000:00:02.0/drm/renderD128 */
    VDRM_P_SYS_PCI_REND_DEV_LINK, /* .../renderD128/device -> ../../../0000:00:02.0 */
    VDRM_P_SYS_PCI_REND_SUB_LINK, /* .../renderD128/subsystem -> ../../../../../class/drm */
    VDRM_P_FILE_REND_DEV,         /* "226:128\n" */
    VDRM_P_FILE_REND_UEVENT,      /* "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\n..." */
    VDRM_P_FILE_PCI_VENDOR,       /* "0x1af4\n" */
    VDRM_P_FILE_PCI_DEVICE,       /* "0x1050\n" */
    VDRM_P_FILE_PCI_SUB_VENDOR,   /* "0x1af4\n" */
    VDRM_P_FILE_PCI_SUB_DEVICE,   /* "0x1100\n" */
    VDRM_P_FILE_PCI_REVISION,     /* "0x01\n" */
    VDRM_P_FILE_PCI_CLASS,        /* "0x038000\n" */
    VDRM_P_FILE_PCI_UEVENT,
    VDRM_P_FILE_PCI_CONFIG        /* 256-byte binary PCI config header */
} vdrm_path_kind_t;

static const char k_lnk_to_rend[]      = "../../devices/pci0000:00/0000:00:02.0/drm/renderD128";
static const char k_lnk_to_pci_dev[]   = "../../../devices/pci0000:00/0000:00:02.0";
static const char k_lnk_pci_subsys[]   = "../../../bus/pci";
static const char k_lnk_rend_dev[]     = "../../../0000:00:02.0";
static const char k_lnk_rend_subsys[]  = "../../../../../class/drm";

static const char k_f_rend_dev[]       = "226:128\n";
static const char k_f_rend_uevent[]    = "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n";
static const char k_f_pci_vendor[]     = "0x1af4\n";
static const char k_f_pci_device[]     = "0x1050\n";
static const char k_f_pci_sub_vendor[] = "0x1af4\n";
static const char k_f_pci_sub_device[] = "0x1100\n";
static const char k_f_pci_revision[]   = "0x01\n";
static const char k_f_pci_class[]      = "0x038000\n";
static const char k_f_pci_uevent[]     =
    "DRIVER=virtio-pci\nPCI_CLASS=38000\nPCI_ID=1AF4:1050\nPCI_SUBSYS_ID=1AF4:1100\nPCI_SLOT_NAME=0000:00:02.0\n";

static void vdrm_build_pci_config(uint8_t cfg[256]) {
    u_memset(cfg, 0, 256U);
    /* 0x00: Vendor ID 0x1AF4 (Red Hat / VirtIO) */
    cfg[0x00] = 0xF4U; cfg[0x01] = 0x1AU;
    /* 0x02: Device ID 0x1050 (virtio-gpu PCI modern) */
    cfg[0x02] = 0x50U; cfg[0x03] = 0x10U;
    /* 0x04: Command = memory space + bus master */
    cfg[0x04] = 0x06U; cfg[0x05] = 0x00U;
    /* 0x08: Revision 0x01, ProgIF 0x00, Subclass 0x80 (Display), Class 0x03 (Display) */
    cfg[0x08] = 0x01U; cfg[0x09] = 0x00U; cfg[0x0A] = 0x80U; cfg[0x0B] = 0x03U;
    /* 0x2C: Subsystem Vendor 0x1AF4, Subsystem Device 0x1100 */
    cfg[0x2C] = 0xF4U; cfg[0x2D] = 0x1AU;
    cfg[0x2E] = 0x00U; cfg[0x2F] = 0x11U;
}

static const char *vdrm_strip_trailing_slash(const char *s, char *buf, size_t cap) {
    size_t n = u_strlen(s);
    while (n > 1U && s[n - 1U] == '/') n--;
    if (n + 1U > cap) return s;
    u_memcpy(buf, s, n);
    buf[n] = '\0';
    return buf;
}

/* Match leaf under PCI device directory (/sys/devices/pci0000:00/0000:00:02.0[/<rest>]) */
static vdrm_path_kind_t vdrm_match_pci_subpath(const char *rest) {
    for (;;) {
        if (!rest || rest[0] == '\0') return VDRM_P_SYS_PCI_DEV_DIR;
        if (u_strcmp(rest, "subsystem") == 0) return VDRM_P_SYS_PCI_SUBSYS_LINK;
        if (u_strcmp(rest, "vendor") == 0) return VDRM_P_FILE_PCI_VENDOR;
        if (u_strcmp(rest, "device") == 0) return VDRM_P_FILE_PCI_DEVICE;
        if (u_strcmp(rest, "subsystem_vendor") == 0) return VDRM_P_FILE_PCI_SUB_VENDOR;
        if (u_strcmp(rest, "subsystem_device") == 0) return VDRM_P_FILE_PCI_SUB_DEVICE;
        if (u_strcmp(rest, "revision") == 0) return VDRM_P_FILE_PCI_REVISION;
        if (u_strcmp(rest, "class") == 0) return VDRM_P_FILE_PCI_CLASS;
        if (u_strcmp(rest, "uevent") == 0) return VDRM_P_FILE_PCI_UEVENT;
        if (u_strcmp(rest, "config") == 0) return VDRM_P_FILE_PCI_CONFIG;
        if (u_strcmp(rest, "drm") == 0) return VDRM_P_SYS_PCI_DRM_DIR;
        if (u_strcmp(rest, "drm/renderD128") == 0) return VDRM_P_SYS_PCI_REND_DIR;
        if (u_strncmp(rest, "drm/renderD128/", 15U) == 0) {
            const char *r2 = rest + 15U;
            if (u_strcmp(r2, "dev") == 0) return VDRM_P_FILE_REND_DEV;
            if (u_strcmp(r2, "uevent") == 0) return VDRM_P_FILE_REND_UEVENT;
            if (u_strcmp(r2, "device") == 0) return VDRM_P_SYS_PCI_REND_DEV_LINK;
            if (u_strcmp(r2, "subsystem") == 0) return VDRM_P_SYS_PCI_REND_SUB_LINK;
            if (u_strncmp(r2, "device/", 7U) == 0) {
                rest = r2 + 7U;
                continue;
            }
        }
        return VDRM_P_NONE;
    }
}

static vdrm_path_kind_t vdrm_match_rend_subpath(const char *rest) {
    if (!rest || rest[0] == '\0') return VDRM_P_SYS_PCI_REND_DIR;
    if (u_strcmp(rest, "dev") == 0) return VDRM_P_FILE_REND_DEV;
    if (u_strcmp(rest, "uevent") == 0) return VDRM_P_FILE_REND_UEVENT;
    if (u_strcmp(rest, "device") == 0) return VDRM_P_SYS_PCI_REND_DEV_LINK;
    if (u_strcmp(rest, "subsystem") == 0) return VDRM_P_SYS_PCI_REND_SUB_LINK;
    if (u_strncmp(rest, "device/", 7U) == 0) return vdrm_match_pci_subpath(rest + 7U);
    return VDRM_P_NONE;
}

static vdrm_path_kind_t vdrm_classify_path(const char *vpath) {
    if ((g_state.gpu_enabled & (ULEXEC_GPU_F_VDRM | ULEXEC_GPU_F_VAAPI_DRM)) == 0U ||
        !vpath || vpath[0] != '/') {
        return VDRM_P_NONE;
    }
    char nb[256];
    const char *p = vdrm_strip_trailing_slash(vpath, nb, sizeof(nb));

    if (p[1] == 'd') {
        if (u_strcmp(p, "/dev/dri") == 0) return VDRM_P_DEV_DRI_DIR;
        if (u_strcmp(p, "/dev/dri/renderD128") == 0) return VDRM_P_DEV_RENDER;
        return VDRM_P_NONE;
    }
    if (p[1] != 's' || u_strncmp(p, "/sys/", 5U) != 0) {
        return VDRM_P_NONE;
    }
    const char *s = p + 5U;
    if (u_strcmp(s, "dev") == 0) return VDRM_P_SYS_DEV_DIR;
    if (u_strcmp(s, "dev/char") == 0) return VDRM_P_SYS_DEV_CHAR_DIR;
    if (u_strcmp(s, "dev/char/226:128") == 0) return VDRM_P_SYS_DEV_CHAR_LINK;
    if (u_strncmp(s, "dev/char/226:128/", 17U) == 0) {
        return vdrm_match_rend_subpath(s + 17U);
    }
    if (u_strcmp(s, "class/drm") == 0) return VDRM_P_SYS_CLASS_DRM_DIR;
    if (u_strcmp(s, "class/drm/renderD128") == 0) return VDRM_P_SYS_CLASS_DRM_LINK;
    if (u_strncmp(s, "class/drm/renderD128/", 21U) == 0) {
        return vdrm_match_rend_subpath(s + 21U);
    }
    if (u_strcmp(s, "bus/pci/devices/0000:00:02.0") == 0) return VDRM_P_SYS_BUS_PCI_DEV_LINK;
    if (u_strncmp(s, "bus/pci/devices/0000:00:02.0/", 29U) == 0) {
        return vdrm_match_pci_subpath(s + 29U);
    }
    if (u_strcmp(s, "devices/pci0000:00") == 0) return VDRM_P_SYS_PCI_ROOT_DIR;
    if (u_strcmp(s, "devices/pci0000:00/0000:00:02.0") == 0) return VDRM_P_SYS_PCI_DEV_DIR;
    if (u_strncmp(s, "devices/pci0000:00/0000:00:02.0/", 32U) == 0) {
        return vdrm_match_pci_subpath(s + 32U);
    }
    return VDRM_P_NONE;
}

static const char *vdrm_symlink_target(vdrm_path_kind_t k) {
    switch (k) {
    case VDRM_P_SYS_DEV_CHAR_LINK:
    case VDRM_P_SYS_CLASS_DRM_LINK:   return k_lnk_to_rend;
    case VDRM_P_SYS_BUS_PCI_DEV_LINK: return k_lnk_to_pci_dev;
    case VDRM_P_SYS_PCI_SUBSYS_LINK:  return k_lnk_pci_subsys;
    case VDRM_P_SYS_PCI_REND_DEV_LINK:return k_lnk_rend_dev;
    case VDRM_P_SYS_PCI_REND_SUB_LINK:return k_lnk_rend_subsys;
    default: return NULL;
    }
}

static int vdrm_is_dir_kind(vdrm_path_kind_t k) {
    return (k == VDRM_P_DEV_DRI_DIR ||
            k == VDRM_P_SYS_DEV_DIR ||
            k == VDRM_P_SYS_DEV_CHAR_DIR ||
            k == VDRM_P_SYS_CLASS_DRM_DIR ||
            k == VDRM_P_SYS_PCI_ROOT_DIR ||
            k == VDRM_P_SYS_PCI_DEV_DIR ||
            k == VDRM_P_SYS_PCI_DRM_DIR ||
            k == VDRM_P_SYS_PCI_REND_DIR);
}

static int vdrm_file_bytes(vdrm_path_kind_t k, const uint8_t **out_ptr, size_t *out_len, uint8_t cfg_buf[256]) {
    switch (k) {
    case VDRM_P_FILE_REND_DEV:        *out_ptr = (const uint8_t *)k_f_rend_dev; *out_len = sizeof(k_f_rend_dev) - 1U; return 1;
    case VDRM_P_FILE_REND_UEVENT:     *out_ptr = (const uint8_t *)k_f_rend_uevent; *out_len = sizeof(k_f_rend_uevent) - 1U; return 1;
    case VDRM_P_FILE_PCI_VENDOR:      *out_ptr = (const uint8_t *)k_f_pci_vendor; *out_len = sizeof(k_f_pci_vendor) - 1U; return 1;
    case VDRM_P_FILE_PCI_DEVICE:      *out_ptr = (const uint8_t *)k_f_pci_device; *out_len = sizeof(k_f_pci_device) - 1U; return 1;
    case VDRM_P_FILE_PCI_SUB_VENDOR:  *out_ptr = (const uint8_t *)k_f_pci_sub_vendor; *out_len = sizeof(k_f_pci_sub_vendor) - 1U; return 1;
    case VDRM_P_FILE_PCI_SUB_DEVICE:  *out_ptr = (const uint8_t *)k_f_pci_sub_device; *out_len = sizeof(k_f_pci_sub_device) - 1U; return 1;
    case VDRM_P_FILE_PCI_REVISION:    *out_ptr = (const uint8_t *)k_f_pci_revision; *out_len = sizeof(k_f_pci_revision) - 1U; return 1;
    case VDRM_P_FILE_PCI_CLASS:       *out_ptr = (const uint8_t *)k_f_pci_class; *out_len = sizeof(k_f_pci_class) - 1U; return 1;
    case VDRM_P_FILE_PCI_UEVENT:      *out_ptr = (const uint8_t *)k_f_pci_uevent; *out_len = sizeof(k_f_pci_uevent) - 1U; return 1;
    case VDRM_P_FILE_PCI_CONFIG:      vdrm_build_pci_config(cfg_buf); *out_ptr = cfg_buf; *out_len = 256U; return 1;
    default: return 0;
    }
}

/* =========================================================================
 * 2. Low-Level Freestanding RPC Transport to uproot-gpud
 * ========================================================================= */

static size_t vdrm_cmsg_align(size_t n) {
    size_t a = sizeof(size_t);
    return (n + a - 1U) & ~(a - 1U);
}

static long vdrm_send_msg(int fd, const void *hdr, size_t hlen, const void *pay, size_t plen, int send_fd) {
    vdrm_iovec_t iov[2];
    size_t iovcnt = 1U;
    iov[0].iov_base = (void *)(uintptr_t)hdr;
    iov[0].iov_len = hlen;
    if (plen > 0U && pay) {
        iov[1].iov_base = (void *)(uintptr_t)pay;
        iov[1].iov_len = plen;
        iovcnt = 2U;
    }
    uint8_t cbuf[64];
    u_memset(cbuf, 0, sizeof(cbuf));
    vdrm_msghdr_t msg;
    u_memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = iovcnt;
    if (send_fd >= 0) {
        size_t hdr_al = vdrm_cmsg_align(sizeof(vdrm_cmsghdr_t));
        size_t clen = hdr_al + sizeof(int);
        msg.msg_control = cbuf;
        msg.msg_controllen = vdrm_cmsg_align(clen);
        vdrm_cmsghdr_t *cm = (vdrm_cmsghdr_t *)(void *)cbuf;
        cm->cmsg_len = clen;
        cm->cmsg_level = VDRM_SOL_SOCKET;
        cm->cmsg_type = VDRM_SCM_RIGHTS;
        u_memcpy(cbuf + hdr_al, &send_fd, sizeof(int));
    }

    size_t total = hlen + plen;
    size_t sent = 0U;
    while (sent < total) {
        long n = raw_syscall(U_NR_sendmsg, fd, (long)(uintptr_t)&msg, VDRM_MSG_NOSIGNAL, 0, 0, 0);
        if (n == -U_EINTR) continue;
        if (n <= 0) return (n < 0) ? n : -VDRM_EPIPE;
        sent += (size_t)n;
        msg.msg_control = NULL;
        msg.msg_controllen = 0U;
        if (sent < total) {
            if (sent < hlen) {
                iov[0].iov_base = (uint8_t *)(uintptr_t)hdr + sent;
                iov[0].iov_len = hlen - sent;
            } else {
                size_t po = sent - hlen;
                iov[0].iov_base = (uint8_t *)(uintptr_t)pay + po;
                iov[0].iov_len = plen - po;
                msg.msg_iovlen = 1U;
            }
        }
    }
    return 0;
}

static long vdrm_recv_exact(int fd, void *buf, size_t len, int *out_fd) {
    if (out_fd) *out_fd = -1;
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;
    int first = 1;
    while (got < len) {
        vdrm_iovec_t iov = { p + got, len - got };
        uint8_t cbuf[64];
        vdrm_msghdr_t msg;
        u_memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1U;
        if (first && out_fd) {
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
        }
        long n = raw_syscall(U_NR_recvmsg, fd, (long)(uintptr_t)&msg, VDRM_MSG_CMSG_CLOEXEC, 0, 0, 0);
        if (n == -U_EINTR) continue;
        if (n <= 0) return (n < 0) ? n : -VDRM_EPIPE;
        if (first && out_fd) {
            first = 0;
            size_t hdr_al = vdrm_cmsg_align(sizeof(vdrm_cmsghdr_t));
            size_t pos = 0U;
            while (pos + sizeof(vdrm_cmsghdr_t) <= msg.msg_controllen) {
                vdrm_cmsghdr_t *cm = (vdrm_cmsghdr_t *)(void *)(cbuf + pos);
                if (cm->cmsg_len < sizeof(vdrm_cmsghdr_t) || pos + cm->cmsg_len > msg.msg_controllen) break;
                if (cm->cmsg_level == VDRM_SOL_SOCKET && cm->cmsg_type == VDRM_SCM_RIGHTS &&
                    cm->cmsg_len >= hdr_al + sizeof(int)) {
                    size_t cnt = (cm->cmsg_len - hdr_al) / sizeof(int);
                    for (size_t i = 0; i < cnt; i++) {
                        int rfd = -1;
                        u_memcpy(&rfd, cbuf + pos + hdr_al + i * sizeof(int), sizeof(int));
                        if (*out_fd < 0) *out_fd = rfd;
                        else if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
                    }
                }
                pos += vdrm_cmsg_align(cm->cmsg_len);
            }
        }
        got += (size_t)n;
    }
    return 0;
}

static long vdrm_rpc(
    vdrm_ctx_t *ctx,
    uint32_t    op,
    uint32_t    arg0,
    const void *req_pay,
    uint32_t    req_len,
    int         send_fd,
    void       *rep_pay,
    uint32_t    rep_cap,
    uint32_t   *out_rep_len,
    int        *out_recv_fd
) {
    if (out_rep_len) *out_rep_len = 0U;
    if (out_recv_fd) *out_recv_fd = -1;
    if (!ctx) return -U_EBADF;

    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&ctx->rpc_lock, &saved_mask);
    int rfd_rpc = ctx->rpc_fd;
    if (!ctx->in_use || rfd_rpc < 0) {
        u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
        return -U_EBADF;
    }

    vdrm_req_hdr_t req;
    req.op = op;
    req.flags = (send_fd >= 0) ? VDRM_MSG_HAS_FD : 0U;
    req.payload_len = req_len;
    req.arg0 = arg0;

    long sr = vdrm_send_msg(rfd_rpc, &req, sizeof(req), req_pay, req_len, send_fd);
    if (sr < 0) {
        raw_syscall(U_NR_close, rfd_rpc, 0, 0, 0, 0, 0);
        ctx->rpc_fd = -1;
        u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
        return sr;
    }

    vdrm_rep_hdr_t rep;
    int rfd = -1;
    long rr = vdrm_recv_exact(rfd_rpc, &rep, sizeof(rep), &rfd);
    if (rr < 0) {
        raw_syscall(U_NR_close, rfd_rpc, 0, 0, 0, 0, 0);
        ctx->rpc_fd = -1;
        if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
        u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
        return rr;
    }

    if (rep.payload_len > 0U) {
        if (rep_pay && rep.payload_len <= rep_cap) {
            rr = vdrm_recv_exact(rfd_rpc, rep_pay, rep.payload_len, NULL);
            if (rr < 0) {
                raw_syscall(U_NR_close, rfd_rpc, 0, 0, 0, 0, 0);
                ctx->rpc_fd = -1;
                if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
                u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
                return rr;
            }
            if (out_rep_len) *out_rep_len = rep.payload_len;
        } else if (rep.payload_len > VDRM_MAX_DRAIN_BYTES) {
            raw_syscall(U_NR_close, rfd_rpc, 0, 0, 0, 0, 0);
            ctx->rpc_fd = -1;
            if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
            u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
            return -U_EIO;
        } else {
            uint8_t drain[256];
            uint32_t left = rep.payload_len;
            while (left > 0U) {
                uint32_t chunk = (left > sizeof(drain)) ? (uint32_t)sizeof(drain) : left;
                long dr = vdrm_recv_exact(rfd_rpc, drain, chunk, NULL);
                if (dr < 0) {
                    raw_syscall(U_NR_close, rfd_rpc, 0, 0, 0, 0, 0);
                    ctx->rpc_fd = -1;
                    if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
                    u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
                    return dr;
                }
                left -= chunk;
            }
            if (rep.err == 0) rep.err = -U_EINVAL;
        }
    }

    u_pid_spin_unlock_sig(&ctx->rpc_lock, saved_mask);
    if (rep.err == 0 && out_recv_fd) *out_recv_fd = rfd;
    else if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
    return (long)rep.err;
}

static inline int vdrm_fd_in_band(int fd) {
    return (fd >= ULEXEC_VDRM_FD_BASE && fd <= ULEXEC_VDRM_FD_END) ? 1 : 0;
}

static int vdrm_find_fd_slot_locked(int fd) {
    for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
        if (g_vdrm_fds[i].in_use && g_vdrm_fds[i].fd == fd) return i;
    }
    return -1;
}

static void vdrm_recount_oob_locked(void) {
    uint32_t cnt = 0U;
    for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
        if (g_vdrm_fds[i].in_use && !vdrm_fd_in_band(g_vdrm_fds[i].fd)) cnt++;
    }
    u_atomic_store32_rel(&g_vdrm_oob_count, cnt);
}

int vdrm_is_fd(int fd) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_VDRM_MASK) == 0U || fd < 0) return 0;
    if (vdrm_fd_in_band(fd)) return 1;
    if (u_atomic_load32_acq(&g_vdrm_oob_count) == 0U) return 0;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    int hit = (vdrm_find_fd_slot_locked(fd) >= 0) ? 1 : 0;
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    return hit;
}

int vdrm_is_internal_fd(int fd) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_VDRM) != 0U &&
        fd >= ULEXEC_VDRM_RPC_BASE && fd <= ULEXEC_VDRM_RPC_END) return 1;
    return ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U) ? vdrm_kgsl_is_backing_fd(fd) : 0;
}

static int32_t vdrm_cur_pid(void) {
    return (int32_t)raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
}

static inline int vdrm_ctx_owned(const vdrm_ctx_t *c, int32_t my_pid) {
    if (c->owner_pid == my_pid) return 1;
    return (u_atomic_load32_acq(&g_state.clone_vm_shared) != 0U &&
            c->owner_gen == u_atomic_load32_acq(&g_state.fork_gen)) ? 1 : 0;
}

static vdrm_ctx_t *vdrm_ctx_acquire(int fd) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_VDRM_MASK) == 0U || fd < 0) return NULL;
    if (!vdrm_fd_in_band(fd) && u_atomic_load32_acq(&g_vdrm_oob_count) == 0U) return NULL;
    int32_t my_pid = vdrm_cur_pid();
    vdrm_ctx_t *out = NULL;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    int idx = vdrm_find_fd_slot_locked(fd);
    if (idx >= 0) {
        int cidx = g_vdrm_fds[idx].ctx_idx;
        if (cidx >= 0 && cidx < VDRM_MAX_SLOTS &&
            g_vdrm_ctxs[cidx].in_use && !g_vdrm_ctxs[cidx].closing &&
            vdrm_ctx_owned(&g_vdrm_ctxs[cidx], my_pid)) {
            g_vdrm_ctxs[cidx].refcnt++;
            out = &g_vdrm_ctxs[cidx];
        }
    }
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    return out;
}

static void vdrm_ctx_release(vdrm_ctx_t *ctx) {
    if (!ctx) return;
    int close_rfd = -1;
    int finalize = 0;
    int is_kgsl = 0;
    int cidx = (int)(ctx - g_vdrm_ctxs);
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    if (ctx->refcnt > 0) ctx->refcnt--;
    if (ctx->refcnt <= 0 && ctx->in_use) {
        close_rfd = ctx->rpc_fd;
        ctx->rpc_fd = -1;
        is_kgsl = (ctx->mode == VDRM_CTX_MODE_KGSL) ? 1 : 0;
        ctx->closing = 1U;
        finalize = 1;
    }
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    if (close_rfd >= 0) {
        raw_syscall(U_NR_close, close_rfd, 0, 0, 0, 0, 0);
    }
    if (finalize && is_kgsl) {
        vdrm_kgsl_ctx_destroy(cidx);
    }
    if (finalize) {
        u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
        ctx->in_use = 0;
        ctx->closing = 0U;
        ctx->mode = 0U;
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    }
}

long vdrm_open_render_node(int flags) {
    uint8_t mode = ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U)
                   ? VDRM_CTX_MODE_KGSL
                   : (((g_state.gpu_enabled & ULEXEC_GPU_F_VDRM) != 0U)
                      ? VDRM_CTX_MODE_VIRTIO
                      : VDRM_CTX_MODE_VAAPI);
    int need_rpc = (mode == VDRM_CTX_MODE_VIRTIO) ? 1 : 0;
    long sfd = -1;
    vdrm_hello_rep_t hrep;
    u_memset(&hrep, 0, sizeof(hrep));

    int pfd[2] = { -1, -1 };
    long pflags = ((flags & U_O_CLOEXEC) ? U_O_CLOEXEC : 0L) |
                  ((flags & VDRM_O_NONBLOCK) ? VDRM_O_NONBLOCK : 0L);

    if (need_rpc) {
        if (g_state.gpu_sock[0] != '/') return -U_ENODEV;

        /* Connect dedicated AF_UNIX RPC channel to uproot-gpud */
        sfd = raw_syscall(U_NR_socket, VDRM_AF_UNIX, VDRM_SOCK_STREAM | VDRM_SOCK_CLOEXEC, 0, 0, 0, 0);
        if (sfd < 0) return sfd;

        vdrm_sockaddr_un_t sa;
        u_memset(&sa, 0, sizeof(sa));
        sa.sun_family = (uint16_t)VDRM_AF_UNIX;
        size_t slen = u_strlen(g_state.gpu_sock);
        if (slen >= sizeof(sa.sun_path)) {
            raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
            return -U_ENAMETOOLONG;
        }
        u_memcpy(sa.sun_path, g_state.gpu_sock, slen + 1U);
        long cr = raw_syscall(U_NR_connect, sfd, (long)(uintptr_t)&sa,
                              (long)(sizeof(sa.sun_family) + slen + 1U), 0, 0, 0);
        if (cr < 0) {
            raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
            return -U_ENODEV;
        }
    }

    /* Create event pipe: guest holds read-end in [VDRM_FD_BASE..END]. */
    if (raw_syscall(U_NR_pipe2, (long)(uintptr_t)pfd, pflags, 0, 0, 0, 0) < 0) {
        if (sfd >= 0) raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
        return -U_EMFILE;
    }

    if (need_rpc) {
        /* Send VDRM_OP_HELLO with pipe write-end */
        vdrm_hello_req_t hreq;
        hreq.magic = UGPU_VDRM_MAGIC;
        hreq.proto_ver = UGPU_VDRM_PROTO_VER;
        hreq.guest_pid = (int32_t)raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
        hreq.flags = 1U;
        long sr = vdrm_send_msg((int)sfd, &hreq, sizeof(hreq), NULL, 0U, pfd[1]);
        raw_syscall(U_NR_close, pfd[1], 0, 0, 0, 0, 0);
        if (sr < 0) {
            raw_syscall(U_NR_close, pfd[0], 0, 0, 0, 0, 0);
            raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
            return -U_EIO;
        }

        vdrm_rep_hdr_t rep;
        long rr = vdrm_recv_exact((int)sfd, &rep, sizeof(rep), NULL);
        if (rr == 0 && rep.payload_len == sizeof(hrep)) {
            rr = vdrm_recv_exact((int)sfd, &hrep, sizeof(hrep), NULL);
        }
        if (rr < 0 || rep.err != 0 || rep.payload_len != sizeof(hrep)) {
            raw_syscall(U_NR_close, pfd[0], 0, 0, 0, 0, 0);
            raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
            return (rep.err < 0) ? (long)rep.err : -U_ENODEV;
        }
    } else {
        /* Sidecar-less render node (VA-API-only or KGSL): close write end immediately. */
        raw_syscall(U_NR_close, pfd[1], 0, 0, 0, 0, 0);
    }

    /* Allocate paired guest FD slot + internal RPC slot */
    int max_s = ULEXEC_VDRM_FD_END - ULEXEC_VDRM_FD_BASE + 1;
    if (max_s > VDRM_MAX_SLOTS) max_s = VDRM_MAX_SLOTS;

    int32_t my_pid = vdrm_cur_pid();
    int pfd0_ok = !ulexec_is_internal_fd(pfd[0]);
    uint32_t stale_kgsl_mask = 0U;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    /* Reap stale slots inherited across a plain kernel fork() */
    for (int i = 0; i < VDRM_MAX_SLOTS; i++) {
        if (g_vdrm_ctxs[i].in_use && !vdrm_ctx_owned(&g_vdrm_ctxs[i], my_pid)) {
            if (g_vdrm_ctxs[i].rpc_fd >= 0) raw_syscall(U_NR_close, g_vdrm_ctxs[i].rpc_fd, 0, 0, 0, 0, 0);
            if (g_vdrm_ctxs[i].mode == VDRM_CTX_MODE_KGSL) stale_kgsl_mask |= (1U << (unsigned int)i);
            g_vdrm_ctxs[i].in_use = 0;
            g_vdrm_ctxs[i].refcnt = 0;
            g_vdrm_ctxs[i].closing = 0U;
            g_vdrm_ctxs[i].mode = 0U;
            g_vdrm_ctxs[i].owner_gen = 0U;
            g_vdrm_ctxs[i].rpc_fd = -1;
            g_vdrm_ctxs[i].rpc_lock = 0U;
            for (int j = 0; j < VDRM_MAX_FD_SLOTS; j++) {
                if (g_vdrm_fds[j].in_use && g_vdrm_fds[j].ctx_idx == i) g_vdrm_fds[j].in_use = 0;
            }
        }
    }
    vdrm_recount_oob_locked();
    int pfd0_oob_ok = pfd0_ok &&
                      (!g_state.virt_nofile_active || (uint64_t)pfd[0] < g_state.virt_nofile_cur) &&
                      (vdrm_find_fd_slot_locked(pfd[0]) < 0);
    int target_fd = -1, fidx = -1, cidx = -1, is_oob = 0;
    for (int f = ULEXEC_VDRM_FD_BASE; f <= ULEXEC_VDRM_FD_END; f++) {
        if (g_state.virt_nofile_active && (uint64_t)f >= g_state.virt_nofile_cur) break;
        if (vdrm_find_fd_slot_locked(f) < 0) { target_fd = f; break; }
    }
    if (target_fd < 0 && pfd0_oob_ok) { target_fd = pfd[0]; is_oob = 1; }
    for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
        if (!g_vdrm_fds[i].in_use) { fidx = i; break; }
    }
    for (int i = 0; i < max_s; i++) {
        if (!g_vdrm_ctxs[i].in_use && g_vdrm_ctxs[i].refcnt == 0) { cidx = i; break; }
    }
    if (target_fd < 0 || fidx < 0 || cidx < 0) {
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
        for (int i = 0; i < VDRM_MAX_SLOTS; i++) {
            if (stale_kgsl_mask & (1U << (unsigned int)i)) vdrm_kgsl_ctx_destroy(i);
        }
        raw_syscall(U_NR_close, pfd[0], 0, 0, 0, 0, 0);
        if (sfd >= 0) raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
        return -U_EMFILE;
    }

    int target_rpc = need_rpc ? (ULEXEC_VDRM_RPC_BASE + cidx) : -1;

    long dr1 = is_oob ? (long)target_fd
                      : raw_syscall(U_NR_dup3, pfd[0], target_fd,
                                    (flags & U_O_CLOEXEC) ? U_O_CLOEXEC : 0L, 0, 0, 0);
    if (!is_oob && dr1 < 0 && pfd0_oob_ok) { target_fd = pfd[0]; is_oob = 1; dr1 = (long)target_fd; }
    if (!is_oob) raw_syscall(U_NR_close, pfd[0], 0, 0, 0, 0, 0);
    long dr2 = 0;
    if (need_rpc) {
        dr2 = raw_syscall(U_NR_dup3, sfd, target_rpc, U_O_CLOEXEC, 0, 0, 0);
        raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
    }

    if (dr1 < 0 || dr2 < 0) {
        if (dr1 >= 0) raw_syscall(U_NR_close, target_fd, 0, 0, 0, 0, 0);
        if (need_rpc && dr2 >= 0) raw_syscall(U_NR_close, target_rpc, 0, 0, 0, 0, 0);
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
        for (int i = 0; i < VDRM_MAX_SLOTS; i++) {
            if (stale_kgsl_mask & (1U << (unsigned int)i)) vdrm_kgsl_ctx_destroy(i);
        }
        return -U_EMFILE;
    }

    g_vdrm_ctxs[cidx].in_use = 1;
    g_vdrm_ctxs[cidx].closing = (mode == VDRM_CTX_MODE_KGSL) ? 1U : 0U;
    g_vdrm_ctxs[cidx].mode = mode;
    g_vdrm_ctxs[cidx].refcnt = 1;
    g_vdrm_ctxs[cidx].owner_pid = my_pid;
    g_vdrm_ctxs[cidx].owner_gen = u_atomic_load32_acq(&g_state.fork_gen);
    g_vdrm_ctxs[cidx].rpc_fd = target_rpc;
    g_vdrm_ctxs[cidx].ctx_id = hrep.ctx_id;
    g_vdrm_ctxs[cidx].capset_mask = hrep.capset_mask;

    g_vdrm_fds[fidx].in_use = 1;
    g_vdrm_fds[fidx].fd = target_fd;
    g_vdrm_fds[fidx].ctx_idx = cidx;
    if (is_oob) vdrm_recount_oob_locked();
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);

    for (int i = 0; i < VDRM_MAX_SLOTS; i++) {
        if (stale_kgsl_mask & (1U << (unsigned int)i)) vdrm_kgsl_ctx_destroy(i);
    }
    if (mode == VDRM_CTX_MODE_KGSL) {
        vdrm_kgsl_ctx_init(cidx);
        u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
        g_vdrm_ctxs[cidx].closing = 0U;
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    }
    if (is_oob) seccomp_install_vdrm_oob_trap();

    return (long)target_fd;
}

long vdrm_create_ro_memfd(const uint8_t *data, size_t len, int open_flags) {
    long mfd = vdrm_kgsl_create_anon_fd("vdrm_sys", open_flags);
    if (mfd < 0) return mfd;
    size_t off = 0U;
    while (off < len) {
        long wn = raw_syscall(U_NR_write, mfd, (long)(uintptr_t)(data + off), (long)(len - off), 0, 0, 0);
        if (wn == -U_EINTR) continue;
        if (wn <= 0) break;
        off += (size_t)wn;
    }
    raw_syscall(U_NR_lseek, mfd, 0, 0, 0, 0, 0);
    return mfd;
}

__attribute__((noinline))
long vdrm_try_open(const char *vpath, int flags) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U) return vdrm_kgsl_try_open(vpath, flags);
    vdrm_path_kind_t k = vdrm_classify_path(vpath);
    if (k == VDRM_P_NONE) return -U_ENOENT;
    if (k == VDRM_P_DEV_RENDER) {
        if (flags & U_O_DIRECTORY) return -U_ENOTDIR;
        return vdrm_open_render_node(flags);
    }
    if (vdrm_is_dir_kind(k) || vdrm_symlink_target(k) != NULL) {
        /* Handled by vproc virtual dirfd when followed (see vproc.c) */
        return -U_ENOENT;
    }
    uint8_t cfg[256];
    const uint8_t *ptr = NULL;
    size_t len = 0U;
    if (vdrm_file_bytes(k, &ptr, &len, cfg)) {
        if (flags & U_O_DIRECTORY) return -U_ENOTDIR;
        return vdrm_create_ro_memfd(ptr, len, flags);
    }
    return -U_ENOENT;
}

static void vdrm_fill_u_stat(struct u_stat *st, vdrm_path_kind_t k, int nofollow) {
    u_memset(st, 0, sizeof(*st));
    uint64_t ino = 0x71000000ULL + (uint64_t)k;
    st->st_dev = 0x0005U;
    st->st_ino = ino;
#if defined(__arm__)
    st->__st_ino = (uint32_t)ino;
#endif
    st->st_blksize = 4096;

    if (k == VDRM_P_DEV_RENDER) {
        st->st_mode = VDRM_S_IFCHR | 0666U;
        st->st_nlink = 1U;
        st->st_rdev = ((uint64_t)UGPU_VDRM_MAJOR << 8) | (uint64_t)UGPU_VDRM_MINOR;
        return;
    }
    const char *lnk = vdrm_symlink_target(k);
    if (lnk != NULL) {
        if (nofollow) {
            st->st_mode = VDRM_S_IFLNK | 0777U;
            st->st_nlink = 1U;
            st->st_size = (int64_t)u_strlen(lnk);
            return;
        }
        /* Followed symlink targets are all directories */
        st->st_mode = VDRM_S_IFDIR | 0555U;
        st->st_nlink = 2U;
        return;
    }
    if (vdrm_is_dir_kind(k)) {
        st->st_mode = VDRM_S_IFDIR | 0555U;
        st->st_nlink = 2U;
        return;
    }
    uint8_t cfg[256];
    const uint8_t *ptr = NULL;
    size_t len = 0U;
    if (vdrm_file_bytes(k, &ptr, &len, cfg)) {
        st->st_mode = VDRM_S_IFREG | 0444U;
        st->st_nlink = 1U;
        st->st_size = (int64_t)len;
        st->st_blocks = (int64_t)((len + 511U) / 512U);
    }
}

__attribute__((noinline))
long vdrm_try_stat(const char *vpath, int nofollow, void *statbuf) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U) return vdrm_kgsl_try_stat(vpath, nofollow, statbuf);
    vdrm_path_kind_t k = vdrm_classify_path(vpath);
    if (k == VDRM_P_NONE) return -U_ENOENT;
    if (!statbuf) return -U_EFAULT;
    struct u_stat st;
    vdrm_fill_u_stat(&st, k, nofollow);
    return (long)u_safe_copy_to_user((uintptr_t)statbuf, &st, sizeof(st));
}

__attribute__((noinline))
long vdrm_try_statx(const char *vpath, int nofollow, unsigned int mask, void *statxbuf) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U) return vdrm_kgsl_try_statx(vpath, nofollow, mask, statxbuf);
    (void)mask;
    vdrm_path_kind_t k = vdrm_classify_path(vpath);
    if (k == VDRM_P_NONE) return -U_ENOENT;
    if (!statxbuf) return -U_EFAULT;
    struct u_stat st;
    u_statx_t sx;
    vdrm_fill_u_stat(&st, k, nofollow);
    u_stat_to_statx(&st, &sx);
    return (long)u_safe_copy_to_user((uintptr_t)statxbuf, &sx, sizeof(sx));
}

__attribute__((noinline))
int vdrm_try_readlink(const char *vpath, long buf_ptr, long bufsz, long *out_ret) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U) {
        return vdrm_kgsl_try_readlink(vpath, buf_ptr, bufsz, out_ret);
    }
    vdrm_path_kind_t k = vdrm_classify_path(vpath);
    if (k == VDRM_P_NONE) return 0;
    const char *lnk = vdrm_symlink_target(k);
    if (!lnk) {
        *out_ret = -U_EINVAL;
        return 1;
    }
    if (buf_ptr == 0) { *out_ret = -U_EFAULT; return 1; }
    if (bufsz <= 0)   { *out_ret = -U_EINVAL; return 1; }
    size_t llen = u_strlen(lnk);
    size_t cp = (llen < (size_t)bufsz) ? llen : (size_t)bufsz;
    int cerr = u_safe_copy_to_user((uintptr_t)buf_ptr, lnk, cp);
    *out_ret = (cerr < 0) ? (long)cerr : (long)cp;
    return 1;
}

__attribute__((noinline))
long vdrm_try_access(const char *vpath, int mode) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_F_KGSL) != 0U) return vdrm_kgsl_try_access(vpath, mode);
    vdrm_path_kind_t k = vdrm_classify_path(vpath);
    if (k == VDRM_P_NONE) return -U_ENOENT;
    if ((mode & ~(VDRM_R_OK | VDRM_W_OK | VDRM_X_OK)) != 0) return -U_EINVAL;
    if (k == VDRM_P_DEV_RENDER) return ((mode & VDRM_X_OK) != 0) ? -U_EACCES : 0;
    if (vdrm_is_dir_kind(k) || vdrm_symlink_target(k) != NULL) {
        return ((mode & VDRM_W_OK) != 0) ? -U_EACCES : 0;
    }
    return ((mode & (VDRM_W_OK | VDRM_X_OK)) != 0) ? -U_EACCES : 0;
}

__attribute__((noinline))
long vdrm_try_fstat(int fd, void *statbuf) {
    vdrm_ctx_t *ctx = vdrm_ctx_acquire(fd);
    if (!ctx) return -U_ENOENT;
    if (!statbuf) {
        vdrm_ctx_release(ctx);
        return -U_EFAULT;
    }
    struct u_stat st;
    vdrm_fill_u_stat(&st, VDRM_P_DEV_RENDER, 0);
    vdrm_ctx_release(ctx);
    return (long)u_safe_copy_to_user((uintptr_t)statbuf, &st, sizeof(st));
}

__attribute__((noinline))
long vdrm_try_fstatx(int fd, unsigned int mask, void *statxbuf) {
    (void)mask;
    vdrm_ctx_t *ctx = vdrm_ctx_acquire(fd);
    if (!ctx) return -U_ENOENT;
    if (!statxbuf) {
        vdrm_ctx_release(ctx);
        return -U_EFAULT;
    }
    struct u_stat st;
    u_statx_t sx;
    vdrm_fill_u_stat(&st, VDRM_P_DEV_RENDER, 0);
    u_stat_to_statx(&st, &sx);
    vdrm_ctx_release(ctx);
    return (long)u_safe_copy_to_user((uintptr_t)statxbuf, &sx, sizeof(sx));
}

__attribute__((noinline))
long vdrm_dup_fd(int oldfd, long min_fd, int cloexec) {
    if (min_fd < 0L || min_fd > 0x7fffffffL) return -U_EINVAL;
    if (g_state.virt_nofile_active && (uint64_t)min_fd >= g_state.virt_nofile_cur) return -U_EINVAL;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    int old_idx = vdrm_find_fd_slot_locked(oldfd);
    if (old_idx < 0) { u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask); return -U_EBADF; }
    int cidx = g_vdrm_fds[old_idx].ctx_idx;
    if (cidx < 0 || cidx >= VDRM_MAX_SLOTS || !g_vdrm_ctxs[cidx].in_use || g_vdrm_ctxs[cidx].closing) {
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
        return -U_EBADF;
    }
    int nidx = -1;
    for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
        if (!g_vdrm_fds[i].in_use) { nidx = i; break; }
    }
    if (nidx < 0) { u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask); return -U_EMFILE; }

    int new_fd = -1;
    int band_start = ((int)min_fd > ULEXEC_VDRM_FD_BASE) ? (int)min_fd : ULEXEC_VDRM_FD_BASE;
    for (int f = band_start; f <= ULEXEC_VDRM_FD_END; f++) {
        if (g_state.virt_nofile_active && (uint64_t)f >= g_state.virt_nofile_cur) break;
        if (vdrm_find_fd_slot_locked(f) < 0 &&
            raw_syscall(U_NR_dup3, oldfd, f, cloexec ? U_O_CLOEXEC : 0L, 0, 0, 0) == f) {
            new_fd = f;
            break;
        }
    }
    int is_oob = 0;
    if (new_fd < 0) {
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
        long fcmd = cloexec ? U_F_DUPFD_CLOEXEC : U_F_DUPFD;
        long cur_min = min_fd;
        long fr = -U_EMFILE;
        for (int tries = 0; tries < 128; tries++) {
            fr = raw_syscall(U_NR_fcntl, oldfd, fcmd, cur_min, 0, 0, 0);
            if (fr < 0) break;
            if (g_state.virt_nofile_active && (uint64_t)fr >= g_state.virt_nofile_cur) {
                raw_syscall(U_NR_close, fr, 0, 0, 0, 0, 0);
                fr = -U_EMFILE;
                break;
            }
            if (!ulexec_is_internal_fd((int)fr)) break;
            raw_syscall(U_NR_close, fr, 0, 0, 0, 0, 0);
            long next_min = (fr >= (long)ULEXEC_VDRM_RPC_BASE && fr <= (long)ULEXEC_VDRM_RPC_END)
                          ? ((long)ULEXEC_VDRM_RPC_END + 1L) : (fr + 1L);
            if (next_min <= cur_min || next_min >= 0x7fffffffL) { fr = -U_EMFILE; break; }
            cur_min = next_min;
            fr = -U_EMFILE;
        }
        if (fr < 0) return fr;
        new_fd = (int)fr;
        is_oob = !vdrm_fd_in_band(new_fd);
        u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
        old_idx = vdrm_find_fd_slot_locked(oldfd);
        cidx = (old_idx >= 0) ? g_vdrm_fds[old_idx].ctx_idx : -1;
        nidx = -1;
        for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
            if (!g_vdrm_fds[i].in_use) { nidx = i; break; }
        }
        if (old_idx < 0 || cidx < 0 || cidx >= VDRM_MAX_SLOTS ||
            !g_vdrm_ctxs[cidx].in_use || g_vdrm_ctxs[cidx].closing || nidx < 0) {
            u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
            raw_syscall(U_NR_close, new_fd, 0, 0, 0, 0, 0);
            return (nidx < 0 && old_idx >= 0) ? -U_EMFILE : -U_EBADF;
        }
    }
    g_vdrm_fds[nidx].in_use = 1;
    g_vdrm_fds[nidx].fd = new_fd;
    g_vdrm_fds[nidx].ctx_idx = cidx;
    g_vdrm_ctxs[cidx].refcnt++;
    if (is_oob) vdrm_recount_oob_locked();
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    if (is_oob) seccomp_install_vdrm_oob_trap();
    return (long)new_fd;
}

static void vdrm_drop_slot_locked(int idx, int *out_close_rfd, int *out_finish_cidx, int *out_finish_kgsl) {
    int cidx = g_vdrm_fds[idx].ctx_idx;
    g_vdrm_fds[idx].in_use = 0;
    g_vdrm_fds[idx].fd = -1;
    g_vdrm_fds[idx].ctx_idx = -1;
    if (cidx >= 0 && cidx < VDRM_MAX_SLOTS && g_vdrm_ctxs[cidx].in_use) {
        if (!vdrm_ctx_owned(&g_vdrm_ctxs[cidx], vdrm_cur_pid()) || --g_vdrm_ctxs[cidx].refcnt <= 0) {
            *out_close_rfd = g_vdrm_ctxs[cidx].rpc_fd;
            g_vdrm_ctxs[cidx].rpc_fd = -1;
            g_vdrm_ctxs[cidx].refcnt = 0;
            g_vdrm_ctxs[cidx].closing = 1U;
            *out_finish_cidx = cidx;
            *out_finish_kgsl = (g_vdrm_ctxs[cidx].mode == VDRM_CTX_MODE_KGSL) ? 1 : 0;
        } else {
            int any_fd = 0;
            for (int j = 0; j < VDRM_MAX_FD_SLOTS; j++) {
                if (g_vdrm_fds[j].in_use && g_vdrm_fds[j].ctx_idx == cidx) { any_fd = 1; break; }
            }
            if (!any_fd) g_vdrm_ctxs[cidx].closing = 1U;
        }
    }
}

__attribute__((noinline))
int vdrm_on_fd_dup(int oldfd, int newfd) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_VDRM_MASK) == 0U || oldfd == newfd || newfd < 0) return 0;
    if (!vdrm_fd_in_band(oldfd) && !vdrm_fd_in_band(newfd) &&
        u_atomic_load32_acq(&g_vdrm_oob_count) == 0U) return 0;
    int close_rfd = -1, finish_cidx = -1, finish_kgsl = 0, need_oob = 0;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    int oidx = vdrm_find_fd_slot_locked(oldfd);
    int nidx = vdrm_find_fd_slot_locked(newfd);
    if (nidx >= 0) vdrm_drop_slot_locked(nidx, &close_rfd, &finish_cidx, &finish_kgsl);
    if (oidx >= 0) {
        int cidx = g_vdrm_fds[oidx].ctx_idx;
        if (cidx >= 0 && cidx < VDRM_MAX_SLOTS && g_vdrm_ctxs[cidx].in_use && !g_vdrm_ctxs[cidx].closing) {
            int dst = -1;
            for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
                if (!g_vdrm_fds[i].in_use) { dst = i; break; }
            }
            if (dst >= 0) {
                g_vdrm_fds[dst].in_use = 1;
                g_vdrm_fds[dst].fd = newfd;
                g_vdrm_fds[dst].ctx_idx = cidx;
                g_vdrm_ctxs[cidx].refcnt++;
                if (!vdrm_fd_in_band(newfd)) need_oob = 1;
            }
        }
    }
    if (nidx >= 0 || oidx >= 0) vdrm_recount_oob_locked();
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    if (close_rfd >= 0) raw_syscall(U_NR_close, close_rfd, 0, 0, 0, 0, 0);
    if (finish_cidx >= 0) {
        if (finish_kgsl) vdrm_kgsl_ctx_destroy(finish_cidx);
        u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
        g_vdrm_ctxs[finish_cidx].in_use = 0;
        g_vdrm_ctxs[finish_cidx].closing = 0U;
        g_vdrm_ctxs[finish_cidx].mode = 0U;
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    }
    return need_oob;
}

__attribute__((noinline))
int vdrm_try_close_fd(int fd, long *out_ret) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_VDRM_MASK) == 0U || fd < 0) return 0;
    if (!vdrm_fd_in_band(fd) && u_atomic_load32_acq(&g_vdrm_oob_count) == 0U) return 0;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    int idx = vdrm_find_fd_slot_locked(fd);
    if (idx < 0) { u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask); return 0; }
    long cr = raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    int close_rfd = -1, finish_cidx = -1, finish_kgsl = 0;
    vdrm_drop_slot_locked(idx, &close_rfd, &finish_cidx, &finish_kgsl);
    vdrm_recount_oob_locked();
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    if (close_rfd >= 0) raw_syscall(U_NR_close, close_rfd, 0, 0, 0, 0, 0);
    if (finish_cidx >= 0) {
        if (finish_kgsl) vdrm_kgsl_ctx_destroy(finish_cidx);
        u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
        g_vdrm_ctxs[finish_cidx].in_use = 0;
        g_vdrm_ctxs[finish_cidx].closing = 0U;
        g_vdrm_ctxs[finish_cidx].mode = 0U;
        u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    }
    if (out_ret) *out_ret = cr;
    return 1;
}

__attribute__((noinline))
void vdrm_on_fd_close_range(unsigned int first, unsigned int last) {
    if ((g_state.gpu_enabled & ULEXEC_GPU_VDRM_MASK) == 0U) return;
    int fds[VDRM_MAX_FD_SLOTS];
    int nf = 0;
    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_vdrm_tab_lock, &saved_mask);
    for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
        if (g_vdrm_fds[i].in_use && g_vdrm_fds[i].fd >= 0 &&
            (unsigned int)g_vdrm_fds[i].fd >= first && (unsigned int)g_vdrm_fds[i].fd <= last) {
            fds[nf++] = g_vdrm_fds[i].fd;
        }
    }
    u_pid_spin_unlock_sig(&g_vdrm_tab_lock, saved_mask);
    for (int i = 0; i < nf; i++) (void)vdrm_try_close_fd(fds[i], NULL);
}

__attribute__((noinline))
void vdrm_on_fork_child(void) {
    g_vdrm_tab_lock = 0U;
    u_atomic_store32_rel(&g_vdrm_oob_count, 0U);
    for (int i = 0; i < VDRM_MAX_SLOTS; i++) {
        if (g_vdrm_ctxs[i].in_use) {
            g_vdrm_ctxs[i].rpc_lock = 0U;
            if (g_vdrm_ctxs[i].rpc_fd >= 0) {
                raw_syscall(U_NR_close, g_vdrm_ctxs[i].rpc_fd, 0, 0, 0, 0, 0);
                g_vdrm_ctxs[i].rpc_fd = -1;
            }
            g_vdrm_ctxs[i].in_use = 0;
            g_vdrm_ctxs[i].refcnt = 0;
            g_vdrm_ctxs[i].closing = 0U;
            g_vdrm_ctxs[i].mode = 0U;
            g_vdrm_ctxs[i].owner_gen = 0U;
        }
    }
    for (int i = 0; i < VDRM_MAX_FD_SLOTS; i++) {
        if (g_vdrm_fds[i].in_use && g_vdrm_fds[i].fd >= 0) {
            raw_syscall(U_NR_close, g_vdrm_fds[i].fd, 0, 0, 0, 0, 0);
        }
        g_vdrm_fds[i].in_use = 0;
        g_vdrm_fds[i].fd = -1;
        g_vdrm_fds[i].ctx_idx = -1;
    }
    vdrm_kgsl_on_fork_child();
}

/* =========================================================================
 * 4. Virtual mmap(vdrm_fd, fake_mmap_offset) -> Zero-Copy Native BO mmap
 * ========================================================================= */

__attribute__((noinline))
long vdrm_mmap(long addr, size_t len, long prot, long flags, int fd, uint64_t offset_bytes) {
    vdrm_ctx_t *ctx = vdrm_ctx_acquire(fd);
    if (!ctx) return -U_EBADF;

    if (ctx->mode == VDRM_CTX_MODE_KGSL) {
        int cidx = (int)(ctx - g_vdrm_ctxs);
        long mr = vdrm_kgsl_mmap(cidx, addr, len, prot, flags, offset_bytes);
        vdrm_ctx_release(ctx);
        return mr;
    }
    if (ctx->mode != VDRM_CTX_MODE_VIRTIO) {
        vdrm_ctx_release(ctx);
        return -U_ENODEV;
    }

    vdrm_get_bo_fd_req_t req = { offset_bytes };
    vdrm_get_bo_fd_rep_t rep;
    u_memset(&rep, 0, sizeof(rep));
    int bo_fd = -1;
    long r = vdrm_rpc(ctx, VDRM_OP_GET_BO_FD, 0U, &req, sizeof(req), -1,
                      &rep, sizeof(rep), NULL, &bo_fd);
    vdrm_ctx_release(ctx);
    if (r < 0 || bo_fd < 0) {
        if (bo_fd >= 0) raw_syscall(U_NR_close, bo_fd, 0, 0, 0, 0, 0);
        return (r < 0) ? r : -U_EINVAL;
    }

    uint64_t rel_off = (offset_bytes >= rep.bo_base_offset) ? (offset_bytes - rep.bo_base_offset) : 0ULL;
#if defined(__arm__)
    long mr = raw_syscall(U_NR_mmap2, addr, (long)len, prot, flags, bo_fd, (long)(rel_off >> 12));
#else
    long mr = raw_syscall(U_NR_mmap, addr, (long)len, prot, flags, bo_fd, (long)rel_off);
#endif
    /* Linux mmap retains inode reference even after closing bo_fd -> 0 guest FD growth! */
    raw_syscall(U_NR_close, bo_fd, 0, 0, 0, 0, 0);
    return mr;
}

/* =========================================================================
 * 5. Complete Linux DRM + VirtIO-GPU ioctl Dispatcher
 * ========================================================================= */

static void *vdrm_tmp_alloc(size_t sz, ulexec_scratch_t **out_sc, int *out_is_mmap) {
    *out_sc = NULL;
    *out_is_mmap = 0;
    if (sz <= 12288U) {
        ulexec_scratch_t *sc = ulexec_acquire_scratch();
        if (sc) {
            *out_sc = sc;
            return (void *)sc->path_a; /* path_a + path_b + misc = >12 KiB contiguous */
        }
    }
    size_t asz = (sz + 4095U) & ~4095ULL;
    if (asz == 0U) asz = 4096U;
#if defined(__arm__)
    long p = raw_syscall(U_NR_mmap2, 0, (long)asz, U_PROT_READ | U_PROT_WRITE,
                         U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
#else
    long p = raw_syscall(U_NR_mmap, 0, (long)asz, U_PROT_READ | U_PROT_WRITE,
                         U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
#endif
    if (p < 0 && p > -4096L) return NULL;
    *out_is_mmap = 1;
    return (void *)(uintptr_t)p;
}

static void vdrm_tmp_free(void *ptr, size_t sz, ulexec_scratch_t *sc, int is_mmap) {
    if (sc) {
        ulexec_release_scratch(sc);
    } else if (is_mmap && ptr) {
        size_t asz = (sz + 4095U) & ~4095ULL;
        if (asz == 0U) asz = 4096U;
        raw_syscall(U_NR_munmap, (long)(uintptr_t)ptr, (long)asz, 0, 0, 0, 0);
    }
}

static inline int vdrm_u64_to_uptr(uint64_t p, uintptr_t *out) {
#if defined(__arm__)
    if ((p >> 32) != 0ULL) return -U_EFAULT;
#endif
    *out = (uintptr_t)p;
    return 0;
}

static __attribute__((noinline)) long vdrm_ioctl_syncobj(
    vdrm_ctx_t *ctx, uint32_t ioc_nr, unsigned long cmd, unsigned long arg
) {
    if (ctx->mode != VDRM_CTX_MODE_VIRTIO) return -VDRM_ENOTTY;
    if (ctx->rpc_fd < 0) return -U_EBADF;
    switch (ioc_nr) {
    case 0xBFU: { /* DRM_IOCTL_SYNCOBJ_CREATE */
        u_drm_syncobj_create_t sc;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sc, sizeof(sc), sizeof(sc));
        if (e < 0) return e;
        uint32_t h = 0U;
        long r = vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_CREATE, sc.flags, NULL, 0U, -1, &h, sizeof(h), NULL, NULL);
        if (r == 0) {
            sc.handle = h;
            e = vdrm_copy_ioctl_out(cmd, arg, &sc, sizeof(sc));
            if (e < 0) return e;
        }
        return r;
    }
    case 0xC0U: { /* DRM_IOCTL_SYNCOBJ_DESTROY */
        u_drm_syncobj_destroy_t sd;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sd, sizeof(sd), sizeof(sd));
        if (e < 0) return e;
        return vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_DESTROY, sd.handle, NULL, 0U, -1, NULL, 0U, NULL, NULL);
    }
    case 0xC1U: { /* DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD */
        u_drm_syncobj_handle_t sh;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sh, sizeof(sh), sizeof(sh));
        if (e < 0) return e;
        int efd = -1;
        long r = vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_HANDLE_TO_FD, sh.handle, NULL, 0U, -1, NULL, 0U, NULL, &efd);
        if (r != 0 || efd < 0) {
            if (efd >= 0) raw_syscall(U_NR_close, efd, 0, 0, 0, 0, 0);
            return (r < 0) ? r : -U_ENOENT;
        }
        sh.fd = efd;
        e = vdrm_copy_ioctl_out(cmd, arg, &sh, sizeof(sh));
        if (e < 0) { raw_syscall(U_NR_close, efd, 0, 0, 0, 0, 0); return e; }
        return 0;
    }
    case 0xC2U: { /* DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE */
        u_drm_syncobj_handle_t sh;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sh, sizeof(sh), sizeof(sh));
        if (e < 0) return e;
        if (sh.fd < 0 || ulexec_is_internal_fd(sh.fd)) return -U_EBADF;
        uint32_t h = 0U;
        long r = vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_FD_TO_HANDLE, sh.handle, NULL, 0U, sh.fd, &h, sizeof(h), NULL, NULL);
        if (r == 0) {
            sh.handle = h;
            e = vdrm_copy_ioctl_out(cmd, arg, &sh, sizeof(sh));
            if (e < 0) return e;
        }
        return r;
    }
    case 0xC3U: { /* DRM_IOCTL_SYNCOBJ_WAIT */
        u_drm_syncobj_wait_t sw;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sw, sizeof(sw), 32U);
        if (e < 0) return e;
        if (sw.count_handles > 64U) return -U_EINVAL;
        uint8_t buf[sizeof(vdrm_syncobj_wait_req_t) + 64U * sizeof(uint32_t)];
        vdrm_syncobj_wait_req_t wr = { sw.timeout_nsec, sw.count_handles, sw.flags, 0U, 0U };
        u_memcpy(buf, &wr, sizeof(wr));
        if (sw.count_handles > 0U) {
            uintptr_t hp = 0;
            if (!sw.handles || vdrm_u64_to_uptr(sw.handles, &hp) < 0) return -U_EFAULT;
            e = u_safe_copy_from_user(buf + sizeof(wr), hp, (size_t)sw.count_handles * sizeof(uint32_t));
            if (e < 0) return e;
        }
        vdrm_syncobj_wait_rep_t rep = { 0U, 0U };
        long r = vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_WAIT, 0U, buf,
                          (uint32_t)(sizeof(wr) + (size_t)sw.count_handles * sizeof(uint32_t)), -1,
                          &rep, sizeof(rep), NULL, NULL);
        if (r == 0) {
            sw.first_signaled = rep.first_signaled;
            e = vdrm_copy_ioctl_out(cmd, arg, &sw, sizeof(sw));
            if (e < 0) return e;
        }
        return r;
    }
    case 0xC4U: /* DRM_IOCTL_SYNCOBJ_RESET */
    case 0xC5U: { /* DRM_IOCTL_SYNCOBJ_SIGNAL */
        u_drm_syncobj_array_t sa;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sa, sizeof(sa), sizeof(sa));
        if (e < 0) return e;
        if (sa.count_handles > 64U) return -U_EINVAL;
        uint32_t hs[64];
        if (sa.count_handles > 0U) {
            uintptr_t hp = 0;
            if (!sa.handles || vdrm_u64_to_uptr(sa.handles, &hp) < 0) return -U_EFAULT;
            e = u_safe_copy_from_user(hs, hp, (size_t)sa.count_handles * sizeof(uint32_t));
            if (e < 0) return e;
        }
        return vdrm_rpc(ctx, (ioc_nr == 0xC4U) ? VDRM_OP_SYNCOBJ_RESET : VDRM_OP_SYNCOBJ_SIGNAL,
                        sa.count_handles, hs, sa.count_handles * (uint32_t)sizeof(uint32_t), -1,
                        NULL, 0U, NULL, NULL);
    }
    case 0xCAU: { /* DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT */
        u_drm_syncobj_timeline_wait_t sw;
        int e = vdrm_copy_ioctl_in(cmd, arg, &sw, sizeof(sw), 40U);
        if (e < 0) return e;
        if (sw.count_handles > 64U) return -U_EINVAL;
        uint8_t buf[sizeof(vdrm_syncobj_wait_req_t) + 64U * (sizeof(uint32_t) + sizeof(uint64_t))];
        vdrm_syncobj_wait_req_t wr = { sw.timeout_nsec, sw.count_handles, sw.flags, 0U, 0U };
        size_t pos = 0U;
        u_memcpy(buf + pos, &wr, sizeof(wr)); pos += sizeof(wr);
        if (sw.count_handles > 0U) {
            uintptr_t hp = 0, pp = 0;
            if (!sw.handles || !sw.points || vdrm_u64_to_uptr(sw.handles, &hp) < 0 ||
                vdrm_u64_to_uptr(sw.points, &pp) < 0) return -U_EFAULT;
            size_t hbytes = (size_t)sw.count_handles * sizeof(uint32_t);
            size_t pbytes = (size_t)sw.count_handles * sizeof(uint64_t);
            e = u_safe_copy_from_user(buf + pos, hp, hbytes);
            if (e < 0) return e;
            pos += hbytes;
            e = u_safe_copy_from_user(buf + pos, pp, pbytes);
            if (e < 0) return e;
            pos += pbytes;
        }
        vdrm_syncobj_wait_rep_t rep = { 0U, 0U };
        long r = vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_TIMELINE_WAIT, 0U, buf, (uint32_t)pos, -1,
                          &rep, sizeof(rep), NULL, NULL);
        if (r == 0) {
            sw.first_signaled = rep.first_signaled;
            e = vdrm_copy_ioctl_out(cmd, arg, &sw, sizeof(sw));
            if (e < 0) return e;
        }
        return r;
    }
    case 0xCBU: /* DRM_IOCTL_SYNCOBJ_QUERY */
    case 0xCDU: { /* DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL */
        u_drm_syncobj_timeline_array_t ta;
        int e = vdrm_copy_ioctl_in(cmd, arg, &ta, sizeof(ta), sizeof(ta));
        if (e < 0) return e;
        if (ta.count_handles > 64U) return -U_EINVAL;
        uint8_t buf[64U * (sizeof(uint32_t) + sizeof(uint64_t))];
        size_t hbytes = (size_t)ta.count_handles * sizeof(uint32_t);
        size_t pbytes = (size_t)ta.count_handles * sizeof(uint64_t);
        u_memset(buf, 0, hbytes + pbytes);
        uintptr_t hp = 0, pp = 0;
        if (ta.count_handles > 0U) {
            if (!ta.handles || vdrm_u64_to_uptr(ta.handles, &hp) < 0) return -U_EFAULT;
            e = u_safe_copy_from_user(buf, hp, hbytes);
            if (e < 0) return e;
            if (!ta.points || vdrm_u64_to_uptr(ta.points, &pp) < 0) return -U_EFAULT;
            if (ioc_nr == 0xCDU) {
                e = u_safe_copy_from_user(buf + hbytes, pp, pbytes);
                if (e < 0) return e;
            }
        }
        if (ioc_nr == 0xCBU) {
            uint64_t out_pts[64];
            long r = vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_QUERY, ta.count_handles, buf,
                              (uint32_t)(hbytes + pbytes), -1, out_pts, (uint32_t)pbytes, NULL, NULL);
            if (r == 0 && pbytes > 0U) {
                e = u_safe_copy_to_user(pp, out_pts, pbytes);
                if (e < 0) return e;
            }
            return r;
        }
        return vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_TIMELINE_SIGNAL, ta.count_handles, buf,
                        (uint32_t)(hbytes + pbytes), -1, NULL, 0U, NULL, NULL);
    }
    case 0xCCU: { /* DRM_IOCTL_SYNCOBJ_TRANSFER */
        u_drm_syncobj_transfer_t tr;
        int e = vdrm_copy_ioctl_in(cmd, arg, &tr, sizeof(tr), sizeof(tr));
        if (e < 0) return e;
        vdrm_syncobj_transfer_t req = { tr.src_handle, tr.dst_handle, tr.src_point, tr.dst_point, tr.flags, 0U };
        return vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_TRANSFER, 0U, &req, sizeof(req), -1, NULL, 0U, NULL, NULL);
    }
    case 0xCFU: { /* DRM_IOCTL_SYNCOBJ_EVENTFD */
        u_drm_syncobj_eventfd_t ef;
        int e = vdrm_copy_ioctl_in(cmd, arg, &ef, sizeof(ef), sizeof(ef));
        if (e < 0) return e;
        if (ef.fd < 0 || ulexec_is_internal_fd(ef.fd)) return -U_EBADF;
        vdrm_syncobj_eventfd_req_t req = { ef.handle, ef.flags, ef.point };
        return vdrm_rpc(ctx, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &req, sizeof(req), ef.fd, NULL, 0U, NULL, NULL);
    }
    default:
        return -VDRM_ENOTTY;
    }
}

static long vdrm_ioctl_ctx(vdrm_ctx_t *ctx, unsigned long cmd, unsigned long arg) {
    if (ctx->mode == VDRM_CTX_MODE_KGSL) {
        return vdrm_kgsl_ioctl((int)(ctx - g_vdrm_ctxs), cmd, arg);
    }
    uint32_t ioc_type = (uint32_t)((cmd >> 8) & 0xFFUL);
    uint32_t ioc_nr   = (uint32_t)(cmd & 0xFFUL);
    if (ioc_type != (uint32_t)'d') return -VDRM_ENOTTY;
    if (arg == 0UL) return -U_EFAULT;
    int vaapi_only = (ctx->mode == VDRM_CTX_MODE_VAAPI) ? 1 : 0;
    if (vaapi_only && ioc_nr != 0x00U && ioc_nr != 0x0CU) return -VDRM_ENOTTY;
    if (!vaapi_only && ctx->rpc_fd < 0 && ioc_nr != 0x00U && ioc_nr != 0x0CU) return -U_EBADF;
    if (ioc_nr >= 0xBFU && ioc_nr <= 0xCFU) return vdrm_ioctl_syncobj(ctx, ioc_nr, cmd, arg);

    switch (ioc_nr) {
    case 0x00U: { /* DRM_IOCTL_VERSION */
        u_drm_version_t v;
        int e = vdrm_copy_ioctl_in(cmd, arg, &v, sizeof(v), sizeof(v));
        if (e < 0) return e;
        const char *k_name = vaapi_only ? "uproot" : "virtio_gpu";
        const char *k_date = vaapi_only ? "20260401" : "0";
        const char *k_desc = vaapi_only ? "Uproot VA-API AMediaCodec" : "virtio GPU";
        size_t n_len = u_strlen(k_name), d_len = u_strlen(k_date), s_len = u_strlen(k_desc);
        v.version_major = vaapi_only ? 1 : 0;
        v.version_minor = vaapi_only ? 0 : 1;
        v.version_patchlevel = 0;
        if (v.name && v.name_len > 0U &&
            u_safe_copy_to_user((uintptr_t)v.name, k_name, (v.name_len < n_len) ? v.name_len : n_len) < 0) return -U_EFAULT;
        v.name_len = n_len;
        if (v.date && v.date_len > 0U &&
            u_safe_copy_to_user((uintptr_t)v.date, k_date, (v.date_len < d_len) ? v.date_len : d_len) < 0) return -U_EFAULT;
        v.date_len = d_len;
        if (v.desc && v.desc_len > 0U &&
            u_safe_copy_to_user((uintptr_t)v.desc, k_desc, (v.desc_len < s_len) ? v.desc_len : s_len) < 0) return -U_EFAULT;
        v.desc_len = s_len;
        return (long)vdrm_copy_ioctl_out(cmd, arg, &v, sizeof(v));
    }
    case 0x0CU: { /* DRM_IOCTL_GET_CAP */
        u_drm_get_cap_t c;
        int e = vdrm_copy_ioctl_in(cmd, arg, &c, sizeof(c), sizeof(c));
        if (e < 0) return e;
        switch (c.capability) {
        case 1ULL:    c.value = 0ULL; break;
        case 5ULL:    c.value = 3ULL; break;
        case 6ULL:    c.value = 1ULL; break;
        case 0x10ULL: c.value = (ctx->rpc_fd < 0) ? 0ULL : 1ULL; break;
        case 0x13ULL: c.value = (ctx->rpc_fd < 0) ? 0ULL : 1ULL; break;
        case 0x14ULL: c.value = (ctx->rpc_fd < 0) ? 0ULL : 1ULL; break;
        default:      c.value = 0ULL; break;
        }
        return (long)vdrm_copy_ioctl_out(cmd, arg, &c, sizeof(c));
    }
    case 0x09U: { /* DRM_IOCTL_GEM_CLOSE */
        u_drm_gem_close_t g;
        int e = vdrm_copy_ioctl_in(cmd, arg, &g, sizeof(g), sizeof(g));
        if (e < 0) return e;
        return vdrm_rpc(ctx, VDRM_OP_GEM_CLOSE, g.handle, NULL, 0U, -1, NULL, 0U, NULL, NULL);
    }
    case 0x2DU: { /* DRM_IOCTL_PRIME_HANDLE_TO_FD */
        u_drm_prime_handle_t ph;
        int e = vdrm_copy_ioctl_in(cmd, arg, &ph, sizeof(ph), sizeof(ph));
        if (e < 0) return e;
        int pfd = -1;
        long r = vdrm_rpc(ctx, VDRM_OP_PRIME_HANDLE_TO_FD, ph.handle, NULL, 0U, -1, NULL, 0U, NULL, &pfd);
        if (r < 0 || pfd < 0) { if (pfd >= 0) raw_syscall(U_NR_close, pfd, 0, 0, 0, 0, 0); return (r < 0) ? r : -U_ENOENT; }
        if (!(ph.flags & (uint32_t)U_O_CLOEXEC)) raw_syscall(U_NR_fcntl, pfd, U_F_SETFD, 0, 0, 0, 0);
        ph.fd = pfd;
        e = vdrm_copy_ioctl_out(cmd, arg, &ph, sizeof(ph));
        if (e < 0) { raw_syscall(U_NR_close, pfd, 0, 0, 0, 0, 0); return e; }
        return 0;
    }
    case 0x2EU: { /* DRM_IOCTL_PRIME_FD_TO_HANDLE */
        u_drm_prime_handle_t ph;
        int e = vdrm_copy_ioctl_in(cmd, arg, &ph, sizeof(ph), sizeof(ph));
        if (e < 0) return e;
        if (ph.fd < 0 || ulexec_is_internal_fd(ph.fd)) return -U_EBADF;
        vdrm_prime_rep_t pr;
        u_memset(&pr, 0, sizeof(pr));
        long r = vdrm_rpc(ctx, VDRM_OP_PRIME_FD_TO_HANDLE, ph.flags, NULL, 0U, ph.fd, &pr, sizeof(pr), NULL, NULL);
        if (r < 0) return r;
        ph.handle = pr.handle;
        return (long)vdrm_copy_ioctl_out(cmd, arg, &ph, sizeof(ph));
    }
    case 0x41U: { /* DRM_IOCTL_VIRTGPU_MAP */
        u_drm_vg_map_t m;
        int e = vdrm_copy_ioctl_in(cmd, arg, &m, sizeof(m), sizeof(m));
        if (e < 0) return e;
        uint64_t off = 0ULL;
        long r = vdrm_rpc(ctx, VDRM_OP_MAP, m.handle, NULL, 0U, -1, &off, sizeof(off), NULL, NULL);
        if (r < 0) return r;
        m.offset = off;
        return (long)vdrm_copy_ioctl_out(cmd, arg, &m, sizeof(m));
    }
    case 0x42U: { /* DRM_IOCTL_VIRTGPU_EXECBUFFER */
        u_drm_vg_execbuf_t eb;
        int e = vdrm_copy_ioctl_in(cmd, arg, &eb, sizeof(eb), 32U);
        if (e < 0) return e;
        if (eb.size > VDRM_MAX_PAYLOAD - 4096U || eb.num_bo_handles > 1024U ||
            eb.num_in_syncobjs > 64U || eb.num_out_syncobjs > 64U) return -U_EINVAL;
        uint32_t sstride = eb.syncobj_stride ? eb.syncobj_stride : (uint32_t)sizeof(vdrm_execbuf_syncobj_t);
        if (sstride > 4096U) return -U_EINVAL;
        uint64_t bo_bytes = (uint64_t)eb.num_bo_handles * sizeof(uint32_t);
        uint64_t in_bytes = (uint64_t)eb.num_in_syncobjs * sizeof(vdrm_execbuf_syncobj_t);
        uint64_t out_bytes = (uint64_t)eb.num_out_syncobjs * sizeof(vdrm_execbuf_syncobj_t);
        uint64_t in_span = (uint64_t)eb.num_in_syncobjs * (uint64_t)sstride;
        uint64_t out_span = (uint64_t)eb.num_out_syncobjs * (uint64_t)sstride;
        uint64_t tot64 = (uint64_t)sizeof(vdrm_execbuf_req_t) + bo_bytes + in_bytes + out_bytes + (uint64_t)eb.size;
        if (tot64 > VDRM_MAX_PAYLOAD || in_span > 262144ULL || out_span > 262144ULL) return -U_EINVAL;
        int in_ffd = -1;
        if (eb.flags & 0x01U) {
            if (eb.fence_fd >= 0 && ulexec_is_internal_fd(eb.fence_fd)) return -U_EBADF;
            if (eb.fence_fd >= 0) in_ffd = eb.fence_fd;
        }
        size_t tot = (size_t)tot64;
        ulexec_scratch_t *sc = NULL;
        int is_mm = 0;
        uint8_t *buf = (uint8_t *)vdrm_tmp_alloc(tot, &sc, &is_mm);
        if (!buf) return -U_ENOMEM;
        vdrm_execbuf_req_t hdr = { eb.flags, eb.size, eb.ring_idx, eb.num_bo_handles, eb.num_in_syncobjs, eb.num_out_syncobjs };
        size_t pos = 0U;
        u_memcpy(buf + pos, &hdr, sizeof(hdr)); pos += sizeof(hdr);
        uintptr_t p = 0;
        if (bo_bytes > 0U) {
            if (!eb.bo_handles || vdrm_u64_to_uptr(eb.bo_handles, &p) < 0 ||
                u_safe_copy_from_user(buf + pos, p, (size_t)bo_bytes) < 0) { vdrm_tmp_free(buf, tot, sc, is_mm); return -U_EFAULT; }
            pos += (size_t)bo_bytes;
        }
        for (int which = 0; which < 2; which++) {
            uint32_t cnt = which ? eb.num_out_syncobjs : eb.num_in_syncobjs;
            uint64_t base_u = which ? eb.out_syncobjs : eb.in_syncobjs;
            uint64_t span = which ? out_span : in_span;
            if (cnt > 0U) {
                if (!base_u || vdrm_u64_to_uptr(base_u, &p) < 0 || p + (uintptr_t)span < p) {
                    vdrm_tmp_free(buf, tot, sc, is_mm); return -U_EFAULT;
                }
                for (uint32_t i = 0U; i < cnt; i++) {
                    vdrm_execbuf_syncobj_t s;
                    u_memset(&s, 0, sizeof(s));
                    size_t cp = (sstride < sizeof(s)) ? (size_t)sstride : sizeof(s);
                    if (u_safe_copy_from_user(&s, p + (uintptr_t)((uint64_t)i * sstride), cp) < 0) {
                        vdrm_tmp_free(buf, tot, sc, is_mm); return -U_EFAULT;
                    }
                    u_memcpy(buf + pos, &s, sizeof(s)); pos += sizeof(s);
                }
            }
        }
        if (eb.size > 0U) {
            if (!eb.command || vdrm_u64_to_uptr(eb.command, &p) < 0 ||
                u_safe_copy_from_user(buf + pos, p, (size_t)eb.size) < 0) { vdrm_tmp_free(buf, tot, sc, is_mm); return -U_EFAULT; }
            pos += eb.size;
        }
        int out_ffd = -1;
        long r = vdrm_rpc(ctx, VDRM_OP_EXECBUFFER, 0U, buf, (uint32_t)pos, in_ffd,
                          NULL, 0U, NULL, (eb.flags & 0x02U) ? &out_ffd : NULL);
        vdrm_tmp_free(buf, tot, sc, is_mm);
        if (r == 0 && (eb.flags & 0x02U)) {
            eb.fence_fd = out_ffd;
            e = vdrm_copy_ioctl_out(cmd, arg, &eb, sizeof(eb));
            if (e < 0) { if (out_ffd >= 0) raw_syscall(U_NR_close, out_ffd, 0, 0, 0, 0, 0); return e; }
        } else if (out_ffd >= 0) {
            raw_syscall(U_NR_close, out_ffd, 0, 0, 0, 0, 0);
        }
        return r;
    }
    case 0x43U: { /* DRM_IOCTL_VIRTGPU_GETPARAM */
        u_drm_vg_getparam_t gp;
        int e = vdrm_copy_ioctl_in(cmd, arg, &gp, sizeof(gp), sizeof(gp));
        if (e < 0) return e;
        uintptr_t vp = 0;
        if (!gp.value || vdrm_u64_to_uptr(gp.value, &vp) < 0) return -U_EFAULT;
        uint64_t val = 0ULL;
        long r = vdrm_rpc(ctx, VDRM_OP_GETPARAM, 0U, &gp.param, sizeof(gp.param), -1, &val, sizeof(val), NULL, NULL);
        if (r < 0) return r;
        return (long)u_safe_copy_to_user(vp, &val, sizeof(val));
    }
    case 0x44U: { /* DRM_IOCTL_VIRTGPU_RESOURCE_CREATE */
        vdrm_res_create_t rc;
        int e = vdrm_copy_ioctl_in(cmd, arg, &rc, sizeof(rc), sizeof(rc));
        if (e < 0) return e;
        vdrm_res_create_rep_t rep;
        u_memset(&rep, 0, sizeof(rep));
        long r = vdrm_rpc(ctx, VDRM_OP_RESOURCE_CREATE, 0U, &rc, sizeof(rc), -1, &rep, sizeof(rep), NULL, NULL);
        if (r < 0) return r;
        return (long)vdrm_copy_ioctl_out(cmd, arg, &rep.rc, sizeof(rep.rc));
    }
    case 0x45U: { /* DRM_IOCTL_VIRTGPU_RESOURCE_INFO */
        vdrm_res_info_t ri, out;
        int e = vdrm_copy_ioctl_in(cmd, arg, &ri, sizeof(ri), sizeof(ri));
        if (e < 0) return e;
        u_memset(&out, 0, sizeof(out));
        long r = vdrm_rpc(ctx, VDRM_OP_RESOURCE_INFO, ri.bo_handle, NULL, 0U, -1, &out, sizeof(out), NULL, NULL);
        if (r < 0) return r;
        return (long)vdrm_copy_ioctl_out(cmd, arg, &out, sizeof(out));
    }
    case 0x46U:
    case 0x47U: { /* DRM_IOCTL_VIRTGPU_TRANSFER_{FROM,TO}_HOST */
        vdrm_transfer_req_t tr;
        int e = vdrm_copy_ioctl_in(cmd, arg, &tr, sizeof(tr), sizeof(tr));
        if (e < 0) return e;
        return vdrm_rpc(ctx, (ioc_nr == 0x47U) ? VDRM_OP_TRANSFER_TO_HOST : VDRM_OP_TRANSFER_FROM_HOST,
                        0U, &tr, sizeof(tr), -1, NULL, 0U, NULL, NULL);
    }
    case 0x48U: { /* DRM_IOCTL_VIRTGPU_WAIT */
        vdrm_wait_req_t wr;
        int e = vdrm_copy_ioctl_in(cmd, arg, &wr, sizeof(wr), sizeof(wr));
        if (e < 0) return e;
        return vdrm_rpc(ctx, VDRM_OP_WAIT, 0U, &wr, sizeof(wr), -1, NULL, 0U, NULL, NULL);
    }
    case 0x49U: { /* DRM_IOCTL_VIRTGPU_GET_CAPS */
        u_drm_vg_get_caps_t gc;
        int e = vdrm_copy_ioctl_in(cmd, arg, &gc, sizeof(gc), sizeof(gc));
        if (e < 0) return e;
        uintptr_t ap = 0;
        if (gc.size == 0U || gc.size > 65536U) return -U_EINVAL;
        if (!gc.addr || vdrm_u64_to_uptr(gc.addr, &ap) < 0) return -U_EFAULT;
        ulexec_scratch_t *sc = NULL;
        int is_mm = 0;
        uint8_t *tmp = (uint8_t *)vdrm_tmp_alloc(gc.size, &sc, &is_mm);
        if (!tmp) return -U_ENOMEM;
        vdrm_get_caps_req_t req = { gc.cap_set_id, gc.cap_set_ver, gc.size, 0U };
        uint32_t rlen = 0U;
        long r = vdrm_rpc(ctx, VDRM_OP_GET_CAPS, 0U, &req, sizeof(req), -1, tmp, gc.size, &rlen, NULL);
        if (r == 0 && rlen > 0U) r = (long)u_safe_copy_to_user(ap, tmp, rlen);
        vdrm_tmp_free(tmp, gc.size, sc, is_mm);
        return r;
    }
    case 0x4AU: { /* DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB */
        u_drm_vg_res_blob_t rb;
        int e = vdrm_copy_ioctl_in(cmd, arg, &rb, sizeof(rb), sizeof(rb));
        if (e < 0) return e;
        if (rb.cmd_size > VDRM_MAX_PAYLOAD - 256U) return -U_EINVAL;
        size_t tot = sizeof(vdrm_res_create_blob_req_t) + (size_t)rb.cmd_size;
        ulexec_scratch_t *sc = NULL;
        int is_mm = 0;
        uint8_t *buf = (uint8_t *)vdrm_tmp_alloc(tot, &sc, &is_mm);
        if (!buf) return -U_ENOMEM;
        vdrm_res_create_blob_req_t req = { rb.blob_mem, rb.blob_flags, rb.cmd_size, 0U, rb.size, rb.blob_id };
        u_memcpy(buf, &req, sizeof(req));
        if (rb.cmd_size > 0U) {
            uintptr_t cp = 0;
            if (!rb.cmd || vdrm_u64_to_uptr(rb.cmd, &cp) < 0 ||
                u_safe_copy_from_user(buf + sizeof(req), cp, rb.cmd_size) < 0) {
                vdrm_tmp_free(buf, tot, sc, is_mm); return -U_EFAULT;
            }
        }
        vdrm_res_create_blob_rep_t rep;
        u_memset(&rep, 0, sizeof(rep));
        long r = vdrm_rpc(ctx, VDRM_OP_RESOURCE_CREATE_BLOB, 0U, buf, (uint32_t)tot, -1, &rep, sizeof(rep), NULL, NULL);
        vdrm_tmp_free(buf, tot, sc, is_mm);
        if (r < 0) return r;
        rb.bo_handle = rep.bo_handle;
        rb.res_handle = rep.res_handle;
        return (long)vdrm_copy_ioctl_out(cmd, arg, &rb, sizeof(rb));
    }
    case 0x4BU: { /* DRM_IOCTL_VIRTGPU_CONTEXT_INIT */
        u_drm_vg_ctx_init_t ci;
        int e = vdrm_copy_ioctl_in(cmd, arg, &ci, sizeof(ci), sizeof(ci));
        if (e < 0) return e;
        if (ci.num_params > 32U) return -U_EINVAL;
        vdrm_ctx_param_t params[32];
        uint32_t plen = ci.num_params * (uint32_t)sizeof(vdrm_ctx_param_t);
        if (plen > 0U) {
            uintptr_t pp = 0;
            if (!ci.ctx_set_params || vdrm_u64_to_uptr(ci.ctx_set_params, &pp) < 0) return -U_EFAULT;
            e = u_safe_copy_from_user(params, pp, plen);
            if (e < 0) return e;
        }
        return vdrm_rpc(ctx, VDRM_OP_CONTEXT_INIT, ci.num_params, params, plen, -1, NULL, 0U, NULL, NULL);
    }
    default:
        return -VDRM_ENOTTY;
    }
}

__attribute__((noinline))
long vdrm_ioctl(int fd, unsigned long cmd, unsigned long arg) {
    vdrm_ctx_t *ctx = vdrm_ctx_acquire(fd);
    if (!ctx) return -U_EBADF;
    long r = vdrm_ioctl_ctx(ctx, cmd, arg);
    vdrm_ctx_release(ctx);
    return r;
}
