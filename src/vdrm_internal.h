/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Internal declarations shared between src/vdrm.c (virtio-gpu / VA-API DRM)
 * and src/vdrm_kgsl.c (sidecar-less virtual KGSL DRM render node).
 */
#ifndef ULEXEC_VDRM_INTERNAL_H
#define ULEXEC_VDRM_INTERNAL_H

#include "ulexec.h"

#define VDRM_AF_UNIX          1L
#define VDRM_SOCK_STREAM      1L
#define VDRM_SOCK_CLOEXEC     02000000L
#define VDRM_SOL_SOCKET       1
#define VDRM_SCM_RIGHTS       1
#define VDRM_MSG_NOSIGNAL     0x4000L
#define VDRM_MSG_CMSG_CLOEXEC 0x40000000L
#define VDRM_O_NONBLOCK       04000L
#define VDRM_EPIPE            32
#define VDRM_ENOTTY           25
#define VDRM_R_OK             4
#define VDRM_W_OK             2
#define VDRM_X_OK             1
#define VDRM_S_IFMT           0170000U
#define VDRM_S_IFDIR          0040000U
#define VDRM_S_IFCHR          0020000U
#define VDRM_S_IFREG          0100000U
#define VDRM_S_IFLNK          0120000U

#define VDRM_MAX_SLOTS        16
#define VDRM_MAX_FD_SLOTS     32
#define VDRM_MAX_DRAIN_BYTES  65536U

#define VDRM_CTX_MODE_VIRTIO  0U
#define VDRM_CTX_MODE_VAAPI   1U
#define VDRM_CTX_MODE_KGSL    2U

/* Linux kernel uapi/drm/drm.h + drm_mode.h structs (3-arch ABI exact) */
typedef struct {
    int     version_major;
    int     version_minor;
    int     version_patchlevel;
    size_t  name_len;
    char   *name;
    size_t  date_len;
    char   *date;
    size_t  desc_len;
    char   *desc;
} u_drm_version_t;

typedef struct {
    uint64_t capability;
    uint64_t value;
} u_drm_get_cap_t;

typedef struct {
    uint64_t capability;
    uint64_t value;
} u_drm_set_client_cap_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
} u_drm_gem_close_t;

typedef struct {
    uint32_t handle;
    uint32_t flags;
    int32_t  fd;
} u_drm_prime_handle_t;

typedef struct {
    uint32_t height;
    uint32_t width;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
} u_drm_mode_create_dumb_t;

typedef struct {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
} u_drm_mode_map_dumb_t;

typedef struct {
    uint32_t handle;
} u_drm_mode_destroy_dumb_t;

static inline int vdrm_copy_ioctl_in(unsigned long cmd, unsigned long arg,
                                     void *dst, size_t dst_sz, size_t min_sz) {
    if (arg == 0UL) return -U_EFAULT;
    uint32_t ioc_sz = (uint32_t)((cmd >> 16) & 0x3FFFUL);
    if (ioc_sz < min_sz || ioc_sz > 1024U) return -U_EINVAL;
    u_memset(dst, 0, dst_sz);
    size_t cp = (ioc_sz < dst_sz) ? (size_t)ioc_sz : dst_sz;
    return u_safe_copy_from_user(dst, (uintptr_t)arg, cp);
}

static inline int vdrm_copy_ioctl_out(unsigned long cmd, unsigned long arg,
                                      const void *src, size_t src_sz) {
    uint32_t ioc_sz = (uint32_t)((cmd >> 16) & 0x3FFFUL);
    size_t cp = (ioc_sz < src_sz) ? (size_t)ioc_sz : src_sz;
    return (cp > 0U) ? u_safe_copy_to_user((uintptr_t)arg, src, cp) : 0;
}

/* Shared render node open + RO sysfs memfd helper exposed by src/vdrm.c. */
long vdrm_open_render_node(int flags);
long vdrm_create_ro_memfd(const uint8_t *data, size_t len, int open_flags);

/* Shared anonymous buffer creation (memfd_create -> unlinked temp fallback). */
long vdrm_kgsl_create_anon_fd(const char *tag, int open_flags);

/* KGSL virtual sysfs path dispatch (src/vdrm_kgsl.c). */
long vdrm_kgsl_try_open(const char *vpath, int flags);
long vdrm_kgsl_try_stat(const char *vpath, int nofollow, void *statbuf);
long vdrm_kgsl_try_statx(const char *vpath, int nofollow, unsigned int mask, void *statxbuf);
int  vdrm_kgsl_try_readlink(const char *vpath, long buf_ptr, long bufsz, long *out_ret);
long vdrm_kgsl_try_access(const char *vpath, int mode);

/* KGSL vproc directory helpers (src/vproc.c). */
int         vdrm_kgsl_vproc_classify_dir(const char *vpath);
const char *vdrm_kgsl_vproc_dir_vpath(int kind);
int         vdrm_kgsl_vproc_dir_entries(int kind, const char ***out_names, const uint8_t **out_types);

/* KGSL per-context DRM dumb buffer / PRIME lifecycle & dispatch. */
int  vdrm_kgsl_is_backing_fd(int fd);
void vdrm_kgsl_ctx_init(int cidx);
void vdrm_kgsl_ctx_destroy(int cidx);
void vdrm_kgsl_on_fork_child(void);
long vdrm_kgsl_ioctl(int cidx, unsigned long cmd, unsigned long arg);
long vdrm_kgsl_mmap(int cidx, long addr, size_t len, long prot, long flags, uint64_t offset_bytes);

#endif /* ULEXEC_VDRM_INTERNAL_H */
