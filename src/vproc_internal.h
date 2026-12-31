/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * vproc_internal.h - Private cross-TU declarations for src/vproc*.c
 *
 * Keeps src/ulexec.h lean while allowing cohesive vproc modules to share
 * vproc_kind_t, streaming memfd helpers, and tracked-FD APIs.
 * ========================================================================= */

#ifndef ULEXEC_VPROC_INTERNAL_H
#define ULEXEC_VPROC_INTERNAL_H

#include "ulexec.h"

#define U_MFD_CLOEXEC      1U
#define U_CLOCK_REALTIME   0L
#define U_CLOCK_MONOTONIC  1L
#define U_CLOCK_BOOTTIME   7L

#ifndef U_O_DIRECTORY
#if defined(__x86_64__)
#define U_O_DIRECTORY      0200000
#else
#define U_O_DIRECTORY      040000
#endif
#endif

#define U_O_ACCMODE        3
#define U_F_OK             0
#define U_X_OK             1
#define U_W_OK             2
#define U_R_OK             4

#ifndef U_S_IFMT
#define U_S_IFMT           0170000U
#endif
#define U_S_IFREG          0100000U
#define U_S_IFDIR          0040000U
#ifndef U_S_IFCHR
#define U_S_IFCHR          0020000U
#endif
#ifndef U_S_IFLNK
#define U_S_IFLNK          0120000U
#endif

typedef struct u_stat vproc_stat_t;

typedef enum {
    VPROC_NONE = 0,
    VPROC_SELF_CMDLINE,
    VPROC_SELF_AUXV,
    VPROC_SELF_MAPS,
    VPROC_SELF_SMAPS,
    VPROC_SELF_STATUS,
    VPROC_SELF_CGROUP,
    VPROC_SELF_MOUNTINFO,
    VPROC_SELF_MOUNTS,
    VPROC_SELF_MOUNTSTATS,
    VPROC_SELF_ENVIRON,
    VPROC_SELF_LIMITS,
    VPROC_SELF_FD_DIR,
    VPROC_GUEST_FD_DIR,
    VPROC_SELF_UID_MAP,
    VPROC_SELF_GID_MAP,
    VPROC_SELF_SETGROUPS,
    VPROC_SELF_NS_DIR,
    VPROC_SELF_NS_FD,
    VPROC_PROC_STAT,
    VPROC_PROC_UPTIME,
    VPROC_PROC_LOADAVG,
    VPROC_PROC_NET_TCP,
    VPROC_PROC_NET_DEV,
    VPROC_PROC_NET_UNIX,
    VPROC_PROC_FILESYSTEMS,
    VPROC_PROC_DISKSTATS,
    VPROC_PROC_PID_MAX,
    VPROC_SYS_OVERFLOW_UID,
    VPROC_SYS_OVERFLOW_GID,
    VPROC_SYS_UNPRIV_USERNS,
    VPROC_SYS_MAX_USER_NS,
    VPROC_SYS_PTRACE_SCOPE,
    VPROC_SYS_INOTIFY_WATCHES,
    VPROC_SYS_CPU_ONLINE,
    VPROC_SYS_CPU_PRESENT,
    VPROC_SYS_CPU_POSSIBLE,
    VPROC_CGROUP_DIR,
    VPROC_CGROUP_CONTROLLERS,
    VPROC_CGROUP_MEM_MAX,
    VPROC_CGROUP_MEM_CUR,
    VPROC_CGROUP_CPU_MAX,
    VPROC_CGROUP_PIDS_MAX,
    VPROC_CGROUP_MEM_DIR,
    VPROC_CGROUP_MEM_V1_LIMIT,
    VPROC_CGROUP_CPU_DIR,
    VPROC_CGROUP_CPU_V1_QUOTA,
    VPROC_CGROUP_CPU_V1_PERIOD,
    VPROC_CGROUP_PIDS_DIR,
    VPROC_CGROUP_PIDS_V1_MAX,
    VPROC_DEV_DIR,
    VPROC_DEV_PTS_DIR,
    VPROC_DEV_FULL,
    VPROC_SYS_DIR,
    VPROC_SYS_BUS_DIR,
    VPROC_SYS_BUS_PCI_DIR,
    VPROC_SYS_BUS_PCI_DEVICES_DIR,
    VPROC_SYS_CLASS_DIR,
    VPROC_SYS_CLASS_THERMAL_DIR,
    VPROC_SYS_CLASS_HWMON_DIR,
    VPROC_SYS_CLASS_POWER_SUPPLY_DIR,
    VPROC_SYS_DEVICES_DIR,
    VPROC_SYS_DEVICES_SYSTEM_DIR,
    VPROC_SYS_DEVICES_VIRTUAL_DIR,
    VPROC_SYS_DEVICES_VIRTUAL_THERMAL_DIR,
    VPROC_SYS_CLASS_NET_DIR,
    VPROC_SYS_BLOCK_DIR,
    VPROC_SYS_NET_STAT_ZERO,
    VPROC_SYS_NET_ADDR,
    VPROC_SYS_BLOCK_STAT,
    VPROC_PROC_BUS_PCI_DEVICES,
    VPROC_PROC_MEMINFO,
    VPROC_PROC_CPUINFO,
    VPROC_OOM_SCORE_ADJ,
    VPROC_OOM_ADJ,
    /* Phase 6.5: Zero-Config GPU In-Memory VFS Overlay (active only when --gpu set) */
    VPROC_GPU_GLVND_DIR,
    VPROC_GPU_EGL_VENDOR_DIR,
    VPROC_GPU_EGL_JSON,
    VPROC_GPU_VK_DIR,
    VPROC_GPU_VK_ICD_DIR,
    VPROC_GPU_VK_JSON,
    VPROC_GPU_LIB_DIR,
    /* Phase 7 Endgame: Virtual /dev/dri & /sys PCI/DRM directories (active only when gpu_enabled & 4) */
    VPROC_VDRM_DEV_DRI_DIR,
    VPROC_VDRM_SYS_DEV_DIR,
    VPROC_VDRM_SYS_DEV_CHAR_DIR,
    VPROC_VDRM_SYS_CLASS_DRM_DIR,
    VPROC_VDRM_SYS_PCI_BUS_DIR,
    VPROC_VDRM_SYS_PCI_ROOT_DIR,
    VPROC_VDRM_SYS_PCI_DEV_DIR,
    VPROC_VDRM_SYS_PCI_DRM_DIR,
    VPROC_VDRM_SYS_PCI_REND_DIR,
    /* Sidecar-less KGSL virtual platform DRM directories (active only when gpu_enabled & 16) */
    VPROC_VDRM_KGSL_BUS_PLAT_DIR,
    VPROC_VDRM_KGSL_BUS_DEVS_DIR,
    VPROC_VDRM_KGSL_BUS_DRVS_DIR,
    VPROC_VDRM_KGSL_DRV_DIR,
    VPROC_VDRM_KGSL_PLAT_ROOT_DIR,
    VPROC_VDRM_KGSL_PLAT_SOC_DIR,
    VPROC_VDRM_KGSL_DEV_DIR,
    VPROC_VDRM_KGSL_DRM_DIR,
    VPROC_VDRM_KGSL_REND_DIR
} vproc_kind_t;

typedef struct {
    long   fd;
    char  *buf;
    size_t cap;
    size_t len;
    long   err;
} vproc_outbuf_t;

static inline void vproc_buf_append_bytes(char *buf, size_t cap, size_t *pos,
                                          const char *data, size_t len) {
    if (*pos >= cap || len == 0) {
        return;
    }
    size_t avail = cap - *pos;
    size_t n = (len < avail) ? len : avail;
    u_memcpy(buf + *pos, data, n);
    *pos += n;
}

static inline void vproc_buf_append_str(char *buf, size_t cap, size_t *pos, const char *s) {
    vproc_buf_append_bytes(buf, cap, pos, s, u_strlen(s));
}

/* Provided by src/vproc.c */
int          vproc_is_tracked_fd_kind_internal(vproc_kind_t kind);
const char  *vproc_cg_dir_vpath_str_internal(vproc_kind_t kind);
int          vproc_cg_dir_entries_internal(vproc_kind_t kind,
                                           const char ***out_names,
                                           const uint8_t **out_types);
int          vproc_dev_pts_entry_count(void);
int          vproc_safe_copy_from_user_internal(void *dst, uintptr_t src_addr, size_t len);
long         vproc_write_id_map_internal(int is_gid, const char *src, size_t len);
long         vproc_apply_oom_clamp_write_internal(uint32_t oom_pid, uint32_t oom_tid,
                                                  int is_legacy, const char *raw_in, size_t sl);
long         vproc_synth_proc_stat_or_filtered_internal(int flags);
long         vproc_fill_fstat_internal(vproc_kind_t kind, uint8_t nidx,
                                       uint64_t nino, void *statbuf);
long         vproc_create_empty_memfd_internal(const char *name, int flags);
long         vproc_create_memfd_with_content_internal(const char *name, const char *data,
                                                      size_t len, int flags);
long         vproc_reopen_memfd_with_flags_internal(long mfd, int flags);
void         vproc_outbuf_write_internal(vproc_outbuf_t *ob, const char *data, size_t n);
void         vproc_outbuf_flush_internal(vproc_outbuf_t *ob);
int          vproc_str_contains_internal(const char *haystack, const char *needle);

/* Provided by src/vproc_net.c */
long         vproc_synth_proc_net_unix(int flags);
long         vproc_net_unix_verify_proc_dir_internal(const char *host_net_unix_path);
long         vproc_net_unix_open_other_internal(const char *host_net_unix_path, int flags);

/* Provided by src/vproc_cg_fds.c */
int64_t vproc_fd_lseek_raw_internal(int fd, int64_t offset, int whence);
long    vproc_relocate_cg_fd_internal(long fd, int cloexec);
void    vproc_reap_stale_cg_dirs_internal(void);
long    vproc_register_tracked_fd_ex_internal(long fd, vproc_kind_t kind, int is_opath,
                                              int is_writable, int seekable,
                                              uint8_t ns_idx, uint64_t ns_ino,
                                              uint32_t oom_pid, uint32_t oom_tid);
long    vproc_register_tracked_fd_internal(long fd, vproc_kind_t kind, int is_opath,
                                           int is_writable, int seekable);
long    vproc_track_stat_fd_internal(long fd, int flags);
int     vproc_find_cg_dir_slot_internal(
    int           fd,
    vproc_kind_t *out_kind,
    int          *out_opath,
    int          *out_writable,
    int          *out_seekable,
    int64_t      *out_pos,
    uint64_t     *out_dev,
    uint64_t     *out_ino
);
void    vproc_cg_dir_get_ns_internal(int slot, int fd, uint8_t *out_idx, uint64_t *out_ino);
void    vproc_cg_dir_update_pos_internal(int slot, int fd, uint64_t dev, uint64_t ino,
                                         int seekable, int64_t idx);

#endif /* ULEXEC_VPROC_INTERNAL_H */
