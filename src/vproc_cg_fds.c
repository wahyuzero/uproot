/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * vproc_cg_fds.c - Virtual Tracked FD Table & Cgroup Inotify Watch Helpers
 *
 * Extracted from src/vproc.c as a cohesive freestanding module (0 libc deps).
 * Manages g_vproc_cg_dirs[], tracked virtual FD lifecycle/lseek/write/setns,
 * ULEXEC_ENV_CG_FDS serialization across execve, and virtual cgroup inotify.
 * ========================================================================= */

#include "vproc_internal.h"

/* Virtual dirfd & /dev/full tracking table (persisted via ULEXEC_ENV_CG_FDS). */
#define VPROC_CG_DIR_SLOTS 32

typedef struct {
    int          in_use;
    int          fd;
    int          is_opath;
    int          is_writable;
    int          seekable;
    vproc_kind_t kind;
    uint64_t     st_dev;
    uint64_t     st_ino;
    int64_t      pos;
    uint64_t     ns_ino;
    uint8_t      ns_idx;
    uint32_t     oom_pid;
    uint32_t     oom_tid;
} vproc_cg_dir_t;

static vproc_cg_dir_t    g_vproc_cg_dirs[VPROC_CG_DIR_SLOTS];
static volatile uint32_t g_vproc_cg_lock  = 0U;
static volatile int      g_vproc_cg_count = 0;

static inline void vproc_cg_count_inc_locked(void) {
    int c = u_atomic_load_acq(&g_vproc_cg_count);
    u_atomic_store_rel(&g_vproc_cg_count, c + 1);
}

static inline void vproc_cg_count_dec_locked(void) {
    int c = u_atomic_load_acq(&g_vproc_cg_count);
    if (c > 0) {
        u_atomic_store_rel(&g_vproc_cg_count, c - 1);
    }
}

static inline void vproc_clear_slot_locked(int slot) {
    u_memset(&g_vproc_cg_dirs[slot], 0, sizeof(g_vproc_cg_dirs[slot]));
    vproc_cg_count_dec_locked();
}

static int vproc_kind_allows_write(vproc_kind_t k) {
    return (k == VPROC_DEV_FULL ||
            k == VPROC_SELF_UID_MAP ||
            k == VPROC_SELF_GID_MAP ||
            k == VPROC_SELF_SETGROUPS ||
            k == VPROC_OOM_SCORE_ADJ ||
            k == VPROC_OOM_ADJ) ? 1 : 0;
}

int64_t vproc_fd_lseek_raw_internal(int fd, int64_t offset, int whence) {
#if defined(__arm__)
    int64_t res = 0;
    long r = raw_syscall(U_NR__llseek, (long)fd,
                         (long)(uint32_t)((uint64_t)offset >> 32),
                         (long)(uint32_t)offset,
                         (long)(uintptr_t)&res, (long)whence, 0);
    return (r < 0) ? (int64_t)r : res;
#else
    return (int64_t)raw_syscall(U_NR_lseek, (long)fd, (long)offset, (long)whence, 0, 0, 0);
#endif
}

long vproc_relocate_cg_fd_internal(long fd, int cloexec) {
    if (ulexec_is_cg_fd((int)fd)) {
        return fd;
    }
    long fcmd = cloexec ? U_F_DUPFD_CLOEXEC : U_F_DUPFD;
    if (g_state.fd_band_high) {
        long rfd = raw_syscall(U_NR_fcntl, fd, fcmd, (long)ULEXEC_CG_LO_BASE, 0, 0, 0);
        if (rfd >= (long)ULEXEC_CG_LO_BASE && rfd <= (long)ULEXEC_CG_LO_END) {
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            return rfd;
        }
        if (rfd >= 0) {
            raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
        }
    }
    long rfd = raw_syscall(U_NR_fcntl, fd, fcmd, (long)ULEXEC_CG_FD_BASE, 0, 0, 0);
    if (rfd >= (long)ULEXEC_CG_FD_BASE && rfd <= (long)ULEXEC_CG_FD_END) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return rfd;
    }
    if (rfd >= 0) {
        raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
    }
    return fd;
}

__attribute__((noinline))
long vproc_register_tracked_fd_ex_internal(long fd, vproc_kind_t kind, int is_opath,
                                           int is_writable, int seekable,
                                           uint8_t ns_idx, uint64_t ns_ino,
                                           uint32_t oom_pid, uint32_t oom_tid) {
    vproc_stat_t st;
    if (raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return -U_EIO;
    }
    if (seekable < 0) {
        seekable = (!is_opath && (st.st_mode & U_S_IFMT) == U_S_IFREG) ? 1 : 0;
    }
    int slot = -1;
    for (int attempt = 0; attempt < 2; attempt++) {
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        slot = -1;
        for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
            if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == (int)fd) {
                slot = i;
                break;
            }
            if (slot < 0 && !g_vproc_cg_dirs[i].in_use) {
                slot = i;
            }
        }
        if (slot >= 0) {
            int was_used = g_vproc_cg_dirs[slot].in_use;
            u_memset(&g_vproc_cg_dirs[slot], 0, sizeof(g_vproc_cg_dirs[slot]));
            g_vproc_cg_dirs[slot].in_use      = 1;
            g_vproc_cg_dirs[slot].fd          = (int)fd;
            g_vproc_cg_dirs[slot].is_opath    = is_opath;
            g_vproc_cg_dirs[slot].is_writable = is_writable;
            g_vproc_cg_dirs[slot].seekable    = seekable;
            g_vproc_cg_dirs[slot].kind        = kind;
            g_vproc_cg_dirs[slot].st_dev      = st.st_dev;
            g_vproc_cg_dirs[slot].st_ino      = st.st_ino;
            g_vproc_cg_dirs[slot].pos         = 0;
            g_vproc_cg_dirs[slot].ns_idx      = ns_idx;
            g_vproc_cg_dirs[slot].ns_ino      = ns_ino;
            g_vproc_cg_dirs[slot].oom_pid     = oom_pid;
            g_vproc_cg_dirs[slot].oom_tid     = oom_tid;
            if (!was_used) {
                vproc_cg_count_inc_locked();
            }
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
        if (slot >= 0 || attempt > 0) {
            break;
        }
        vproc_reap_stale_cg_dirs_internal();
    }
    if (slot < 0) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return -U_EMFILE;
    }
    return fd;
}

long vproc_register_tracked_fd_internal(long fd, vproc_kind_t kind, int is_opath,
                                        int is_writable, int seekable) {
    return vproc_register_tracked_fd_ex_internal(
        fd, kind, is_opath, is_writable, seekable, 0U, 0ULL, 0U, 0U);
}

void vproc_cg_dir_get_ns_internal(int slot, int fd, uint8_t *out_idx, uint64_t *out_ino) {
    uint8_t nidx = 0U;
    uint64_t nino = 0ULL;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    if (slot >= 0 && slot < VPROC_CG_DIR_SLOTS &&
        g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == fd) {
        nidx = g_vproc_cg_dirs[slot].ns_idx;
        nino = g_vproc_cg_dirs[slot].ns_ino;
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    if (out_idx) *out_idx = nidx;
    if (out_ino) *out_ino = nino;
}

void vproc_cg_dir_update_pos_internal(int slot, int fd, uint64_t dev, uint64_t ino,
                                      int seekable, int64_t idx) {
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    if (slot >= 0 && slot < VPROC_CG_DIR_SLOTS &&
        g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == fd &&
        g_vproc_cg_dirs[slot].st_dev == dev && g_vproc_cg_dirs[slot].st_ino == ino) {
        if (seekable) {
            (void)vproc_fd_lseek_raw_internal(fd, idx, U_SEEK_SET);
        }
        g_vproc_cg_dirs[slot].pos = idx;
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
}

__attribute__((noinline))
long vproc_track_stat_fd_internal(long fd, int flags) {
    /* Place synthesized /proc/stat memfd into the already-trapped lseek band
     * [ULEXEC_CG_FD_BASE..ULEXEC_CG_FD_END] so readers that keep one FD open
     * and call lseek(fd, 0, SEEK_SET) + read() (e.g. GNU procps-ng top) get a
     * fresh snapshot on every rewind with zero extra BPF instructions.
     * Fail-safe: if the band or slot table is full, keep the valid memfd. */
    if (fd < 0 || (flags & U_O_PATH)) {
        return fd;
    }
    if (g_state.virt_nofile_active && (uint64_t)fd >= g_state.virt_nofile_cur) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return -U_EMFILE;
    }
    int cloexec = (flags & U_O_CLOEXEC) ? 1 : 0;
    long rfd = vproc_relocate_cg_fd_internal(fd, cloexec);
    if (!ulexec_is_cg_fd((int)rfd)) {
        vproc_reap_stale_cg_dirs_internal();
        rfd = vproc_relocate_cg_fd_internal(rfd, cloexec);
    }
    if (!ulexec_is_cg_fd((int)rfd)) {
        return rfd;
    }
    vproc_stat_t st;
    if (raw_syscall(U_NR_fstat, rfd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0) {
        return rfd;
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        int slot = -1;
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
            if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == (int)rfd) {
                slot = i;
                break;
            }
            if (slot < 0 && !g_vproc_cg_dirs[i].in_use) {
                slot = i;
            }
        }
        if (slot >= 0) {
            int was_used = g_vproc_cg_dirs[slot].in_use;
            u_memset(&g_vproc_cg_dirs[slot], 0, sizeof(g_vproc_cg_dirs[slot]));
            g_vproc_cg_dirs[slot].in_use      = 1;
            g_vproc_cg_dirs[slot].fd          = (int)rfd;
            g_vproc_cg_dirs[slot].is_opath    = 0;
            g_vproc_cg_dirs[slot].is_writable = 0;
            g_vproc_cg_dirs[slot].seekable    = 1;
            g_vproc_cg_dirs[slot].kind        = VPROC_PROC_STAT;
            g_vproc_cg_dirs[slot].st_dev      = st.st_dev;
            g_vproc_cg_dirs[slot].st_ino      = st.st_ino;
            g_vproc_cg_dirs[slot].pos         = 0;
            if (!was_used) {
                vproc_cg_count_inc_locked();
            }
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
        if (slot >= 0 || attempt > 0) {
            break;
        }
        vproc_reap_stale_cg_dirs_internal();
    }
    return rfd;
}

__attribute__((noinline)) void vproc_reap_stale_cg_dirs_internal(void) {
    struct {
        int      fd;
        uint8_t  stale;
        uint64_t st_dev;
        uint64_t st_ino;
    } snap[VPROC_CG_DIR_SLOTS];
    int n_snap = 0;

    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
        if (g_vproc_cg_dirs[i].in_use) {
            snap[n_snap].fd     = g_vproc_cg_dirs[i].fd;
            snap[n_snap].stale  = 0U;
            snap[n_snap].st_dev = g_vproc_cg_dirs[i].st_dev;
            snap[n_snap].st_ino = g_vproc_cg_dirs[i].st_ino;
            n_snap++;
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);

    int any_stale = 0;
    for (int i = 0; i < n_snap; i++) {
        vproc_stat_t st;
        if (snap[i].fd < 0 ||
            raw_syscall(U_NR_fstat, (long)snap[i].fd,
                        (long)(uintptr_t)&st, 0, 0, 0, 0) < 0 ||
            st.st_dev != snap[i].st_dev ||
            st.st_ino != snap[i].st_ino) {
            snap[i].stale = 1U;
            any_stale = 1;
        }
    }

    if (!any_stale) {
        return;
    }

    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < n_snap; i++) {
        if (!snap[i].stale) {
            continue;
        }
        for (int j = 0; j < VPROC_CG_DIR_SLOTS; j++) {
            if (g_vproc_cg_dirs[j].in_use &&
                g_vproc_cg_dirs[j].fd == snap[i].fd &&
                g_vproc_cg_dirs[j].st_dev == snap[i].st_dev &&
                g_vproc_cg_dirs[j].st_ino == snap[i].st_ino) {
                vproc_clear_slot_locked(j);
                break;
            }
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
}

int vproc_find_cg_dir_slot_internal(
    int           fd,
    vproc_kind_t *out_kind,
    int          *out_opath,
    int          *out_writable,
    int          *out_seekable,
    int64_t      *out_pos,
    uint64_t     *out_dev,
    uint64_t     *out_ino
) {
    if (!(g_state.cfg.flags & ULEXEC_FLAG_VPROC) || u_atomic_load_acq(&g_vproc_cg_count) <= 0 || fd < 0) {
        return -1;
    }
    vproc_stat_t st;
    if (raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0) {
        return -1;
    }
    int found = -1;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
        if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == fd) {
            if (g_vproc_cg_dirs[i].st_dev == st.st_dev &&
                g_vproc_cg_dirs[i].st_ino == st.st_ino) {
                found = i;
                if (out_kind)     *out_kind     = g_vproc_cg_dirs[i].kind;
                if (out_opath)    *out_opath    = g_vproc_cg_dirs[i].is_opath;
                if (out_writable) *out_writable = g_vproc_cg_dirs[i].is_writable;
                if (out_seekable) *out_seekable = g_vproc_cg_dirs[i].seekable;
                if (out_pos)      *out_pos      = g_vproc_cg_dirs[i].pos;
                if (out_dev)      *out_dev      = st.st_dev;
                if (out_ino)      *out_ino      = st.st_ino;
            } else {
                vproc_clear_slot_locked(i);
            }
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    return found;
}

int vproc_has_active_cg_dirs(void) {
    return (u_atomic_load_acq(&g_vproc_cg_count) > 0 ||
            (g_state.gpu_enabled & ULEXEC_GPU_VDRM_MASK) != 0U) ? 1 : 0;
}

long vproc_try_fstat(int fd, void *statbuf) {
    if (vdrm_is_fd(fd)) {
        return vdrm_try_fstat(fd, statbuf);
    }
    vproc_kind_t kind = VPROC_NONE;
    int slot = vproc_find_cg_dir_slot_internal(fd, &kind, NULL, NULL, NULL, NULL, NULL, NULL);
    if (slot < 0) {
        return -U_ENOENT;
    }
    if (statbuf == NULL) {
        return -U_EFAULT;
    }
    if (kind == VPROC_PROC_STAT || kind == VPROC_SELF_FD_DIR || kind == VPROC_GUEST_FD_DIR) {
        return -U_ENOENT;
    }
    uint8_t nidx = 0U;
    uint64_t nino = 0ULL;
    if (kind == VPROC_SELF_NS_FD) {
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        if (g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == fd) {
            nidx = g_vproc_cg_dirs[slot].ns_idx;
            nino = g_vproc_cg_dirs[slot].ns_ino;
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    }
    return vproc_fill_fstat_internal(kind, nidx, nino, statbuf);
}

int vproc_lookup_cg_dir_vpath(int dirfd, char *out_vpath, size_t out_sz) {
    if (!out_vpath || out_sz == 0U) {
        return -U_EINVAL;
    }
    if (vdrm_is_fd(dirfd)) {
        static const char k_rend[] = "/dev/dri/renderD128";
        if (sizeof(k_rend) > out_sz) return -U_ENAMETOOLONG;
        u_memcpy(out_vpath, k_rend, sizeof(k_rend));
        return 0;
    }
    vproc_kind_t kind = VPROC_NONE;
    if (vproc_find_cg_dir_slot_internal(dirfd, &kind, NULL, NULL, NULL, NULL, NULL, NULL) < 0) {
        return -U_ENOENT;
    }
    const char *vp = vproc_cg_dir_vpath_str_internal(kind);
    if (!vp) {
        return -U_ENOENT;
    }
    size_t len = u_strlen(vp);
    if (len + 1U > out_sz) {
        return -U_ENAMETOOLONG;
    }
    u_memcpy(out_vpath, vp, len + 1U);
    return 0;
}

int vproc_parse_self_proc_fd(const char *vpath, int *out_fd) {
    if (!vpath || !out_fd) {
        return 0;
    }
    const char *p = NULL;
    long my_pid = 0;

    if (u_strncmp(vpath, "/dev/fd/", 8U) == 0) {
        p = vpath + 8U;
    } else if (u_strncmp(vpath, "/proc/", 6U) == 0) {
        const char *q = vpath + 6U;
        if (u_strncmp(q, "self/", 5U) == 0) {
            q += 5U;
        } else if (u_strncmp(q, "thread-self/", 12U) == 0) {
            q += 12U;
        } else if (*q >= '1' && *q <= '9') {
            uint64_t pnum = 0ULL;
            while (*q >= '0' && *q <= '9') {
                if (pnum <= 0x7fffffffULL) {
                    pnum = pnum * 10ULL + (uint64_t)(*q - '0');
                }
                q++;
            }
            if (*q != '/' || pnum == 0ULL || pnum > 0x7fffffffULL) {
                return 0;
            }
            my_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
            if (my_pid <= 0 ||
                (pnum != (uint64_t)my_pid &&
                 !(pnum == 1ULL && g_state.init_pid > 0 && my_pid == (long)g_state.init_pid))) {
                return 0;
            }
            q++;
        } else {
            return 0;
        }

        if (u_strncmp(q, "task/", 5U) == 0) {
            q += 5U;
            if (*q < '1' || *q > '9') {
                return 0;
            }
            uint64_t tnum = 0ULL;
            while (*q >= '0' && *q <= '9') {
                if (tnum <= 0x7fffffffULL) {
                    tnum = tnum * 10ULL + (uint64_t)(*q - '0');
                }
                q++;
            }
            if (*q != '/' || tnum == 0ULL || tnum > 0x7fffffffULL) {
                return 0;
            }
            if (my_pid <= 0) {
                my_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
            }
            uint32_t real_tid = (tnum == 1ULL && g_state.init_pid > 0 &&
                                 my_pid == (long)g_state.init_pid)
                                ? (uint32_t)g_state.init_pid : (uint32_t)tnum;
            if (my_pid <= 0 ||
                (real_tid != (uint32_t)my_pid &&
                 raw_syscall(U_NR_tgkill, my_pid, (long)real_tid, 0, 0, 0, 0) != 0)) {
                return 0;
            }
            q++;
        }

        if (u_strncmp(q, "fd/", 3U) != 0) {
            return 0;
        }
        p = q + 3U;
    } else {
        return 0;
    }

    if (p[0] < '0' || p[0] > '9' || (p[0] == '0' && p[1] != '\0')) {
        return 0;
    }
    int fd_num = -1;
    if (u_parse_int(p, &fd_num) != 0 || fd_num < 0) {
        return 0;
    }
    *out_fd = fd_num;
    return 1;
}

static int vproc_is_write_intercept_kind(vproc_kind_t kind) {
    return (kind == VPROC_DEV_FULL ||
            kind == VPROC_SELF_UID_MAP ||
            kind == VPROC_SELF_GID_MAP ||
            kind == VPROC_SELF_SETGROUPS ||
            kind == VPROC_OOM_SCORE_ADJ ||
            kind == VPROC_OOM_ADJ) ? 1 : 0;
}

int vproc_is_dev_full_fd(int fd) {
    vproc_kind_t kind = VPROC_NONE;
    if (vproc_find_cg_dir_slot_internal(fd, &kind, NULL, NULL, NULL, NULL, NULL, NULL) < 0) {
        return 0;
    }
    return (kind == VPROC_DEV_FULL) ? 1 : 0;
}

int vproc_is_write_intercept_fd(int fd) {
    vproc_kind_t kind = VPROC_NONE;
    if (vproc_find_cg_dir_slot_internal(fd, &kind, NULL, NULL, NULL, NULL, NULL, NULL) < 0) {
        return 0;
    }
    return vproc_is_write_intercept_kind(kind);
}

/* Duplicate any write-intercept tracked FD (/dev/full, uid_map/gid_map/setgroups,
 * oom_score_adj/oom_adj), preferring the CG_FD band and preserving full slot metadata. */
__attribute__((noinline)) long vproc_dup_dev_full_fd(int oldfd, long min_fd, int cloexec) {
    if (min_fd < 0L || (int64_t)min_fd > 0x7fffffffLL) {
        return -U_EINVAL;
    }
    vproc_kind_t kind = VPROC_NONE;
    int is_opath = 0;
    int is_writable = 0;
    uint32_t oom_pid = 0U, oom_tid = 0U;
    int slot = vproc_find_cg_dir_slot_internal(oldfd, &kind, &is_opath, &is_writable,
                                               NULL, NULL, NULL, NULL);
    if (slot >= 0) {
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        if (g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == oldfd) {
            oom_pid = g_vproc_cg_dirs[slot].oom_pid;
            oom_tid = g_vproc_cg_dirs[slot].oom_tid;
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    }
    long fcmd = cloexec ? U_F_DUPFD_CLOEXEC : U_F_DUPFD;
    if (slot < 0 || !vproc_is_write_intercept_kind(kind)) {
        if (min_fd == 0L && !cloexec) {
            return raw_syscall(U_NR_dup, (long)oldfd, 0, 0, 0, 0, 0);
        }
        return raw_syscall(U_NR_fcntl, (long)oldfd, fcmd, min_fd, 0, 0, 0);
    }

    if (g_state.virt_nofile_active) {
        long probe = raw_syscall(U_NR_fcntl, (long)oldfd, fcmd, min_fd, 0, 0, 0);
        if (probe < 0) {
            return probe;
        }
        if ((uint64_t)probe >= g_state.virt_nofile_cur) {
            raw_syscall(U_NR_close, probe, 0, 0, 0, 0, 0);
            return -U_EMFILE;
        }
        long cg_min = g_state.fd_band_high ? (long)ULEXEC_CG_LO_BASE : (long)ULEXEC_CG_FD_BASE;
        if (ulexec_is_cg_fd((int)probe) || g_state.virt_nofile_cur <= (uint64_t)cg_min) {
            return vproc_register_tracked_fd_ex_internal(
                probe, kind, is_opath, is_writable, 0, 0U, 0ULL, oom_pid, oom_tid);
        }
        raw_syscall(U_NR_close, probe, 0, 0, 0, 0, 0);
    }

    long nfd = -U_EMFILE;
    for (int attempt = 0; attempt < 2 && nfd < 0; attempt++) {
        if (attempt > 0) {
            vproc_reap_stale_cg_dirs_internal();
        }
        if (g_state.fd_band_high && min_fd <= (long)ULEXEC_CG_LO_END) {
            long start = (min_fd > (long)ULEXEC_CG_LO_BASE) ? min_fd : (long)ULEXEC_CG_LO_BASE;
            if (!g_state.virt_nofile_active || (uint64_t)start < g_state.virt_nofile_cur) {
                long rfd = raw_syscall(U_NR_fcntl, (long)oldfd, fcmd, start, 0, 0, 0);
                if (rfd >= start && rfd <= (long)ULEXEC_CG_LO_END &&
                    (!g_state.virt_nofile_active || (uint64_t)rfd < g_state.virt_nofile_cur)) {
                    nfd = rfd;
                } else if (rfd >= 0) {
                    raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
                } else if (rfd == -U_EBADF || rfd == -U_EINVAL) {
                    return rfd;
                }
            }
        }
        if (nfd < 0 && min_fd <= (long)ULEXEC_CG_FD_END) {
            long start = (min_fd > (long)ULEXEC_CG_FD_BASE) ? min_fd : (long)ULEXEC_CG_FD_BASE;
            if (!g_state.virt_nofile_active || (uint64_t)start < g_state.virt_nofile_cur) {
                long rfd = raw_syscall(U_NR_fcntl, (long)oldfd, fcmd, start, 0, 0, 0);
                if (rfd >= start && rfd <= (long)ULEXEC_CG_FD_END &&
                    (!g_state.virt_nofile_active || (uint64_t)rfd < g_state.virt_nofile_cur)) {
                    nfd = rfd;
                } else if (rfd >= 0) {
                    raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
                } else if (rfd == -U_EBADF || rfd == -U_EINVAL) {
                    return rfd;
                }
            }
        }
    }
    if (nfd < 0) {
        if (min_fd == 0L && !cloexec) {
            nfd = raw_syscall(U_NR_dup, (long)oldfd, 0, 0, 0, 0, 0);
        } else {
            nfd = raw_syscall(U_NR_fcntl, (long)oldfd, fcmd, min_fd, 0, 0, 0);
        }
        if (nfd < 0) {
            return nfd;
        }
        if (g_state.virt_nofile_active && (uint64_t)nfd >= g_state.virt_nofile_cur) {
            raw_syscall(U_NR_close, nfd, 0, 0, 0, 0, 0);
            return -U_EMFILE;
        }
    }
    return vproc_register_tracked_fd_ex_internal(
        nfd, kind, is_opath, is_writable, 0, 0U, 0ULL, oom_pid, oom_tid);
}

long vproc_try_setns(int fd, int nstype) {
    static const uint32_t k_ns_flags[9] = {
        (uint32_t)U_CLONE_NEWUSER,
        (uint32_t)U_CLONE_NEWPID,
        (uint32_t)U_CLONE_NEWPID,
        (uint32_t)U_CLONE_NEWNET,
        (uint32_t)U_CLONE_NEWNS,
        (uint32_t)U_CLONE_NEWIPC,
        (uint32_t)U_CLONE_NEWUTS,
        (uint32_t)U_CLONE_NEWCGROUP,
        (uint32_t)U_CLONE_NEWTIME,
    };
    vproc_kind_t kind = VPROC_NONE;
    int slot = vproc_find_cg_dir_slot_internal(fd, &kind, NULL, NULL, NULL, NULL, NULL, NULL);
    if (slot < 0 || kind != VPROC_SELF_NS_FD) {
        return -U_ENOENT;
    }
    uint8_t nidx = 0U;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    if (g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == fd) {
        nidx = g_vproc_cg_dirs[slot].ns_idx;
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    if (nidx >= 9U) {
        return -U_EINVAL;
    }
    uint32_t fd_flag = k_ns_flags[nidx];
    if (nstype != 0 && (uint32_t)nstype != fd_flag) {
        return -U_EINVAL;
    }
    return (long)sigsys_apply_virt_ns((unsigned long)fd_flag, 0);
}

long vproc_try_write(int fd, long buf, long len) {
    vproc_kind_t kind = VPROC_NONE;
    int is_opath = 0;
    int is_writable = 0;
    int slot = vproc_find_cg_dir_slot_internal(fd, &kind, &is_opath, &is_writable,
                                               NULL, NULL, NULL, NULL);
    if (slot < 0) {
        return -U_ENOENT;
    }
    if (kind != VPROC_DEV_FULL &&
        kind != VPROC_SELF_UID_MAP &&
        kind != VPROC_SELF_GID_MAP &&
        kind != VPROC_SELF_SETGROUPS &&
        kind != VPROC_OOM_SCORE_ADJ &&
        kind != VPROC_OOM_ADJ) {
        return -U_ENOENT;
    }
    if (is_opath || !is_writable) {
        return -U_EBADF;
    }
    if (buf == 0 && len > 0) {
        return -U_EFAULT;
    }
    if (kind == VPROC_DEV_FULL) {
        return -U_ENOSPC;
    }
    if (len < 0) {
        return -U_EINVAL;
    }
    if (kind == VPROC_OOM_SCORE_ADJ || kind == VPROC_OOM_ADJ) {
        uint32_t oom_pid = 0U, oom_tid = 0U;
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        if (g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == fd) {
            oom_pid = g_vproc_cg_dirs[slot].oom_pid;
            oom_tid = g_vproc_cg_dirs[slot].oom_tid;
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
        long r = vproc_apply_oom_clamp_write_internal(oom_pid, oom_tid,
                                                      (kind == VPROC_OOM_ADJ) ? 1 : 0,
                                                      (const char *)(uintptr_t)buf, (size_t)len);
        return (r < 0) ? r : len;
    }
    if (kind == VPROC_SELF_SETGROUPS) {
        char sg[32];
        size_t sl = ((size_t)len < sizeof(sg) - 1U) ? (size_t)len : (sizeof(sg) - 1U);
        if (sl > 0U) {
            if (vproc_safe_copy_from_user_internal(sg, (uintptr_t)buf, sl) < 0) {
                return -U_EFAULT;
            }
        }
        while (sl > 0U && (sg[sl - 1U] == '\n' || sg[sl - 1U] == '\r' ||
                           sg[sl - 1U] == ' '  || sg[sl - 1U] == '\t')) {
            sl--;
        }
        sg[sl] = '\0';
        if (u_strcmp(sg, "deny") == 0) {
            if (g_state.virt_gid_map_set) {
                return -U_EPERM;
            }
            g_state.virt_setgroups_deny = 1U;
            return len;
        }
        if (u_strcmp(sg, "allow") == 0) {
            if (g_state.virt_setgroups_deny) {
                return -U_EPERM;
            }
            return len;
        }
        return -U_EINVAL;
    }
    return vproc_write_id_map_internal((kind == VPROC_SELF_GID_MAP) ? 1 : 0,
                                       (const char *)(uintptr_t)buf, (size_t)len);
}

int vproc_is_tracked_cg_dir(int fd) {
    if (vproc_find_cg_dir_slot_internal(fd, NULL, NULL, NULL, NULL, NULL, NULL, NULL) >= 0) {
        return 1;
    }
    return 0;
}

int64_t vproc_try_lseek(int fd, int64_t offset, int whence) {
    vproc_kind_t kind = VPROC_NONE;
    int is_opath = 0;
    int seekable = 0;
    uint64_t dev = 0ULL;
    uint64_t ino = 0ULL;
    int slot = vproc_find_cg_dir_slot_internal(fd, &kind, &is_opath, NULL, &seekable, NULL, &dev, &ino);
    if (slot < 0) {
        return -U_ENOENT;
    }
    if (is_opath) {
        return -U_EBADF;
    }
    if (kind == VPROC_DEV_FULL || kind == VPROC_SELF_FD_DIR || kind == VPROC_GUEST_FD_DIR ||
        kind == VPROC_SELF_UID_MAP || kind == VPROC_SELF_GID_MAP ||
        kind == VPROC_SELF_SETGROUPS || kind == VPROC_SELF_NS_FD ||
        kind == VPROC_OOM_SCORE_ADJ || kind == VPROC_OOM_ADJ) {
        return vproc_fd_lseek_raw_internal(fd, offset, whence);
    }
    if (kind == VPROC_PROC_STAT) {
        if (whence == U_SEEK_SET && offset == 0) {
            long fd_flags = raw_syscall(U_NR_fcntl, (long)fd, U_F_GETFD, 0, 0, 0, 0);
            long fl_flags = raw_syscall(U_NR_fcntl, (long)fd, U_F_GETFL, 0, 0, 0, 0);
            int cloexec = (fd_flags >= 0 && (fd_flags & 1L /* FD_CLOEXEC */)) ? 1 : 0;
            int sflags = (cloexec ? U_O_CLOEXEC : 0) |
                         ((fl_flags >= 0 && (fl_flags & U_O_NONBLOCK)) ? U_O_NONBLOCK : 0);
            long nfd = vproc_synth_proc_stat_or_filtered_internal(sflags);
            if (nfd >= 0) {
                /* If kernel handed back `fd`, another thread closed `fd` concurrently. */
                if (nfd == (long)fd) {
                    raw_syscall(U_NR_close, nfd, 0, 0, 0, 0, 0);
                    return -U_EBADF;
                }
                vproc_stat_t nst;
                int have_nst = (raw_syscall(U_NR_fstat, nfd, (long)(uintptr_t)&nst, 0, 0, 0, 0) == 0);
                long dr = -U_EAGAIN;
                int  fd_gone = 0;
                if (have_nst) {
                    uint64_t saved_mask;
                    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
                    if (g_vproc_cg_dirs[slot].in_use &&
                        g_vproc_cg_dirs[slot].fd == fd &&
                        g_vproc_cg_dirs[slot].kind == VPROC_PROC_STAT &&
                        g_vproc_cg_dirs[slot].st_dev == dev &&
                        g_vproc_cg_dirs[slot].st_ino == ino) {
                        vproc_stat_t cur_st;
                        if (raw_syscall(U_NR_fstat, (long)fd, (long)(uintptr_t)&cur_st, 0, 0, 0, 0) == 0 &&
                            cur_st.st_dev == dev && cur_st.st_ino == ino) {
                            dr = raw_syscall(U_NR_dup3, nfd, (long)fd,
                                             cloexec ? (long)U_O_CLOEXEC : 0L, 0, 0, 0);
                            if (dr >= 0) {
                                g_vproc_cg_dirs[slot].st_dev = nst.st_dev;
                                g_vproc_cg_dirs[slot].st_ino = nst.st_ino;
                                g_vproc_cg_dirs[slot].pos    = 0;
                            }
                        } else {
                            fd_gone = 1;
                        }
                    }
                    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
                }
                raw_syscall(U_NR_close, nfd, 0, 0, 0, 0, 0);
                if (dr >= 0) {
                    return 0;
                }
                if (fd_gone) {
                    return -U_EBADF;
                }
            }
        }
        return vproc_fd_lseek_raw_internal(fd, offset, whence);
    }

    int64_t n_entries = 0;
    if (whence == U_SEEK_END) {
        if (kind == VPROC_DEV_PTS_DIR) {
            n_entries = (int64_t)vproc_dev_pts_entry_count();
        } else {
            const char **names = NULL;
            const uint8_t *types = NULL;
            n_entries = (int64_t)vproc_cg_dir_entries_internal(kind, &names, &types);
        }
    }

    int64_t ret = -U_EINVAL;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    if (g_vproc_cg_dirs[slot].in_use && g_vproc_cg_dirs[slot].fd == fd &&
        g_vproc_cg_dirs[slot].st_dev == dev && g_vproc_cg_dirs[slot].st_ino == ino) {
        int64_t cur = g_vproc_cg_dirs[slot].pos;
        if (seekable && whence == U_SEEK_CUR) {
            int64_t kcur = vproc_fd_lseek_raw_internal(fd, 0, U_SEEK_CUR);
            if (kcur >= 0) {
                cur = kcur;
            }
        }
        int64_t np = -1;
        if (whence == U_SEEK_SET) {
            np = offset;
        } else if (whence == U_SEEK_CUR) {
            if (offset > 0 && cur > (int64_t)(0x7fffffffffffffffLL - offset)) {
                np = -1;
            } else {
                np = cur + offset;
            }
        } else if (whence == U_SEEK_END) {
            if (offset > 0 && n_entries > (int64_t)(0x7fffffffffffffffLL - offset)) {
                np = -1;
            } else {
                np = n_entries + offset;
            }
        }
        if (np >= 0) {
            if (seekable) {
                (void)vproc_fd_lseek_raw_internal(fd, np, U_SEEK_SET);
            }
            g_vproc_cg_dirs[slot].pos = np;
            ret = np;
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    return ret;
}

static __attribute__((noinline)) int vproc_try_close_fd_slow(int fd, long *out_ret) {
    int handled = 0;
    long r = 0;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
        if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == fd) {
            vproc_clear_slot_locked(i);
            r = raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            handled = 1;
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    if (handled && out_ret) {
        *out_ret = r;
    }
    return handled;
}

int vproc_try_close_fd(int fd, long *out_ret) {
    if (__builtin_expect(u_atomic_load_acq(&g_vproc_cg_count) <= 0 || fd < 0, 1)) {
        return 0;
    }
    return vproc_try_close_fd_slow(fd, out_ret);
}

void vproc_before_fd_overwrite(int fd) {
    /* All OOB write-intercept FDs (including oom_score_adj/oom_adj) install the
     * OOB write/close BPF trap and apply writes synchronously in vproc_try_write(),
     * so overwriting fd never needs to flush stale initial memfd bytes. */
    (void)fd;
}

static __attribute__((noinline)) void vproc_on_fd_close_slow(int fd) {
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
        if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == fd) {
            vproc_clear_slot_locked(i);
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
}

void vproc_on_fd_close(int fd) {
    if (__builtin_expect(u_atomic_load_acq(&g_vproc_cg_count) <= 0 || fd < 0, 1)) {
        return;
    }
    vproc_on_fd_close_slow(fd);
}

void vproc_on_fd_dup(int oldfd, int newfd) {
    if (u_atomic_load_acq(&g_vproc_cg_count) <= 0 || newfd < 0 || oldfd == newfd) {
        return;
    }
    vproc_stat_t st;
    int have_st = (oldfd >= 0 &&
                   raw_syscall(U_NR_fstat, newfd, (long)(uintptr_t)&st, 0, 0, 0, 0) == 0) ? 1 : 0;

    for (int attempt = 0; attempt < 2; attempt++) {
        int need_reap = 0;
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
            if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == newfd) {
                vproc_clear_slot_locked(i);
                break;
            }
        }
        if (have_st) {
            int src = -1;
            int dst = -1;
            for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
                if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == oldfd) {
                    src = i;
                } else if (dst < 0 && !g_vproc_cg_dirs[i].in_use) {
                    dst = i;
                }
            }
            if (src >= 0) {
                if (g_vproc_cg_dirs[src].st_dev != st.st_dev ||
                    g_vproc_cg_dirs[src].st_ino != st.st_ino) {
                    vproc_clear_slot_locked(src);
                } else if (dst >= 0) {
                    u_memcpy(&g_vproc_cg_dirs[dst], &g_vproc_cg_dirs[src], sizeof(vproc_cg_dir_t));
                    g_vproc_cg_dirs[dst].fd = newfd;
                    vproc_cg_count_inc_locked();
                } else if (attempt == 0) {
                    need_reap = 1;
                }
            }
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
        if (!need_reap) {
            break;
        }
        vproc_reap_stale_cg_dirs_internal();
    }
}

void vproc_on_fd_close_range(unsigned int first, unsigned int last) {
    if (u_atomic_load_acq(&g_vproc_cg_count) <= 0) {
        return;
    }
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
        if (g_vproc_cg_dirs[i].in_use &&
            g_vproc_cg_dirs[i].fd >= 0 &&
            (unsigned int)g_vproc_cg_dirs[i].fd >= first &&
            (unsigned int)g_vproc_cg_dirs[i].fd <= last) {
            vproc_clear_slot_locked(i);
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
}

int vproc_serialize_cg_fds(char *buf, size_t buf_sz) {
    if (!buf || buf_sz < 4U || u_atomic_load_acq(&g_vproc_cg_count) <= 0) {
        return 0;
    }
    _Static_assert(sizeof(vproc_cg_dir_t) * VPROC_CG_DIR_SLOTS <= 4096U,
                   "vproc_cg_dir_t snap must fit in scratch path_a");
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        return 0;
    }
    vproc_cg_dir_t *snap = (vproc_cg_dir_t *)(void *)sc->path_a;
    int n_snap = 0;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
    for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
        if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd >= 0) {
            u_memcpy(&snap[n_snap++], &g_vproc_cg_dirs[i], sizeof(vproc_cg_dir_t));
        }
    }
    u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);

    size_t pos = 0U;
    int wrote = 0;
    for (int i = 0; i < n_snap; i++) {
        long fd_flags = raw_syscall(U_NR_fcntl, (long)snap[i].fd, U_F_GETFD, 0, 0, 0, 0);
        if (fd_flags < 0 || (fd_flags & 1L /* FD_CLOEXEC */)) {
            continue;
        }
        vproc_stat_t st;
        if (raw_syscall(U_NR_fstat, (long)snap[i].fd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0 ||
            st.st_dev != snap[i].st_dev || st.st_ino != snap[i].st_ino) {
            continue;
        }
        int64_t cur_pos = snap[i].pos;
        if (!snap[i].is_opath && snap[i].seekable) {
            int64_t kpos = vproc_fd_lseek_raw_internal(snap[i].fd, 0, U_SEEK_CUR);
            if (kpos >= 0) {
                cur_pos = kpos;
            }
        }
        char mode_ch = '0';
        if (snap[i].is_opath) {
            mode_ch = '1';
        } else if (vproc_kind_allows_write(snap[i].kind) && snap[i].is_writable) {
            mode_ch = '2';
        }
        char item[96];
        size_t ipos = 0U;
        char num[24];
        u_fmt_int(snap[i].fd, num, sizeof(num));
        size_t nl = u_strlen(num);
        u_memcpy(item + ipos, num, nl); ipos += nl;
        item[ipos++] = ':';
        u_fmt_int((int)snap[i].kind, num, sizeof(num));
        nl = u_strlen(num);
        u_memcpy(item + ipos, num, nl); ipos += nl;
        item[ipos++] = ':';
        item[ipos++] = mode_ch;
        item[ipos++] = ':';
        u_fmt_u64((cur_pos > 0) ? (uint64_t)cur_pos : 0ULL, num, sizeof(num));
        nl = u_strlen(num);
        u_memcpy(item + ipos, num, nl); ipos += nl;
        if (snap[i].kind == VPROC_SELF_NS_FD ||
            snap[i].kind == VPROC_OOM_SCORE_ADJ ||
            snap[i].kind == VPROC_OOM_ADJ) {
            uint64_t aux1 = (snap[i].kind == VPROC_SELF_NS_FD)
                            ? (uint64_t)snap[i].ns_idx : (uint64_t)snap[i].oom_pid;
            uint64_t aux2 = (snap[i].kind == VPROC_SELF_NS_FD)
                            ? snap[i].ns_ino : (uint64_t)snap[i].oom_tid;
            item[ipos++] = ':';
            u_fmt_u64(aux1, num, sizeof(num));
            nl = u_strlen(num);
            u_memcpy(item + ipos, num, nl); ipos += nl;
            item[ipos++] = ':';
            u_fmt_u64(aux2, num, sizeof(num));
            nl = u_strlen(num);
            u_memcpy(item + ipos, num, nl); ipos += nl;
        }
        item[ipos] = '\0';

        size_t need = (wrote ? 1U : 0U) + ipos + 1U;
        if (pos + need > buf_sz) {
            break;
        }
        if (wrote) {
            buf[pos++] = ',';
        }
        u_memcpy(buf + pos, item, ipos);
        pos += ipos;
        wrote++;
    }
    buf[pos] = '\0';
    ulexec_release_scratch(sc);
    return wrote;
}

void vproc_init_cg_dirs_from_env(const char *val) {
    if (!val || val[0] == '\0') {
        return;
    }
    const char *p = val;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ') p++;
        if (*p == '\0') break;
        int fd = 0, kind_i = 0, mode_code = 0;
        uint64_t fpos = 0ULL, aux1 = 0ULL, aux2 = 0ULL;
        int valid = 1;
        if (*p < '0' || *p > '9') valid = 0;
        while (*p >= '0' && *p <= '9') { fd = fd * 10 + (*p - '0'); p++; }
        if (*p != ':') valid = 0; else p++;
        if (*p < '0' || *p > '9') valid = 0;
        while (*p >= '0' && *p <= '9') { kind_i = kind_i * 10 + (*p - '0'); p++; }
        if (*p != ':') valid = 0; else p++;
        if (*p == '0' || *p == '1' || *p == '2') { mode_code = (*p - '0'); p++; } else valid = 0;
        if (*p == ':') {
            p++;
            while (*p >= '0' && *p <= '9') { fpos = fpos * 10ULL + (uint64_t)(*p - '0'); p++; }
        }
        if (*p == ':') {
            p++;
            while (*p >= '0' && *p <= '9') { aux1 = aux1 * 10ULL + (uint64_t)(*p - '0'); p++; }
        }
        if (*p == ':') {
            p++;
            while (*p >= '0' && *p <= '9') { aux2 = aux2 * 10ULL + (uint64_t)(*p - '0'); p++; }
        }
        while (*p != '\0' && *p != ',') p++;
        vproc_kind_t k = (vproc_kind_t)kind_i;
        if (!valid || fd < 0 || !vproc_is_tracked_fd_kind_internal(k)) {
            continue;
        }
        int is_op = (mode_code == 1) ? 1 : 0;
        int is_wr = (vproc_kind_allows_write(k) && mode_code == 2) ? 1 : 0;
        vproc_stat_t st;
        if (raw_syscall(U_NR_fstat, (long)fd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0) {
            continue;
        }
        int seekable = (!vproc_kind_allows_write(k) && k != VPROC_SELF_NS_FD && !is_op &&
                        (st.st_mode & U_S_IFMT) == U_S_IFREG) ? 1 : 0;
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_vproc_cg_lock, &saved_mask);
        int slot = -1;
        for (int i = 0; i < VPROC_CG_DIR_SLOTS; i++) {
            if (g_vproc_cg_dirs[i].in_use && g_vproc_cg_dirs[i].fd == fd) {
                slot = i;
                break;
            }
            if (slot < 0 && !g_vproc_cg_dirs[i].in_use) {
                slot = i;
            }
        }
        if (slot >= 0) {
            int was_used = g_vproc_cg_dirs[slot].in_use;
            u_memset(&g_vproc_cg_dirs[slot], 0, sizeof(g_vproc_cg_dirs[slot]));
            g_vproc_cg_dirs[slot].in_use      = 1;
            g_vproc_cg_dirs[slot].fd          = fd;
            g_vproc_cg_dirs[slot].is_opath    = is_op;
            g_vproc_cg_dirs[slot].is_writable = is_wr;
            g_vproc_cg_dirs[slot].seekable    = seekable;
            g_vproc_cg_dirs[slot].kind        = k;
            g_vproc_cg_dirs[slot].st_dev      = st.st_dev;
            g_vproc_cg_dirs[slot].st_ino      = st.st_ino;
            g_vproc_cg_dirs[slot].pos         = (int64_t)fpos;
            if (k == VPROC_SELF_NS_FD) {
                g_vproc_cg_dirs[slot].ns_idx = (uint8_t)aux1;
                g_vproc_cg_dirs[slot].ns_ino = aux2;
            } else if (k == VPROC_OOM_SCORE_ADJ || k == VPROC_OOM_ADJ) {
                g_vproc_cg_dirs[slot].oom_pid = (uint32_t)aux1;
                g_vproc_cg_dirs[slot].oom_tid = (uint32_t)aux2;
            }
            if (!was_used) {
                vproc_cg_count_inc_locked();
            }
        }
        u_pid_spin_unlock_sig(&g_vproc_cg_lock, saved_mask);
    }
}
