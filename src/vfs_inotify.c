/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/*
 * vfs_inotify.c - Inotify FD-Band Filtering, UPHL Conversion Suppression
 *                 & OverlayFS/vproc Watch Integration
 *
 * Extracted verbatim from src/vfs.c (Section 6). Freestanding (NO libc calls).
 */

#include "vfs_internal.h"

/* =========================================================================
 * 6. Inotify FD-Band [632..647] Filtering & vproc Watch Integration
 *    (W6-5 / W6-7)
 * ========================================================================= */

#define VFS_INO_FD_MAX        (ULEXEC_INO_FD_COUNT * 4)
#define VFS_INO_WATCH_MAX     64
#define VFS_INO_UPHL_CONV_MAX 16
#define VFS_INO_SUP_IGN_MAX   16
#define VFS_INO_CONV_NAME_CAP 256U
#define VFS_INO_PATH_CAP      VFS_UPHL_PATH_CAP

#define VFS_IN_MOVED_FROM     0x00000040U
#define VFS_IN_MOVED_TO       0x00000080U
#define VFS_IN_CREATE         0x00000100U
#define VFS_IN_DELETE         0x00000200U
#define VFS_IN_MOVE_SELF      0x00000800U
#define VFS_IN_Q_OVERFLOW     0x00004000U
#define VFS_IN_IGNORED        0x00008000U
#define VFS_IN_MASK_ADD       0x20000000U
#define VFS_IN_ISDIR          0x40000000U

typedef struct {
    int32_t  wd;
    uint32_t mask;
    uint32_t cookie;
    uint32_t len;
} vfs_inotify_event_hdr_t;

_Static_assert(sizeof(vfs_inotify_event_hdr_t) == 16,
               "struct inotify_event header must be 16 bytes");

typedef struct {
    uint8_t  in_use;
    uint8_t  _pad[3];
    int      fd;
    uint32_t inst_id;
} vfs_ino_fd_slot_t;

typedef struct {
    uint8_t  in_use;
    uint8_t  converted;
    uint8_t  is_dir;
    uint8_t  is_lower;
    int      fd;
    int      wd;
    int      upper_wd;
    uint32_t seq;
    uint32_t mask;
    uint32_t inst_id;
    uint64_t dev;
    uint64_t ino;
    char     host_path[VFS_INO_PATH_CAP];
    char     vpath[VFS_INO_PATH_CAP];
} vfs_ino_watch_t;

typedef struct {
    uint64_t dir_dev;
    uint64_t dir_ino;
    uint32_t inst_id;
    uint32_t seq;
    uint32_t batch_id;
    char     base[VFS_INO_CONV_NAME_CAP];
    uint8_t  drop_moved_from;
    uint8_t  drop_create;
    uint8_t  drop_delete;
    uint8_t  drop_moved_to;
    uint8_t  active;
    uint8_t  _pad[3];
} vfs_ino_uphl_conv_t;

typedef struct {
    uint8_t  active;
    uint8_t  _pad[3];
    uint32_t inst_id;
    int      wd;
    uint32_t seq;
} vfs_ino_sup_ign_t;

/* Pure .bss state (zero ELF bloat, zero startup syscalls). */
static volatile uint32_t   g_ino_lock            = 0U;
volatile uint32_t          g_ino_fd_count        = 0U;
static volatile uint32_t   g_ino_upper_watch_cnt = 0U;
static uint32_t            g_ino_wseq            = 0U;
static uint32_t            g_ino_inst_seq        = 0U;
static uint32_t            g_ino_cseq            = 0U;
static uint32_t            g_ino_cbatch          = 0U;
static uint32_t            g_ino_sseq            = 0U;
static vfs_ino_fd_slot_t   g_ino_fds[VFS_INO_FD_MAX];
static vfs_ino_watch_t     g_ino_watches[VFS_INO_WATCH_MAX];
static vfs_ino_uphl_conv_t g_ino_uphl_convs[VFS_INO_UPHL_CONV_MAX];
static vfs_ino_sup_ign_t   g_ino_sup_ign[VFS_INO_SUP_IGN_MAX];

static inline void vfs_ino_recount_upper_locked(void) {
    uint32_t cnt = 0U;
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (g_ino_watches[i].in_use && g_ino_watches[i].upper_wd >= 0) {
            cnt++;
        }
    }
    u_atomic_store32_rel(&g_ino_upper_watch_cnt, cnt);
}

static uint32_t vfs_ino_sup_ign_add_locked(uint32_t inst_id, int wd) {
    if (wd < 0) return 0U;
    int slot = -1, oldest = 0;
    for (int i = 0; i < VFS_INO_SUP_IGN_MAX; i++) {
        if (!g_ino_sup_ign[i].active) { slot = i; break; }
        if (g_ino_sup_ign[i].seq < g_ino_sup_ign[oldest].seq) oldest = i;
    }
    if (slot < 0) slot = oldest;
    uint32_t seq = ++g_ino_sseq;
    if (seq == 0U) seq = ++g_ino_sseq;
    g_ino_sup_ign[slot].active  = 1U;
    g_ino_sup_ign[slot].inst_id = inst_id;
    g_ino_sup_ign[slot].wd      = wd;
    g_ino_sup_ign[slot].seq     = seq;
    return seq;
}

static size_t vfs_ino_trim_vpath(const char *s) {
    size_t len = u_strlen(s);
    while (len > 1U && s[len - 1U] == '/') len--;
    return len;
}

static inline void vfs_ino_recount_fds_locked(void) {
    uint32_t cnt = 0U;
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use) cnt++;
    }
    u_atomic_store32_rel(&g_ino_fd_count, cnt);
}

static uint32_t vfs_ino_fd_inst_locked(int fd) {
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use && g_ino_fds[i].fd == fd) return g_ino_fds[i].inst_id;
    }
    return 0U;
}

static int vfs_ino_inst_alive_locked(uint32_t inst) {
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use && g_ino_fds[i].inst_id == inst) return 1;
    }
    return 0;
}

static void vfs_ino_gc_convs_locked(void) {
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        if (g_ino_uphl_convs[j].active && !vfs_ino_inst_alive_locked(g_ino_uphl_convs[j].inst_id))
            g_ino_uphl_convs[j].active = 0U;
    }
    for (int j = 0; j < VFS_INO_SUP_IGN_MAX; j++) {
        if (g_ino_sup_ign[j].active && !vfs_ino_inst_alive_locked(g_ino_sup_ign[j].inst_id))
            g_ino_sup_ign[j].active = 0U;
    }
}

static void vfs_ino_clear_convs_for_dir_locked(uint32_t inst_id, uint64_t dev, uint64_t ino) {
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        if (g_ino_uphl_convs[j].active && g_ino_uphl_convs[j].inst_id == inst_id &&
            g_ino_uphl_convs[j].dir_dev == dev && g_ino_uphl_convs[j].dir_ino == ino) {
            g_ino_uphl_convs[j].active = 0U;
        }
    }
}

static void vfs_ino_clear_convs_for_inst_locked(uint32_t inst_id) {
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        if (g_ino_uphl_convs[j].active && g_ino_uphl_convs[j].inst_id == inst_id) {
            g_ino_uphl_convs[j].active = 0U;
        }
    }
}

static void vfs_ino_clear_watches_for_fd_locked(int fd) {
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (g_ino_watches[i].in_use && g_ino_watches[i].fd == fd) {
            g_ino_watches[i].in_use   = 0U;
            g_ino_watches[i].upper_wd = -1;
        }
    }
    vfs_ino_recount_upper_locked();
}

static void vfs_ino_track_fd_locked(int fd, uint32_t inst_id) {
    if (fd < 0) return;
    vfs_ino_clear_watches_for_fd_locked(fd);
    int free_idx = -1, gc_convs = 0;
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use) {
            if (g_ino_fds[i].fd == fd) {
                if (g_ino_fds[i].inst_id != inst_id) {
                    g_ino_fds[i].inst_id = inst_id;
                    vfs_ino_gc_convs_locked();
                }
                return;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    /* Sweep any stale non-band FDs closed outside our close() trap if table filled. */
    if (free_idx < 0) {
        for (int i = 0; i < VFS_INO_FD_MAX; i++) {
            if (g_ino_fds[i].in_use &&
                raw_syscall(U_NR_fcntl, (long)g_ino_fds[i].fd, U_F_GETFD, 0, 0, 0, 0) == -U_EBADF) {
                vfs_ino_clear_watches_for_fd_locked(g_ino_fds[i].fd);
                g_ino_fds[i].in_use = 0U; g_ino_fds[i].fd = -1; g_ino_fds[i].inst_id = 0U;
                gc_convs = 1;
                if (free_idx < 0) free_idx = i;
            }
        }
    }
    if (free_idx >= 0) {
        g_ino_fds[free_idx].in_use  = 1U;
        g_ino_fds[free_idx].fd      = fd;
        g_ino_fds[free_idx].inst_id = inst_id;
    }
    if (gc_convs) vfs_ino_gc_convs_locked();
    vfs_ino_recount_fds_locked();
}

static int vfs_ino_is_tracked_fd(int fd) {
    if (fd < 0 || u_atomic_load32_acq(&g_ino_fd_count) == 0U) return 0;
    int found = 0;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use && g_ino_fds[i].fd == fd) { found = 1; break; }
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
    return found;
}

int vfs_inotify_is_tracked_fd(int fd) {
    return vfs_ino_is_tracked_fd(fd);
}

static void vfs_ino_watch_upsert(
    int         fd,
    int         wd,
    uint64_t    dev,
    uint64_t    ino,
    const char *host_path,
    const char *vpath,
    uint8_t     is_dir,
    uint8_t     is_lower,
    uint32_t    mask
) {
    if (fd < 0 || wd < 0 || !host_path || host_path[0] != '/') {
        return;
    }
    size_t hlen = u_strlen(host_path);
    if (!is_dir && !is_lower && (hlen == 0U || hlen + 1U > VFS_INO_PATH_CAP)) {
        return;
    }
    size_t vlen = (is_lower && vpath && vpath[0] == '/') ? vfs_ino_trim_vpath(vpath) : 0U;
    if (vlen + 1U > VFS_INO_PATH_CAP) {
        vlen = 0U;
    }
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    uint32_t inst = vfs_ino_fd_inst_locked(fd);
    int slot     = -1;
    int existing = 0;
    int oldest   = 0;
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (g_ino_watches[i].in_use &&
            g_ino_watches[i].fd == fd &&
            g_ino_watches[i].wd == wd) {
            slot     = i;
            existing = 1;
            break;
        }
        if (slot < 0 && !g_ino_watches[i].in_use) {
            slot = i;
        }
        if (g_ino_watches[i].in_use &&
            g_ino_watches[i].seq < g_ino_watches[oldest].seq) {
            oldest = i;
        }
    }
    if (slot < 0) {
        slot = oldest;
    }
    uint32_t new_mask = (existing && (mask & VFS_IN_MASK_ADD) != 0U)
                        ? (g_ino_watches[slot].mask | mask) : mask;
    int prev_uwd = existing ? g_ino_watches[slot].upper_wd : -1;
    g_ino_watches[slot].in_use    = 1U;
    g_ino_watches[slot].converted = 0U;
    g_ino_watches[slot].is_dir    = is_dir;
    g_ino_watches[slot].is_lower  = is_lower;
    g_ino_watches[slot].fd        = fd;
    g_ino_watches[slot].wd        = wd;
    g_ino_watches[slot].upper_wd  = prev_uwd;
    g_ino_watches[slot].seq       = ++g_ino_wseq;
    g_ino_watches[slot].mask      = new_mask;
    g_ino_watches[slot].inst_id   = inst;
    g_ino_watches[slot].dev       = dev;
    g_ino_watches[slot].ino       = ino;
    if (hlen > 0U && hlen + 1U <= VFS_INO_PATH_CAP) {
        u_memcpy(g_ino_watches[slot].host_path, host_path, hlen + 1U);
    } else {
        g_ino_watches[slot].host_path[0] = '\0';
    }
    if (vlen > 0U) {
        u_memcpy(g_ino_watches[slot].vpath, vpath, vlen);
        g_ino_watches[slot].vpath[vlen] = '\0';
    } else {
        g_ino_watches[slot].vpath[0] = '\0';
    }
    if (inst != 0U) {
        for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
            if (i != slot && g_ino_watches[i].in_use &&
                g_ino_watches[i].inst_id == inst &&
                g_ino_watches[i].wd == wd) {
                g_ino_watches[i].is_dir   = is_dir;
                g_ino_watches[i].is_lower = is_lower;
                g_ino_watches[i].mask     = new_mask;
                g_ino_watches[i].dev      = dev;
                g_ino_watches[i].ino      = ino;
            }
        }
    }
    vfs_ino_recount_upper_locked();
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}

static void vfs_ino_watch_remove(int fd, int wd) {
    if (fd < 0 || wd < 0 || u_atomic_load32_acq(&g_ino_fd_count) == 0U) {
        return;
    }
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    uint32_t inst = vfs_ino_fd_inst_locked(fd);
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (g_ino_watches[i].in_use &&
            g_ino_watches[i].wd == wd &&
            (g_ino_watches[i].fd == fd ||
             (inst != 0U && g_ino_watches[i].inst_id == inst))) {
            if (g_ino_watches[i].is_dir) {
                vfs_ino_clear_convs_for_dir_locked(
                    g_ino_watches[i].inst_id,
                    g_ino_watches[i].dev,
                    g_ino_watches[i].ino);
            }
            g_ino_watches[i].in_use   = 0U;
            g_ino_watches[i].upper_wd = -1;
        }
    }
    vfs_ino_recount_upper_locked();
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}

static int vfs_ino_alloc_conv_slot_locked(void) {
    int oldest = 0;
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        if (!g_ino_uphl_convs[j].active) return j;
        if (g_ino_uphl_convs[j].seq < g_ino_uphl_convs[oldest].seq) oldest = j;
    }
    return oldest;
}

static uint32_t vfs_ino_uphl_conv_register(
    uint32_t    batch_id,
    const char *old_dir,
    const char *old_base,
    int         mode,
    int         flag_a,
    int         flag_b
) {
    if (!old_dir || !old_base || u_atomic_load32_acq(&g_ino_fd_count) == 0U) return 0U;
    size_t blen = u_strlen(old_base);
    if (blen == 0U || blen >= VFS_INO_CONV_NAME_CAP) return 0U;
    struct u_stat dir_st;
    if (vfs_rel_newfstatat(old_dir, &dir_st, 0) != 0) return 0U;

    uint32_t seen_inst[VFS_INO_FD_MAX];
    int      n_seen = 0;
    uint32_t batch  = batch_id;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (!g_ino_watches[i].in_use || !g_ino_watches[i].is_dir ||
            g_ino_watches[i].dev != dir_st.st_dev || g_ino_watches[i].ino != dir_st.st_ino) {
            continue;
        }
        uint32_t wmask = g_ino_watches[i].mask;
        uint8_t dmf  = (mode == 0 && (wmask & VFS_IN_MOVED_FROM)) ? 1U : 0U;
        uint8_t dcr  = ((mode == 0 || (mode == 2 && flag_a)) && (wmask & VFS_IN_CREATE)) ? 1U : 0U;
        uint8_t ddel = (mode == 1 && flag_a && (wmask & VFS_IN_DELETE)) ? 1U : 0U;
        uint8_t dmt  = ((mode == 1 || mode == 2) && flag_b && (wmask & VFS_IN_MOVED_TO)) ? 1U : 0U;
        if (!dmf && !dcr && !ddel && !dmt) continue;

        uint32_t inst = g_ino_watches[i].inst_id;
        int dup = 0;
        for (int k = 0; k < n_seen; k++) {
            if (seen_inst[k] == inst) { dup = 1; break; }
        }
        if (dup) continue;
        if (n_seen < VFS_INO_FD_MAX) seen_inst[n_seen++] = inst;

        if (mode != 1 && batch == 0U) {
            batch = ++g_ino_cbatch;
            if (batch == 0U) batch = ++g_ino_cbatch;
        }
        if (mode == 1 && batch != 0U) {
            int updated = 0;
            for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
                if (g_ino_uphl_convs[j].active &&
                    g_ino_uphl_convs[j].batch_id == batch &&
                    g_ino_uphl_convs[j].inst_id == inst) {
                    g_ino_uphl_convs[j].drop_delete   = ddel;
                    g_ino_uphl_convs[j].drop_moved_to = dmt;
                    updated = 1;
                    break;
                }
            }
            if (updated) continue;
        }
        int slot = vfs_ino_alloc_conv_slot_locked();
        g_ino_uphl_convs[slot].dir_dev         = dir_st.st_dev;
        g_ino_uphl_convs[slot].dir_ino         = dir_st.st_ino;
        g_ino_uphl_convs[slot].inst_id         = inst;
        g_ino_uphl_convs[slot].seq             = ++g_ino_cseq;
        g_ino_uphl_convs[slot].batch_id        = batch;
        g_ino_uphl_convs[slot].drop_moved_from = dmf;
        g_ino_uphl_convs[slot].drop_create     = dcr;
        g_ino_uphl_convs[slot].drop_delete     = ddel;
        g_ino_uphl_convs[slot].drop_moved_to   = dmt;
        g_ino_uphl_convs[slot].active          = 1U;
        u_memcpy(g_ino_uphl_convs[slot].base, old_base, blen + 1U);
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
    return batch;
}

__attribute__((noinline)) uint32_t vfs_ino_ovl_copyup_suppress_begin(
    const char *upper_path,
    int         is_rename
) {
    if (!upper_path || upper_path[0] != '/' || u_atomic_load32_acq(&g_ino_fd_count) == 0U) {
        return 0U;
    }
    size_t ulen = vfs_ino_trim_vpath(upper_path);
    size_t slash = ulen;
    while (slash > 0U && upper_path[slash - 1U] != '/') slash--;
    size_t blen = ulen - slash;
    if (blen == 0U || blen >= VFS_INO_CONV_NAME_CAP) return 0U;
    size_t dlen = (slash > 1U) ? (slash - 1U) : 1U;
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return 0U;
    uint32_t batch = 0U;
    if (dlen + 1U <= sizeof(sc->path_a)) {
        u_memcpy(sc->path_a, upper_path, dlen);
        sc->path_a[dlen] = '\0';
        u_memcpy(sc->path_b, upper_path + slash, blen);
        sc->path_b[blen] = '\0';
        batch = vfs_ino_uphl_conv_register(0U, sc->path_a, sc->path_b, 2,
                                           is_rename ? 0 : 1, is_rename ? 1 : 0);
    }
    ulexec_release_scratch(sc);
    return batch;
}

__attribute__((noinline)) uint32_t vfs_ino_uphl_conv_begin(
    const char *old_dir,
    const char *old_base
) {
    return vfs_ino_uphl_conv_register(0U, old_dir, old_base, 0, 0, 0);
}

__attribute__((noinline)) void vfs_ino_uphl_conv_abort(uint32_t batch_id) {
    if (batch_id == 0U) return;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        if (g_ino_uphl_convs[j].active && g_ino_uphl_convs[j].batch_id == batch_id) {
            g_ino_uphl_convs[j].active = 0U;
        }
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}

__attribute__((noinline)) void vfs_ino_uphl_conv_cancel_create(uint32_t batch_id) {
    if (batch_id == 0U) return;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        if (g_ino_uphl_convs[j].active && g_ino_uphl_convs[j].batch_id == batch_id) {
            g_ino_uphl_convs[j].drop_create = 0U;
            if (g_ino_uphl_convs[j].drop_moved_from == 0U &&
                g_ino_uphl_convs[j].drop_delete == 0U &&
                g_ino_uphl_convs[j].drop_moved_to == 0U) {
                g_ino_uphl_convs[j].active = 0U;
            }
        }
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}

__attribute__((noinline)) void vfs_ino_uphl_conv_rollback(
    uint32_t    batch_id,
    const char *old_dir,
    const char *old_base,
    int         had_unlink,
    int         had_move_back
) {
    if (!had_unlink && !had_move_back) return;
    (void)vfs_ino_uphl_conv_register(batch_id, old_dir, old_base, 1,
                                     had_unlink, had_move_back);
}

static int vfs_ino_consume_conv_phase_locked(
    uint32_t    winst,
    uint64_t    wdev,
    uint64_t    wino,
    const char *ename,
    size_t      elen,
    int         phase
) {
    int best = -1;
    for (int j = 0; j < VFS_INO_UPHL_CONV_MAX; j++) {
        vfs_ino_uphl_conv_t *c = &g_ino_uphl_convs[j];
        if (!c->active || c->inst_id != winst ||
            c->dir_dev != wdev || c->dir_ino != wino ||
            c->base[elen] != '\0' || u_memcmp(c->base, ename, elen) != 0) {
            continue;
        }
        if (phase == 0 && c->drop_moved_from == 0U) continue;
        if (phase == 1 && (c->drop_create == 0U || c->drop_moved_from != 0U)) continue;
        if (phase == 2 && (c->drop_delete == 0U || c->drop_moved_from != 0U || c->drop_create != 0U)) continue;
        if (phase == 3 && (c->drop_moved_to == 0U || c->drop_moved_from != 0U ||
                           c->drop_create != 0U || c->drop_delete != 0U)) continue;
        if (best < 0 || c->seq < g_ino_uphl_convs[best].seq) {
            best = j;
        }
    }
    if (best < 0) {
        return 0;
    }
    vfs_ino_uphl_conv_t *b = &g_ino_uphl_convs[best];
    if (phase == 0) b->drop_moved_from--;
    else if (phase == 1) b->drop_create--;
    else if (phase == 2) b->drop_delete--;
    else b->drop_moved_to--;
    if (b->drop_moved_from == 0U && b->drop_create == 0U &&
        b->drop_delete == 0U && b->drop_moved_to == 0U) {
        b->active = 0U;
    }
    return 1;
}

static __attribute__((noinline)) int vfs_ino_filter_uphl_conv(
    int         fd,
    int         wd,
    const char *ename,
    size_t      elen,
    uint32_t   *io_mask
) {
    if (!ename || elen == 0U || elen >= VFS_INO_CONV_NAME_CAP || !io_mask) {
        return 0;
    }
    uint32_t mask = *io_mask;
    if ((mask & (VFS_IN_MOVED_FROM | VFS_IN_CREATE | VFS_IN_DELETE | VFS_IN_MOVED_TO)) == 0U) {
        return 0;
    }

    int changed = 0;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);

    uint32_t inst = vfs_ino_fd_inst_locked(fd);
    int widx = -1;
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (!g_ino_watches[i].in_use || !g_ino_watches[i].is_dir ||
            g_ino_watches[i].wd != wd) {
            continue;
        }
        if (g_ino_watches[i].fd == fd ||
            (inst != 0U && g_ino_watches[i].inst_id == inst)) {
            widx = i;
            break;
        }
    }

    if (widx >= 0) {
        uint64_t wdev  = g_ino_watches[widx].dev;
        uint64_t wino  = g_ino_watches[widx].ino;
        uint32_t winst = g_ino_watches[widx].inst_id;
        static const uint32_t pbits[4] = {
            VFS_IN_MOVED_FROM, VFS_IN_CREATE, VFS_IN_DELETE, VFS_IN_MOVED_TO
        };
        for (int p = 0; p < 4; p++) {
            if ((mask & pbits[p]) != 0U &&
                vfs_ino_consume_conv_phase_locked(winst, wdev, wino, ename, elen, p)) {
                mask &= ~pbits[p];
                changed = 1;
            }
        }
    }

    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);

    if (changed) {
        *io_mask = mask;
    }
    return changed;
}

static void vfs_ino_on_q_overflow(int fd) {
    if (fd < 0 || u_atomic_load32_acq(&g_ino_fd_count) == 0U) {
        return;
    }
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    uint32_t inst = vfs_ino_fd_inst_locked(fd);
    if (inst != 0U) {
        vfs_ino_clear_convs_for_inst_locked(inst);
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}

static __attribute__((noinline)) int vfs_ino_check_uphl_move_self(int fd, int wd) {
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        return 0;
    }
    int      found = 0;
    uint32_t wseq  = 0U;
    uint64_t wdev  = 0ULL;
    uint64_t wino  = 0ULL;

    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    uint32_t inst = vfs_ino_fd_inst_locked(fd);
    for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
        if (g_ino_watches[i].in_use &&
            !g_ino_watches[i].is_dir &&
            !g_ino_watches[i].converted &&
            g_ino_watches[i].wd == wd &&
            (g_ino_watches[i].fd == fd ||
             (inst != 0U && g_ino_watches[i].inst_id == inst))) {
            size_t plen = u_strlen(g_ino_watches[i].host_path);
            if (plen + 1U <= sizeof(sc->path_a)) {
                u_memcpy(sc->path_a, g_ino_watches[i].host_path, plen + 1U);
                wseq  = g_ino_watches[i].seq;
                wdev  = g_ino_watches[i].dev;
                wino  = g_ino_watches[i].ino;
                found = 1;
            }
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);

    int suppress = 0;
    if (found && vfs_is_uphl_symlink_host(sc->path_a, sc->path_b, sizeof(sc->path_b))) {
        struct u_stat st;
        if (vfs_rel_newfstatat(sc->path_b, &st, U_AT_SYMLINK_NOFOLLOW) == 0 &&
            st.st_dev == wdev && st.st_ino == wino) {
            suppress = 1;
            u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
            for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
                if (g_ino_watches[i].in_use &&
                    g_ino_watches[i].wd == wd &&
                    ((g_ino_watches[i].fd == fd && g_ino_watches[i].seq == wseq) ||
                     (inst != 0U && g_ino_watches[i].inst_id == inst))) {
                    g_ino_watches[i].converted = 1U;
                }
            }
            u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
        }
    }

    ulexec_release_scratch(sc);
    return suppress;
}

__attribute__((noinline)) long vfs_inotify_init1(int flags) {
    long raw_fd = raw_syscall(U_NR_inotify_init1, (long)flags, 0, 0, 0, 0, 0);
#if defined(U_NR_inotify_init)
    if (raw_fd == -U_ENOSYS && flags == 0) {
        raw_fd = raw_syscall(U_NR_inotify_init, 0, 0, 0, 0, 0, 0);
    }
#endif
    if (raw_fd < 0) return raw_fd;
    if (g_state.virt_nofile_active && (uint64_t)raw_fd >= g_state.virt_nofile_cur) {
        raw_syscall(U_NR_close, raw_fd, 0, 0, 0, 0, 0);
        return -U_EMFILE;
    }
    int final_fd = (int)raw_fd;
    int cloexec  = (flags & U_O_CLOEXEC) ? U_O_CLOEXEC : 0;
    if (!ulexec_is_ino_fd(final_fd)) {
        int ranges[2][2], nranges = 0;
        if (g_state.fd_band_high) {
            ranges[nranges][0] = ULEXEC_INO_LO_BASE;
            ranges[nranges][1] = ULEXEC_INO_LO_END;
            nranges++;
        }
        ranges[nranges][0] = ULEXEC_INO_FD_BASE;
        ranges[nranges][1] = ULEXEC_INO_FD_END;
        nranges++;
        for (int ri = 0; ri < nranges; ri++) {
            long cmd = cloexec ? U_F_DUPFD_CLOEXEC : U_F_DUPFD;
            long dr  = raw_syscall(U_NR_fcntl, raw_fd, cmd, (long)ranges[ri][0], 0, 0, 0);
            if (dr == -U_EINVAL && cloexec) {
                dr = raw_syscall(U_NR_fcntl, raw_fd, U_F_DUPFD, (long)ranges[ri][0], 0, 0, 0);
                if (dr >= 0) (void)raw_syscall(U_NR_fcntl, dr, U_F_SETFD, 1L, 0, 0, 0);
            }
            if (dr >= (long)ranges[ri][0] && dr <= (long)ranges[ri][1]) {
                (void)raw_syscall(U_NR_close, raw_fd, 0, 0, 0, 0, 0);
                final_fd = (int)dr;
                break;
            }
            if (dr >= 0) (void)raw_syscall(U_NR_close, dr, 0, 0, 0, 0, 0);
        }
    }
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    uint32_t inst_id = ++g_ino_inst_seq;
    if (inst_id == 0U) inst_id = ++g_ino_inst_seq;
    vfs_ino_track_fd_locked(final_fd, inst_id);
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
    if (!ulexec_is_ino_fd(final_fd)) seccomp_install_ino_oob_trap();
    return (long)final_fd;
}

__attribute__((noinline)) void vfs_inotify_on_ovl_copyup(
    const char *vpath,
    const char *upper_path
) {
    if (!vpath || vpath[0] != '/' || !upper_path || upper_path[0] != '/' ||
        u_atomic_load32_acq(&g_ino_fd_count) == 0U) {
        return;
    }
    size_t vlen = vfs_ino_trim_vpath(vpath);
    if (vlen == 0U || vlen >= VFS_INO_PATH_CAP) {
        return;
    }

    struct {
        int      fd;
        int      wd;
        uint32_t inst_id;
        uint32_t mask;
    } targets[16];
    int n_targets = 0;

    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    for (int i = 0; i < VFS_INO_WATCH_MAX && n_targets < 16; i++) {
        vfs_ino_watch_t *w = &g_ino_watches[i];
        if (!w->in_use || !w->is_lower || w->upper_wd >= 0 || w->vpath[0] != '/') {
            continue;
        }
        if (w->vpath[vlen] != '\0' || u_memcmp(w->vpath, vpath, vlen) != 0) {
            continue;
        }
        int dup = 0;
        for (int k = 0; k < n_targets; k++) {
            if (targets[k].wd == w->wd &&
                ((w->inst_id != 0U && targets[k].inst_id == w->inst_id) ||
                 targets[k].fd == w->fd)) {
                dup = 1;
                break;
            }
        }
        if (dup) {
            continue;
        }
        targets[n_targets].fd      = w->fd;
        targets[n_targets].wd      = w->wd;
        targets[n_targets].inst_id = w->inst_id;
        targets[n_targets].mask    = w->mask;
        n_targets++;
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);

    struct u_stat ust;
    int    got_ust = (n_targets > 0 &&
                      vfs_rel_newfstatat(upper_path, &ust, U_AT_SYMLINK_NOFOLLOW) == 0) ? 1 : 0;
    size_t uplen   = (n_targets > 0) ? u_strlen(upper_path) : 0U;

    for (int t = 0; t < n_targets; t++) {
        long uwd = raw_syscall(U_NR_inotify_add_watch, (long)targets[t].fd,
                               (long)(uintptr_t)upper_path,
                               (long)(targets[t].mask & ~VFS_IN_MASK_ADD), 0, 0, 0);
        if (uwd < 0) {
            continue;
        }
        int attached = 0;
        u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
        for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
            vfs_ino_watch_t *w = &g_ino_watches[i];
            if (!w->in_use || !w->is_lower || w->wd != targets[t].wd) {
                continue;
            }
            if (w->fd == targets[t].fd ||
                (targets[t].inst_id != 0U && w->inst_id == targets[t].inst_id)) {
                if (w->upper_wd < 0) {
                    w->upper_wd = (int)uwd;
                    if (got_ust) {
                        w->dev = ust.st_dev;
                        w->ino = ust.st_ino;
                    }
                    if (uplen > 0U && uplen + 1U <= VFS_INO_PATH_CAP) {
                        u_memcpy(w->host_path, upper_path, uplen + 1U);
                    }
                    attached = 1;
                }
            }
        }
        if (attached) {
            vfs_ino_recount_upper_locked();
        } else {
            (void)vfs_ino_sup_ign_add_locked(targets[t].inst_id, (int)uwd);
        }
        u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
        if (!attached) {
            (void)raw_syscall(U_NR_inotify_rm_watch, (long)targets[t].fd, uwd, 0, 0, 0, 0);
        }
    }
}

__attribute__((noinline)) long vfs_inotify_add_watch(int fd, const char *pathname, uint32_t mask) {
    if (!pathname) {
        return -U_EFAULT;
    }
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        return -U_ENOMEM;
    }

    int follow     = (mask & U_IN_DONT_FOLLOW) ? VFS_NOFOLLOW_FINAL : VFS_FOLLOW_FINAL;
    int want_vproc = (g_state.cfg.flags & ULEXEC_FLAG_VPROC) ? 1 : 0;
    int ovl_on     = vfs_overlay_active();
    int need_vpath = (want_vproc || ovl_on) ? 1 : 0;
    int r = vfs_resolve_at(U_AT_FDCWD, pathname, follow,
                           sc->path_a, sizeof(sc->path_a),
                           need_vpath ? sc->path_b : NULL,
                           need_vpath ? sizeof(sc->path_b) : 0U);
    if (r < 0) {
        ulexec_release_scratch(sc);
        return (long)r;
    }

    size_t hlen = u_strlen(sc->path_a);
    int trailing_slash = (hlen > 1U && sc->path_a[hlen - 1U] == '/') ? 1 : 0;
    if (want_vproc) {
        long vret = 0;
        if (vproc_try_inotify_watch(fd, sc->path_b, trailing_slash, mask, &vret)) {
            ulexec_release_scratch(sc);
            return vret;
        }
    }

    long wd = raw_syscall(U_NR_inotify_add_watch, (long)fd, (long)(uintptr_t)sc->path_a,
                          (long)mask, 0, 0, 0);
    if (wd >= 0 && vfs_ino_is_tracked_fd(fd)) {
        /* If path was copied-up and kernel returned the synced upper_wd, keep guest's wd! */
        if (u_atomic_load32_acq(&g_ino_upper_watch_cnt) > 0U) {
            int mapped_wd = -1;
            uint64_t saved_mask;
            u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
            uint32_t inst = vfs_ino_fd_inst_locked(fd);
            for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
                vfs_ino_watch_t *w = &g_ino_watches[i];
                if (w->in_use && w->upper_wd == (int)wd &&
                    (w->fd == fd || (inst != 0U && w->inst_id == inst))) {
                    w->mask = (mask & VFS_IN_MASK_ADD) ? (w->mask | mask) : mask;
                    if (mapped_wd < 0) {
                        mapped_wd = w->wd;
                    }
                }
            }
            u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
            if (mapped_wd >= 0) {
                ulexec_release_scratch(sc);
                return (long)mapped_wd;
            }
        }
        if (!vfs_is_uphl_data_name(vfs_path_basename(sc->path_a))) {
            struct u_stat st;
            int sflags = (mask & U_IN_DONT_FOLLOW) ? U_AT_SYMLINK_NOFOLLOW : 0;
            if (vfs_rel_newfstatat(sc->path_a, &st, sflags) == 0) {
                uint32_t ftype = st.st_mode & VFS_S_IFMT;
                if (ftype == VFS_S_IFREG || ftype == VFS_S_IFDIR) {
                    uint8_t is_low = (ovl_on && vfs_is_overlay_lower_host_path(sc->path_a))
                                     ? 1U : 0U;
                    vfs_ino_watch_upsert(fd, (int)wd, st.st_dev, st.st_ino,
                                         sc->path_a, is_low ? sc->path_b : NULL,
                                         (ftype == VFS_S_IFDIR) ? 1U : 0U, is_low, mask);
                }
            }
        }
    }

    ulexec_release_scratch(sc);
    return wd;
}

__attribute__((noinline)) long vfs_inotify_rm_watch(int fd, int wd) {
    int upper_wd = -1;
    uint32_t inst_id = 0U;
    if (fd >= 0 && wd >= 0 && u_atomic_load32_acq(&g_ino_upper_watch_cnt) > 0U) {
        uint64_t saved_mask;
        u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
        inst_id = vfs_ino_fd_inst_locked(fd);
        for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
            vfs_ino_watch_t *w = &g_ino_watches[i];
            if (w->in_use && w->wd == wd && w->upper_wd >= 0 &&
                (w->fd == fd || (inst_id != 0U && w->inst_id == inst_id))) {
                upper_wd = w->upper_wd;
                break;
            }
        }
        u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
    }

    long ret = raw_syscall(U_NR_inotify_rm_watch, (long)fd, (long)wd, 0, 0, 0, 0);
    if (ret >= 0) {
        if (upper_wd >= 0) {
            uint64_t saved_mask;
            u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
            (void)vfs_ino_sup_ign_add_locked(inst_id, upper_wd);
            u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
            (void)raw_syscall(U_NR_inotify_rm_watch, (long)fd, (long)upper_wd, 0, 0, 0, 0);
        }
        vfs_ino_watch_remove(fd, wd);
    }
    return ret;
}

static int vfs_ino_map_upper_event(
    int      fd,
    int32_t *io_wd,
    uint32_t mask,
    int     *out_is_upper_ign
) {
    *out_is_upper_ign = 0;
    if (u_atomic_load32_acq(&g_ino_upper_watch_cnt) == 0U &&
        (mask & VFS_IN_IGNORED) == 0U) {
        return 0;
    }
    int      drop        = 0;
    int32_t  wd          = *io_wd;
    int      rm_lower_wd = -1;
    uint32_t rm_inst     = 0U;
    uint32_t sup_seq     = 0U;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    uint32_t inst = vfs_ino_fd_inst_locked(fd);
    if ((mask & VFS_IN_IGNORED) != 0U) {
        for (int i = 0; i < VFS_INO_SUP_IGN_MAX; i++) {
            if (g_ino_sup_ign[i].active &&
                g_ino_sup_ign[i].inst_id == inst &&
                g_ino_sup_ign[i].wd == wd) {
                g_ino_sup_ign[i].active = 0U;
                drop = 1;
                break;
            }
        }
    }
    if (!drop && u_atomic_load32_acq(&g_ino_upper_watch_cnt) > 0U) {
        int mapped = -1;
        for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
            vfs_ino_watch_t *w = &g_ino_watches[i];
            if (w->in_use && w->upper_wd == wd &&
                (w->fd == fd || (inst != 0U && w->inst_id == inst))) {
                if (mapped < 0) mapped = w->wd;
                if ((mask & VFS_IN_IGNORED) != 0U) {
                    if (w->is_dir) {
                        vfs_ino_clear_convs_for_dir_locked(w->inst_id, w->dev, w->ino);
                    }
                    rm_lower_wd = w->wd;
                    rm_inst     = (inst != 0U) ? inst : w->inst_id;
                    w->in_use   = 0U;
                    w->upper_wd = -1;
                    *out_is_upper_ign = 1;
                }
            }
        }
        if (*out_is_upper_ign) {
            vfs_ino_recount_upper_locked();
            sup_seq = vfs_ino_sup_ign_add_locked(rm_inst, rm_lower_wd);
        }
        if (mapped >= 0) *io_wd = (int32_t)mapped;
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
    if (rm_lower_wd >= 0) {
        long rr = raw_syscall(U_NR_inotify_rm_watch, (long)fd, (long)rm_lower_wd, 0, 0, 0, 0);
        if (rr < 0 && sup_seq != 0U) {
            u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
            for (int i = 0; i < VFS_INO_SUP_IGN_MAX; i++) {
                if (g_ino_sup_ign[i].active &&
                    g_ino_sup_ign[i].inst_id == rm_inst &&
                    g_ino_sup_ign[i].wd == rm_lower_wd &&
                    g_ino_sup_ign[i].seq == sup_seq) {
                    g_ino_sup_ign[i].active = 0U;
                    break;
                }
            }
            u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
        }
    }
    return drop;
}

__attribute__((noinline)) long vfs_inotify_read(int fd, void *buf, size_t count) {
    if (fd < 0 || !vfs_ino_is_tracked_fd(fd)) {
        return uaccess_raw_syscall_blocking(U_NR_read, (long)fd, (long)(uintptr_t)buf, (long)count, 0, 0, 0);
    }
    if (!buf) {
        return -U_EFAULT;
    }

    int ovl_on = vfs_overlay_active();
    uint8_t *ubuf = (uint8_t *)buf;
    for (;;) {
        long nread = uaccess_raw_syscall_blocking(U_NR_read, (long)fd, (long)(uintptr_t)buf, (long)count, 0, 0, 0);
        if (nread <= 0) {
            return nread;
        }

        size_t rpos = 0U;
        size_t wpos = 0U;
        while (rpos + sizeof(vfs_inotify_event_hdr_t) <= (size_t)nread) {
            vfs_inotify_event_hdr_t ev;
            u_memcpy(&ev, ubuf + rpos, sizeof(ev));
            if ((size_t)ev.len > ((size_t)nread - rpos - sizeof(ev))) {
                size_t rem = (size_t)nread - rpos;
                if (wpos != rpos && rem > 0U) {
                    u_memmove(ubuf + wpos, ubuf + rpos, rem);
                }
                wpos += rem;
                break;
            }
            size_t ev_sz = sizeof(ev) + (size_t)ev.len;
            int    drop  = 0;
            int    is_upper_ign = 0;

            int32_t orig_wd = ev.wd;
            if (vfs_ino_map_upper_event(fd, &ev.wd, ev.mask, &is_upper_ign)) {
                drop = 1;
            } else if (ev.wd != orig_wd) {
                u_memcpy(ubuf + rpos, &ev, sizeof(ev));
            }

            if (!drop && ev.len > 0U) {
                const char *ename = (const char *)(ubuf + rpos + sizeof(ev));
                size_t elen = 0U;
                while (elen < (size_t)ev.len && ename[elen] != '\0') {
                    elen++;
                }
                if (vfs_is_uphl_reserved_comp(ename, elen) ||
                    (ovl_on && ovl_is_reserved_comp(ename, elen))) {
                    drop = 1;
                } else if ((ev.mask & (VFS_IN_MOVED_FROM | VFS_IN_CREATE |
                                       VFS_IN_DELETE | VFS_IN_MOVED_TO)) != 0U) {
                    if (vfs_ino_filter_uphl_conv(fd, ev.wd, ename, elen, &ev.mask)) {
                        if ((ev.mask & ~VFS_IN_ISDIR) == 0U) {
                            drop = 1;
                        } else {
                            u_memcpy(ubuf + rpos, &ev, sizeof(ev));
                        }
                    }
                }
            } else if (!drop && (ev.mask & VFS_IN_MOVE_SELF) != 0U) {
                if (vfs_ino_check_uphl_move_self(fd, ev.wd)) {
                    ev.mask &= ~VFS_IN_MOVE_SELF;
                    if (ev.mask == 0U) {
                        drop = 1;
                    } else {
                        u_memcpy(ubuf + rpos, &ev, sizeof(ev));
                    }
                }
            }

            if ((ev.mask & VFS_IN_Q_OVERFLOW) != 0U) {
                vfs_ino_on_q_overflow(fd);
            }
    if (!drop && !is_upper_ign && (ev.mask & VFS_IN_IGNORED) != 0U) vfs_ino_watch_remove(fd, ev.wd);
            if (!drop) {
                if (wpos != rpos) u_memmove(ubuf + wpos, ubuf + rpos, ev_sz);
                wpos += ev_sz;
            }
            rpos += ev_sz;
        }
        if (wpos > 0U) return (long)wpos;
        /* Loop to kernel read(): O_NONBLOCK empty queue returns -U_EAGAIN directly. */
    }
}

__attribute__((noinline)) void vfs_inotify_on_fd_close(int fd) {
    if (fd < 0 || u_atomic_load32_acq(&g_ino_fd_count) == 0U) return;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    int changed = 0;
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use && g_ino_fds[i].fd == fd) {
            g_ino_fds[i].in_use = 0U; g_ino_fds[i].fd = -1; g_ino_fds[i].inst_id = 0U;
            changed = 1;
            break;
        }
    }
    if (changed) {
        vfs_ino_clear_watches_for_fd_locked(fd);
        vfs_ino_recount_upper_locked();
        vfs_ino_gc_convs_locked();
        vfs_ino_recount_fds_locked();
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}

__attribute__((noinline)) int vfs_inotify_on_fd_dup(int oldfd, int newfd) {
    if (oldfd < 0 || newfd < 0 || oldfd == newfd ||
        u_atomic_load32_acq(&g_ino_fd_count) == 0U) return 0;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    int old_tracked = 0, overwrote = 0;
    uint32_t old_inst = 0U;
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (!g_ino_fds[i].in_use) continue;
        if (g_ino_fds[i].fd == oldfd) {
            old_tracked = 1; old_inst = g_ino_fds[i].inst_id;
        } else if (g_ino_fds[i].fd == newfd) {
            g_ino_fds[i].in_use = 0U; g_ino_fds[i].fd = -1; g_ino_fds[i].inst_id = 0U;
            vfs_ino_clear_watches_for_fd_locked(newfd);
            overwrote = 1;
        }
    }
    if (old_tracked) {
        vfs_ino_track_fd_locked(newfd, old_inst);
        for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
            if (!g_ino_watches[i].in_use || g_ino_watches[i].fd != oldfd) continue;
            for (int j = 0; j < VFS_INO_WATCH_MAX; j++) {
                if (!g_ino_watches[j].in_use) {
                    u_memcpy(&g_ino_watches[j], &g_ino_watches[i], sizeof(g_ino_watches[j]));
                    g_ino_watches[j].fd  = newfd;
                    g_ino_watches[j].seq = ++g_ino_wseq;
                    break;
                }
            }
        }
        vfs_ino_recount_upper_locked();
    } else {
        vfs_ino_recount_fds_locked();
    }
    if (overwrote) vfs_ino_gc_convs_locked();
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
    return (old_tracked && !ulexec_is_ino_fd(newfd)) ? 1 : 0;
}

__attribute__((noinline)) void vfs_inotify_on_fd_close_range(unsigned int first, unsigned int last) {
    if (first > last || u_atomic_load32_acq(&g_ino_fd_count) == 0U) return;
    uint64_t saved_mask;
    u_pid_spin_lock_sig(&g_ino_lock, &saved_mask);
    int changed = 0;
    for (int i = 0; i < VFS_INO_FD_MAX; i++) {
        if (g_ino_fds[i].in_use && g_ino_fds[i].fd >= 0 &&
            (unsigned int)g_ino_fds[i].fd >= first && (unsigned int)g_ino_fds[i].fd <= last) {
            g_ino_fds[i].in_use = 0U; g_ino_fds[i].fd = -1; g_ino_fds[i].inst_id = 0U;
            changed = 1;
        }
    }
    if (changed) {
        for (int i = 0; i < VFS_INO_WATCH_MAX; i++) {
            if (g_ino_watches[i].in_use && g_ino_watches[i].fd >= 0 &&
                (unsigned int)g_ino_watches[i].fd >= first && (unsigned int)g_ino_watches[i].fd <= last) {
                g_ino_watches[i].in_use = 0U;
            }
        }
        vfs_ino_recount_upper_locked();
        vfs_ino_gc_convs_locked();
        vfs_ino_recount_fds_locked();
    }
    u_pid_spin_unlock_sig(&g_ino_lock, saved_mask);
}
