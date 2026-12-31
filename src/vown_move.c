/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "vown_internal.h"

#define VOWN_S_IFMT            0170000U
#define VOWN_S_IFDIR           0040000U
#define VOWN_WALK_MAX_DEPTH    32U
#define VOWN_WALK_MAX_INSERT   512U
#define VOWN_WALK_MAX_VISIT    2048U
#define VOWN_NONROOT_RESERVE   64U
#define VOWN_CHMOD_HELD_MAX    16U

typedef struct {
    int      fd;
    uint32_t mode;
} vown_chmod_held_t;

void vown_prepare_move_plan(
    const char       *old_host,
    const char       *new_host,
    vown_move_plan_t *out_plan
) {
    if (!out_plan) {
        return;
    }
    out_plan->action = VOWN_MOVE_NONE;
    out_plan->uid    = 0U;
    out_plan->gid    = 0U;
    if (!(g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT) ||
        vown_home_count_fast() == 0U ||
        !old_host || old_host[0] != '/') {
        return;
    }
    uint32_t old_uid = 0U, old_gid = 0U, new_uid = 0U, new_gid = 0U;
    int old_in_home = vown_match_home_host(old_host, &old_uid, &old_gid);
    int new_in_home = 0;
    if (new_host && new_host[0] == '/') {
        const char *nvp = vown_host_to_vpath(new_host);
        if (nvp) {
            new_in_home = vown_match_home_vpath(nvp, &new_uid, &new_gid);
        }
    }
    if ((!old_in_home && !new_in_home) ||
        (old_in_home && new_in_home && old_uid == new_uid && old_gid == new_gid)) {
        return;
    }
    if (old_in_home && (old_uid != 0U || old_gid != 0U)) {
        out_plan->action = VOWN_MOVE_SET_UID_GID;
        out_plan->uid    = old_uid;
        out_plan->gid    = old_gid;
    } else if (!old_in_home && new_in_home && (new_uid != 0U || new_gid != 0U)) {
        out_plan->action = VOWN_MOVE_SET_ROOT_EXPL;
    }
}

/* Returns: 1 if inserted, 0 if skipped/updated in-place, <0 on -ENOSPC. */
static int vown_apply_plan_inode(
    uint64_t                dev,
    uint64_t                ino,
    uint32_t                mode,
    const vown_move_plan_t *plan,
    int                     is_root
) {
    if (ino == 0ULL) {
        return 0;
    }
    uint32_t cur_uid = 0U, cur_gid = 0U, cur_flags = 0U;
    if (vown_lookup_ex(dev, ino, &cur_uid, &cur_gid, &cur_flags)) {
        if (plan->action == VOWN_MOVE_SET_ROOT_EXPL &&
            cur_uid == 0U && cur_gid == 0U &&
            (cur_flags & VOWN_F_EXPLICIT_OWNER_BIT) == 0U) {
            (void)vown_set_ex(dev, ino, 0U, 0U, ~0U,
                              cur_flags | VOWN_F_EXPLICIT_OWNER_BIT);
        }
        return 0;
    }
    if (!is_root && vown_table_count() >= (VOWN_SLOTS_TOTAL - VOWN_NONROOT_RESERVE)) {
        return -U_ENOSPC;
    }
    int rc = 0;
    if (plan->action == VOWN_MOVE_SET_UID_GID) {
        rc = vown_set_ex(dev, ino, plan->uid, plan->gid, mode & 07777U, 0U);
    } else if (plan->action == VOWN_MOVE_SET_ROOT_EXPL) {
        rc = vown_set_ex(dev, ino, 0U, 0U, mode & 07777U, VOWN_F_EXPLICIT_OWNER_BIT);
    } else {
        return 0;
    }
    return (rc < 0) ? rc : 1;
}

static int vown_stk_push(
    char       *buf,
    size_t      cap,
    size_t     *top,
    const char *rel,
    size_t      rlen,
    uint8_t     depth,
    uint32_t    dir_mode
) {
    if (rlen > 4000U || rlen + 8U > cap - *top) {
        return 0;
    }
    size_t p = *top;
    if (rlen > 0U) {
        u_memcpy(buf + p, rel, rlen);
    }
    buf[p + rlen] = '\0';
    p += rlen + 1U;
    uint16_t len16 = (uint16_t)rlen;
    u_memcpy(buf + p, &len16, sizeof(len16));
    p += sizeof(len16);
    buf[p++] = (char)depth;
    u_memcpy(buf + p, &dir_mode, sizeof(dir_mode));
    p += sizeof(dir_mode);
    *top = p;
    return 1;
}

static long vown_open_dir_for_walk(
    const char *path,
    uint32_t    dir_mode,
    int        *out_need_restore,
    uint32_t   *out_saved_perm
) {
    *out_need_restore = 0;
    *out_saved_perm   = 0U;
    int h_dfd;
    const char *h_rel;
    vfs_cache_host_rel(path, &h_dfd, &h_rel);
    int oflags = U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC;
    long fd = raw_syscall(U_NR_openat, (long)h_dfd, (long)(uintptr_t)h_rel,
                          (long)oflags, 0, 0, 0);
    if (fd == -U_EACCES && (g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT)) {
        uint32_t sp = dir_mode & 07777U;
        if (raw_syscall(U_NR_fchmodat, (long)h_dfd, (long)(uintptr_t)h_rel,
                        (long)(sp | 0500U), 0, 0, 0) == 0) {
            fd = raw_syscall(U_NR_openat, (long)h_dfd, (long)(uintptr_t)h_rel,
                             (long)oflags, 0, 0, 0);
            if (fd >= 0) {
                *out_need_restore = 1;
                *out_saved_perm   = sp;
            } else {
                (void)raw_syscall(U_NR_fchmodat, (long)h_dfd, (long)(uintptr_t)h_rel,
                                  (long)sp, 0, 0, 0);
            }
        }
    }
    return fd;
}

static int vown_skip_walk_entry(const char *name, size_t nlen) {
    if (nlen == 0U) return 1;
    if (nlen == 1U && name[0] == '.') return 1;
    if (nlen == 2U && name[0] == '.' && name[1] == '.') return 1;
    if (nlen >= 4U && u_memcmp(name, ".wh.", 4U) == 0) return 1;
    if (nlen >= 6U && u_memcmp(name, ".uphl_", 6U) == 0) return 1;
    return 0;
}

typedef struct {
    char                   *dent_buf;
    size_t                  dent_sz;
    char                   *child_rel;
    size_t                  child_sz;
    char                   *stk_buf;
    size_t                  stk_sz;
    size_t                  stk_top;
    const vown_move_plan_t *plan;
    int                     is_root;
    uint32_t                inserted;
    uint32_t                visited;
    int                     stop;
} vown_walk_ctx_t;

static void vown_walk_scan_dfd(
    vown_walk_ctx_t *w,
    long             dfd,
    const char      *cur_rel,
    size_t           cur_rel_len,
    uint8_t          depth
) {
    while (!w->stop) {
        long n;
        do {
            n = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)w->dent_buf,
                            (long)w->dent_sz, 0, 0, 0);
        } while (n == -U_EINTR);
        if (n <= 0) {
            break;
        }
        size_t pos = 0U;
        while (pos + 20U <= (size_t)n) {
            uint16_t rl = 0U;
            u_memcpy(&rl, w->dent_buf + pos + 16U, sizeof(rl));
            if (rl < 20U || pos + (size_t)rl > (size_t)n) {
                break;
            }
            const char *dname = w->dent_buf + pos + 19U;
            size_t max_nlen = (size_t)rl - 19U;
            size_t nlen = 0U;
            while (nlen < max_nlen && dname[nlen] != '\0') {
                nlen++;
            }
            pos += (size_t)rl;
            if (nlen == max_nlen || vown_skip_walk_entry(dname, nlen)) {
                continue;
            }
            w->visited++;
            if (w->visited > VOWN_WALK_MAX_VISIT) {
                w->stop = 1;
                break;
            }
            struct u_stat cst;
            if (raw_syscall(U_NR_newfstatat, dfd, (long)(uintptr_t)dname,
                            (long)(uintptr_t)&cst, (long)U_AT_SYMLINK_NOFOLLOW,
                            0, 0) != 0) {
                continue;
            }
            int ar = vown_apply_plan_inode(cst.st_dev, cst.st_ino, cst.st_mode,
                                           w->plan, w->is_root);
            if (ar < 0) {
                w->stop = 1;
                break;
            }
            if (ar > 0) {
                w->inserted++;
                if (w->inserted >= VOWN_WALK_MAX_INSERT) {
                    w->stop = 1;
                    break;
                }
            }
            if ((cst.st_mode & VOWN_S_IFMT) == VOWN_S_IFDIR &&
                (uint32_t)depth + 1U < VOWN_WALK_MAX_DEPTH) {
                size_t clen = (cur_rel_len == 0U) ? nlen : (cur_rel_len + 1U + nlen);
                if (clen + 1U <= w->child_sz) {
                    if (cur_rel_len == 0U) {
                        u_memcpy(w->child_rel, dname, nlen);
                    } else {
                        u_memcpy(w->child_rel, cur_rel, cur_rel_len);
                        w->child_rel[cur_rel_len] = '/';
                        u_memcpy(w->child_rel + cur_rel_len + 1U, dname, nlen);
                    }
                    w->child_rel[clen] = '\0';
                    (void)vown_stk_push(w->stk_buf, w->stk_sz, &w->stk_top,
                                        w->child_rel, clen, (uint8_t)(depth + 1U),
                                        cst.st_mode);
                }
            }
        }
    }
}

/* Bounded iterative subtree walk after a directory rename crosses /home/<user>. */
static __attribute__((noinline)) void vown_walk_dir_post_rename(
    const char             *root_host,
    uint32_t                root_mode,
    const vown_move_plan_t *plan,
    int                     is_root
) {
    size_t rlen = u_strlen(root_host);
    while (rlen > 1U && root_host[rlen - 1U] == '/') {
        rlen--;
    }
    if (rlen == 0U || rlen + 2U >= 4096U) {
        return;
    }
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        return;
    }
    vown_walk_ctx_t w = {
        .dent_buf  = sc->path_a, .dent_sz  = sizeof(sc->path_a),
        .child_rel = sc->path_c, .child_sz = sizeof(sc->path_c),
        .stk_buf   = sc->misc,   .stk_sz   = sizeof(sc->misc),
        .stk_top   = 0U, .plan = plan, .is_root = is_root,
        .inserted  = 0U, .visited = 0U, .stop = 0
    };
    char *cur_path = sc->path_b;
    vown_chmod_held_t held[VOWN_CHMOD_HELD_MAX];
    uint32_t held_n = 0U;

    (void)vown_stk_push(w.stk_buf, w.stk_sz, &w.stk_top, "", 0U, 0U, root_mode);

    while (!w.stop && w.stk_top >= 8U &&
           w.inserted < VOWN_WALK_MAX_INSERT && w.visited < VOWN_WALK_MAX_VISIT) {
        uint16_t rel16 = 0U;
        uint8_t  depth = 0U;
        uint32_t dmode = 0U;
        size_t tp = w.stk_top - 7U;
        u_memcpy(&rel16, w.stk_buf + tp, sizeof(rel16));
        depth = (uint8_t)w.stk_buf[tp + 2U];
        u_memcpy(&dmode, w.stk_buf + tp + 3U, sizeof(dmode));
        if (w.stk_top < (size_t)rel16 + 8U) {
            break;
        }
        w.stk_top -= (size_t)rel16 + 8U;
        const char *rel = w.stk_buf + w.stk_top;

        size_t cur_rel_len = (size_t)rel16;
        const char *cur_rel = "";
        if (cur_rel_len == 0U) {
            u_memcpy(cur_path, root_host, rlen);
            cur_path[rlen] = '\0';
        } else {
            if (rlen + 1U + cur_rel_len + 1U > sizeof(sc->path_b)) {
                continue;
            }
            u_memcpy(cur_path, root_host, rlen);
            cur_path[rlen] = '/';
            u_memcpy(cur_path + rlen + 1U, rel, cur_rel_len);
            cur_path[rlen + 1U + cur_rel_len] = '\0';
            cur_rel = cur_path + rlen + 1U;
        }

        int need_restore = 0;
        uint32_t saved_perm = 0U;
        long dfd = vown_open_dir_for_walk(cur_path, dmode, &need_restore, &saved_perm);
        if (dfd < 0) {
            continue;
        }
        vown_walk_scan_dfd(&w, dfd, cur_rel, cur_rel_len, depth);
        if (need_restore && held_n < VOWN_CHMOD_HELD_MAX) {
            held[held_n].fd   = (int)dfd;
            held[held_n].mode = saved_perm;
            held_n++;
        } else {
            if (need_restore) {
                (void)raw_syscall(U_NR_fchmod, dfd, (long)saved_perm, 0, 0, 0, 0);
            }
            (void)raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
        }
    }

    while (held_n > 0U) {
        held_n--;
        (void)raw_syscall(U_NR_fchmod, (long)held[held_n].fd,
                          (long)held[held_n].mode, 0, 0, 0, 0);
        (void)raw_syscall(U_NR_close, (long)held[held_n].fd, 0, 0, 0, 0, 0);
    }
    ulexec_release_scratch(sc);
}

__attribute__((noinline)) void vown_commit_move_plan(
    const char             *post_host,
    const vown_move_plan_t *plan
) {
    if (!post_host || post_host[0] != '/' || !plan || plan->action == VOWN_MOVE_NONE) {
        return;
    }
    int h_dfd;
    const char *h_rel;
    struct u_stat st;
    vfs_cache_host_rel(post_host, &h_dfd, &h_rel);
    if (raw_syscall(U_NR_newfstatat, (long)h_dfd, (long)(uintptr_t)h_rel,
                    (long)(uintptr_t)&st, (long)U_AT_SYMLINK_NOFOLLOW, 0, 0) != 0) {
        return;
    }
    int is_root = ulexec_has_outer_root();
    int ar = vown_apply_plan_inode(st.st_dev, st.st_ino, st.st_mode, plan, is_root);
    if (ar >= 0 && (st.st_mode & VOWN_S_IFMT) == VOWN_S_IFDIR) {
        vown_walk_dir_post_rename(post_host, st.st_mode, plan, is_root);
    }
}

__attribute__((noinline)) void sigsys_vown_materialize_move(
    const char *old_host,
    const char *new_host,
    uint64_t    dev,
    uint64_t    ino,
    uint32_t    mode
) {
    vown_move_plan_t plan;
    vown_prepare_move_plan(old_host, new_host, &plan);
    if (plan.action == VOWN_MOVE_NONE) {
        return;
    }
    if (ino == 0ULL) {
        int h_dfd;
        const char *h_rel;
        struct u_stat st;
        vfs_cache_host_rel(old_host, &h_dfd, &h_rel);
        if (raw_syscall(U_NR_newfstatat, (long)h_dfd, (long)(uintptr_t)h_rel,
                        (long)(uintptr_t)&st, (long)U_AT_SYMLINK_NOFOLLOW, 0, 0) != 0) {
            return;
        }
        dev  = st.st_dev;
        ino  = st.st_ino;
        mode = st.st_mode;
    }
    (void)vown_apply_plan_inode(dev, ino, mode, &plan, ulexec_has_outer_root());
}
