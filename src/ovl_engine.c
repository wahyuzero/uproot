/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * ovl_engine.c - Unified freestanding OverlayFS engine.
 *
 * Eliminates dual-engine semantic drift and large stack frames by using
 * 4096 B scratch buffers (ulexec_scratch_t) and dynamically grown mmap
 * hash/worklist structures for merged directories, rmdir emptiness checks,
 * atomic copy-up, and iterative directory-tree copy-up on rename().
 */

#include "ovl_engine.h"

#ifndef U_S_IFIFO
#define U_S_IFIFO 0010000U
#endif
#ifndef U_S_IFCHR
#define U_S_IFCHR 0020000U
#endif
#ifndef U_S_IFBLK
#define U_S_IFBLK 0060000U
#endif
#ifndef U_EBUSY
#define U_EBUSY   16
#endif

typedef struct {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
} ovl_dirent64_t;

static volatile uint32_t g_ovl_eng_tmp_seq = 0U;

static size_t ovl_trim_len(const char *p) {
    if (!p) return 0U;
    size_t n = u_strlen(p);
    while (n > 1U && p[n - 1U] == '/') n--;
    return n;
}

static void ovl_trim_rel(const char **rel, size_t *len) {
    const char *r = *rel;
    size_t n = *len;
    while (n > 0U && r[0] == '/') { r++; n--; }
    while (n > 0U && r[n - 1U] == '/') n--;
    *rel = r;
    *len = n;
}

static void *ovl_eng_mmap(size_t sz) {
    if (sz == 0U) return NULL;
    long r = u_sys_mmap(0, sz, U_PROT_READ | U_PROT_WRITE,
                        U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
    if ((uintptr_t)r >= (uintptr_t)(-4095L)) return NULL;
    return (void *)(uintptr_t)r;
}

static void ovl_eng_munmap(void *p, size_t sz) {
    if (p && sz > 0U) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)p, (long)sz, 0, 0, 0, 0);
    }
}

int ovl_eng_stat_lstat(const char *host_path, struct u_stat *st) {
    return (raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)host_path,
                        (long)(uintptr_t)st, (long)U_AT_SYMLINK_NOFOLLOW, 0, 0) == 0) ? 1 : 0;
}

int ovl_eng_join_path(const char *base, size_t blen, const char *tail, size_t tlen,
                      char *out, size_t cap, size_t *out_len) {
    if (!base || !out || cap == 0U) return -U_EINVAL;
    while (blen > 1U && base[blen - 1U] == '/') blen--;
    while (tlen > 0U && tail && tail[0] == '/') { tail++; tlen--; }
    while (tlen > 0U && tail && tail[tlen - 1U] == '/') tlen--;
    if (blen >= cap) return -U_ENAMETOOLONG;
    if (tlen == 0U) {
        u_memcpy(out, base, blen);
        out[blen] = '\0';
        if (out_len) *out_len = blen;
        return 0;
    }
    if (!tail) return -U_EINVAL;
    size_t need_slash = (blen == 1U && base[0] == '/') ? 0U : 1U;
    size_t avail = cap - 1U - blen;
    if (need_slash > avail || tlen > avail - need_slash) return -U_ENAMETOOLONG;
    size_t tot = blen + need_slash + tlen;
    if (tot >= cap) return -U_ENAMETOOLONG;
    u_memcpy(out, base, blen);
    if (need_slash) out[blen] = '/';
    u_memcpy(out + blen + need_slash, tail, tlen);
    out[tot] = '\0';
    if (out_len) *out_len = tot;
    return 0;
}

int ovl_eng_has_reserved_comp(const char *rel, size_t rel_len) {
    ovl_trim_rel(&rel, &rel_len);
    size_t p = 0U;
    while (p < rel_len) {
        while (p < rel_len && rel[p] == '/') p++;
        if (p >= rel_len) break;
        size_t cs = p;
        while (p < rel_len && rel[p] != '/') p++;
        size_t cl = p - cs;
        if (ovl_is_reserved_comp(rel + cs, cl) ||
            vfs_is_uphl_reserved_comp(rel + cs, cl)) {
            return 1;
        }
    }
    return 0;
}

int ovl_eng_check_wh_file(const char *dir_host, size_t dir_len,
                          const char *comp, size_t comp_len,
                          char *tmp, size_t tmp_sz) {
    if (!dir_host || dir_host[0] != '/' || comp_len == 0U || comp_len > 255U) return 0;
    if (tmp_sz < sizeof(struct u_stat) + 280U) return 0;
    uintptr_t st_addr = ((uintptr_t)tmp + tmp_sz - sizeof(struct u_stat)) & ~(uintptr_t)7U;
    if (st_addr <= (uintptr_t)tmp + 260U) return 0;
    size_t path_cap = (size_t)(st_addr - (uintptr_t)tmp);
    while (dir_len > 1U && dir_host[dir_len - 1U] == '/') dir_len--;
    size_t need_slash = (dir_len == 1U && dir_host[0] == '/') ? 0U : 1U;
    if (dir_len + need_slash + 260U > path_cap) return 0;
    u_memcpy(tmp, dir_host, dir_len);
    size_t pos = dir_len;
    if (need_slash) tmp[pos++] = '/';
    int wlen = ovl_fmt_wh_name(comp, comp_len, tmp + pos, path_cap - pos);
    if (wlen <= 0) return 0;
    struct u_stat *stp = (struct u_stat *)(void *)st_addr;
    return ovl_eng_stat_lstat(tmp, stp);
}

__attribute__((noinline))
int ovl_eng_check_opq(const char *dir_host, size_t dir_len,
                      char *tmp, size_t tmp_sz) {
    if (!dir_host || dir_host[0] != '/') return 0;
    if (tmp_sz < sizeof(struct u_stat) + 32U) return 0;
    uintptr_t st_addr = ((uintptr_t)tmp + tmp_sz - sizeof(struct u_stat)) & ~(uintptr_t)7U;
    if (st_addr <= (uintptr_t)tmp + 16U) return 0;
    size_t path_cap = (size_t)(st_addr - (uintptr_t)tmp);
    while (dir_len > 1U && dir_host[dir_len - 1U] == '/') dir_len--;
    size_t need_slash = (dir_len == 1U && dir_host[0] == '/') ? 0U : 1U;
    if (dir_len + need_slash + 13U > path_cap) return 0;
    u_memcpy(tmp, dir_host, dir_len);
    size_t pos = dir_len;
    if (need_slash) tmp[pos++] = '/';
    u_memcpy(tmp + pos, ".wh..wh..opq", 13U);
    struct u_stat *stp = (struct u_stat *)(void *)st_addr;
    return ovl_eng_stat_lstat(tmp, stp);
}

/* Walk ancestors/leaf of rel inside base_host using caller's 4096B curdir/tmp buffers.
 * Returns bitmask: bit0 = whited out (target hidden), bit1 = opaque dir hit (deeper layers hidden),
 * bit2 = non-dir ancestor blocks descendant lookup (-ENOTDIR). */
static int ovl_eng_scan_layer_block(
    const char *base_host, size_t base_len,
    const char *rel, size_t rel_len,
    char *curdir, size_t curdir_sz,
    char *tmp, size_t tmp_sz
) {
    int flags = 0;
    while (base_len > 1U && base_host[base_len - 1U] == '/') base_len--;
    if (base_len == 0U || base_len + 1U > curdir_sz) return 0;
    if (ovl_eng_check_opq(base_host, base_len, tmp, tmp_sz)) {
        flags |= 2;
    }
    u_memcpy(curdir, base_host, base_len);
    curdir[base_len] = '\0';
    size_t cpos = base_len;
    size_t cur = 0U;
    while (cur < rel_len) {
        while (cur < rel_len && rel[cur] == '/') cur++;
        if (cur >= rel_len) break;
        size_t cs = cur;
        while (cur < rel_len && rel[cur] != '/') cur++;
        size_t clen = cur - cs;
        if (ovl_eng_check_wh_file(curdir, cpos, rel + cs, clen, tmp, tmp_sz)) {
            flags |= 1;
            break;
        }
        size_t need_slash = (cpos == 1U && curdir[0] == '/') ? 0U : 1U;
        if (cpos + need_slash + clen + 1U > curdir_sz) break;
        if (need_slash) curdir[cpos++] = '/';
        u_memcpy(curdir + cpos, rel + cs, clen);
        cpos += clen;
        curdir[cpos] = '\0';
        size_t next = cur;
        while (next < rel_len && rel[next] == '/') next++;
        if (next < rel_len) {
            if (tmp_sz >= sizeof(struct u_stat) + 16U) {
                uintptr_t ast_addr = ((uintptr_t)tmp + tmp_sz - sizeof(struct u_stat)) & ~(uintptr_t)7U;
                struct u_stat *ast = (struct u_stat *)(void *)ast_addr;
                if (ovl_eng_stat_lstat(curdir, ast) &&
                    (ast->st_mode & VFS_S_IFMT) != VFS_S_IFDIR) {
                    flags |= 4;
                    break;
                }
            }
            if (ovl_eng_check_opq(curdir, cpos, tmp, tmp_sz)) {
                flags |= 2;
            }
        }
    }
    return flags;
}

__attribute__((noinline))
int ovl_eng_path_blocked(const char *base_host, size_t base_len,
                         const char *rel, size_t rel_len,
                         int *out_non_dir_ancestor) {
    if (out_non_dir_ancestor) *out_non_dir_ancestor = 0;
    if (!base_host || base_host[0] != '/') return 0;
    ovl_trim_rel(&rel, &rel_len);
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return 0;
    int fl = ovl_eng_scan_layer_block(base_host, base_len, rel, rel_len,
                                      sc->path_a, sizeof(sc->path_a),
                                      sc->path_b, sizeof(sc->path_b));
    if (rel_len > 0U && (fl & 5) == 0 &&
        ovl_eng_check_opq(sc->path_a, u_strlen(sc->path_a), sc->path_b, sizeof(sc->path_b))) {
        fl |= 2;
    }
    ulexec_release_scratch(sc);
    if (out_non_dir_ancestor && (fl & 4)) *out_non_dir_ancestor = 1;
    return (fl != 0) ? 1 : 0;
}

__attribute__((noinline))
int ovl_eng_lookup(const ovl_view_t *v, const char *rel, size_t rel_len,
                   char *out_host, size_t out_sz, size_t *out_len,
                   uint32_t *out_mode, int *out_lower_idx) {
    if (out_mode) *out_mode = 0U;
    if (out_lower_idx) *out_lower_idx = -1;
    ovl_trim_rel(&rel, &rel_len);
    if (rel_len > 0U && ovl_eng_has_reserved_comp(rel, rel_len)) {
        return -U_ENOENT;
    }

    int has_upper = (v->upper && v->upper[0] == '/' && v->upper_len > 0U) ? 1 : 0;
    if (rel_len == 0U) {
        struct u_stat rst;
        const char *root_h = NULL;
        size_t rlen = 0U;
        uint32_t rmode = VFS_S_IFDIR | 0755U;
        int rret = 2;
        if (has_upper && ovl_eng_stat_lstat(v->upper, &rst)) {
            root_h = v->upper; rlen = v->upper_len; rmode = rst.st_mode; rret = 1;
        } else {
            for (uint8_t li = 0U; li < v->n_lowers && li < ULEXEC_MAX_OVL_LOWERS; li++) {
                if (v->lowers[li] && v->lowers[li][0] == '/' && ovl_eng_stat_lstat(v->lowers[li], &rst)) {
                    root_h = v->lowers[li]; rlen = v->lower_lens[li];
                    rmode = rst.st_mode; rret = 2;
                    if (out_lower_idx) *out_lower_idx = (int)li;
                    break;
                }
            }
            if (!root_h) {
                if (has_upper) { root_h = v->upper; rlen = v->upper_len; rret = 1; }
                else if (v->n_lowers > 0U && v->lowers[0]) {
                    root_h = v->lowers[0]; rlen = (size_t)v->lower_lens[0]; rret = 2;
                } else { return -U_ENOENT; }
            }
        }
        if (!root_h) return -U_ENOENT;
        if (out_host) {
            if (rlen + 1U > out_sz) return -U_ENAMETOOLONG;
            u_memcpy(out_host, root_h, rlen + 1U);
        }
        if (out_len) *out_len = rlen;
        if (out_mode) *out_mode = rmode;
        return rret;
    }

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    int ret = 0;
    int upper_blocks_lower = 0;
    struct u_stat st;

    if (has_upper) {
        int ufl = ovl_eng_scan_layer_block(v->upper, v->upper_len, rel, rel_len,
                                           sc->path_a, sizeof(sc->path_a),
                                           sc->path_b, sizeof(sc->path_b));
        if (ufl & 4) { ret = -U_ENOTDIR; goto out; }
        if (ufl & 3) upper_blocks_lower = 1;
        if ((ufl & 1) == 0) {
            size_t tlen = 0U;
            if (ovl_eng_join_path(v->upper, v->upper_len, rel, rel_len,
                                  sc->path_c, sizeof(sc->path_c), &tlen) == 0 &&
                ovl_eng_stat_lstat(sc->path_c, &st)) {
                if (out_host) {
                    if (tlen + 1U > out_sz) { ret = -U_ENAMETOOLONG; goto out; }
                    u_memcpy(out_host, sc->path_c, tlen + 1U);
                }
                if (out_len) *out_len = tlen;
                if (out_mode) *out_mode = st.st_mode;
                ret = 1;
                goto out;
            }
        }
    }

    if (!upper_blocks_lower) {
        for (uint8_t li = 0U; li < v->n_lowers && li < ULEXEC_MAX_OVL_LOWERS; li++) {
            const char *lb = v->lowers[li];
            if (!lb || lb[0] != '/') continue;
            size_t ll = v->lower_lens[li];
            int lfl = ovl_eng_scan_layer_block(lb, ll, rel, rel_len,
                                               sc->path_a, sizeof(sc->path_a),
                                               sc->path_b, sizeof(sc->path_b));
            if (lfl & 4) { ret = -U_ENOTDIR; goto out; }
            if (lfl & 1) break;
            size_t tlen = 0U;
            if (ovl_eng_join_path(lb, ll, rel, rel_len,
                                  sc->path_c, sizeof(sc->path_c), &tlen) == 0 &&
                ovl_eng_stat_lstat(sc->path_c, &st)) {
                if (out_host) {
                    if (tlen + 1U > out_sz) { ret = -U_ENAMETOOLONG; goto out; }
                    u_memcpy(out_host, sc->path_c, tlen + 1U);
                }
                if (out_len) *out_len = tlen;
                if (out_mode) *out_mode = st.st_mode;
                if (out_lower_idx) *out_lower_idx = (int)li;
                ret = 2;
                goto out;
            }
            if (lfl & 2) break;
        }
    }

    if (out_host) {
        const char *fb = has_upper ? v->upper : ((v->n_lowers > 0U) ? v->lowers[0] : NULL);
        size_t fbl = has_upper ? v->upper_len : ((v->n_lowers > 0U) ? (size_t)v->lower_lens[0] : 0U);
        int jr = fb ? ovl_eng_join_path(fb, fbl, rel, rel_len, out_host, out_sz, out_len)
                    : -U_ENOENT;
        ret = (jr < 0) ? jr : 0;
    } else {
        ret = 0;
    }
out:
    ulexec_release_scratch(sc);
    return ret;
}

/* =========================================================================
 * Dynamic mmap Name Hash Set (unlimited entries + hashed long whiteouts)
 * ========================================================================= */
typedef struct {
    char     *strs;
    size_t    str_used;
    size_t    str_cap;
    uint32_t *ht_off; /* 0 = empty, else offset+1 into strs */
    uint16_t *ht_len;
    size_t    ht_cap; /* power of 2 */
    size_t    count;
} ovl_nset_t;

static uint64_t ovl_fnv1a(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0U; i < n; i++) {
        h = (h ^ (uint8_t)s[i]) * 1099511628211ULL;
    }
    return h;
}

static int ovl_nset_init(ovl_nset_t *ns) {
    u_memset(ns, 0, sizeof(*ns));
    ns->str_cap = 16384U;
    ns->ht_cap  = 1024U;
    ns->strs   = (char *)ovl_eng_mmap(ns->str_cap);
    ns->ht_off = (uint32_t *)ovl_eng_mmap(ns->ht_cap * sizeof(uint32_t));
    ns->ht_len = (uint16_t *)ovl_eng_mmap(ns->ht_cap * sizeof(uint16_t));
    if (!ns->strs || !ns->ht_off || !ns->ht_len) {
        ovl_eng_munmap(ns->strs, ns->str_cap);
        ovl_eng_munmap(ns->ht_off, ns->ht_cap * sizeof(uint32_t));
        ovl_eng_munmap(ns->ht_len, ns->ht_cap * sizeof(uint16_t));
        u_memset(ns, 0, sizeof(*ns));
        return -U_ENOMEM;
    }
    return 0;
}

static void ovl_nset_free(ovl_nset_t *ns) {
    ovl_eng_munmap(ns->strs, ns->str_cap);
    ovl_eng_munmap(ns->ht_off, ns->ht_cap * sizeof(uint32_t));
    ovl_eng_munmap(ns->ht_len, ns->ht_cap * sizeof(uint16_t));
    u_memset(ns, 0, sizeof(*ns));
}

static int ovl_nset_rehash(ovl_nset_t *ns) {
    size_t ncap = ns->ht_cap * 2U;
    if (ncap < ns->ht_cap || ncap > (1U << 22)) return -U_ENOMEM;
    uint32_t *noff = (uint32_t *)ovl_eng_mmap(ncap * sizeof(uint32_t));
    uint16_t *nlen = (uint16_t *)ovl_eng_mmap(ncap * sizeof(uint16_t));
    if (!noff || !nlen) {
        ovl_eng_munmap(noff, ncap * sizeof(uint32_t));
        ovl_eng_munmap(nlen, ncap * sizeof(uint16_t));
        return -U_ENOMEM;
    }
    size_t mask = ncap - 1U;
    for (size_t i = 0U; i < ns->ht_cap; i++) {
        if (ns->ht_off[i] == 0U) continue;
        uint32_t off = ns->ht_off[i] - 1U;
        uint16_t len = ns->ht_len[i];
        size_t slot = (size_t)ovl_fnv1a(ns->strs + off, len) & mask;
        while (noff[slot] != 0U) slot = (slot + 1U) & mask;
        noff[slot] = off + 1U;
        nlen[slot] = len;
    }
    ovl_eng_munmap(ns->ht_off, ns->ht_cap * sizeof(uint32_t));
    ovl_eng_munmap(ns->ht_len, ns->ht_cap * sizeof(uint16_t));
    ns->ht_off = noff;
    ns->ht_len = nlen;
    ns->ht_cap = ncap;
    return 0;
}

static int ovl_nset_has_raw(const ovl_nset_t *ns, const char *name, size_t nlen) {
    size_t mask = ns->ht_cap - 1U;
    size_t slot = (size_t)ovl_fnv1a(name, nlen) & mask;
    while (ns->ht_off[slot] != 0U) {
        if (ns->ht_len[slot] == (uint16_t)nlen &&
            u_memcmp(ns->strs + (ns->ht_off[slot] - 1U), name, nlen) == 0) {
            return 1;
        }
        slot = (slot + 1U) & mask;
    }
    return 0;
}

/* Returns 1 if already present, 0 if inserted, < 0 on -ENOMEM. */
static int ovl_nset_seen_or_add(ovl_nset_t *ns, const char *name, size_t nlen) {
    if (nlen == 0U || nlen > 65535U) return 1;
    if (ovl_nset_has_raw(ns, name, nlen)) return 1;
    if ((ns->count + 1U) * 10U >= ns->ht_cap * 7U) {
        if (ovl_nset_rehash(ns) < 0) return -U_ENOMEM;
    }
    if (ns->str_used + nlen > ns->str_cap) {
        size_t ncap = ns->str_cap * 2U;
        while (ncap < ns->str_used + nlen) {
            if (ncap > (64U << 20)) return -U_ENOMEM;
            ncap *= 2U;
        }
        char *nbuf = (char *)ovl_eng_mmap(ncap);
        if (!nbuf) return -U_ENOMEM;
        u_memcpy(nbuf, ns->strs, ns->str_used);
        ovl_eng_munmap(ns->strs, ns->str_cap);
        ns->strs = nbuf;
        ns->str_cap = ncap;
    }
    uint32_t off = (uint32_t)ns->str_used;
    u_memcpy(ns->strs + off, name, nlen);
    ns->str_used += nlen;
    size_t mask = ns->ht_cap - 1U;
    size_t slot = (size_t)ovl_fnv1a(name, nlen) & mask;
    while (ns->ht_off[slot] != 0U) slot = (slot + 1U) & mask;
    ns->ht_off[slot] = off + 1U;
    ns->ht_len[slot] = (uint16_t)nlen;
    ns->count++;
    return 0;
}

static int ovl_nset_is_wh_hidden(const ovl_nset_t *ns, const char *name, size_t nlen) {
    if (ovl_nset_has_raw(ns, name, nlen)) return 1;
    if (nlen >= 252U && nlen <= 255U) {
        char hwh[48];
        if (ovl_fmt_wh_name(name, nlen, hwh, sizeof(hwh)) == 42 &&
            ovl_nset_has_raw(ns, hwh, 42U)) {
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * Low-stack Whiteout, Parent-Dir, Metadata & Atomic Copy-Up Primitives
 * ========================================================================= */
static __attribute__((noinline)) void ovl_eng_mkdir_p(const char *host_dir, size_t len) {
    while (len > 1U && host_dir[len - 1U] == '/') len--;
    if (len <= 1U) return;
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return;
    if (len < sizeof(sc->path_a)) {
        char *buf = sc->path_a;
        u_memcpy(buf, host_dir, len);
        buf[len] = '\0';
        for (size_t i = 1U; i < len; i++) {
            if (buf[i] == '/') {
                buf[i] = '\0';
                if (raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)buf, 0755, 0, 0, 0) == 0) {
                    sigsys_vown_note_created_path(buf, 1);
                }
                buf[i] = '/';
            }
        }
        if (raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)buf, 0755, 0, 0, 0) == 0) {
            sigsys_vown_note_created_path(buf, 1);
        }
    }
    ulexec_release_scratch(sc);
}

static __attribute__((noinline)) int ovl_eng_wh_op(const char *upper_path, int create_wh) {
    size_t ulen = ovl_trim_len(upper_path);
    size_t slash = ulen;
    while (slash > 0U && upper_path[slash - 1U] != '/') slash--;
    if (slash == 0U || slash >= ulen) return create_wh ? -U_EINVAL : 0;
    size_t blen = ulen - slash;
    if (blen > 255U) return -U_ENAMETOOLONG;
    if (create_wh && slash > 1U) ovl_eng_mkdir_p(upper_path, slash - 1U);

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    int ret = 0;
    if (slash + 260U > sizeof(sc->path_a)) {
        ret = -U_ENAMETOOLONG;
    } else {
        u_memcpy(sc->path_a, upper_path, slash);
        int wlen = ovl_fmt_wh_name(upper_path + slash, blen, sc->path_a + slash,
                                   sizeof(sc->path_a) - slash);
        if (wlen <= 0) {
            ret = -U_ENAMETOOLONG;
        } else if (create_wh) {
            long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                                  U_O_WRONLY | U_O_CREAT | U_O_TRUNC | U_O_NOFOLLOW | U_O_CLOEXEC,
                                  0600, 0, 0);
            if (fd < 0) ret = (int)fd;
            else raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        } else {
            raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a, 0, 0, 0, 0);
        }
    }
    ulexec_release_scratch(sc);
    return ret;
}

static __attribute__((noinline)) void ovl_eng_create_opq(const char *upper_dir) {
    size_t ulen = ovl_trim_len(upper_dir);
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return;
    if (ovl_eng_join_path(upper_dir, ulen, ".wh..wh..opq", 12U,
                          sc->path_a, sizeof(sc->path_a), NULL) == 0) {
        long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                              U_O_WRONLY | U_O_CREAT | U_O_TRUNC | U_O_NOFOLLOW | U_O_CLOEXEC,
                              0600, 0, 0);
        if (fd >= 0) raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    }
    ulexec_release_scratch(sc);
}

static void ovl_eng_copy_times(const char *host_path, int fd, const struct u_stat *st) {
    int dfd = (fd >= 0) ? fd : U_AT_FDCWD;
    const char *rel = (fd >= 0) ? NULL : host_path;
    int flags = (fd >= 0) ? 0 : U_AT_SYMLINK_NOFOLLOW;
#if defined(__arm__)
    struct { int64_t sec; int64_t nsec; } ts64[2] = {
        { (int64_t)st->st_atime, (int64_t)st->st_atime_nsec },
        { (int64_t)st->st_mtime, (int64_t)st->st_mtime_nsec }
    };
    long r = raw_syscall(U_NR_utimensat_time64, (long)dfd, (long)(uintptr_t)rel,
                         (long)(uintptr_t)ts64, (long)flags, 0, 0);
    if (r == -U_ENOSYS || r == -U_EPERM) {
        struct { long sec; long nsec; } ts32[2] = {
            { (long)st->st_atime, (long)st->st_atime_nsec },
            { (long)st->st_mtime, (long)st->st_mtime_nsec }
        };
        (void)raw_syscall(U_NR_utimensat, (long)dfd, (long)(uintptr_t)rel,
                          (long)(uintptr_t)ts32, (long)flags, 0, 0);
    }
#else
    struct { int64_t sec; int64_t nsec; } ts[2] = {
        { (int64_t)st->st_atime, (int64_t)st->st_atime_nsec },
        { (int64_t)st->st_mtime, (int64_t)st->st_mtime_nsec }
    };
    (void)raw_syscall(U_NR_utimensat, (long)dfd, (long)(uintptr_t)rel,
                      (long)(uintptr_t)ts, (long)flags, 0, 0);
#endif
}

static void ovl_eng_format_tmp(const char *dst_host, size_t slash, char *out, size_t cap) {
    char pbuf[24], sbuf[24];
    u_fmt_u64((uint64_t)u_host_pid(), pbuf, sizeof(pbuf));
    uint32_t seq = u_atomic_add32_acqrel(&g_ovl_eng_tmp_seq, 1U) + 1U;
    u_fmt_u64((uint64_t)seq, sbuf, sizeof(sbuf));
    size_t pl = u_strlen(pbuf), sl = u_strlen(sbuf);
    if (slash + 11U + pl + 1U + sl + 1U > cap) { out[0] = '\0'; return; }
    u_memcpy(out, dst_host, slash);
    size_t pos = slash;
    u_memcpy(out + pos, ".tdovl_tmp_", 11U); pos += 11U;
    u_memcpy(out + pos, pbuf, pl); pos += pl;
    out[pos++] = '_';
    u_memcpy(out + pos, sbuf, sl + 1U);
}

static int ovl_eng_copy_fd_buf(long rfd, long wfd, char *buf, size_t bsz) {
    for (;;) {
        long nr = raw_syscall(U_NR_read, rfd, (long)(uintptr_t)buf, (long)bsz, 0, 0, 0);
        if (nr == -U_EINTR) continue;
        if (nr < 0) return (int)nr;
        if (nr == 0) return 0;
        long off = 0;
        while (off < nr) {
            long nw = raw_syscall(U_NR_write, wfd, (long)(uintptr_t)(buf + off), nr - off, 0, 0, 0);
            if (nw == -U_EINTR) continue;
            if (nw <= 0) return (nw < 0) ? (int)nw : -U_EIO;
            off += nw;
        }
    }
}

static void ovl_eng_copy_vown_meta(const struct u_stat *lst, const char *dst_host) {
    struct u_stat ust;
    if (ovl_eng_stat_lstat(dst_host, &ust)) {
        vown_copy(lst->st_dev, lst->st_ino, ust.st_dev, ust.st_ino, lst->st_mode, ust.st_mode);
    }
}

static __attribute__((noinline)) int ovl_eng_copy_up_file(
    const char *src_host, const char *dst_host, int trunc_only
) {
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    struct u_stat *lst = (struct u_stat *)(void *)sc->path_c;
    int ret = 0;
    if (!ovl_eng_stat_lstat(src_host, lst)) { ret = -U_ENOENT; goto out; }
    size_t dlen = ovl_trim_len(dst_host);
    size_t slash = dlen;
    while (slash > 0U && dst_host[slash - 1U] != '/') slash--;
    if (slash > 1U) ovl_eng_mkdir_p(dst_host, slash - 1U);
    (void)ovl_eng_wh_op(dst_host, 0);

    uint32_t ftype = lst->st_mode & VFS_S_IFMT;
    uint32_t fmode = lst->st_mode & 07777U;
    if (ftype == VFS_S_IFDIR) {
        long mr = raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)dst_host,
                              (long)((fmode & 0777U) | 0700U), 0, 0, 0);
        if (mr < 0 && mr != -U_EEXIST) { ret = (int)mr; goto out; }
        ovl_eng_copy_times(dst_host, -1, lst);
        ovl_eng_copy_vown_meta(lst, dst_host);
        goto out;
    }

    char *tmp = sc->path_a;
    ovl_eng_format_tmp(dst_host, slash, tmp, sizeof(sc->path_a));
    if (tmp[0] == '\0') { ret = -U_ENAMETOOLONG; goto out; }

    if (ftype == VFS_S_IFLNK) {
        long rn = raw_syscall(U_NR_readlinkat, U_AT_FDCWD, (long)(uintptr_t)src_host,
                              (long)(uintptr_t)sc->path_b, (long)(sizeof(sc->path_b) - 1U), 0, 0);
        if (rn < 0) { ret = (int)rn; goto out; }
        sc->path_b[rn] = '\0';
        long sr = raw_syscall(U_NR_symlinkat, (long)(uintptr_t)sc->path_b, U_AT_FDCWD,
                              (long)(uintptr_t)tmp, 0, 0, 0);
        if (sr < 0) { ret = (int)sr; goto out; }
        ovl_eng_copy_times(tmp, -1, lst);
    } else if (ftype == U_S_IFIFO) {
        long mr = raw_syscall(U_NR_mknodat, U_AT_FDCWD, (long)(uintptr_t)tmp,
                              (long)(U_S_IFIFO | (fmode & 0777U)), 0, 0, 0);
        if (mr < 0) { ret = (int)mr; goto out; }
        ovl_eng_copy_times(tmp, -1, lst);
    } else if (ftype == VFS_S_IFREG) {
        long rfd = -1;
        if (!trunc_only) {
            rfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)src_host,
                              U_O_RDONLY | U_O_NOFOLLOW | U_O_NONBLOCK | U_O_CLOEXEC, 0, 0, 0);
            if (rfd < 0) { ret = (int)rfd; goto out; }
        }
        long wfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)tmp,
                               U_O_WRONLY | U_O_CREAT | U_O_EXCL | U_O_NOFOLLOW | U_O_CLOEXEC,
                               0600, 0, 0);
        if (wfd < 0) {
            if (rfd >= 0) raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
            ret = (int)wfd; goto out;
        }
        if (rfd >= 0) {
            ret = ovl_eng_copy_fd_buf(rfd, wfd, sc->misc, sizeof(sc->misc));
            raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
        }
        if (ret == 0) {
            if (raw_syscall(U_NR_fchmod, wfd, (long)fmode, 0, 0, 0, 0) < 0 && (fmode & 07000U)) {
                raw_syscall(U_NR_fchmod, wfd, (long)(fmode & 0777U), 0, 0, 0, 0);
            }
            ovl_eng_copy_times(NULL, (int)wfd, lst);
        }
        raw_syscall(U_NR_close, wfd, 0, 0, 0, 0, 0);
        if (ret < 0) {
            raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)tmp, 0, 0, 0, 0);
            goto out;
        }
    } else {
        ret = -U_EOPNOTSUPP;
        goto out;
    }

    long rr = raw_syscall(U_NR_renameat2, U_AT_FDCWD, (long)(uintptr_t)tmp,
                          U_AT_FDCWD, (long)(uintptr_t)dst_host, 0, 0);
    if (rr == -U_ENOSYS) {
        rr = raw_syscall(U_NR_renameat, U_AT_FDCWD, (long)(uintptr_t)tmp,
                         U_AT_FDCWD, (long)(uintptr_t)dst_host, 0, 0);
    }
    if (rr < 0) {
        raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)tmp, 0, 0, 0, 0);
        ret = (int)rr;
        goto out;
    }
    ovl_eng_copy_vown_meta(lst, dst_host);
out:
    ulexec_release_scratch(sc);
    return ret;
}

/* =========================================================================
 * Merged Emptiness Check, Upper-Dir Whiteout Sweep, & Iterative Tree Copy-Up
 * ========================================================================= */
static int ovl_eng_collect_layers(const ovl_view_t *v, const char *layers[1 + ULEXEC_MAX_OVL_LOWERS],
                                  size_t lens[1 + ULEXEC_MAX_OVL_LOWERS]) {
    int n = 0;
    if (v->upper && v->upper[0] == '/' && v->upper_len > 0U) {
        layers[n] = v->upper;
        lens[n++] = v->upper_len;
    }
    for (uint8_t li = 0U; li < v->n_lowers && li < ULEXEC_MAX_OVL_LOWERS; li++) {
        if (v->lowers[li] && v->lowers[li][0] == '/' && v->lower_lens[li] > 0U) {
            layers[n] = v->lowers[li];
            lens[n++] = v->lower_lens[li];
        }
    }
    return n;
}

static int ovl_eng_classify_dentry(ovl_nset_t *set, const char *nm, size_t nl, int *is_opq) {
    if (nl == 12U && u_memcmp(nm, ".wh..wh..opq", 12U) == 0) { *is_opq = 1; return 0; }
    if (nl == 42U && u_memcmp(nm, ".wh..wh.l.", 10U) == 0) {
        return (ovl_nset_seen_or_add(set, nm, nl) < 0) ? -U_ENOMEM : 0;
    }
    if (nl > 4U && u_memcmp(nm, ".wh.", 4U) == 0) {
        return (ovl_nset_seen_or_add(set, nm + 4U, nl - 4U) < 0) ? -U_ENOMEM : 0;
    }
    if (ovl_is_reserved_comp(nm, nl) || vfs_is_uphl_reserved_comp(nm, nl)) return 0;
    if (ovl_nset_is_wh_hidden(set, nm, nl)) return 0;
    return 1;
}

static __attribute__((noinline)) int ovl_eng_dir_is_empty(
    const ovl_view_t *v, const char *rel, size_t rel_len
) {
    ovl_nset_t wh_set;
    if (ovl_nset_init(&wh_set) < 0) return -U_ENOMEM;
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) { ovl_nset_free(&wh_set); return -U_ENOMEM; }

    const char *layers[1 + ULEXEC_MAX_OVL_LOWERS];
    size_t llens[1 + ULEXEC_MAX_OVL_LOWERS];
    int nlayers = ovl_eng_collect_layers(v, layers, llens);
    int empty = 1;

    for (int li = 0; li < nlayers && empty == 1; li++) {
        int lfl = ovl_eng_scan_layer_block(layers[li], llens[li], rel, rel_len,
                                           sc->path_a, sizeof(sc->path_a),
                                           sc->path_b, sizeof(sc->path_b));
        if (lfl & 5) break;
        int is_opq = (lfl & 2) ? 1 : 0;
        if (ovl_eng_join_path(layers[li], llens[li], rel, rel_len,
                              sc->path_a, sizeof(sc->path_a), NULL) != 0) {
            if (is_opq) break;
            continue;
        }
        long dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                               U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
        if (dfd == -U_ENOTDIR || dfd == -U_ELOOP) break;
        if (dfd < 0) { if (is_opq) break; continue; }

        for (;;) {
            long n = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)sc->path_b,
                                 (long)sizeof(sc->path_b), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && empty == 1) {
                ovl_dirent64_t *de = (ovl_dirent64_t *)(void *)(sc->path_b + pos);
                if (de->d_reclen == 0U) break;
                pos += (long)de->d_reclen;
                const char *nm = de->d_name;
                size_t nl = u_strlen(nm);
                if ((nl == 1U && nm[0] == '.') || (nl == 2U && nm[0] == '.' && nm[1] == '.')) continue;
                int cr = ovl_eng_classify_dentry(&wh_set, nm, nl, &is_opq);
                if (cr < 0) { empty = cr; break; }
                if (cr > 0) { empty = 0; break; }
            }
            if (empty != 1) break;
        }
        raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
        if (is_opq) break;
    }

    ulexec_release_scratch(sc);
    ovl_nset_free(&wh_set);
    return empty;
}

static __attribute__((noinline)) void ovl_eng_sweep_upper_markers(const char *dir_host) {
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return;
    long dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)dir_host,
                           U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
    if (dfd < 0) { ulexec_release_scratch(sc); return; }
    for (;;) {
        long n = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)sc->path_a,
                             (long)sizeof(sc->path_a), 0, 0, 0);
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            ovl_dirent64_t *de = (ovl_dirent64_t *)(void *)(sc->path_a + pos);
            if (de->d_reclen == 0U) break;
            pos += (long)de->d_reclen;
            size_t nl = u_strlen(de->d_name);
            if (ovl_is_reserved_comp(de->d_name, nl)) {
                raw_syscall(U_NR_unlinkat, dfd, (long)(uintptr_t)de->d_name, 0, 0, 0, 0);
            }
        }
    }
    raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
    ulexec_release_scratch(sc);
}

typedef struct {
    char     *strs;
    size_t    str_used;
    size_t    str_cap;
    uint32_t *offs;
    uint32_t *lens;
    size_t    count;
    size_t    cap;
} ovl_bfs_q_t;

static int ovl_bfs_push(ovl_bfs_q_t *q, const char *rel, size_t len) {
    if (q->count >= q->cap) {
        size_t ncap = q->cap ? (q->cap * 2U) : 256U;
        if (ncap > (1U << 20)) return -U_ENOMEM;
        uint32_t *no = (uint32_t *)ovl_eng_mmap(ncap * sizeof(uint32_t));
        uint32_t *nl = (uint32_t *)ovl_eng_mmap(ncap * sizeof(uint32_t));
        if (!no || !nl) {
            ovl_eng_munmap(no, ncap * sizeof(uint32_t));
            ovl_eng_munmap(nl, ncap * sizeof(uint32_t));
            return -U_ENOMEM;
        }
        if (q->count > 0U) {
            u_memcpy(no, q->offs, q->count * sizeof(uint32_t));
            u_memcpy(nl, q->lens, q->count * sizeof(uint32_t));
        }
        ovl_eng_munmap(q->offs, q->cap * sizeof(uint32_t));
        ovl_eng_munmap(q->lens, q->cap * sizeof(uint32_t));
        q->offs = no; q->lens = nl; q->cap = ncap;
    }
    if (q->str_used + len + 1U > q->str_cap) {
        size_t ncap = q->str_cap ? (q->str_cap * 2U) : 16384U;
        while (ncap < q->str_used + len + 1U) {
            if (ncap > (64U << 20)) return -U_ENOMEM;
            ncap *= 2U;
        }
        char *ns = (char *)ovl_eng_mmap(ncap);
        if (!ns) return -U_ENOMEM;
        if (q->str_used > 0U) u_memcpy(ns, q->strs, q->str_used);
        ovl_eng_munmap(q->strs, q->str_cap);
        q->strs = ns; q->str_cap = ncap;
    }
    q->offs[q->count] = (uint32_t)q->str_used;
    q->lens[q->count] = (uint32_t)len;
    u_memcpy(q->strs + q->str_used, rel, len);
    q->strs[q->str_used + len] = '\0';
    q->str_used += len + 1U;
    q->count++;
    return 0;
}

static void ovl_bfs_free(ovl_bfs_q_t *q) {
    ovl_eng_munmap(q->strs, q->str_cap);
    ovl_eng_munmap(q->offs, q->cap * sizeof(uint32_t));
    ovl_eng_munmap(q->lens, q->cap * sizeof(uint32_t));
    u_memset(q, 0, sizeof(*q));
}

static __attribute__((noinline)) int ovl_eng_copy_up_dir_step(
    const ovl_view_t *v, const char *drel_in, size_t dlen,
    ovl_bfs_q_t *q, ulexec_scratch_t *sc
) {
    ulexec_scratch_t *sc2 = ulexec_acquire_scratch();
    if (!sc2) return -U_ENOMEM;
    if (dlen + 1U > sizeof(sc2->path_b)) {
        ulexec_release_scratch(sc2);
        return -U_ENAMETOOLONG;
    }
    /* Copy drel out of q->strs before ovl_bfs_push() may grow/munmap q->strs. */
    u_memcpy(sc2->path_b, drel_in, dlen);
    sc2->path_b[dlen] = '\0';
    const char *drel = sc2->path_b;

    /* Ensure this directory itself exists in upper (defer .wh..wh..opq until after full BFS). */
    uint32_t dmode = 0U;
    int lres = ovl_eng_lookup(v, drel, dlen, sc->path_a, sizeof(sc->path_a), NULL, &dmode, NULL);
    if (lres <= 0) {
        ulexec_release_scratch(sc2);
        return (lres < 0) ? lres : -U_ENOENT;
    }
    if (ovl_eng_join_path(v->upper, v->upper_len, drel, dlen,
                          sc->path_b, sizeof(sc->path_b), NULL) != 0) {
        ulexec_release_scratch(sc2);
        return -U_ENAMETOOLONG;
    }
    if (lres == 2) {
        int cr = ovl_eng_copy_up_file(sc->path_a, sc->path_b, 0);
        if (cr < 0) {
            ulexec_release_scratch(sc2);
            return cr;
        }
    }

    ovl_nset_t *seen = (ovl_nset_t *)(void *)sc2->path_a;
    const char **layers = (const char **)(void *)(sc2->path_a + 128);
    size_t *llens = (size_t *)(void *)(sc2->path_a + 384);
    struct u_stat *cst = (struct u_stat *)(void *)(sc2->path_a + 640);
    if (ovl_nset_init(seen) < 0) {
        ulexec_release_scratch(sc2);
        return -U_ENOMEM;
    }
    int nlayers = ovl_eng_collect_layers(v, layers, llens);
    int rc = 0;

    for (int li = 0; li < nlayers && rc == 0; li++) {
        int lfl = ovl_eng_scan_layer_block(layers[li], llens[li], drel, dlen,
                                           sc->path_a, sizeof(sc->path_a),
                                           sc->path_b, sizeof(sc->path_b));
        if (lfl & 5) break;
        int is_opq = (lfl & 2) ? 1 : 0;
        if (ovl_eng_join_path(layers[li], llens[li], drel, dlen,
                              sc->path_a, sizeof(sc->path_a), NULL) != 0) {
            if (is_opq) break;
            continue;
        }
        long dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                               U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
        if (dfd == -U_ENOTDIR || dfd == -U_ELOOP) break;
        if (dfd < 0) { if (is_opq) break; continue; }

        for (;;) {
            long n = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)sc->misc,
                                 (long)sizeof(sc->misc), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && rc == 0) {
                ovl_dirent64_t *de = (ovl_dirent64_t *)(void *)(sc->misc + pos);
                if (de->d_reclen == 0U) break;
                pos += (long)de->d_reclen;
                const char *nm = de->d_name;
                size_t nl = u_strlen(nm);
                if ((nl == 1U && nm[0] == '.') || (nl == 2U && nm[0] == '.' && nm[1] == '.')) continue;
                int cr = ovl_eng_classify_dentry(seen, nm, nl, &is_opq);
                if (cr < 0) { rc = cr; break; }
                if (cr == 0) continue;
                if (ovl_nset_seen_or_add(seen, nm, nl) < 0) { rc = -U_ENOMEM; break; }

                size_t crel_len = 0U;
                if (ovl_eng_join_path(drel, dlen, nm, nl, sc->path_c, sizeof(sc->path_c), &crel_len) != 0) {
                    rc = -U_ENAMETOOLONG; break;
                }
                /* Resolve child in this layer */
                if (ovl_eng_join_path(layers[li], llens[li], sc->path_c, crel_len,
                                      sc->path_a, sizeof(sc->path_a), NULL) != 0 ||
                    ovl_eng_join_path(v->upper, v->upper_len, sc->path_c, crel_len,
                                      sc->path_b, sizeof(sc->path_b), NULL) != 0) {
                    rc = -U_ENAMETOOLONG; break;
                }
                if (!ovl_eng_stat_lstat(sc->path_a, cst)) continue;
                if ((cst->st_mode & VFS_S_IFMT) == VFS_S_IFDIR) {
                    rc = ovl_bfs_push(q, sc->path_c, crel_len);
                } else if (li > 0) {
                    rc = ovl_eng_copy_up_file(sc->path_a, sc->path_b, 0);
                }
            }
            if (rc != 0) break;
        }
        raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
        if (is_opq) break;
    }

    ovl_nset_free(seen);
    ulexec_release_scratch(sc2);
    return rc;
}

static __attribute__((noinline)) int ovl_eng_copy_up_dir_tree(
    const ovl_view_t *v, const char *rel, size_t rel_len
) {
    ovl_bfs_q_t q;
    u_memset(&q, 0, sizeof(q));
    if (ovl_bfs_push(&q, rel, rel_len) < 0) return -U_ENOMEM;
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) { ovl_bfs_free(&q); return -U_ENOMEM; }
    int rc = 0;
    for (size_t qi = 0U; qi < q.count && rc == 0; qi++) {
        const char *drel = q.strs + q.offs[qi];
        size_t dlen = q.lens[qi];
        rc = ovl_eng_copy_up_dir_step(v, drel, dlen, &q, sc);
    }
    /* Mark every copied-up dir opaque ONLY after full BFS completes so parent
     * .wh..wh..opq never masks lower subdirectories while BFS is walking them. */
    if (rc == 0) {
        for (size_t qi = 0U; qi < q.count; qi++) {
            const char *drel = q.strs + q.offs[qi];
            size_t dlen = q.lens[qi];
            if (ovl_eng_join_path(v->upper, v->upper_len, drel, dlen,
                                  sc->path_b, sizeof(sc->path_b), NULL) == 0) {
                ovl_eng_sweep_upper_markers(sc->path_b);
                ovl_eng_create_opq(sc->path_b);
            }
        }
    }
    ulexec_release_scratch(sc);
    ovl_bfs_free(&q);
    return rc;
}

static int ovl_eng_exists_in_lower(const ovl_view_t *v, const char *rel, size_t rel_len,
                                   char *tmp, size_t tmp_sz) {
    struct u_stat st;
    for (uint8_t li = 0U; li < v->n_lowers && li < ULEXEC_MAX_OVL_LOWERS; li++) {
        if (!v->lowers[li] || v->lowers[li][0] != '/') continue;
        if (ovl_eng_join_path(v->lowers[li], v->lower_lens[li], rel, rel_len,
                              tmp, tmp_sz, NULL) == 0 &&
            ovl_eng_stat_lstat(tmp, &st)) {
            return 1;
        }
    }
    return 0;
}

static int ovl_eng_verify_parent_dir(const ovl_view_t *v, const char *rel, size_t rel_len,
                                     char *tmp, size_t tmp_sz) {
    size_t slash = rel_len;
    while (slash > 0U && rel[slash - 1U] != '/') slash--;
    if (slash == 0U) return 0;
    uint32_t pmode = 0U;
    int pr = ovl_eng_lookup(v, rel, slash - 1U, tmp, tmp_sz, NULL, &pmode, NULL);
    if (pr < 0) return pr;
    if (pr == 0) return -U_ENOENT;
    return ((pmode & VFS_S_IFMT) == VFS_S_IFDIR) ? 0 : -U_ENOTDIR;
}

/* =========================================================================
 * High-Level OverlayFS Operations (Prepare-Write, Mkdir, Unlink, Rename, Dir)
 * ========================================================================= */
__attribute__((noinline))
int ovl_eng_prepare_write(const ovl_view_t *v, const char *rel, size_t rel_len,
                          int prep_flags, char *out_host, size_t out_host_sz) {
    if (v->rdonly || !v->upper || v->upper[0] != '/') return -U_EROFS;
    ovl_trim_rel(&rel, &rel_len);
    if (rel_len > 0U && ovl_eng_has_reserved_comp(rel, rel_len)) return -U_EPERM;
    int is_trunc = (prep_flags & OVL_PREP_TRUNC) ? 1 : 0;
    int is_creat = (prep_flags & OVL_PREP_CREAT) ? 1 : 0;

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    int ret = 1;
    uint32_t fmode = 0U;
    int lres = ovl_eng_lookup(v, rel, rel_len, sc->path_a, sizeof(sc->path_a), NULL, &fmode, NULL);
    if (lres < 0) { ret = lres; goto out; }

    size_t ulen = 0U;
    int jr = ovl_eng_join_path(v->upper, v->upper_len, rel, rel_len,
                               sc->path_b, sizeof(sc->path_b), &ulen);
    if (jr < 0) { ret = jr; goto out; }

    if (lres == 2) {
        int cr = ovl_eng_copy_up_file(sc->path_a, sc->path_b, is_trunc);
        if (cr < 0) { ret = cr; goto out; }
    } else if (lres == 0) {
        if (!is_creat) { ret = -U_ENOENT; goto out; }
        int pchk = ovl_eng_verify_parent_dir(v, rel, rel_len, sc->path_c, sizeof(sc->path_c));
        if (pchk < 0) { ret = pchk; goto out; }
        size_t slash = ulen;
        while (slash > 0U && sc->path_b[slash - 1U] != '/') slash--;
        if (slash > 1U) ovl_eng_mkdir_p(sc->path_b, slash - 1U);
        (void)ovl_eng_wh_op(sc->path_b, 0);
    }

    if (ulen + 1U > out_host_sz) { ret = -U_ENAMETOOLONG; goto out; }
    u_memcpy(out_host, sc->path_b, ulen + 1U);
out:
    ulexec_release_scratch(sc);
    return ret;
}

__attribute__((noinline))
long ovl_eng_mkdir(const ovl_view_t *v, const char *rel, size_t rel_len, uint32_t mode) {
    if (v->rdonly || !v->upper || v->upper[0] != '/') return -U_EROFS;
    ovl_trim_rel(&rel, &rel_len);
    if (rel_len == 0U) return -U_EEXIST;
    if (ovl_eng_has_reserved_comp(rel, rel_len)) return -U_EPERM;

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    long ret = 0;
    int lres = ovl_eng_lookup(v, rel, rel_len, sc->path_a, sizeof(sc->path_a), NULL, NULL, NULL);
    if (lres < 0) { ret = lres; goto out; }
    if (lres == 1 || lres == 2) { ret = -U_EEXIST; goto out; }
    int pchk = ovl_eng_verify_parent_dir(v, rel, rel_len, sc->path_c, sizeof(sc->path_c));
    if (pchk < 0) { ret = pchk; goto out; }

    size_t ulen = 0U;
    if (ovl_eng_join_path(v->upper, v->upper_len, rel, rel_len,
                          sc->path_b, sizeof(sc->path_b), &ulen) != 0) {
        ret = -U_ENAMETOOLONG; goto out;
    }
    size_t slash = ulen;
    while (slash > 0U && sc->path_b[slash - 1U] != '/') slash--;
    int had_wh = 0;
    if (slash > 1U) {
        ovl_eng_mkdir_p(sc->path_b, slash - 1U);
        u_memcpy(sc->path_a, sc->path_b, slash - 1U);
        sc->path_a[slash - 1U] = '\0';
        had_wh = ovl_eng_check_wh_file(sc->path_a, slash - 1U, sc->path_b + slash,
                                       ulen - slash, sc->path_c, sizeof(sc->path_c));
    }
    (void)ovl_eng_wh_op(sc->path_b, 0);
    ret = raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)sc->path_b,
                      (long)(mode & 07777U), 0, 0, 0);
    if (ret == 0 && (had_wh || ovl_eng_exists_in_lower(v, rel, rel_len, sc->path_c, sizeof(sc->path_c)))) {
        ovl_eng_create_opq(sc->path_b);
    }
out:
    ulexec_release_scratch(sc);
    return ret;
}

__attribute__((noinline))
long ovl_eng_unlink(const ovl_view_t *v, const char *rel, size_t rel_len, int is_rmdir) {
    if (v->rdonly || !v->upper || v->upper[0] != '/') return -U_EROFS;
    ovl_trim_rel(&rel, &rel_len);
    if (rel_len == 0U) return -U_EBUSY;
    if (ovl_eng_has_reserved_comp(rel, rel_len)) return -U_ENOENT;

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    long ret = 0;
    uint32_t fmode = 0U;
    int lres = ovl_eng_lookup(v, rel, rel_len, sc->path_a, sizeof(sc->path_a), NULL, &fmode, NULL);
    if (lres <= 0) { ret = (lres < 0) ? lres : -U_ENOENT; goto out; }

    int is_dir = ((fmode & VFS_S_IFMT) == VFS_S_IFDIR) ? 1 : 0;
    if (is_rmdir && !is_dir) { ret = -U_ENOTDIR; goto out; }
    if (!is_rmdir && is_dir) { ret = -U_EISDIR; goto out; }

    if (is_rmdir) {
        int emp = ovl_eng_dir_is_empty(v, rel, rel_len);
        if (emp < 0) { ret = emp; goto out; }
        if (emp == 0) { ret = -U_ENOTEMPTY; goto out; }
    }

    if (ovl_eng_join_path(v->upper, v->upper_len, rel, rel_len,
                          sc->path_b, sizeof(sc->path_b), NULL) != 0) {
        ret = -U_ENAMETOOLONG; goto out;
    }
    struct u_stat ust;
    if (ovl_eng_stat_lstat(sc->path_b, &ust)) {
        if (is_rmdir) ovl_eng_sweep_upper_markers(sc->path_b);
        long ur = raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)sc->path_b,
                              is_rmdir ? (long)U_AT_REMOVEDIR : 0L, 0, 0, 0);
        if (ur < 0) { ret = ur; goto out; }
    }
    if (ovl_eng_exists_in_lower(v, rel, rel_len, sc->path_c, sizeof(sc->path_c))) {
        int wr = ovl_eng_wh_op(sc->path_b, 1);
        if (wr < 0) { ret = wr; goto out; }
    }
out:
    ulexec_release_scratch(sc);
    return ret;
}

static long ovl_eng_rename_exchange(
    const ovl_view_t *v, const char *old_rel, size_t old_len,
    const char *new_rel, size_t new_len,
    int old_lres, uint32_t old_mode, int new_lres, uint32_t new_mode,
    ulexec_scratch_t *sc
) {
    if (new_lres <= 0) return (new_lres < 0) ? new_lres : -U_ENOENT;
    if ((old_mode & VFS_S_IFMT) == VFS_S_IFDIR) {
        int cr = ovl_eng_copy_up_dir_tree(v, old_rel, old_len);
        if (cr < 0) return cr;
    } else if (old_lres == 2) {
        if (ovl_eng_join_path(v->upper, v->upper_len, old_rel, old_len, sc->path_c, sizeof(sc->path_c), NULL) != 0)
            return -U_ENAMETOOLONG;
        int cr = ovl_eng_copy_up_file(sc->path_a, sc->path_c, 0);
        if (cr < 0) return cr;
    }
    if ((new_mode & VFS_S_IFMT) == VFS_S_IFDIR) {
        int cr = ovl_eng_copy_up_dir_tree(v, new_rel, new_len);
        if (cr < 0) return cr;
    } else if (new_lres == 2) {
        if (ovl_eng_join_path(v->upper, v->upper_len, new_rel, new_len, sc->path_c, sizeof(sc->path_c), NULL) != 0)
            return -U_ENAMETOOLONG;
        int cr = ovl_eng_copy_up_file(sc->path_b, sc->path_c, 0);
        if (cr < 0) return cr;
    }
    if (ovl_eng_join_path(v->upper, v->upper_len, old_rel, old_len, sc->path_a, sizeof(sc->path_a), NULL) != 0 ||
        ovl_eng_join_path(v->upper, v->upper_len, new_rel, new_len, sc->path_b, sizeof(sc->path_b), NULL) != 0) {
        return -U_ENAMETOOLONG;
    }
    long rr = raw_syscall(U_NR_renameat2, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                          U_AT_FDCWD, (long)(uintptr_t)sc->path_b, (long)OVL_RENAME_EXCHANGE, 0);
    if (rr == -U_ENOSYS || rr == -U_EINVAL) {
        size_t ulen = ovl_trim_len(sc->path_a), sl = ulen;
        while (sl > 0U && sc->path_a[sl - 1U] != '/') sl--;
        ovl_eng_format_tmp(sc->path_a, sl, sc->path_c, sizeof(sc->path_c));
        if (sc->path_c[0] == '\0') return -U_ENAMETOOLONG;
        rr = raw_syscall(U_NR_renameat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                         U_AT_FDCWD, (long)(uintptr_t)sc->path_c, 0, 0);
        if (rr == 0) {
            rr = raw_syscall(U_NR_renameat, U_AT_FDCWD, (long)(uintptr_t)sc->path_b,
                             U_AT_FDCWD, (long)(uintptr_t)sc->path_a, 0, 0);
            if (rr == 0) {
                rr = raw_syscall(U_NR_renameat, U_AT_FDCWD, (long)(uintptr_t)sc->path_c,
                                 U_AT_FDCWD, (long)(uintptr_t)sc->path_b, 0, 0);
            } else {
                raw_syscall(U_NR_renameat, U_AT_FDCWD, (long)(uintptr_t)sc->path_c,
                            U_AT_FDCWD, (long)(uintptr_t)sc->path_a, 0, 0);
            }
        }
    }
    if (rr == 0) {
        if ((old_mode & VFS_S_IFMT) == VFS_S_IFDIR &&
            ovl_eng_exists_in_lower(v, new_rel, new_len, sc->path_c, sizeof(sc->path_c))) {
            ovl_eng_create_opq(sc->path_b);
        }
        if ((new_mode & VFS_S_IFMT) == VFS_S_IFDIR &&
            ovl_eng_exists_in_lower(v, old_rel, old_len, sc->path_c, sizeof(sc->path_c))) {
            ovl_eng_create_opq(sc->path_a);
        }
    }
    return rr;
}

__attribute__((noinline))
long ovl_eng_rename(const ovl_view_t *v, const char *old_rel, size_t old_len,
                    const char *new_rel, size_t new_len, unsigned int flags) {
    if (v->rdonly || !v->upper || v->upper[0] != '/') return -U_EROFS;
    if ((flags & ~(OVL_RENAME_NOREPLACE | OVL_RENAME_EXCHANGE)) != 0U ||
        (flags == (OVL_RENAME_NOREPLACE | OVL_RENAME_EXCHANGE))) {
        return -U_EINVAL;
    }
    ovl_trim_rel(&old_rel, &old_len);
    ovl_trim_rel(&new_rel, &new_len);
    if (old_len == 0U || new_len == 0U) return -U_EBUSY;
    if (ovl_eng_has_reserved_comp(old_rel, old_len) ||
        ovl_eng_has_reserved_comp(new_rel, new_len)) {
        return -U_EPERM;
    }

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    long ret = 0;
    uint32_t old_mode = 0U, new_mode = 0U;
    int old_lres = ovl_eng_lookup(v, old_rel, old_len, sc->path_a, sizeof(sc->path_a), NULL, &old_mode, NULL);
    if (old_lres <= 0) { ret = (old_lres < 0) ? old_lres : -U_ENOENT; goto out; }
    int new_lres = ovl_eng_lookup(v, new_rel, new_len, sc->path_b, sizeof(sc->path_b), NULL, &new_mode, NULL);
    if (new_lres < 0) { ret = new_lres; goto out; }

    if (old_len == new_len && u_memcmp(old_rel, new_rel, old_len) == 0) {
        ret = (flags & OVL_RENAME_NOREPLACE) ? -U_EEXIST : 0;
        goto out;
    }
    if (flags & OVL_RENAME_EXCHANGE) {
        ret = ovl_eng_rename_exchange(v, old_rel, old_len, new_rel, new_len,
                                      old_lres, old_mode, new_lres, new_mode, sc);
        goto out;
    }
    if ((flags & OVL_RENAME_NOREPLACE) && (new_lres == 1 || new_lres == 2)) {
        ret = -U_EEXIST; goto out;
    }

    int old_is_dir = ((old_mode & VFS_S_IFMT) == VFS_S_IFDIR) ? 1 : 0;
    if (old_is_dir && new_len > old_len &&
        u_memcmp(new_rel, old_rel, old_len) == 0 && new_rel[old_len] == '/') {
        ret = -U_EINVAL; goto out;
    }
    int pchk = ovl_eng_verify_parent_dir(v, new_rel, new_len, sc->path_c, sizeof(sc->path_c));
    if (pchk < 0) { ret = pchk; goto out; }
    if (new_lres == 1 || new_lres == 2) {
        int new_is_dir = ((new_mode & VFS_S_IFMT) == VFS_S_IFDIR) ? 1 : 0;
        if (old_is_dir && !new_is_dir) { ret = -U_ENOTDIR; goto out; }
        if (!old_is_dir && new_is_dir) { ret = -U_EISDIR; goto out; }
        if (old_is_dir && new_is_dir) {
            int emp = ovl_eng_dir_is_empty(v, new_rel, new_len);
            if (emp < 0) { ret = emp; goto out; }
            if (emp == 0) { ret = -U_ENOTEMPTY; goto out; }
        }
    }

    size_t old_ulen = 0U, new_ulen = 0U;
    if (ovl_eng_join_path(v->upper, v->upper_len, old_rel, old_len, sc->path_c, sizeof(sc->path_c), &old_ulen) != 0 ||
        ovl_eng_join_path(v->upper, v->upper_len, new_rel, new_len, sc->misc, sizeof(sc->misc), &new_ulen) != 0) {
        ret = -U_ENAMETOOLONG; goto out;
    }
    if (old_is_dir) {
        int cr = ovl_eng_copy_up_dir_tree(v, old_rel, old_len);
        if (cr < 0) { ret = cr; goto out; }
    } else if (old_lres == 2) {
        int cr = ovl_eng_copy_up_file(sc->path_a, sc->path_c, 0);
        if (cr < 0) { ret = cr; goto out; }
    }

    size_t slash = new_ulen;
    while (slash > 0U && sc->misc[slash - 1U] != '/') slash--;
    if (slash > 1U) ovl_eng_mkdir_p(sc->misc, slash - 1U);
    (void)ovl_eng_wh_op(sc->misc, 0);
    if (old_is_dir && new_lres == 1) {
        ovl_eng_sweep_upper_markers(sc->misc);
        raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)sc->misc, (long)U_AT_REMOVEDIR, 0, 0, 0);
    }

    ret = raw_syscall(U_NR_renameat2, U_AT_FDCWD, (long)(uintptr_t)sc->path_c,
                      U_AT_FDCWD, (long)(uintptr_t)sc->misc, 0, 0);
    if (ret == -U_ENOSYS) {
        ret = raw_syscall(U_NR_renameat, U_AT_FDCWD, (long)(uintptr_t)sc->path_c,
                          U_AT_FDCWD, (long)(uintptr_t)sc->misc, 0, 0);
    }
    if (ret == 0) {
        if (old_is_dir && ovl_eng_exists_in_lower(v, new_rel, new_len, sc->path_b, sizeof(sc->path_b))) {
            ovl_eng_create_opq(sc->misc);
        }
        if (ovl_eng_exists_in_lower(v, old_rel, old_len, sc->path_b, sizeof(sc->path_b))) {
            (void)ovl_eng_wh_op(sc->path_c, 1);
        }
    }
out:
    ulexec_release_scratch(sc);
    return ret;
}

static long ovl_eng_create_memfd(int cloexec, char *tmp, size_t tmp_sz) {
    unsigned int mflags = cloexec ? 1U : 0U;
    long fd = raw_syscall(U_NR_memfd_create, (long)(uintptr_t)"vmnt_ovl_dir", (long)mflags, 0, 0, 0, 0);
    if (fd >= 0) return fd;
    if (g_state.cfg.shm_dir[0] != '/') return fd;
    size_t slen = ovl_trim_len(g_state.cfg.shm_dir);
    char pbuf[24], sbuf[24];
    u_fmt_u64((uint64_t)u_host_pid(), pbuf, sizeof(pbuf));
    u_fmt_u64((uint64_t)(u_atomic_add32_acqrel(&g_ovl_eng_tmp_seq, 1U) + 1U), sbuf, sizeof(sbuf));
    size_t pl = u_strlen(pbuf), ql = u_strlen(sbuf);
    if (slen + 12U + pl + 1U + ql + 1U > tmp_sz) return -U_ENAMETOOLONG;
    u_memcpy(tmp, g_state.cfg.shm_dir, slen);
    size_t pos = slen;
    u_memcpy(tmp + pos, "/.vmnt_dir_", 11U); pos += 11U;
    u_memcpy(tmp + pos, pbuf, pl); pos += pl;
    tmp[pos++] = '_';
    u_memcpy(tmp + pos, sbuf, ql + 1U);
    fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)tmp,
                     U_O_RDWR | U_O_CREAT | U_O_EXCL | U_O_NOFOLLOW | (cloexec ? U_O_CLOEXEC : 0),
                     0600, 0, 0);
    if (fd >= 0) raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)tmp, 0, 0, 0, 0);
    return fd;
}

__attribute__((noinline))
long ovl_eng_open_merged_dir(const ovl_view_t *v, const char *rel, size_t rel_len,
                             int cloexec, uint32_t *out_total_bytes) {
    ovl_trim_rel(&rel, &rel_len);
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    long mfd = ovl_eng_create_memfd(cloexec, sc->path_a, sizeof(sc->path_a));
    if (mfd < 0) { ulexec_release_scratch(sc); return mfd; }

    ovl_nset_t *seen = (ovl_nset_t *)(void *)sc->path_c;
    const char **layers = (const char **)(void *)(sc->path_c + 128);
    size_t *llens = (size_t *)(void *)(sc->path_c + 384);
    if (ovl_nset_init(seen) < 0) {
        ulexec_release_scratch(sc);
        raw_syscall(U_NR_close, mfd, 0, 0, 0, 0, 0);
        return -U_ENOMEM;
    }

    int nlayers = ovl_eng_collect_layers(v, layers, llens);
    uint32_t total_out = 0U;
    int err = 0;

    for (int li = 0; li < nlayers && err == 0; li++) {
        int lfl = ovl_eng_scan_layer_block(layers[li], llens[li], rel, rel_len,
                                           sc->path_a, sizeof(sc->path_a),
                                           sc->path_b, sizeof(sc->path_b));
        if (lfl & 5) break;
        int is_opq = (lfl & 2) ? 1 : 0;
        if (ovl_eng_join_path(layers[li], llens[li], rel, rel_len,
                              sc->path_a, sizeof(sc->path_a), NULL) != 0) {
            if (is_opq) break;
            continue;
        }
        long dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                               U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
        if (dfd == -U_ENOTDIR || dfd == -U_ELOOP) break;
        if (dfd < 0) { if (is_opq) break; continue; }

        for (;;) {
            long n = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)sc->path_b,
                                 (long)sizeof(sc->path_b), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && err == 0) {
                ovl_dirent64_t *de = (ovl_dirent64_t *)(void *)(sc->path_b + pos);
                if (de->d_reclen == 0U) break;
                pos += (long)de->d_reclen;
                const char *nm = de->d_name;
                size_t nl = u_strlen(nm);
                int cr = ovl_eng_classify_dentry(seen, nm, nl, &is_opq);
                if (cr < 0) { err = cr; break; }
                if (cr == 0) continue;
                int sr = ovl_nset_seen_or_add(seen, nm, nl);
                if (sr < 0) { err = sr; break; }
                if (sr > 0) continue;

                size_t rlen = (19U + nl + 1U + 7U) & ~7U;
                if (rlen > 304U) continue;
                u_memset(sc->misc, 0, rlen);
                ovl_dirent64_t *oe = (ovl_dirent64_t *)(void *)sc->misc;
                oe->d_ino    = de->d_ino;
                oe->d_off    = (int64_t)(total_out + rlen);
                oe->d_reclen = (uint16_t)rlen;
                oe->d_type   = de->d_type;
                u_memcpy(oe->d_name, nm, nl + 1U);
                long wn = raw_syscall(U_NR_write, mfd, (long)(uintptr_t)sc->misc, (long)rlen, 0, 0, 0);
                if (wn != (long)rlen) { err = (wn < 0) ? (int)wn : -U_EIO; break; }
                total_out += (uint32_t)rlen;
            }
        }
        raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
        if (is_opq) break;
    }

    ovl_nset_free(seen);
    ulexec_release_scratch(sc);
    if (err < 0) {
        raw_syscall(U_NR_close, mfd, 0, 0, 0, 0, 0);
        return (long)err;
    }
    raw_syscall(U_NR_lseek, mfd, 0, U_SEEK_SET, 0, 0, 0);
    if (out_total_bytes) *out_total_bytes = total_out;
    return mfd;
}
