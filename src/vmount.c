/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * vmount.c - Wave 3 #1 Virtual mount()/umount2()/pivot_root() & Matryoshka Mount Namespaces
 *
 * Clean-room freestanding C11 implementation (zero libc, zero NEON/FP):
 *   - Shared MAP_SHARED mount table (<shm_dir>/.vmnt_<ns_id>.bin) with
 *     cross-process futex lock so mounts created by child /usr/bin/mount are
 *     instantly visible to parent/sibling processes in the same mount namespace.
 *   - Copy-on-Unshare isolation on CLONE_NEWNS (arbitrary Matryoshka nesting depth).
 *   - Supports tmpfs/ramfs, --bind/--rbind, MS_REMOUNT (ro/rw/nosuid/noexec/nodev),
 *     MS_MOVE, propagation flags (MS_PRIVATE/SLAVE/SHARED/UNBINDABLE), proc, sysfs,
 *     devpts, devtmpfs, dynamic overlay (multi-lowerdir + upperdir CoW + whiteout +
 *     merged getdents64), umount2 (LIFO), and pivot_root().
 *   - 0% hotpath overhead when count == 0 (single atomic load).
 */

#include "vmount_internal.h"

#define VMNT_RETIRED_MAX 32U
static vmnt_table_t     *g_vmnt_tbl       = NULL;
static size_t            g_vmnt_msz       = 0U;
static volatile uint32_t g_vmnt_ns_id     = 0U;
static volatile uint32_t g_vmnt_ns_seq    = 0U;
static volatile uint32_t g_vmnt_pivot_gen = 0U;
static volatile uint32_t g_vmnt_init_lock = 0U;
static vmnt_table_t     *g_vmnt_retired[VMNT_RETIRED_MAX];
static size_t            g_vmnt_retired_sz[VMNT_RETIRED_MAX];
static volatile uint32_t g_vmnt_retired_n = 0U;

static inline vmnt_table_t *vmnt_tbl_get(void) {
    return __atomic_load_n(&g_vmnt_tbl, __ATOMIC_ACQUIRE);
}

vmnt_table_t *vmnt_tbl_get_ext(void) {
    return vmnt_tbl_get();
}

static void vmnt_tbl_publish(vmnt_table_t *ntbl, size_t nsz) {
    vmnt_table_t *old = __atomic_load_n(&g_vmnt_tbl, __ATOMIC_ACQUIRE);
    size_t old_sz = g_vmnt_msz;
    g_vmnt_msz = nsz;
    __atomic_store_n(&g_vmnt_tbl, ntbl, __ATOMIC_RELEASE);
    uint32_t rn = __atomic_load_n(&g_vmnt_retired_n, __ATOMIC_RELAXED);
    if (old != NULL && old != ntbl && old_sz > 0U && rn < VMNT_RETIRED_MAX) {
        g_vmnt_retired[rn]    = old;
        g_vmnt_retired_sz[rn] = old_sz;
        __atomic_store_n(&g_vmnt_retired_n, rn + 1U, __ATOMIC_RELEASE);
    }
}

/* Merged directory tracking for dynamic VMNT_TYPE_OVERLAY mounts (32-slot pool). */
#define VMNT_DIR_SLOTS 32
typedef struct {
    uint8_t  in_use;
    int      fd;
    uint32_t size;
    uint32_t off;
    char     vpath[VMNT_PATH_MAX];
} vmnt_dir_slot_t;

static vmnt_dir_slot_t   g_vmnt_dirs[VMNT_DIR_SLOTS];
static volatile uint32_t g_vmnt_dir_lock   = 0U;
static volatile uint32_t g_vmnt_dir_active = 0U;

/* =========================================================================
 * Tiny freestanding helpers
 * ========================================================================= */

size_t vm_trim_len(const char *p) {
    if (!p) return 0U;
    size_t n = u_strlen(p);
    while (n > 1U && p[n - 1U] == '/') {
        n--;
    }
    return n;
}

int vm_prefix_match(const char *path, size_t plen, const char *pfx, size_t pfx_len) {
    if (pfx_len == 0U || plen < pfx_len) {
        return 0;
    }
    if (pfx_len == 1U && pfx[0] == '/') {
        return (path[0] == '/') ? 1 : 0;
    }
    if (u_memcmp(path, pfx, pfx_len) != 0) {
        return 0;
    }
    return (plen == pfx_len || path[pfx_len] == '/') ? 1 : 0;
}

int vm_join_path(const char *base, size_t blen, const char *tail, size_t tlen,
                        char *out, size_t cap, size_t *out_len) {
    while (blen > 1U && base[blen - 1U] == '/') {
        blen--;
    }
    if (tlen == 0U) {
        if (blen + 1U > cap) return -U_ENAMETOOLONG;
        u_memcpy(out, base, blen);
        out[blen] = '\0';
        if (out_len) *out_len = blen;
        return 0;
    }
    if (blen == 1U && base[0] == '/') {
        if (tail[0] == '/') {
            if (tlen + 1U > cap) return -U_ENAMETOOLONG;
            u_memcpy(out, tail, tlen);
            out[tlen] = '\0';
            if (out_len) *out_len = tlen;
            return 0;
        }
        if (1U + tlen + 1U > cap) return -U_ENAMETOOLONG;
        out[0] = '/';
        u_memcpy(out + 1U, tail, tlen);
        out[1U + tlen] = '\0';
        if (out_len) *out_len = 1U + tlen;
        return 0;
    }
    int need_slash = (tail[0] != '/') ? 1 : 0;
    size_t total = blen + (size_t)need_slash + tlen;
    if (total + 1U > cap) return -U_ENAMETOOLONG;
    u_memcpy(out, base, blen);
    size_t pos = blen;
    if (need_slash) out[pos++] = '/';
    u_memcpy(out + pos, tail, tlen);
    out[total] = '\0';
    if (out_len) *out_len = total;
    return 0;
}

static void vm_buf_append(char *dst, size_t cap, size_t *pos, const char *s, size_t n) {
    if (*pos >= cap || n == 0U) return;
    size_t avail = cap - *pos;
    if (n > avail) n = avail;
    u_memcpy(dst + *pos, s, n);
    *pos += n;
}

static void vm_buf_str(char *dst, size_t cap, size_t *pos, const char *s) {
    vm_buf_append(dst, cap, pos, s, u_strlen(s));
}

static void vm_buf_u64(char *dst, size_t cap, size_t *pos, uint64_t v) {
    char tmp[24];
    u_fmt_u64(v, tmp, sizeof(tmp));
    vm_buf_str(dst, cap, pos, tmp);
}

static size_t vm_mmap_size(void) {
    size_t pg = g_state.page_size ? g_state.page_size : 4096U;
    return (sizeof(vmnt_table_t) + pg - 1U) & ~(pg - 1U);
}

static int vm_build_table_path(uint32_t ns_id, char *out, size_t cap) {
    if (g_state.cfg.shm_dir[0] != '/') {
        return -1;
    }
    size_t slen = vm_trim_len(g_state.cfg.shm_dir);
    if (slen == 0U || slen + 32U >= cap) {
        return -1;
    }
    size_t pos = 0U;
    vm_buf_append(out, cap - 1U, &pos, g_state.cfg.shm_dir, slen);
    vm_buf_str(out, cap - 1U, &pos, "/.vmnt_");
    vm_buf_u64(out, cap - 1U, &pos, (uint64_t)ns_id);
    vm_buf_str(out, cap - 1U, &pos, ".bin");
    out[pos] = '\0';
    return 0;
}

static void vm_ensure_shm_dir(void) {
    if (g_state.cfg.shm_dir[0] != '/') return;
    raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)g_state.cfg.shm_dir, 0700, 0, 0, 0);
}

/* =========================================================================
 * Lifecycle: init, CLONE_NEWNS snapshot, internal VMA tracking
 * ========================================================================= */

void vmnt_init(uint32_t ns_id) {
    if (g_state.cfg.shm_dir[0] != '/') return;
    if (vmnt_tbl_get() != NULL && __atomic_load_n(&g_vmnt_ns_id, __ATOMIC_ACQUIRE) == ns_id) {
        return;
    }
    vm_ensure_shm_dir();
    char path[ULEXEC_MAX_PATH];
    if (vm_build_table_path(ns_id, path, sizeof(path)) != 0) return;
    size_t msz = vm_mmap_size();
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_RDWR | U_O_CREAT | U_O_NOFOLLOW | U_O_CLOEXEC, 0600, 0, 0);
    if (fd < 0) return;
    uint64_t fmask = 0ULL;
    u_mask_async_signals(&fmask);
    long fl;
    do { fl = raw_syscall(U_NR_flock, fd, U_LOCK_EX, 0, 0, 0, 0); } while (fl == -U_EINTR);
    struct u_stat st;
    int need_init = 0;
    vmnt_table_t *tbl = NULL;
    if (raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)&st, 0, 0, 0, 0) == 0) {
        int ok = 1;
        if ((uint64_t)st.st_size < (uint64_t)msz) {
            long tr = raw_syscall(U_NR_ftruncate, fd, (long)msz, 0, 0, 0, 0);
            if (tr < 0 || raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0 ||
                (uint64_t)st.st_size < (uint64_t)msz) {
                ok = 0;
            } else {
                need_init = 1;
            }
        }
        if (ok) {
            long map = u_sys_mmap(0, msz, U_PROT_READ | U_PROT_WRITE, U_MAP_SHARED, fd, 0ULL);
            if ((uintptr_t)map < (uintptr_t)(-4095L)) {
                tbl = (vmnt_table_t *)(uintptr_t)map;
                if (need_init || tbl->magic != VMNT_MAGIC) {
                    u_memset(tbl, 0, sizeof(*tbl));
                    tbl->magic   = VMNT_MAGIC;
                    tbl->next_id = 100U;
                }
            }
        }
    }
    raw_syscall(U_NR_flock, fd, U_LOCK_UN, 0, 0, 0, 0);
    u_restore_signals(fmask);
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    if (!tbl) return;

    uint64_t imask = 0ULL;
    vmnt_table_t *dup_tbl = NULL;
    int synced = 0;
    u_pid_spin_lock_sig(&g_vmnt_init_lock, &imask);
    if (vmnt_tbl_get() == NULL || __atomic_load_n(&g_vmnt_ns_id, __ATOMIC_RELAXED) != ns_id) {
        __atomic_store_n(&g_vmnt_ns_id, ns_id, __ATOMIC_RELEASE);
        u_atomic_store32_rel(&g_vmnt_pivot_gen, 0U);
        vmnt_tbl_publish(tbl, msz);
        synced = 1;
    } else {
        dup_tbl = tbl;
    }
    u_pid_spin_unlock_sig(&g_vmnt_init_lock, imask);
    if (dup_tbl) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)dup_tbl, (long)msz, 0, 0, 0, 0);
    }
    if (synced) vmnt_sync_pivot_root();
}

int vmnt_on_newns(void) {
    if (g_state.cfg.shm_dir[0] != '/') return 0;
    vm_ensure_shm_dir();
    size_t msz = vm_mmap_size();
    uint32_t seq = u_atomic_add32_acqrel(&g_vmnt_ns_seq, 1U) + 1U;
    uint32_t cur_ns = __atomic_load_n(&g_vmnt_ns_id, __ATOMIC_ACQUIRE);
    uint32_t seed = ((uint32_t)u_host_pid() << 12) ^ (g_state.virt_ns_seq * 2654435761U) ^
                    (seq * 40503U) ^ (cur_ns + 1U);
    if (seed == 0U) seed = 1U;
    uint32_t new_id = seed;
    char path[ULEXEC_MAX_PATH];
    vmnt_table_t *ntbl = NULL;
    int err = -U_EEXIST;
    for (int tries = 0; tries < 64; tries++) {
        if (new_id == 0U) new_id = 1U;
        if (vm_build_table_path(new_id, path, sizeof(path)) != 0) {
            err = -U_ENAMETOOLONG;
            break;
        }
        long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                              U_O_RDWR | U_O_CREAT | U_O_EXCL | U_O_NOFOLLOW | U_O_CLOEXEC,
                              0600, 0, 0);
        if (fd == -U_EEXIST) {
            new_id++;
            continue;
        }
        if (fd < 0) {
            err = (int)fd;
            break;
        }
        struct u_stat st;
        long tr = raw_syscall(U_NR_ftruncate, fd, (long)msz, 0, 0, 0, 0);
        if (tr < 0 || raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0 ||
            (uint64_t)st.st_size < (uint64_t)msz) {
            err = (tr < 0) ? (int)tr : -U_EIO;
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            break;
        }
        long map = u_sys_mmap(0, msz, U_PROT_READ | U_PROT_WRITE, U_MAP_SHARED, fd, 0ULL);
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        if ((uintptr_t)map >= (uintptr_t)(-4095L)) {
            err = (int)map;
            break;
        }
        ntbl = (vmnt_table_t *)(uintptr_t)map;
        u_memset(ntbl, 0, sizeof(*ntbl));
        ntbl->magic   = VMNT_MAGIC;
        ntbl->next_id = 100U;
        err = 0;
        break;
    }
    if (err != 0 || !ntbl) {
        return (err < 0) ? err : -U_ENOMEM;
    }
    vmnt_table_t *old = vmnt_tbl_get();
    if (old) {
        uint64_t smask = 0ULL;
        u_shared_futex_lock(&old->lock, &smask);
        u_memcpy(ntbl, old, sizeof(*ntbl));
        u_shared_futex_unlock(&old->lock, smask);
        ntbl->lock = 0ULL;
    }
    uint64_t imask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_init_lock, &imask);
    __atomic_store_n(&g_vmnt_ns_id, new_id, __ATOMIC_RELEASE);
    u_atomic_store32_rel(&g_vmnt_pivot_gen, u_atomic_load32_acq(&ntbl->pivot_gen));
    vmnt_tbl_publish(ntbl, msz);
    u_pid_spin_unlock_sig(&g_vmnt_init_lock, imask);
    vfs_cache_invalidate_paths(1, 1);
    elf_interp_cache_invalidate();
    return 0;
}

uint32_t vmnt_get_ns_id(void) {
    return __atomic_load_n(&g_vmnt_ns_id, __ATOMIC_ACQUIRE);
}

uint64_t vmnt_get_gen(void) {
    uint32_t ns = u_atomic_load32_acq(&g_vmnt_ns_id);
    vmnt_table_t *t = vmnt_tbl_get();
    if (!t) {
        return (uint64_t)ns << 32;
    }
    uint32_t pgen = u_atomic_load32_acq(&t->pivot_gen);
    uint32_t seq  = u_atomic_load32_acq(&t->seq);
    return ((uint64_t)(ns ^ pgen) << 32) | (uint64_t)seq;
}

int vmnt_has_mounts(void) {
    vmnt_table_t *t = vmnt_tbl_get();
    return (t != NULL && __atomic_load_n(&t->count, __ATOMIC_ACQUIRE) > 0U) ? 1 : 0;
}

int vmnt_has_overlays(void) {
    vmnt_table_t *t = vmnt_tbl_get();
    return (t != NULL && __atomic_load_n(&t->ovl_count, __ATOMIC_ACQUIRE) > 0U) ? 1 : 0;
}

int vmnt_has_vproc_mounts(void) {
    vmnt_table_t *t = vmnt_tbl_get();
    return (t != NULL && __atomic_load_n(&t->vproc_count, __ATOMIC_ACQUIRE) > 0U) ? 1 : 0;
}

void vmnt_sync_pivot_root(void) {
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (!tbl) return;
    uint32_t pgen = u_atomic_load32_acq(&tbl->pivot_gen);
    if (pgen == u_atomic_load32_acq(&g_vmnt_pivot_gen)) return;
    uint64_t smask = 0ULL;
    u_shared_futex_lock(&tbl->lock, &smask);
    pgen = u_atomic_load32_acq(&tbl->pivot_gen);
    if (tbl->pivot_active && tbl->pivot_len > 1U &&
        tbl->pivot_len < sizeof(g_state.virt_chroot_vpath)) {
        if (!g_state.virt_chroot_active || g_state.virt_chroot_from_pivot) {
            u_memcpy(g_state.virt_chroot_vpath, tbl->pivot_vpath, (size_t)tbl->pivot_len + 1U);
            g_state.virt_chroot_len        = (size_t)tbl->pivot_len;
            g_state.virt_chroot_active     = 1U;
            g_state.virt_chroot_is_fdinfo  = tbl->pivot_is_fdinfo;
            g_state.virt_chroot_from_pivot = 1U;
        }
    } else if (!tbl->pivot_active && g_state.virt_chroot_from_pivot) {
        g_state.virt_chroot_active     = 0U;
        g_state.virt_chroot_is_fdinfo  = 0U;
        g_state.virt_chroot_from_pivot = 0U;
        g_state.virt_chroot_vpath[0]   = '\0';
        g_state.virt_chroot_len        = 0U;
    }
    u_shared_futex_unlock(&tbl->lock, smask);
    u_atomic_store32_rel(&g_vmnt_pivot_gen, pgen);
    vfs_cache_invalidate_paths(1, 1);
    vfs_cache_invalidate_cwd();
}

int vmnt_collect_internal_vmas(ulexec_vma_range_t *out, int cap) {
    if (!out || cap <= 0) return 0;
    int n = 0;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl && g_vmnt_msz != 0U) {
        out[n].start = (uintptr_t)tbl;
        out[n].end   = (uintptr_t)tbl + g_vmnt_msz;
        n++;
    }
    uint32_t rn = __atomic_load_n(&g_vmnt_retired_n, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0U; i < rn && n < cap; i++) {
        if (g_vmnt_retired[i] && g_vmnt_retired_sz[i] > 0U) {
            out[n].start = (uintptr_t)g_vmnt_retired[i];
            out[n].end   = (uintptr_t)g_vmnt_retired[i] + g_vmnt_retired_sz[i];
            n++;
        }
    }
    if (n < cap) n += vproc_collect_internal_vmas(out + n, cap - n);
    return n;
}

/* Exempt ONLY <shm_dir>/vtmpfs (and its children) from internal-runtime block so
 * mounted virtual tmpfs files are writable while .vmnt_*.bin/.vown.bin stay sealed. */
int vmnt_is_tmpfs_host_path(const char *host_path, size_t hlen) {
    if (!host_path || host_path[0] != '/' || g_state.cfg.shm_dir[0] != '/') {
        return 0;
    }
    size_t slen = vm_trim_len(g_state.cfg.shm_dir);
    if (slen <= 1U || hlen < slen + 7U) {
        return 0;
    }
    if (u_memcmp(host_path, g_state.cfg.shm_dir, slen) != 0) {
        return 0;
    }
    if (u_memcmp(host_path + slen, "/vtmpfs", 7U) != 0) {
        return 0;
    }
    return (hlen == slen + 7U || host_path[slen + 7U] == '/') ? 1 : 0;
}

/* =========================================================================
 * Internal lookup & lock helpers
 * ========================================================================= */

static int vm_bind_is_vproc_host(const vmnt_entry_t *e) {
    if (!e || e->type != VMNT_TYPE_BIND || e->host_src_len == 0U) {
        return 0;
    }
    size_t hlen = (size_t)e->host_src_len;
    return (vm_prefix_match(e->host_src, hlen, "/proc", 5U) ||
            vm_prefix_match(e->host_src, hlen, "/sys", 4U) ||
            vm_prefix_match(e->host_src, hlen, "/dev", 4U)) ? 1 : 0;
}

void vm_recount_locked(vmnt_table_t *tbl) {
    uint32_t c = 0U, oc = 0U, vc = 0U;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        if (!tbl->entries[i].active) continue;
        c++;
        uint8_t t = tbl->entries[i].type;
        if (t == VMNT_TYPE_OVERLAY) oc++;
        if (t == VMNT_TYPE_PROC || t == VMNT_TYPE_SYSFS ||
            t == VMNT_TYPE_DEVPTS || t == VMNT_TYPE_DEVTMPFS ||
            vm_bind_is_vproc_host(&tbl->entries[i])) {
            vc++;
        }
    }
    u_atomic_store32_rel(&tbl->ovl_count, oc);
    u_atomic_store32_rel(&tbl->vproc_count, vc);
    u_atomic_store32_rel(&tbl->count, c);
    u_atomic_store32_rel(&tbl->seq, tbl->seq + 1U);
}

/* Find best matching mount for vpath under lock.
 * Entries are in chronological mount order: a newer mount on an ancestor
 * shadows older submounts beneath it (except synthetic MS_REMOUNT records). */
int vm_find_best_locked(const vmnt_table_t *tbl, const char *vpath, size_t vlen,
                               size_t min_dst_len, size_t *out_dlen) {
    int best = -1;
    size_t best_len = 0U;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        const vmnt_entry_t *e = &tbl->entries[i];
        if (!e->active || e->dst_len == 0U) continue;
        if (e->is_file) {
            if (vlen != (size_t)e->dst_len || u_memcmp(vpath, e->dst, vlen) != 0) {
                continue;
            }
        } else {
            if (!vm_prefix_match(vpath, vlen, e->dst, (size_t)e->dst_len)) {
                continue;
            }
        }
        if ((size_t)e->dst_len < min_dst_len) {
            continue;
        }
        if (best < 0 || (size_t)e->dst_len >= best_len ||
            (e->flags & U_MS_SYNTH_REMOUNT) == 0U) {
            best = (int)i;
            best_len = (size_t)e->dst_len;
        }
    }
    if (best >= 0 && out_dlen) {
        *out_dlen = best_len;
    }
    return best;
}

int vm_push_entry_locked(vmnt_table_t *tbl, const vmnt_entry_t *src) {
    /* Compact or find first free slot at the tail so LIFO index order is preserved. */
    int free_idx = -1;
    for (int i = (int)VMNT_MAX_ENTRIES - 1; i >= 0; i--) {
        if (!tbl->entries[i].active) {
            free_idx = i;
        } else {
            break;
        }
    }
    if (free_idx < 0) {
        /* Compact active entries down to 0..k-1 preserving order. */
        uint32_t w = 0U;
        for (uint32_t r = 0U; r < VMNT_MAX_ENTRIES; r++) {
            if (tbl->entries[r].active) {
                if (w != r) {
                    tbl->entries[w] = tbl->entries[r];
                    tbl->entries[r].active = 0U;
                }
                w++;
            }
        }
        if (w >= VMNT_MAX_ENTRIES) {
            return -U_ENOSPC;
        }
        free_idx = (int)w;
    }
    tbl->entries[free_idx] = *src;
    tbl->entries[free_idx].active = 1U;
    tbl->entries[free_idx].mnt_id = ++tbl->next_id;
    vm_recount_locked(tbl);
    return free_idx;
}

/* =========================================================================
 * Dynamic OverlayFS (VMNT_TYPE_OVERLAY) table & view helpers
 * ========================================================================= */

int vm_stat_lstat(const char *host_path, struct u_stat *st) {
    return ovl_eng_stat_lstat(host_path, st);
}

int vm_alloc_ovl_spec_locked(vmnt_table_t *tbl, const vmnt_ovl_spec_t *spec) {
    if (!tbl || !spec || spec->n_lowers == 0U || spec->n_lowers > VMNT_MAX_LOWERS) {
        return -U_EINVAL;
    }
    uint64_t used_mask = 0ULL;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        const vmnt_entry_t *e = &tbl->entries[i];
        if (e->active && e->type == VMNT_TYPE_OVERLAY &&
            e->ovl_spec_id >= 1U && e->ovl_spec_id <= VMNT_MAX_OVL_SPECS) {
            used_mask |= (1ULL << (e->ovl_spec_id - 1U));
        }
    }
    for (uint32_t s = 0U; s < VMNT_MAX_OVL_SPECS; s++) {
        if ((used_mask & (1ULL << s)) == 0ULL) continue;
        const vmnt_ovl_spec_t *cur = &tbl->ovl_specs[s];
        if (cur->n_lowers != spec->n_lowers) continue;
        int same = 1;
        for (uint8_t li = 0U; li < spec->n_lowers; li++) {
            if (cur->lower_lens[li] != spec->lower_lens[li] ||
                u_memcmp(cur->lowers[li], spec->lowers[li], (size_t)spec->lower_lens[li]) != 0) {
                same = 0;
                break;
            }
        }
        if (same) return (int)(s + 1U);
    }
    for (uint32_t s = 0U; s < VMNT_MAX_OVL_SPECS; s++) {
        if ((used_mask & (1ULL << s)) == 0ULL) {
            tbl->ovl_specs[s] = *spec;
            return (int)(s + 1U);
        }
    }
    return -U_ENOSPC;
}

static void vm_snap_entry_locked(const vmnt_table_t *tbl, int idx, vmnt_ovl_snap_t *snap) {
    snap->entry = tbl->entries[idx];
    if (snap->entry.type == VMNT_TYPE_OVERLAY &&
        snap->entry.ovl_spec_id >= 1U &&
        snap->entry.ovl_spec_id <= VMNT_MAX_OVL_SPECS) {
        snap->spec = tbl->ovl_specs[snap->entry.ovl_spec_id - 1U];
    } else {
        snap->spec.n_lowers = 0U;
    }
}

void vm_snap_to_view(const vmnt_ovl_snap_t *snap, ovl_view_t *v) {
    u_memset(v, 0, sizeof(*v));
    if (snap->entry.host_src[0] == '/' && snap->entry.host_src_len > 0U) {
        v->upper = snap->entry.host_src;
        v->upper_len = (size_t)snap->entry.host_src_len;
    }
    v->rdonly = ((snap->entry.flags & U_MS_RDONLY) != 0U || !v->upper) ? 1U : 0U;
    if (snap->entry.ovl_spec_id >= 1U && snap->entry.ovl_spec_id <= VMNT_MAX_OVL_SPECS) {
        uint8_t n = snap->spec.n_lowers;
        if (n > VMNT_MAX_LOWERS) n = VMNT_MAX_LOWERS;
        v->n_lowers = n;
        for (uint8_t li = 0U; li < n; li++) {
            v->lowers[li] = snap->spec.lowers[li];
            v->lower_lens[li] = snap->spec.lower_lens[li];
        }
    }
}

/* =========================================================================
 * VFS Mapping, Reverse Mapping, RO/NOSUID, vproc Alias, & statfs Patching
 * ========================================================================= */

int vmnt_map_vpath_to_host(
    const char *vpath,
    size_t      vlen,
    size_t      min_dst_len,
    char       *out_host,
    size_t      out_host_sz,
    size_t     *out_host_len,
    int        *out_passthrough,
    uint32_t   *out_mode
) {
    if (!vmnt_has_mounts() || !vpath || vlen == 0U || vpath[0] != '/') {
        return 0;
    }
    ulexec_scratch_t *snap_sc = ulexec_acquire_scratch();
    if (!snap_sc) {
        return -U_ENOMEM;
    }
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)snap_sc->path_a;
    int found = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int idx = vm_find_best_locked(tbl, vpath, vlen, min_dst_len, NULL);
        if (idx >= 0) { vm_snap_entry_locked(tbl, idx, snap); found = 1; }
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    if (!found) {
        ulexec_release_scratch(snap_sc);
        return 0;
    }

    const vmnt_entry_t *e = &snap->entry;
    const char *tail = "";
    size_t tail_len = 0U;
    if (e->dst_len == 1U) {
        tail = (vlen > 1U) ? vpath : "";
        tail_len = (vlen > 1U) ? vlen : 0U;
    } else if (vlen > (size_t)e->dst_len) {
        tail = vpath + e->dst_len;
        tail_len = vlen - (size_t)e->dst_len;
    }

    if (out_passthrough) {
        *out_passthrough = (e->type == VMNT_TYPE_PROC || e->type == VMNT_TYPE_SYSFS ||
                            e->type == VMNT_TYPE_DEVPTS || e->type == VMNT_TYPE_DEVTMPFS ||
                            vm_bind_is_vproc_host(e))
                           ? 1 : 0;
    }

    int ret = 1;
    if (e->type == VMNT_TYPE_OVERLAY) {
        ovl_view_t v;
        vm_snap_to_view(snap, &v);
        int lr = ovl_eng_lookup(&v, tail, tail_len, out_host, out_host_sz,
                                out_host_len, out_mode, NULL);
        ret = (lr < 0) ? lr : 1;
    } else if (e->type == VMNT_TYPE_PROC && g_state.init_pid > 0 &&
               ((tail_len == 2U && u_memcmp(tail, "/1", 2U) == 0) ||
                (tail_len > 2U && u_memcmp(tail, "/1/", 3U) == 0))) {
        char p1_base[32];
        u_memcpy(p1_base, "/proc/", 6U);
        u_fmt_int((int)g_state.init_pid, p1_base + 6U, sizeof(p1_base) - 6U);
        int jr = vm_join_path(p1_base, u_strlen(p1_base),
                              (tail_len > 2U) ? (tail + 2U) : "",
                              (tail_len > 2U) ? (tail_len - 2U) : 0U,
                              out_host, out_host_sz, out_host_len);
        ret = (jr < 0) ? jr : 1;
    } else {
        int jr = vm_join_path(e->host_src, (size_t)e->host_src_len,
                              tail, tail_len, out_host, out_host_sz, out_host_len);
        ret = (jr < 0) ? jr : 1;
    }
    ulexec_release_scratch(snap_sc);
    return ret;
}

int vmnt_host_to_virtual(
    const char *host_path,
    size_t      hlen,
    char       *out_vpath,
    size_t      out_vpath_sz,
    size_t     *out_matched_host_len
) {
    if (!vmnt_has_mounts() || !host_path || hlen == 0U || host_path[0] != '/') {
        return 0;
    }
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        return -U_ENOMEM;
    }
    int found = 0;
    size_t best_slen = 0U;
    char *best_dst = sc->path_a;
    size_t best_dlen = 0U;

    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int in_idx = -1, out_idx = -1;
        size_t in_slen = 0U, out_slen = 0U;
        int chk_chr = (g_state.virt_chroot_active && g_state.virt_chroot_len > 1U) ? 1 : 0;
        for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
            const vmnt_entry_t *e = &tbl->entries[i];
            if (!e->active) continue;
            if ((e->type == VMNT_TYPE_PROC || e->type == VMNT_TYPE_SYSFS ||
                 e->type == VMNT_TYPE_DEVPTS || e->type == VMNT_TYPE_DEVTMPFS ||
                 vm_bind_is_vproc_host(e)) &&
                !g_state.virt_chroot_active) {
                continue;
            }
            size_t mlen = 0U;
            if (e->host_src_len > 0U &&
                vm_prefix_match(host_path, hlen, e->host_src, (size_t)e->host_src_len)) {
                mlen = (size_t)e->host_src_len;
            }
            if (e->type == VMNT_TYPE_OVERLAY &&
                e->ovl_spec_id >= 1U && e->ovl_spec_id <= VMNT_MAX_OVL_SPECS) {
                const vmnt_ovl_spec_t *sp = &tbl->ovl_specs[e->ovl_spec_id - 1U];
                for (uint8_t li = 0U; li < sp->n_lowers && li < VMNT_MAX_LOWERS; li++) {
                    size_t ll = (size_t)sp->lower_lens[li];
                    if (ll > 0U && ll >= mlen &&
                        vm_prefix_match(host_path, hlen, sp->lowers[li], ll)) {
                        mlen = ll;
                    }
                }
            }
            if (mlen == 0U) continue;
            int is_in = (!chk_chr || vm_prefix_match(e->dst, (size_t)e->dst_len,
                                                     g_state.virt_chroot_vpath,
                                                     g_state.virt_chroot_len)) ? 1 : 0;
            if (is_in) {
                if (in_idx < 0 || mlen >= in_slen) { in_idx = (int)i; in_slen = mlen; }
            } else {
                if (out_idx < 0 || mlen >= out_slen) { out_idx = (int)i; out_slen = mlen; }
            }
        }
        int pick = (in_idx >= 0) ? in_idx : out_idx;
        if (pick >= 0) {
            found = 1;
            best_slen = (in_idx >= 0) ? in_slen : out_slen;
            best_dlen = (size_t)tbl->entries[pick].dst_len;
            u_memcpy(best_dst, tbl->entries[pick].dst, best_dlen + 1U);
        }
        u_shared_futex_unlock(&tbl->lock, smask);
    }

    int ret = 0;
    if (found) {
        const char *tail = (best_slen == 1U) ? ((hlen > 1U) ? host_path : "") : (host_path + best_slen);
        size_t tail_len  = (best_slen == 1U) ? ((hlen > 1U) ? hlen : 0U)      : (hlen - best_slen);
        int jr = vm_join_path(best_dst, best_dlen, tail, tail_len, out_vpath, out_vpath_sz, NULL);
        if (jr < 0) ret = jr;
        else {
            if (out_matched_host_len) *out_matched_host_len = best_slen;
            ret = 1;
        }
    }
    ulexec_release_scratch(sc);
    return ret;
}

int vmnt_has_ro_mounts(void) {
    if (!vmnt_has_mounts()) {
        return 0;
    }
    int has_ro = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
            const vmnt_entry_t *e = &tbl->entries[i];
            if (!e->active) continue;
            if ((e->flags & U_MS_RDONLY) != 0U ||
                (e->type == VMNT_TYPE_OVERLAY && e->host_src[0] == '\0')) {
                has_ro = 1;
                break;
            }
        }
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    return has_ro;
}

int vmnt_covers_vpath(const char *vpath, size_t vlen) {
    if (!vmnt_has_mounts() || !vpath || vlen == 0U || vpath[0] != '/') {
        return 0;
    }
    int idx = -1;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        idx = vm_find_best_locked(tbl, vpath, vlen, 0U, NULL);
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    return (idx >= 0) ? 1 : 0;
}

int vmnt_is_ro_vpath(const char *vpath) {
    if (!vmnt_has_mounts() || !vpath || vpath[0] != '/') {
        return 0;
    }
    size_t vlen = vm_trim_len(vpath);
    int ro = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int idx = vm_find_best_locked(tbl, vpath, vlen, 0U, NULL);
        if (idx >= 0) {
            const vmnt_entry_t *e = &tbl->entries[idx];
            if ((e->flags & U_MS_RDONLY) != 0U ||
                (e->type == VMNT_TYPE_OVERLAY && e->host_src[0] == '\0')) ro = 1;
        }
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    return ro;
}

int vmnt_is_nosuid_vpath(const char *vpath) {
    if (!vmnt_has_mounts() || !vpath || vpath[0] != '/') {
        return 0;
    }
    size_t vlen = vm_trim_len(vpath);
    int nosuid = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int idx = vm_find_best_locked(tbl, vpath, vlen, 0U, NULL);
        if (idx >= 0 && (tbl->entries[idx].flags & U_MS_NOSUID) != 0U) nosuid = 1;
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    return nosuid;
}

/* Translate nested chroot /proc, /sys, /dev, /dev/pts virtual mounts to canonical
 * vproc paths so vproc_classify() works seamlessly inside Matryoshka layers! */
const char *vmnt_vproc_alias(const char *vpath, char *buf, size_t cap) {
    if (!vmnt_has_vproc_mounts() || !vpath || vpath[0] != '/' || !buf || cap < 16U) {
        return vpath;
    }
    size_t vlen = vm_trim_len(vpath);
    uint8_t mtype = 0U;
    size_t dlen = 0U;
    size_t bplen = 0U;
    int bind_vproc = 0;
    int bind_is_file = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int idx = vm_find_best_locked(tbl, vpath, vlen, 0U, &dlen);
        if (idx >= 0) {
            const vmnt_entry_t *e = &tbl->entries[idx];
            mtype = e->type;
            if (vm_bind_is_vproc_host(e) && (size_t)e->host_src_len + 1U <= cap) {
                bplen = (size_t)e->host_src_len;
                u_memcpy(buf, e->host_src, bplen + 1U);
                bind_vproc = 1;
                bind_is_file = e->is_file ? 1 : 0;
            }
        }
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    if (bind_vproc) {
        if (bind_is_file) {
            return buf;
        }
        const char *tail = (vlen > dlen) ? (vpath + dlen) : "";
        size_t tlen = (vlen > dlen) ? (vlen - dlen) : 0U;
        if (bplen + tlen + 1U > cap) {
            return vpath;
        }
        if (tlen > 0U) {
            u_memcpy(buf + bplen, tail, tlen);
            buf[bplen + tlen] = '\0';
        }
        return buf;
    }

    const char *canon = NULL;
    size_t clen = 0U;
    if (mtype == VMNT_TYPE_PROC) {
        canon = "/proc"; clen = 5U;
    } else if (mtype == VMNT_TYPE_SYSFS) {
        canon = "/sys"; clen = 4U;
    } else if (mtype == VMNT_TYPE_DEVPTS) {
        canon = "/dev/pts"; clen = 8U;
    } else if (mtype == VMNT_TYPE_DEVTMPFS) {
        canon = "/dev"; clen = 4U;
    } else {
        return vpath;
    }
    const char *tail = (vlen > dlen) ? (vpath + dlen) : "";
    size_t tlen = (vlen > dlen) ? (vlen - dlen) : 0U;
    if (clen + tlen + 1U > cap) {
        return vpath;
    }
    u_memcpy(buf, canon, clen);
    if (tlen > 0U) {
        u_memcpy(buf + clen, tail, tlen);
    }
    buf[clen + tlen] = '\0';
    return buf;
}

int vmnt_patch_statfs(const char *vpath, void *buf, size_t buf_sz, int is_32) {
    if (!vmnt_has_mounts() || !vpath || vpath[0] != '/' || !buf) {
        return 0;
    }
    size_t vlen = vm_trim_len(vpath);
    uint8_t mtype = 0U;
    uint32_t mflags = 0U;
    uint64_t sz_bytes = 0ULL;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int idx = vm_find_best_locked(tbl, vpath, vlen, 0U, NULL);
        if (idx >= 0) {
            mtype = tbl->entries[idx].type; mflags = tbl->entries[idx].flags;
            sz_bytes = tbl->entries[idx].size_bytes;
        }
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    if (mtype == 0U) {
        return 0;
    }

    uint64_t magic = 0ULL;
    if (mtype == VMNT_TYPE_TMPFS)         magic = U_TMPFS_MAGIC;
    else if (mtype == VMNT_TYPE_PROC)     magic = U_PROC_MAGIC;
    else if (mtype == VMNT_TYPE_SYSFS)    magic = U_SYSFS_MAGIC;
    else if (mtype == VMNT_TYPE_DEVPTS)   magic = U_DEVPTS_MAGIC;
    else if (mtype == VMNT_TYPE_DEVTMPFS) magic = U_TMPFS_MAGIC;
    else if (mtype == VMNT_TYPE_OVERLAY)  magic = U_OVERLAYFS_MAGIC;

    uint64_t fflags = 0ULL;
    if (mflags & U_MS_RDONLY) fflags |= U_ST_RDONLY;
    if (mflags & U_MS_NOSUID) fflags |= U_ST_NOSUID;
    if (mflags & U_MS_NODEV)  fflags |= U_ST_NODEV;
    if (mflags & U_MS_NOEXEC) fflags |= U_ST_NOEXEC;

#if defined(__arm__)
    if (is_32) {
        if (buf_sz < sizeof(u_statfs32_t)) return 0;
        u_statfs32_t *s32 = (u_statfs32_t *)buf;
        if (magic != 0ULL) s32->f_type = (uint32_t)magic;
        s32->f_flags |= (uint32_t)fflags;
        if (mtype == VMNT_TYPE_TMPFS && sz_bytes >= 4096ULL) {
            uint32_t blks = (uint32_t)(sz_bytes / 4096ULL);
            s32->f_bsize = 4096U;
            s32->f_blocks = blks;
            if (s32->f_bfree > blks) s32->f_bfree = blks;
            if (s32->f_bavail > blks) s32->f_bavail = blks;
        }
        return 1;
    }
#else
    (void)is_32;
#endif
    if (buf_sz < sizeof(u_statfs_t)) return 0;
    u_statfs_t *sf = (u_statfs_t *)buf;
    if (magic != 0ULL) sf->f_type = magic;
    sf->f_flags |= fflags;
    if (mtype == VMNT_TYPE_TMPFS && sz_bytes >= 4096ULL) {
        uint64_t blks = sz_bytes / 4096ULL;
        sf->f_bsize = 4096;
        sf->f_blocks = blks;
        if (sf->f_bfree > blks) sf->f_bfree = blks;
        if (sf->f_bavail > blks) sf->f_bavail = blks;
    }
    return 1;
}

/* =========================================================================
 * Dynamic OverlayFS Mutators & Merged Directory Listing (delegated to ovl_engine)
 * ========================================================================= */

static int vm_snapshot_overlay(const char *vpath, size_t vlen, vmnt_ovl_snap_t *snap) {
    int is_ovl = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        int idx = vm_find_best_locked(tbl, vpath, vlen, 0U, NULL);
        if (idx >= 0 && tbl->entries[idx].type == VMNT_TYPE_OVERLAY) {
            vm_snap_entry_locked(tbl, idx, snap);
            is_ovl = 1;
        }
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    return is_ovl;
}

int vmnt_ovl_prepare_write(const char *vpath, int prep_flags, char *out_host, size_t out_host_sz) {
    if (!vmnt_has_overlays() || !vpath || vpath[0] != '/') return 0;
    size_t vlen = vm_trim_len(vpath);
    ulexec_scratch_t *snap_sc = ulexec_acquire_scratch();
    if (!snap_sc) return -U_ENOMEM;
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)snap_sc->path_a;
    int ret = 0;
    if (vm_snapshot_overlay(vpath, vlen, snap)) {
        ovl_view_t v;
        vm_snap_to_view(snap, &v);
        const char *rel = (vlen > (size_t)snap->entry.dst_len) ? (vpath + snap->entry.dst_len) : "";
        size_t rel_len  = (vlen > (size_t)snap->entry.dst_len) ? (vlen - (size_t)snap->entry.dst_len) : 0U;
        ret = ovl_eng_prepare_write(&v, rel, rel_len, prep_flags, out_host, out_host_sz);
    }
    ulexec_release_scratch(snap_sc);
    return ret;
}

int vmnt_ovl_mkdir(const char *vpath, uint32_t mode, long *out_ret) {
    if (!vmnt_has_overlays() || !vpath || vpath[0] != '/') return 0;
    size_t vlen = vm_trim_len(vpath);
    ulexec_scratch_t *snap_sc = ulexec_acquire_scratch();
    if (!snap_sc) { *out_ret = -U_ENOMEM; return 1; }
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)snap_sc->path_a;
    int handled = vm_snapshot_overlay(vpath, vlen, snap);
    if (handled) {
        ovl_view_t v;
        vm_snap_to_view(snap, &v);
        const char *rel = (vlen > (size_t)snap->entry.dst_len) ? (vpath + snap->entry.dst_len) : "";
        size_t rel_len  = (vlen > (size_t)snap->entry.dst_len) ? (vlen - (size_t)snap->entry.dst_len) : 0U;
        *out_ret = ovl_eng_mkdir(&v, rel, rel_len, mode);
    }
    ulexec_release_scratch(snap_sc);
    return handled;
}

int vmnt_ovl_unlink(const char *vpath, int is_rmdir, long *out_ret) {
    if (!vmnt_has_overlays() || !vpath || vpath[0] != '/') return 0;
    size_t vlen = vm_trim_len(vpath);
    ulexec_scratch_t *snap_sc = ulexec_acquire_scratch();
    if (!snap_sc) { *out_ret = -U_ENOMEM; return 1; }
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)snap_sc->path_a;
    int handled = vm_snapshot_overlay(vpath, vlen, snap);
    if (handled) {
        ovl_view_t v;
        vm_snap_to_view(snap, &v);
        const char *rel = (vlen > (size_t)snap->entry.dst_len) ? (vpath + snap->entry.dst_len) : "";
        size_t rel_len  = (vlen > (size_t)snap->entry.dst_len) ? (vlen - (size_t)snap->entry.dst_len) : 0U;
        *out_ret = ovl_eng_unlink(&v, rel, rel_len, is_rmdir);
    }
    ulexec_release_scratch(snap_sc);
    return handled;
}

int vmnt_ovl_rename(const char *old_vpath, const char *new_vpath,
                    unsigned int flags, long *out_ret) {
    if (!vmnt_has_overlays() || !old_vpath || !new_vpath) return 0;
    size_t olen = vm_trim_len(old_vpath);
    size_t nlen = vm_trim_len(new_vpath);
    ulexec_scratch_t *snap_sc = ulexec_acquire_scratch();
    if (!snap_sc) { *out_ret = -U_ENOMEM; return 1; }
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)snap_sc->path_a;
    int old_idx = -1, new_idx = -1, old_ovl = 0, new_ovl = 0;
    uint64_t smask = 0ULL;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (tbl) {
        u_shared_futex_lock(&tbl->lock, &smask);
        old_idx = vm_find_best_locked(tbl, old_vpath, olen, 0U, NULL);
        new_idx = vm_find_best_locked(tbl, new_vpath, nlen, 0U, NULL);
        old_ovl = (old_idx >= 0 && tbl->entries[old_idx].type == VMNT_TYPE_OVERLAY);
        new_ovl = (new_idx >= 0 && tbl->entries[new_idx].type == VMNT_TYPE_OVERLAY);
        if (old_ovl) vm_snap_entry_locked(tbl, old_idx, snap);
        u_shared_futex_unlock(&tbl->lock, smask);
    }
    int handled = (old_ovl || new_ovl) ? 1 : 0;
    if (handled) {
        if (old_idx != new_idx) {
            *out_ret = -U_EXDEV;
        } else {
            ovl_view_t v;
            vm_snap_to_view(snap, &v);
            const char *orel = (olen > (size_t)snap->entry.dst_len) ? (old_vpath + snap->entry.dst_len) : "";
            size_t orel_len  = (olen > (size_t)snap->entry.dst_len) ? (olen - (size_t)snap->entry.dst_len) : 0U;
            const char *nrel = (nlen > (size_t)snap->entry.dst_len) ? (new_vpath + snap->entry.dst_len) : "";
            size_t nrel_len  = (nlen > (size_t)snap->entry.dst_len) ? (nlen - (size_t)snap->entry.dst_len) : 0U;
            *out_ret = ovl_eng_rename(&v, orel, orel_len, nrel, nrel_len, flags);
        }
    }
    ulexec_release_scratch(snap_sc);
    return handled;
}

typedef struct {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
} vm_dirent64_t;

int vmnt_ovl_open_dir(const char *vpath, int oflags, long *out_fd) {
    if (!vmnt_has_overlays() || !vpath || vpath[0] != '/' || (oflags & U_O_PATH)) {
        return 0;
    }
    size_t vlen = vm_trim_len(vpath);
    ulexec_scratch_t *snap_sc = ulexec_acquire_scratch();
    if (!snap_sc) return 0;
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)snap_sc->path_a;
    if (!vm_snapshot_overlay(vpath, vlen, snap)) {
        ulexec_release_scratch(snap_sc);
        return 0;
    }

    ovl_view_t v;
    vm_snap_to_view(snap, &v);
    const char *rel = (vlen > (size_t)snap->entry.dst_len) ? (vpath + snap->entry.dst_len) : "";
    size_t rel_len  = (vlen > (size_t)snap->entry.dst_len) ? (vlen - (size_t)snap->entry.dst_len) : 0U;

    uint32_t fmode = 0U;
    int lres = ovl_eng_lookup(&v, rel, rel_len, NULL, 0U, NULL, &fmode, NULL);
    if (lres <= 0 || (fmode & U_S_IFMT) != U_S_IFDIR) {
        ulexec_release_scratch(snap_sc);
        return 0;
    }

    uint32_t total_out = 0U;
    int cloexec = (oflags & U_O_CLOEXEC) ? 1 : 0;
    long mfd = ovl_eng_open_merged_dir(&v, rel, rel_len, cloexec, &total_out);
    ulexec_release_scratch(snap_sc);
    if (mfd < 0) {
        *out_fd = mfd;
        return 1;
    }

    /* Relocate into the trapped CG FD band so lseek()/rewinddir() & close() are
     * intercepted automatically with 0 extra BPF instructions. */
    long reloc = raw_syscall(U_NR_fcntl, mfd, cloexec ? 1030L /* F_DUPFD_CLOEXEC */ : 0L /* F_DUPFD */,
                             (long)ULEXEC_CG_FD_BASE, 0, 0, 0);
    if (reloc >= (long)ULEXEC_CG_FD_BASE && reloc <= (long)ULEXEC_CG_FD_END) {
        raw_syscall(U_NR_close, mfd, 0, 0, 0, 0, 0);
        mfd = reloc;
    } else if (reloc >= 0) {
        raw_syscall(U_NR_close, reloc, 0, 0, 0, 0, 0);
    }

    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    int slot = -1;
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (!g_vmnt_dirs[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot >= 0) {
        g_vmnt_dirs[slot].in_use = 1U;
        g_vmnt_dirs[slot].fd     = (int)mfd;
        g_vmnt_dirs[slot].size   = total_out;
        g_vmnt_dirs[slot].off    = 0U;
        size_t vc = (vlen < VMNT_PATH_MAX - 1U) ? vlen : (VMNT_PATH_MAX - 1U);
        u_memcpy(g_vmnt_dirs[slot].vpath, vpath, vc);
        g_vmnt_dirs[slot].vpath[vc] = '\0';
        u_atomic_store32_rel(&g_vmnt_dir_active, 1U);
    }
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    if (slot < 0) {
        raw_syscall(U_NR_close, mfd, 0, 0, 0, 0, 0);
        return 0;
    }
    *out_fd = mfd;
    return 1;
}

int vmnt_is_tracked_dir_fd(int fd) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || fd < 0) return 0;
    int hit = 0;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (g_vmnt_dirs[i].in_use && g_vmnt_dirs[i].fd == fd) { hit = 1; break; }
    }
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    return hit;
}

int vmnt_lookup_tracked_dir_vpath(int fd, char *out, size_t cap) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || fd < 0 || !out || cap < 2U) {
        return -U_ENOENT;
    }
    int rc = -U_ENOENT;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (g_vmnt_dirs[i].in_use && g_vmnt_dirs[i].fd == fd && g_vmnt_dirs[i].vpath[0] == '/') {
            size_t vl = u_strlen(g_vmnt_dirs[i].vpath);
            if (vl + 1U <= cap) {
                u_memcpy(out, g_vmnt_dirs[i].vpath, vl + 1U);
                rc = 0;
            } else {
                rc = -U_ENAMETOOLONG;
            }
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    return rc;
}

void vmnt_patch_fstat(int fd, void *statbuf) {
    if (!statbuf || !vmnt_is_tracked_dir_fd(fd)) return;
    struct u_stat *st = (struct u_stat *)statbuf;
    st->st_mode = U_S_IFDIR | 0755U;
}

void vmnt_patch_fstatx(int fd, void *statxbuf) {
    if (!statxbuf || !vmnt_is_tracked_dir_fd(fd)) return;
    u_statx_t *sx = (u_statx_t *)statxbuf;
    sx->stx_mode = (uint16_t)(U_S_IFDIR | 0755U);
}

void vmnt_on_close(int fd) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || fd < 0) return;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    uint32_t left = 0U;
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (g_vmnt_dirs[i].in_use && g_vmnt_dirs[i].fd == fd) {
            g_vmnt_dirs[i].in_use = 0U;
        } else if (g_vmnt_dirs[i].in_use) {
            left++;
        }
    }
    if (left == 0U) u_atomic_store32_rel(&g_vmnt_dir_active, 0U);
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
}

void vmnt_on_close_range(unsigned int first, unsigned int last) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || first > last) return;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    uint32_t left = 0U;
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (!g_vmnt_dirs[i].in_use) continue;
        int fd = g_vmnt_dirs[i].fd;
        if (fd >= 0 && (unsigned int)fd >= first && (unsigned int)fd <= last) {
            g_vmnt_dirs[i].in_use = 0U;
        } else {
            left++;
        }
    }
    if (left == 0U) u_atomic_store32_rel(&g_vmnt_dir_active, 0U);
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
}

int vmnt_on_fd_dup(int oldfd, int newfd) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || oldfd < 0 || newfd < 0) return 0;
    int tracked = 0;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    if (oldfd == newfd) {
        for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
            if (g_vmnt_dirs[i].in_use && g_vmnt_dirs[i].fd == oldfd) {
                tracked = 1;
                break;
            }
        }
        u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
        return tracked;
    }
    int src_slot = -1;
    int dst_slot = -1;
    uint32_t left = 0U;
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (g_vmnt_dirs[i].in_use) {
            if (g_vmnt_dirs[i].fd == newfd) {
                g_vmnt_dirs[i].in_use = 0U;
                if (dst_slot < 0) dst_slot = i;
            } else {
                if (g_vmnt_dirs[i].fd == oldfd) src_slot = i;
                left++;
            }
        } else if (dst_slot < 0) {
            dst_slot = i;
        }
    }
    if (src_slot >= 0 && dst_slot >= 0) {
        g_vmnt_dirs[dst_slot]        = g_vmnt_dirs[src_slot];
        g_vmnt_dirs[dst_slot].in_use = 1U;
        g_vmnt_dirs[dst_slot].fd     = newfd;
        tracked = 1;
        left++;
    }
    if (left == 0U) u_atomic_store32_rel(&g_vmnt_dir_active, 0U);
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    return tracked;
}

int vmnt_try_lseek(int fd, int64_t off, int whence, long *out_ret) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || fd < 0) return 0;
    int found = 0;
    long res = -U_EINVAL;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (g_vmnt_dirs[i].in_use && g_vmnt_dirs[i].fd == fd) {
            found = 1;
            int64_t target = 0;
            if (whence == U_SEEK_SET) target = off;
            else if (whence == U_SEEK_CUR) target = (int64_t)g_vmnt_dirs[i].off + off;
            else if (whence == U_SEEK_END) target = (int64_t)g_vmnt_dirs[i].size + off;
            else { res = -U_EINVAL; break; }
            if (target < 0) { res = -U_EINVAL; break; }
            if ((uint64_t)target > (uint64_t)g_vmnt_dirs[i].size) target = (int64_t)g_vmnt_dirs[i].size;
            g_vmnt_dirs[i].off = (uint32_t)target;
            res = (long)target;
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    if (!found) return 0;
    *out_ret = res;
    return 1;
}

/* VERIFY-ON-DEVICE(x86_64,armv7l): confirm legacy SYS_getdents(2) on dynamic overlayfs on live x86_64/armv7l kernels. */
static __attribute__((noinline)) void vmnt_read_dirent_legacy(
    int fd, long dirp, size_t cap, uint32_t *cur_off_io, uint32_t total_sz, long *out_ret
) {
    const size_t align = sizeof(unsigned long);
    const size_t hdr_sz = 2U * sizeof(unsigned long) + sizeof(uint16_t);
    uint32_t cur_off = *cur_off_io;
    size_t filled = 0U;
    uint8_t raw[304];
    uint8_t out[304];

    while (cur_off < total_sz) {
        long r = u_sys_pread64(fd, raw, 20U, (uint64_t)cur_off);
        if (r < 20L) break;
        vm_dirent64_t *de = (vm_dirent64_t *)(void *)raw;
        uint64_t d_ino = de->d_ino;
        int64_t  d_off = de->d_off;
        uint16_t rl    = de->d_reclen;
        uint8_t  dtype = de->d_type;
        if (rl < 20U || rl > sizeof(raw) || cur_off + rl > total_sz) break;
        long r2 = u_sys_pread64(fd, raw, rl, (uint64_t)cur_off);
        if (r2 < 0L) {
            if (filled == 0U) { *out_ret = r2; return; }
            break;
        }
        if (r2 != (long)rl) break;
        size_t max_name = (size_t)rl - 19U;
        size_t nlen = 0U;
        while (nlen < max_name && raw[19U + nlen] != '\0') nlen++;
        size_t rec_old = (hdr_sz + nlen + 2U + (align - 1U)) & ~(align - 1U);
        if (rec_old > sizeof(out)) break;
        if (filled + rec_old > cap) {
            if (filled == 0U) { *out_ret = -U_EINVAL; return; }
            break;
        }
#if UINTPTR_MAX < UINT64_MAX
        if ((uint64_t)(unsigned long)d_ino != d_ino ||
            (int64_t)(long)(unsigned long)d_off != d_off) {
            if (filled == 0U) { *out_ret = -U_EOVERFLOW; return; }
            break;
        }
#endif
        unsigned long o_ino = (unsigned long)d_ino;
        unsigned long o_off = (unsigned long)d_off;
        uint16_t      o_rec = (uint16_t)rec_old;
        u_memset(out, 0, rec_old);
        u_memcpy(out, &o_ino, sizeof(o_ino));
        u_memcpy(out + sizeof(o_ino), &o_off, sizeof(o_off));
        u_memcpy(out + 2U * sizeof(o_ino), &o_rec, sizeof(o_rec));
        u_memcpy(out + hdr_sz, raw + 19U, nlen);
        out[rec_old - 1U] = dtype;
        if (u_safe_copy_to_user((uintptr_t)dirp + filled, out, rec_old) < 0) {
            if (filled == 0U) { *out_ret = -U_EFAULT; return; }
            break;
        }
        filled += rec_old;
        cur_off += rl;
    }
    *cur_off_io = cur_off;
    *out_ret = (long)filled;
}

static int vmnt_try_getdents_common(int fd, long dirp, long count, long *out_ret, int is_64) {
    if (u_atomic_load32_acq(&g_vmnt_dir_active) == 0U || fd < 0) return 0;
    uint32_t cur_off = 0U, total_sz = 0U;
    int slot = -1;
    uint64_t dmask = 0ULL;
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    for (int i = 0; i < VMNT_DIR_SLOTS; i++) {
        if (g_vmnt_dirs[i].in_use && g_vmnt_dirs[i].fd == fd) {
            slot = i;
            cur_off  = g_vmnt_dirs[i].off;
            total_sz = g_vmnt_dirs[i].size;
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    if (slot < 0) return 0;
    if (count < 0L)  { *out_ret = -U_EINVAL; return 1; }
    if (dirp == 0L)  { *out_ret = -U_EFAULT; return 1; }
    if (cur_off >= total_sz) { *out_ret = 0L; return 1; }
    if (count == 0L) { *out_ret = -U_EINVAL; return 1; }

    size_t cap = (size_t)count;
    if (!is_64) {
        vmnt_read_dirent_legacy(fd, dirp, cap, &cur_off, total_sz, out_ret);
    } else {
        size_t filled = 0U;
        uint8_t *dst = (uint8_t *)(uintptr_t)dirp;
        while (cur_off < total_sz) {
            uint8_t hdr[24];
            long r = u_sys_pread64(fd, hdr, 20U, (uint64_t)cur_off);
            if (r < 20L) break;
            vm_dirent64_t *de = (vm_dirent64_t *)(void *)hdr;
            uint16_t rl = de->d_reclen;
            if (rl < 20U || cur_off + rl > total_sz) break;
            if (filled + rl > cap) {
                if (filled == 0U) { *out_ret = -U_EINVAL; return 1; }
                break;
            }
            long r2 = u_sys_pread64(fd, dst + filled, rl, (uint64_t)cur_off);
            if (r2 < 0L) {
                if (filled == 0U) { *out_ret = r2; return 1; }
                break;
            }
            if (r2 != (long)rl) break;
            filled += rl;
            cur_off += rl;
        }
        *out_ret = (long)filled;
    }
    u_pid_spin_lock_sig(&g_vmnt_dir_lock, &dmask);
    if (g_vmnt_dirs[slot].in_use && g_vmnt_dirs[slot].fd == fd) {
        g_vmnt_dirs[slot].off = cur_off;
    }
    u_pid_spin_unlock_sig(&g_vmnt_dir_lock, dmask);
    return 1;
}

int vmnt_try_getdents64(int fd, long dirp, long count, long *out_ret) {
    return vmnt_try_getdents_common(fd, dirp, count, out_ret, 1);
}

int vmnt_try_getdents(int fd, long dirp, long count, long *out_ret) {
    return vmnt_try_getdents_common(fd, dirp, count, out_ret, 0);
}

/* =========================================================================
 * Option parsers & mount / umount2 / pivot_root handlers
 * ========================================================================= */

static uint64_t vm_parse_size_opt(const char *s, size_t len) {
    uint64_t v = 0ULL;
    size_t i = 0U;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        v = v * 10ULL + (uint64_t)(s[i] - '0');
        i++;
    }
    if (i < len) {
        char c = s[i];
        if (c == 'k' || c == 'K') v <<= 10;
        else if (c == 'm' || c == 'M') v <<= 20;
        else if (c == 'g' || c == 'G') v <<= 30;
    }
    return v;
}

static uint32_t vm_parse_octal_opt(const char *s, size_t len) {
    uint32_t v = 0U;
    for (size_t i = 0U; i < len && s[i] >= '0' && s[i] <= '7'; i++) {
        v = (v << 3) | (uint32_t)(s[i] - '0');
    }
    return v;
}

static int vm_is_locked_ro_path(const char *vpath, const char *host) {
    return (vfs_is_ro_vpath(vpath) || vfs_is_ro_host_path(host) ||
            (vfs_overlay_active() && vfs_is_overlay_lower_host_path(host))) ? 1 : 0;
}

static int vm_parse_overlay_opts(const char *data, vmnt_entry_t *e,
                                 vmnt_ovl_spec_t *spec, ulexec_scratch_t *sc) {
    if (!data || data[0] == '\0' || !spec) {
        return -U_EINVAL;
    }
    u_memset(spec, 0, sizeof(*spec));
    /* data lives in sc->path_a (4096 B); sc->path_b (4096 B) is free for vpath tokens. */
    const char *p = data;
    const char *lower_s = NULL, *upper_s = NULL, *work_s = NULL;
    size_t lower_n = 0U, upper_n = 0U, work_n = 0U;

    while (*p != '\0') {
        const char *start = p;
        while (*p != '\0' && *p != ',') p++;
        size_t len = (size_t)(p - start);
        if (len > 9U && u_memcmp(start, "lowerdir=", 9U) == 0) {
            lower_s = start + 9U; lower_n = len - 9U;
        } else if (len > 9U && u_memcmp(start, "upperdir=", 9U) == 0) {
            upper_s = start + 9U; upper_n = len - 9U;
        } else if (len > 8U && u_memcmp(start, "workdir=", 8U) == 0) {
            work_s = start + 8U; work_n = len - 8U;
        }
        if (*p == ',') p++;
    }
    if (!lower_s || lower_n == 0U) return -U_EINVAL;

    if (work_s && work_n > 0U) {
        if (work_n >= sizeof(sc->path_b)) return -U_ENAMETOOLONG;
        u_memcpy(sc->path_b, work_s, work_n);
        sc->path_b[work_n] = '\0';
        long rr = vfs_resolve_at(U_AT_FDCWD, sc->path_b, VFS_FOLLOW_FINAL,
                                 sc->path_c, sizeof(sc->path_c), sc->misc, sizeof(sc->misc));
        if (rr < 0) return (int)rr;
        struct u_stat st;
        if (!vm_stat_lstat(sc->path_c, &st)) return -U_ENOENT;
        if ((st.st_mode & U_S_IFMT) != U_S_IFDIR) return -U_ENOTDIR;
        if (vm_is_locked_ro_path(sc->misc, sc->path_c)) return -U_EROFS;
    }

    e->host_src[0] = '\0';
    e->host_src_len = 0U;
    e->ovl_spec_id = 0U;
    if (upper_s && upper_n > 0U) {
        if (upper_n >= sizeof(sc->path_b)) return -U_ENAMETOOLONG;
        u_memcpy(sc->path_b, upper_s, upper_n);
        sc->path_b[upper_n] = '\0';
        long rr = vfs_resolve_at(U_AT_FDCWD, sc->path_b, VFS_FOLLOW_FINAL,
                                 sc->path_c, sizeof(sc->path_c), sc->misc, sizeof(sc->misc));
        if (rr < 0) return (int)rr;
        struct u_stat st;
        if (!vm_stat_lstat(sc->path_c, &st)) return -U_ENOENT;
        if ((st.st_mode & U_S_IFMT) != U_S_IFDIR) return -U_ENOTDIR;
        if (vm_is_locked_ro_path(sc->misc, sc->path_c)) return -U_EROFS;
        size_t ulen = vm_trim_len(sc->path_c);
        if (ulen >= VMNT_PATH_MAX) return -U_ENAMETOOLONG;
        u_memcpy(e->host_src, sc->path_c, ulen);
        e->host_src[ulen] = '\0';
        e->host_src_len = (uint16_t)ulen;
    }

    const char *lp = lower_s, *lend = lower_s + lower_n;
    while (lp < lend) {
        const char *ls = lp;
        while (lp < lend && *lp != ':') lp++;
        size_t llen = (size_t)(lp - ls);
        if (llen > 0U) {
            if (spec->n_lowers >= VMNT_MAX_LOWERS) return -U_EINVAL;
            if (llen >= sizeof(sc->path_b)) return -U_ENAMETOOLONG;
            u_memcpy(sc->path_b, ls, llen);
            sc->path_b[llen] = '\0';
            long rr = vfs_resolve_at(U_AT_FDCWD, sc->path_b, VFS_FOLLOW_FINAL,
                                     sc->path_c, sizeof(sc->path_c), NULL, 0);
            if (rr < 0) return (int)rr;
            struct u_stat st;
            if (!vm_stat_lstat(sc->path_c, &st)) return -U_ENOENT;
            if ((st.st_mode & U_S_IFMT) != U_S_IFDIR) return -U_ENOTDIR;
            size_t hlen = vm_trim_len(sc->path_c);
            if (hlen >= VMNT_PATH_MAX) return -U_ENAMETOOLONG;
            u_memcpy(spec->lowers[spec->n_lowers], sc->path_c, hlen);
            spec->lowers[spec->n_lowers][hlen] = '\0';
            spec->lower_lens[spec->n_lowers] = (uint16_t)hlen;
            spec->n_lowers++;
        }
        if (lp < lend && *lp == ':') lp++;
    }
    return (spec->n_lowers == 0U) ? -U_EINVAL : 0;
}

static long vmnt_handle_mount_remount(
    unsigned long     flags,
    const void       *data,
    int               target_is_dir,
    size_t            dst_len,
    ulexec_scratch_t *sc,
    vmnt_entry_t     *ne
) {
    if (data) {
        long dr = u_safe_copy_cstr(sc->path_c, sizeof(sc->path_c), (uintptr_t)data);
        if (dr < 0) return dr;
    }
    int locked_ro = vm_is_locked_ro_path(sc->path_b, sc->path_a);
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (!tbl) return -U_ENOMEM;
    long ret = 0;
    uint64_t smask = 0ULL;
    int matched = 0;
    u_shared_futex_lock(&tbl->lock, &smask);
    for (int i = (int)VMNT_MAX_ENTRIES - 1; i >= 0; i--) {
        if (tbl->entries[i].active &&
            (size_t)tbl->entries[i].dst_len == dst_len &&
            u_memcmp(tbl->entries[i].dst, sc->path_b, dst_len) == 0) {
            if ((tbl->entries[i].flags & U_MS_LOCKED_RO) && !(flags & U_MS_RDONLY)) {
                ret = -U_EPERM;
            } else {
                tbl->entries[i].flags = (uint32_t)(flags & U_MS_PERSIST_MASK) |
                                        (tbl->entries[i].flags & (U_MS_LOCKED_RO | U_MS_SYNTH_REMOUNT));
                u_atomic_store32_rel(&tbl->seq, tbl->seq + 1U);
            }
            matched = 1;
            break;
        }
    }
    if (!matched) {
        if (locked_ro && !(flags & U_MS_RDONLY)) {
            ret = -U_EPERM;
        } else if (dst_len == 1U && sc->path_b[0] == '/' && vfs_overlay_active()) {
            ret = (flags & U_MS_RDONLY) ? -U_EBUSY : 0;
        } else {
            size_t hlen = vm_trim_len(sc->path_a);
            if (hlen < VMNT_PATH_MAX) {
                u_memset(ne, 0, sizeof(*ne));
                ne->type         = VMNT_TYPE_BIND;
                ne->is_file      = target_is_dir ? 0U : 1U;
                ne->flags        = (uint32_t)(flags & U_MS_PERSIST_MASK) |
                                   U_MS_SYNTH_REMOUNT |
                                   (locked_ro ? (uint32_t)(U_MS_RDONLY | U_MS_LOCKED_RO) : 0U);
                ne->dst_len      = (uint16_t)dst_len;
                ne->host_src_len = (uint16_t)hlen;
                u_memcpy(ne->dst, sc->path_b, dst_len + 1U);
                u_memcpy(ne->host_src, sc->path_a, hlen + 1U);
                u_strcpy_safe(ne->source_label, sizeof(ne->source_label), "remount");
                int pr = vm_push_entry_locked(tbl, ne);
                if (pr < 0) ret = pr;
            } else {
                ret = -U_ENAMETOOLONG;
            }
        }
    }
    u_shared_futex_unlock(&tbl->lock, smask);
    if (ret == 0) vfs_cache_invalidate_paths(1, 1);
    return ret;
}

static long vmnt_handle_mount_move(
    const char       *source,
    size_t            dst_len,
    ulexec_scratch_t *sc,
    vmnt_entry_t     *ne
) {
    if (!source) return -U_EINVAL;
    long sr = u_safe_copy_cstr(sc->path_a, sizeof(sc->path_a), (uintptr_t)source);
    if (sr < 0) return sr;
    long ret = vfs_resolve_at(U_AT_FDCWD, sc->path_a, VFS_FOLLOW_FINAL,
                              sc->path_c, sizeof(sc->path_c), sc->misc, sizeof(sc->misc));
    if (ret < 0) return ret;
    size_t slen = vm_trim_len(sc->misc);
    sc->misc[slen] = '\0';
    int moved = 0;
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (!tbl) return -U_ENOMEM;
    uint64_t smask = 0ULL;
    u_shared_futex_lock(&tbl->lock, &smask);
    uint32_t orig_max_id = tbl->next_id;
    uint32_t last_id = 0U;
    for (uint32_t step = 0U; step < VMNT_MAX_ENTRIES; step++) {
        int found_i = -1;
        for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
            const vmnt_entry_t *e = &tbl->entries[i];
            if (!e->active || e->mnt_id <= last_id || e->mnt_id > orig_max_id) continue;
            if (vm_prefix_match(e->dst, (size_t)e->dst_len, sc->misc, slen)) {
                found_i = (int)i;
                break;
            }
        }
        if (found_i < 0) break;
        vmnt_entry_t *e = &tbl->entries[found_i];
        last_id = e->mnt_id;
        const char *sub = (e->dst_len > slen) ? (e->dst + slen) : "";
        size_t sub_len  = (e->dst_len > slen) ? ((size_t)e->dst_len - slen) : 0U;
        size_t nlen = 0U;
        if (vm_join_path(sc->path_b, dst_len, sub, sub_len, sc->path_a, VMNT_PATH_MAX, &nlen) == 0) {
            *ne = *e;
            u_memcpy(ne->dst, sc->path_a, nlen + 1U);
            ne->dst_len = (uint16_t)nlen;
            e->active = 0U;
            (void)vm_push_entry_locked(tbl, ne);
            moved++;
        }
    }
    if (moved > 0) vm_recount_locked(tbl);
    u_shared_futex_unlock(&tbl->lock, smask);
    if (moved > 0) vfs_cache_invalidate_paths(1, 1);
    return (moved > 0) ? 0L : -U_EINVAL;
}

long __attribute__((noinline)) vmnt_handle_mount(
    const char    *source,
    const char    *target,
    const char    *fstype,
    unsigned long  flags,
    const void    *data,
    int            has_cap_sys_admin
) {
    if (!has_cap_sys_admin) return -U_EPERM;
    if (!target) return -U_EFAULT;
    char fs_k[64];
    const char *safe_fs = NULL;
    if (fstype) {
        long flen = u_safe_copy_cstr(fs_k, sizeof(fs_k), (uintptr_t)fstype);
        if (flen < 0) return flen;
        safe_fs = fs_k;
    }
    if (!vmnt_tbl_get()) {
        vmnt_init(__atomic_load_n(&g_vmnt_ns_id, __ATOMIC_ACQUIRE));
        if (!vmnt_tbl_get()) return -U_ENOMEM;
    }

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    ulexec_scratch_t *sc2 = ulexec_acquire_scratch();
    if (!sc2) { ulexec_release_scratch(sc); return -U_ENOMEM; }
    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)sc2->path_a;
    vmnt_entry_t *ne = &snap->entry;
    int is_ovl_mount = 0;
    long ret = 0;

    long tlen = u_safe_copy_cstr(sc->path_c, sizeof(sc->path_c), (uintptr_t)target);
    if (tlen < 0) { ret = tlen; goto out; }

    /* 1. Propagation-only mount(NULL, target, NULL, MS_PRIVATE|MS_SLAVE|MS_SHARED|MS_UNBINDABLE, NULL) */
    if ((flags & U_MS_PROP_MASK) != 0UL &&
        (flags & (U_MS_BIND | U_MS_MOVE | U_MS_REMOUNT)) == 0UL) {
        ret = vfs_resolve_at(U_AT_FDCWD, sc->path_c, VFS_FOLLOW_FINAL,
                             sc->path_a, sizeof(sc->path_a), NULL, 0);
        if (ret == 0) {
            struct u_stat st;
            if (raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                            (long)(uintptr_t)&st, 0, 0, 0) < 0) ret = -U_ENOENT;
        }
        goto out;
    }

    /* 2. Resolve target path into sc->path_a (host) and sc->path_b (container vpath). */
    ret = vfs_resolve_at(U_AT_FDCWD, sc->path_c, VFS_FOLLOW_FINAL,
                         sc->path_a, sizeof(sc->path_a),
                         sc->path_b, sizeof(sc->path_b));
    if (ret < 0) goto out;
    struct u_stat tst;
    long tsr = raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                           (long)(uintptr_t)&tst, 0, 0, 0);
    if (tsr < 0 && (g_state.cfg.flags & ULEXEC_FLAG_VPROC) &&
        vproc_try_stat_internal(sc->path_b, &tst) == 0) {
        tsr = 0;
    }
    if (tsr < 0) { ret = tsr; goto out; }
    int target_is_dir = ((tst.st_mode & U_S_IFMT) == U_S_IFDIR) ? 1 : 0;
    size_t dst_len = vm_trim_len(sc->path_b);
    if (dst_len >= VMNT_PATH_MAX) { ret = -U_ENAMETOOLONG; goto out; }
    sc->path_b[dst_len] = '\0';

    /* 3. MS_REMOUNT / 4. MS_MOVE / 5. MS_BIND (dispatched to focused helpers). */
    if (flags & U_MS_REMOUNT) {
        ret = vmnt_handle_mount_remount(flags, data, target_is_dir, dst_len, sc, ne);
        goto out;
    }
    if (flags & U_MS_MOVE) {
        ret = vmnt_handle_mount_move(source, dst_len, sc, ne);
        goto out;
    }
    if (flags & U_MS_BIND) {
        ret = vmnt_handle_mount_bind(source, flags, target_is_dir, dst_len, sc, sc2);
        goto out;
    }

    /* 6. Filesystem mounts require a directory mountpoint and valid fstype. */
    if (!target_is_dir) { ret = -U_ENOTDIR; goto out; }
    if (!safe_fs || safe_fs[0] == '\0') { ret = -U_EINVAL; goto out; }

    u_memset(ne, 0, sizeof(*ne));
    ne->flags   = (uint32_t)(flags & U_MS_PERSIST_MASK);
    ne->dst_len = (uint16_t)dst_len;
    u_memcpy(ne->dst, sc->path_b, dst_len + 1U);
    if (source) {
        long sr = u_safe_copy_cstr(sc->path_a, sizeof(sc->path_a), (uintptr_t)source);
        if (sr < 0) { ret = sr; goto out; }
        u_strcpy_safe(ne->source_label, sizeof(ne->source_label),
                      (sc->path_a[0] != '\0') ? sc->path_a : safe_fs);
    } else {
        u_strcpy_safe(ne->source_label, sizeof(ne->source_label), safe_fs);
    }
    const char *safe_data = NULL;
    if (data) {
        long dr = u_safe_copy_cstr(sc->path_a, sizeof(sc->path_a), (uintptr_t)data);
        if (dr < 0) { ret = dr; goto out; }
        safe_data = sc->path_a;
    }

    if (u_strcmp(safe_fs, "tmpfs") == 0 || u_strcmp(safe_fs, "ramfs") == 0) {
        if (g_state.cfg.shm_dir[0] != '/') { ret = -U_ENOMEM; goto out; }
        uint32_t tmode = 01777U;
        uint64_t tsize = 64ULL * 1024ULL * 1024ULL;
        const char *opt = safe_data;
        while (opt && *opt != '\0') {
            const char *s = opt;
            while (*opt != '\0' && *opt != ',') opt++;
            size_t olen = (size_t)(opt - s);
            if (olen > 5U && u_memcmp(s, "mode=", 5U) == 0) {
                tmode = vm_parse_octal_opt(s + 5U, olen - 5U) & 01777U;
            } else if (olen > 5U && u_memcmp(s, "size=", 5U) == 0) {
                uint64_t ps = vm_parse_size_opt(s + 5U, olen - 5U);
                if (ps > 0ULL) tsize = ps;
            } else if (olen == 2U && u_memcmp(s, "ro", 2U) == 0) {
                ne->flags |= (uint32_t)U_MS_RDONLY;
            }
            if (*opt == ',') opt++;
        }

        size_t slen = vm_trim_len(g_state.cfg.shm_dir);
        char *vbase = sc->path_c;
        size_t pos = 0U;
        vm_buf_append(vbase, VMNT_PATH_MAX - 1U, &pos, g_state.cfg.shm_dir, slen);
        vm_buf_str(vbase, VMNT_PATH_MAX - 1U, &pos, "/vtmpfs");
        vbase[pos] = '\0';
        raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)vbase, 0755, 0, 0, 0);

        vmnt_table_t *ttbl = vmnt_tbl_get();
        if (!ttbl) { ret = -U_ENOMEM; goto out; }
        uint32_t tid = 0U;
        for (;;) {
            uint32_t cur = u_atomic_load32_acq(&ttbl->next_id);
            if (u_atomic_cas32(&ttbl->next_id, cur, cur + 1U) == cur) {
                tid = cur + 1U;
                break;
            }
        }
        vm_buf_str(vbase, VMNT_PATH_MAX - 1U, &pos, "/");
        vm_buf_u64(vbase, VMNT_PATH_MAX - 1U, &pos,
                   (uint64_t)__atomic_load_n(&g_vmnt_ns_id, __ATOMIC_ACQUIRE));
        vm_buf_str(vbase, VMNT_PATH_MAX - 1U, &pos, "_");
        vm_buf_u64(vbase, VMNT_PATH_MAX - 1U, &pos, (uint64_t)tid);
        vbase[pos] = '\0';

        long mr = raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)vbase, (long)tmode, 0, 0, 0);
        if (mr < 0 && mr != -U_EEXIST) { ret = mr; goto out; }
        raw_syscall(U_NR_fchmodat, U_AT_FDCWD, (long)(uintptr_t)vbase, (long)tmode, 0, 0, 0);
        ne->type         = VMNT_TYPE_TMPFS;
        ne->size_bytes   = tsize;
        ne->host_src_len = (uint16_t)pos;
        u_memcpy(ne->host_src, vbase, pos + 1U);
    } else if (u_strcmp(safe_fs, "proc") == 0) {
        ne->type = VMNT_TYPE_PROC;
        u_strcpy_safe(ne->host_src, sizeof(ne->host_src), "/proc");
        ne->host_src_len = 5U;
    } else if (u_strcmp(safe_fs, "sysfs") == 0) {
        ne->type = VMNT_TYPE_SYSFS;
        u_strcpy_safe(ne->host_src, sizeof(ne->host_src), "/sys");
        ne->host_src_len = 4U;
    } else if (u_strcmp(safe_fs, "devpts") == 0) {
        ne->type = VMNT_TYPE_DEVPTS;
        u_strcpy_safe(ne->host_src, sizeof(ne->host_src), "/dev/pts");
        ne->host_src_len = 8U;
    } else if (u_strcmp(safe_fs, "devtmpfs") == 0) {
        ne->type = VMNT_TYPE_DEVTMPFS;
        u_strcpy_safe(ne->host_src, sizeof(ne->host_src), "/dev");
        ne->host_src_len = 4U;
    } else if (u_strcmp(safe_fs, "overlay") == 0 || u_strcmp(safe_fs, "overlayfs") == 0) {
        ne->type = VMNT_TYPE_OVERLAY;
        int por = vm_parse_overlay_opts(safe_data, ne, &snap->spec, sc);
        if (por < 0) { ret = por; goto out; }
        is_ovl_mount = 1;
    } else {
        ret = -U_ENODEV;
        goto out;
    }

    vmnt_table_t *tbl = vmnt_tbl_get();
    if (!tbl) { ret = -U_ENOMEM; goto out; }
    uint64_t smask = 0ULL;
    u_shared_futex_lock(&tbl->lock, &smask);
    int pr = 0;
    if (is_ovl_mount) {
        int sid = vm_alloc_ovl_spec_locked(tbl, &snap->spec);
        if (sid < 0) pr = sid;
        else ne->ovl_spec_id = (uint8_t)sid;
    }
    if (pr == 0) pr = vm_push_entry_locked(tbl, ne);
    u_shared_futex_unlock(&tbl->lock, smask);
    if (pr < 0) ret = pr;
    else {
        vfs_cache_invalidate_paths(1, 1);
        elf_interp_cache_invalidate();
    }
out:
    ulexec_release_scratch(sc2);
    ulexec_release_scratch(sc);
    return ret;
}

long __attribute__((noinline)) vmnt_handle_umount2(
    const char *target,
    int         flags,
    int         has_cap_sys_admin
) {
    if (!has_cap_sys_admin) return -U_EPERM;
    if (!target) return -U_EFAULT;
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    long tlen = u_safe_copy_cstr(sc->path_c, sizeof(sc->path_c), (uintptr_t)target);
    if (tlen < 0) { ulexec_release_scratch(sc); return tlen; }
    int fmode = (flags & U_UMOUNT_NOFOLLOW) ? VFS_NOFOLLOW_FINAL : VFS_FOLLOW_FINAL;
    long ret = vfs_resolve_at(U_AT_FDCWD, sc->path_c, fmode,
                              sc->path_a, sizeof(sc->path_a),
                              sc->path_b, sizeof(sc->path_b));
    if (ret < 0) { ulexec_release_scratch(sc); return ret; }
    size_t dlen = vm_trim_len(sc->path_b);
    sc->path_b[dlen] = '\0';

    vmnt_table_t *tbl = vmnt_tbl_get();
    if (!tbl) { ulexec_release_scratch(sc); return -U_EINVAL; }
    int found = 0;
    uint64_t smask = 0ULL;
    u_shared_futex_lock(&tbl->lock, &smask);
    if (flags & U_MNT_DETACH) {
        found = vmnt_umount2_detach_locked(tbl, sc->path_b, dlen);
    } else {
        for (int i = (int)VMNT_MAX_ENTRIES - 1; i >= 0; i--) {
            if (tbl->entries[i].active &&
                (size_t)tbl->entries[i].dst_len == dlen &&
                u_memcmp(tbl->entries[i].dst, sc->path_b, dlen) == 0) {
                tbl->entries[i].active = 0U;
                vm_recount_locked(tbl);
                found = 1;
                break;
            }
        }
    }
    u_shared_futex_unlock(&tbl->lock, smask);
    ulexec_release_scratch(sc);
    if (!found) return -U_EINVAL;
    vfs_cache_invalidate_paths(1, 1);
    vfs_cache_invalidate_cwd();
    elf_interp_cache_invalidate();
    return 0;
}

/* =========================================================================
 * /proc/mounts & /proc/self/mountinfo emitter
 * ========================================================================= */

static const char *vm_fstype_name(uint8_t type) {
    switch (type) {
    case VMNT_TYPE_TMPFS:    return "tmpfs";
    case VMNT_TYPE_PROC:     return "proc";
    case VMNT_TYPE_SYSFS:    return "sysfs";
    case VMNT_TYPE_DEVPTS:   return "devpts";
    case VMNT_TYPE_DEVTMPFS: return "devtmpfs";
    case VMNT_TYPE_OVERLAY:  return "overlay";
    default:                 return "ext4";
    }
}

static void vm_write_all(int fd, const char *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        long w = raw_syscall(U_NR_write, (long)fd, (long)(uintptr_t)(buf + off),
                             (long)(len - off), 0, 0, 0);
        if (w == -U_EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static uint64_t vm_mountinfo_parent_fallback(const char *dp, size_t dlen) {
    if (g_state.virt_chroot_active) return 1ULL;
    if (vm_prefix_match(dp, dlen, "/proc", 5U) && dlen > 5U) return 2ULL;
    if (vm_prefix_match(dp, dlen, "/dev/shm", 8U) && dlen > 8U) return 4ULL;
    if (vm_prefix_match(dp, dlen, "/dev", 4U) && dlen > 4U) return 3ULL;
    if (vm_prefix_match(dp, dlen, "/sys", 4U) && dlen > 4U) return 5ULL;
    return 1ULL;
}

int __attribute__((noinline)) vmnt_emit_proc_mounts(
    int       is_mountinfo,
    int       out_fd,
    char     *scratch_buf,
    size_t    scratch_cap,
    uint64_t *io_mnt_id,
    uint64_t *io_minor
) {
    if (!vmnt_has_mounts() || !scratch_buf || scratch_cap < 256U) {
        return 0;
    }
    vmnt_table_t *tbl = vmnt_tbl_get();
    if (!tbl) {
        return 0;
    }
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        return 0;
    }
    char *dst_one = sc->path_a;
    char *src_one = sc->path_b;
    /* Pack mount-tree snapshot into sc->path_c (4096 B) to keep stack frame minimal. */
    uint64_t *em_id    = (uint64_t *)(void *)sc->path_c;
    uint32_t *snap_mid = (uint32_t *)(void *)(sc->path_c + 512U);
    int8_t   *par_idx  = (int8_t   *)(void *)(sc->path_c + 768U);
    uint8_t  *kept     = (uint8_t  *)(void *)(sc->path_c + 832U);
    u_memset(kept, 0, VMNT_MAX_ENTRIES);

    int chk_chr = (g_state.virt_chroot_active && g_state.virt_chroot_len > 1U) ? 1 : 0;
    uint64_t next_em = *io_mnt_id;
    uint64_t smask = 0ULL;
    u_shared_futex_lock(&tbl->lock, &smask);
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        const vmnt_entry_t *e = &tbl->entries[i];
        if (!e->active || e->dst_len == 0U) continue;
        if (chk_chr && !vm_prefix_match(e->dst, (size_t)e->dst_len,
                                        g_state.virt_chroot_vpath, g_state.virt_chroot_len)) {
            continue;
        }
        int best_p = -1;
        size_t best_len = 0U;
        for (uint32_t p = 0U; p < i; p++) {
            if (!kept[p]) continue;
            const vmnt_entry_t *pe = &tbl->entries[p];
            if (pe->is_file) {
                if (e->dst_len != pe->dst_len ||
                    u_memcmp(e->dst, pe->dst, (size_t)e->dst_len) != 0) {
                    continue;
                }
            } else if (!vm_prefix_match(e->dst, (size_t)e->dst_len,
                                        pe->dst, (size_t)pe->dst_len)) {
                continue;
            }
            if (best_p < 0 || (size_t)pe->dst_len >= best_len ||
                (pe->flags & U_MS_SYNTH_REMOUNT) == 0U) {
                best_p = (int)p;
                best_len = (size_t)pe->dst_len;
            }
        }
        kept[i]     = 1U;
        snap_mid[i] = e->mnt_id;
        em_id[i]    = next_em++;
        par_idx[i]  = (int8_t)best_p;
    }
    u_shared_futex_unlock(&tbl->lock, smask);
    *io_mnt_id = next_em;

    int emitted = 0;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        if (!kept[i]) continue;
        uint8_t  mtype  = 0U;
        uint32_t mflags = 0U;
        size_t   dc     = 0U;
        int      ok     = 0;

        u_shared_futex_lock(&tbl->lock, &smask);
        const vmnt_entry_t *e = &tbl->entries[i];
        if (e->active && e->mnt_id == snap_mid[i]) {
            const char *dp = e->dst;
            size_t dlen = (size_t)e->dst_len;
            if (chk_chr) {
                if (dlen == g_state.virt_chroot_len) {
                    dp = "/";
                    dlen = 1U;
                } else {
                    dp += g_state.virt_chroot_len;
                    dlen -= g_state.virt_chroot_len;
                }
            }
            mtype  = e->type;
            mflags = e->flags;
            dc = (dlen < VMNT_PATH_MAX - 1U) ? dlen : (VMNT_PATH_MAX - 1U);
            u_memcpy(dst_one, dp, dc);
            dst_one[dc] = '\0';
            u_strcpy_safe(src_one, 96U,
                          e->source_label[0] ? e->source_label : vm_fstype_name(e->type));
            ok = 1;
        }
        u_shared_futex_unlock(&tbl->lock, smask);

        if (!ok) continue;
        size_t pos = 0U;
        const char *fsn = vm_fstype_name(mtype);
        const char *rw  = (mflags & U_MS_RDONLY) ? "ro" : "rw";
        if (is_mountinfo) {
            uint64_t parent_id = (par_idx[i] >= 0)
                                 ? em_id[(uint32_t)par_idx[i]]
                                 : vm_mountinfo_parent_fallback(dst_one, dc);
            vm_buf_u64(scratch_buf, scratch_cap, &pos, em_id[i]);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_u64(scratch_buf, scratch_cap, &pos, parent_id);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " 0:");
            vm_buf_u64(scratch_buf, scratch_cap, &pos, (*io_minor)++);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " / ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, dst_one);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, rw);
            if (mflags & U_MS_NOSUID) vm_buf_str(scratch_buf, scratch_cap, &pos, ",nosuid");
            if (mflags & U_MS_NODEV)  vm_buf_str(scratch_buf, scratch_cap, &pos, ",nodev");
            if (mflags & U_MS_NOEXEC) vm_buf_str(scratch_buf, scratch_cap, &pos, ",noexec");
            vm_buf_str(scratch_buf, scratch_cap, &pos, ",relatime - ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, fsn);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, src_one);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, rw);
            vm_buf_str(scratch_buf, scratch_cap, &pos, "\n");
        } else {
            vm_buf_str(scratch_buf, scratch_cap, &pos, src_one);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, dst_one);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, fsn);
            vm_buf_str(scratch_buf, scratch_cap, &pos, " ");
            vm_buf_str(scratch_buf, scratch_cap, &pos, rw);
            if (mflags & U_MS_NOSUID) vm_buf_str(scratch_buf, scratch_cap, &pos, ",nosuid");
            if (mflags & U_MS_NODEV)  vm_buf_str(scratch_buf, scratch_cap, &pos, ",nodev");
            if (mflags & U_MS_NOEXEC) vm_buf_str(scratch_buf, scratch_cap, &pos, ",noexec");
            vm_buf_str(scratch_buf, scratch_cap, &pos, ",relatime 0 0\n");
        }
        vm_write_all(out_fd, scratch_buf, pos);
        emitted++;
    }
    ulexec_release_scratch(sc);
    return emitted;
}
