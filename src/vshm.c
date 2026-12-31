/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * vshm.c - SysV Shared Memory & Semaphore Emulation (Phase 1, P1-07 + Audit v2)
 *
 * Freestanding AArch64/x86_64/ARMv7 (-nostdlib -ffreestanding -fno-builtin).
 * Zero libc calls, zero outline atomics, tiny-stack-safe (< 512B stack frame).
 *
 * - SysV SHM: MAP_SHARED backing files (<shm_dir>/tdshm_<id>.bin) coordinated
 *   by a shared file-backed metadata table (<shm_dir>/.shm_table.bin) with
 *   separate keyed vs IPC_PRIVATE ID spaces, deferred IPC_RMID unlink,
 *   cross-process shm_nattch with dead-PID sweep, and MAP_FIXED_NOREPLACE.
 * - SysV SEM: shared file-backed metadata table (<shm_dir>/.sem_table.bin)
 *   supporting fork()/execve() visibility, real futex-based blocking wait in
 *   semtimedop/semtimedop_time64, and per-PID SEM_UNDO with dead-PID recovery.
 * - Locking: signal-masked (rt_sigprocmask), fork-safe, cross-process atomic
 *   CAS + shared futex locks with dead-holder recovery via tgkill(..., 0).
 * ========================================================================= */

#include "vshm_internal.h"

#if defined(__arm__)
/* VERIFY-ON-DEVICE(armv7l): legacy non-IPC_64 shmctl/semctl ABI verified via ARM UAPI static_assert; live 32-bit seccomp blocked on 64-bit Android host */
int vshm_arm_copy_old_set(uintptr_t uptr, size_t sz, u_ipc64_perm_t *dst) {
    u_ipc_old_perm_t op;
    if (u_safe_probe_read(uptr, sz) < 0 || u_safe_copy_from_user(&op, uptr, sizeof(op)) < 0) return -U_EFAULT;
    if (op.uid == 0xffffU || op.gid == 0xffffU) return -U_EINVAL;
    dst->uid = op.uid; dst->gid = op.gid; dst->mode = op.mode;
    return 0;
}
#endif

/* =========================================================================
 * Shared File-Backed SHM Metadata Table + Local Attach Table
 * ========================================================================= */

typedef struct {
    uint32_t in_use;
    uint32_t removed;   /* 1 = IPC_RMID pending deferred unlink */
    int32_t  shmid;
    int32_t  key;       /* exact 32-bit key (0 for IPC_PRIVATE or after IPC_RMID) */
    uint64_t size;
    int32_t  cpid;
    int32_t  lpid;
    uint32_t mode;
    uint32_t seq;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    int64_t  ctime;
    int64_t  atime;
    int64_t  dtime;
} vshm_seg_t;

typedef struct {
    uint32_t in_use;
    int32_t  shmid;
    int32_t  pid;       /* host PID */
    uint32_t count;     /* active shmat count for (shmid, pid) */
} vshm_pid_att_t;

typedef struct {
    volatile uint32_t magic;
    uint32_t          _pad0;
    volatile uint64_t lock_owner __attribute__((aligned(8))); /* ((uint64_t)pid << 32) | tid */
    uint32_t          next_key_id;   /* 1 .. 0x3fffffff */
    uint32_t          next_priv_id;  /* 0x40000001 .. 0x7fffffff */
    vshm_seg_t        segs[VSHM_MAX_SEGS];
    vshm_pid_att_t    pid_att[VSHM_MAX_GLOBAL_ATT];
} vshm_shm_table_t;

/* Per-process address->(shmid, size, lock_fd) tracking for shmdt(). */
typedef struct {
    int      in_use;
    int      shmid;
    int32_t  owner_pid; /* host PID that performed shmat() */
    int      lock_fd;   /* O_CLOEXEC fd holding flock(LOCK_SH), auto-inherited across fork() */
    uint64_t addr;
    size_t   size;
} vshm_local_attach_t;

static volatile uint64_t   g_local_lock_owner __attribute__((aligned(8))) = 0ULL;
static vshm_local_attach_t g_shm_attach[VSHM_MAX_ATTACH];
static volatile uint32_t   g_shm_lock_fds[VSHM_MAX_ATTACH];
static volatile uint32_t   g_active_lock_fds = 0U;

static vshm_shm_table_t *volatile g_shm_tbl = NULL;
static vshm_sem_table_t *volatile g_sem_tbl = NULL;

/* =========================================================================
 * Signal-Safe, Fork-Safe, Cross-Process Locking
 * ========================================================================= */

int vshm_pid_is_dead(int32_t pid) {
    if (pid <= 0) {
        return 1;
    }
    long r = raw_syscall(U_NR_kill, (long)pid, 0, 0, 0, 0, 0);
    return (r == -U_ESRCH || r == -U_EPERM) ? 1 : 0;
}

int vshm_tid_is_dead(int32_t pid, int32_t tid) {
    if (pid <= 0 || tid <= 0) {
        return 1;
    }
    long r = raw_syscall(U_NR_tgkill, (long)pid, (long)tid, 0, 0, 0, 0);
    return (r == -U_ESRCH) ? 1 : 0;
}

/* Single atomic 64-bit (((fork_gen[7:0]<<24 | pid[23:0]) << 32) | tid) lock:
 * lower 32 bits = tid for little-endian FUTEX_WAIT; COW fork_gen steals fast;
 * active CLONE_VM/vfork never steals live holder; dead holder recovered safely. */
static void vshm_local_lock(uint64_t *saved_mask) {
    u_mask_async_signals(saved_mask);
    uint32_t my_tid  = u_host_tid();
    uint32_t my_pid  = u_host_pid() & 0x00FFFFFFU;
    if (my_pid == 0U) my_pid = 1U;
    uint32_t cur_gen = u_atomic_load32_acq(&g_state.fork_gen) & 0xFFU;
    uint64_t mine    = ((uint64_t)((cur_gen << 24) | my_pid) << 32) | (uint64_t)my_tid;

    for (uint32_t spin = 0; ; spin++) {
        uint64_t cur = u_atomic_cas64(&g_local_lock_owner, 0ULL, mine);
        if (cur == 0ULL) return;
        uint32_t h_tid = (uint32_t)(cur & 0xffffffffULL);
        uint32_t h_hi  = (uint32_t)(cur >> 32);
        uint32_t h_gen = h_hi >> 24;
        uint32_t h_pid = h_hi & 0x00FFFFFFU;
        if (h_gen != cur_gen) {
            if (u_atomic_cas64(&g_local_lock_owner, cur, mine) == cur) return;
            continue;
        }
        if (h_pid != my_pid) {
            if ((u_atomic_load32_acq(&g_state.clone_vm_shared) == 0U &&
                 u_atomic_load32_acq(&g_state.vfork_active) == 0U) ||
                (spin >= 64U && (u_pid_is_dead_or_zombie(h_pid) ||
                                 (h_tid != 0U && vshm_tid_is_dead((int32_t)h_pid, (int32_t)h_tid))))) {
                if (u_atomic_cas64(&g_local_lock_owner, cur, mine) == cur) return;
                continue;
            }
        } else if (spin >= 256U && h_tid != 0U && h_tid != my_tid &&
                   vshm_tid_is_dead((int32_t)my_pid, (int32_t)h_tid)) {
            if (u_atomic_cas64(&g_local_lock_owner, cur, mine) == cur) return;
            continue;
        }
        if (h_tid == 0U) continue;
        if (spin < 256U) {
            if ((spin & 31U) == 31U) raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
            else u_cpu_yield();
        } else {
            u_timespec_t wts = {0, 1000000L}; /* 1 ms */
            long fr = raw_syscall(U_NR_futex, (long)(uintptr_t)(volatile uint32_t *)&g_local_lock_owner,
                                  U_FUTEX_WAIT, (long)h_tid, (long)(uintptr_t)&wts, 0, 0);
            if (fr == -U_ENOSYS) raw_syscall(U_NR_nanosleep, (long)(uintptr_t)&wts, 0, 0, 0, 0, 0);
        }
    }
}

static void vshm_local_unlock(uint64_t saved_mask) {
    u_atomic_store64_rel(&g_local_lock_owner, 0ULL);
    raw_syscall(U_NR_futex, (long)(uintptr_t)(volatile uint32_t *)&g_local_lock_owner,
                U_FUTEX_WAKE, 1, 0, 0, 0);
    u_restore_signals(saved_mask);
}

/* =========================================================================
 * Time, Credentials & Path Helpers
 * ========================================================================= */

static const char *vshm_get_dir(void) {
    if (g_state.cfg.shm_dir[0] != '\0') {
        return g_state.cfg.shm_dir;
    }
    return "/data/data/com.termux/files/usr/tmp";
}

int64_t vshm_now_sec(void) {
    u_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (raw_syscall(U_NR_clock_gettime, U_CLOCK_REALTIME,
                    (long)(uintptr_t)&ts, 0, 0, 0, 0) == 0) {
        return (int64_t)ts.tv_sec;
    }
    return 0;
}

void vshm_now_mono(int64_t *out_sec, int64_t *out_nsec) {
    u_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (raw_syscall(U_NR_clock_gettime, U_CLOCK_MONOTONIC,
                    (long)(uintptr_t)&ts, 0, 0, 0, 0) == 0) {
        *out_sec  = (int64_t)ts.tv_sec;
        *out_nsec = (int64_t)ts.tv_nsec;
    } else {
        *out_sec  = 0;
        *out_nsec = 0;
    }
}

void vshm_get_euid_egid(uint32_t *out_euid, uint32_t *out_egid) {
    if (g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT) {
        *out_euid = ulexec_outer_euid();
        *out_egid = ulexec_outer_egid();
    } else {
        long u = raw_syscall(U_NR_geteuid, 0, 0, 0, 0, 0, 0);
        long g = raw_syscall(U_NR_getegid, 0, 0, 0, 0, 0, 0);
        *out_euid = (u >= 0) ? (uint32_t)u : 0U;
        *out_egid = (g >= 0) ? (uint32_t)g : 0U;
    }
}

static __attribute__((noinline)) int vshm_in_host_supp_group(uint32_t target_gid) {
    uint32_t groups[32];
    long n = raw_syscall(U_NR_getgroups, 32L, (long)(uintptr_t)groups, 0, 0, 0, 0);
    if (n <= 0) {
        return 0;
    }
    if (n > 32L) {
        n = 32L;
    }
    for (long i = 0; i < n; i++) {
        if (groups[i] == target_gid) {
            return 1;
        }
    }
    return 0;
}

static int vshm_in_group(uint32_t target_gid, uint32_t caller_egid) {
    if (target_gid == caller_egid) {
        return 1;
    }
    if (g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT) {
        return ulexec_in_outer_supp_group(target_gid);
    }
    return vshm_in_host_supp_group(target_gid);
}

__attribute__((noinline)) int vshm_ipc_check_perm(
    uint32_t uid, uint32_t gid,
    uint32_t cuid, uint32_t cgid,
    uint32_t mode,
    uint32_t caller_euid, uint32_t caller_egid,
    uint32_t req_rwx
) {
    req_rwx &= 7U;
    if (req_rwx == 0U || caller_euid == 0U) {
        return 0;
    }
    uint32_t granted;
    if (caller_euid == uid || caller_euid == cuid) {
        granted = (mode >> 6) & 7U;
    } else if (vshm_in_group(gid, caller_egid) || vshm_in_group(cgid, caller_egid)) {
        granted = (mode >> 3) & 7U;
    } else {
        granted = mode & 7U;
    }
    return ((req_rwx & ~granted) != 0U) ? -U_EACCES : 0;
}

static int vshm_build_dir_file(const char *filename, char *dst, size_t dst_sz) {
    const char *dir = vshm_get_dir();
    size_t dlen = u_strlen(dir);
    while (dlen > 1U && dir[dlen - 1U] == '/') {
        dlen--;
    }
    size_t flen = u_strlen(filename);
    if (dlen + 1U + flen + 1U > dst_sz) {
        return -U_ENAMETOOLONG;
    }
    u_memcpy(dst, dir, dlen);
    dst[dlen] = '/';
    u_memcpy(dst + dlen + 1U, filename, flen + 1U);
    return 0;
}

/* Build "<shm_dir>/tdshm_<shmid>.bin" into dst. Returns 0 on success. */
static int vshm_build_path(int shmid, char *dst, size_t dst_sz) {
    const char *dir = vshm_get_dir();
    size_t dlen = u_strlen(dir);
    while (dlen > 1U && dir[dlen - 1U] == '/') {
        dlen--;
    }

    char idbuf[16];
    u_fmt_int(shmid, idbuf, sizeof(idbuf));
    size_t ilen = u_strlen(idbuf);

    static const char prefix[] = "/tdshm_";
    static const char suffix[] = ".bin";
    size_t plen = sizeof(prefix) - 1U;
    size_t slen = sizeof(suffix) - 1U;

    size_t total = dlen + plen + ilen + slen + 1U;
    if (total > dst_sz) {
        return -U_ENAMETOOLONG;
    }

    size_t pos = 0;
    u_memcpy(dst + pos, dir, dlen);
    pos += dlen;
    u_memcpy(dst + pos, prefix, plen);
    pos += plen;
    u_memcpy(dst + pos, idbuf, ilen);
    pos += ilen;
    u_memcpy(dst + pos, suffix, slen);
    pos += slen;
    dst[pos] = '\0';
    return 0;
}

/* =========================================================================
 * Lazy Initialization of Shared File-Backed Tables (flock(LOCK_EX) safe)
 * ========================================================================= */

static long vshm_flock_retry(int fd, long op) {
    long r;
    do {
        r = raw_syscall(U_NR_flock, fd, op, 0, 0, 0, 0);
    } while (r == -U_EINTR);
    return r;
}

static __attribute__((noinline)) void *vshm_map_shared_table(
    const char *fname,
    size_t      tbl_sz,
    int        *out_fd,
    size_t     *out_map_sz
) {
    *out_fd = -1;
    if (out_map_sz != NULL) {
        *out_map_sz = 0U;
    }
    const char *dir = vshm_get_dir();
    raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)dir, 0700, 0, 0, 0);

    char path[200];
    if (vshm_build_dir_file(fname, path, sizeof(path)) < 0) {
        return NULL;
    }

    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_RDWR | U_O_CREAT | U_O_NOFOLLOW | U_O_CLOEXEC, 0600, 0, 0);
    if (fd < 0) {
        return NULL;
    }

    /* Serialize concurrent cross-process table creation & magic init via kernel flock. */
    vshm_flock_retry((int)fd, U_LOCK_EX);

    uint8_t stbuf[160];
    int64_t cur_sz = 0;
    if (raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)stbuf, 0, 0, 0, 0) == 0) {
        u_memcpy(&cur_sz, stbuf + U_STAT_SIZE_OFFSET, sizeof(cur_sz));
    }

    size_t pg = g_state.page_size ? g_state.page_size : 4096U;
    size_t map_sz = (tbl_sz + pg - 1U) & ~(pg - 1U);
    if (cur_sz < (int64_t)map_sz) {
        long tr = raw_syscall(U_NR_ftruncate, fd, (long)map_sz, 0, 0, 0, 0);
        if (tr < 0) {
            vshm_flock_retry((int)fd, U_LOCK_UN);
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            return NULL;
        }
    }

    long addr = u_sys_mmap(0, map_sz, U_PROT_READ | U_PROT_WRITE,
                           U_MAP_SHARED, (int)fd, 0);
    if ((uintptr_t)addr >= (uintptr_t)(-4095L)) {
        vshm_flock_retry((int)fd, U_LOCK_UN);
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return NULL;
    }
    *out_fd = (int)fd;
    if (out_map_sz != NULL) {
        *out_map_sz = map_sz;
    }
    return (void *)(uintptr_t)addr;
}

static __attribute__((noinline)) vshm_shm_table_t *vshm_ensure_shm_table(void) {
    vshm_shm_table_t *tbl = __atomic_load_n(&g_shm_tbl, __ATOMIC_ACQUIRE);
    if (tbl != NULL) {
        return tbl;
    }

    /* Perform all blocking syscalls (mkdirat/openat/flock/fstat/ftruncate/mmap)
     * outside vshm_local_lock so unrelated threads never stall on flock(LOCK_EX). */
    int lfd = -1;
    size_t map_sz = 0U;
    vshm_shm_table_t *cand = (vshm_shm_table_t *)vshm_map_shared_table(
        ".shm_table.bin", sizeof(vshm_shm_table_t), &lfd, &map_sz);
    if (cand == NULL) {
        return __atomic_load_n(&g_shm_tbl, __ATOMIC_ACQUIRE);
    }
    if (u_atomic_load32_acq(&cand->magic) != VSHM_SHM_MAGIC) {
        u_memset(cand, 0, sizeof(*cand));
        cand->next_key_id  = 1U;
        cand->next_priv_id = VSHM_PRIV_ID_BASE;
        u_atomic_store32_rel(&cand->magic, VSHM_SHM_MAGIC);
    }
    if (lfd >= 0) {
        vshm_flock_retry(lfd, U_LOCK_UN);
        raw_syscall(U_NR_close, lfd, 0, 0, 0, 0, 0);
    }

    vshm_shm_table_t *dup_unmap = NULL;
    uint64_t saved_mask;
    vshm_local_lock(&saved_mask);
    tbl = __atomic_load_n(&g_shm_tbl, __ATOMIC_ACQUIRE);
    if (tbl == NULL) {
        __atomic_store_n(&g_shm_tbl, cand, __ATOMIC_RELEASE);
        tbl = cand;
    } else {
        dup_unmap = cand;
    }
    vshm_local_unlock(saved_mask);

    if (dup_unmap != NULL && map_sz > 0U) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)dup_unmap, (long)map_sz, 0, 0, 0, 0);
    }
    return tbl;
}

__attribute__((noinline)) vshm_sem_table_t *vshm_ensure_sem_table(void) {
    vshm_sem_table_t *tbl = __atomic_load_n(&g_sem_tbl, __ATOMIC_ACQUIRE);
    if (tbl != NULL) {
        return tbl;
    }

    int lfd = -1;
    size_t map_sz = 0U;
    vshm_sem_table_t *cand = (vshm_sem_table_t *)vshm_map_shared_table(
        ".sem_table.bin", sizeof(vshm_sem_table_t), &lfd, &map_sz);
    if (cand == NULL) {
        return __atomic_load_n(&g_sem_tbl, __ATOMIC_ACQUIRE);
    }
    if (u_atomic_load32_acq(&cand->magic) != VSHM_SEM_MAGIC) {
        u_memset(cand, 0, sizeof(*cand));
        cand->next_id = 1U;
        u_atomic_store32_rel(&cand->magic, VSHM_SEM_MAGIC);
    }
    if (lfd >= 0) {
        vshm_flock_retry(lfd, U_LOCK_UN);
        raw_syscall(U_NR_close, lfd, 0, 0, 0, 0, 0);
    }

    vshm_sem_table_t *dup_unmap = NULL;
    uint64_t saved_mask;
    vshm_local_lock(&saved_mask);
    tbl = __atomic_load_n(&g_sem_tbl, __ATOMIC_ACQUIRE);
    if (tbl == NULL) {
        __atomic_store_n(&g_sem_tbl, cand, __ATOMIC_RELEASE);
        tbl = cand;
    } else {
        dup_unmap = cand;
    }
    vshm_local_unlock(saved_mask);

    if (dup_unmap != NULL && map_sz > 0U) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)dup_unmap, (long)map_sz, 0, 0, 0, 0);
    }
    return tbl;
}

/* =========================================================================
 * SysV Shared Memory Emulation
 * ========================================================================= */

static vshm_seg_t *vshm_find_seg_locked(vshm_shm_table_t *tbl, int shmid) {
    for (int i = 0; i < VSHM_MAX_SEGS; i++) {
        if (tbl->segs[i].in_use && tbl->segs[i].shmid == shmid) {
            return &tbl->segs[i];
        }
    }
    return NULL;
}

static vshm_seg_t *vshm_find_key_locked(vshm_shm_table_t *tbl, int32_t key) {
    if (key == (int32_t)U_IPC_PRIVATE) return NULL;
    for (int i = 0; i < VSHM_MAX_SEGS; i++) {
        if (tbl->segs[i].in_use && !tbl->segs[i].removed && tbl->segs[i].key == key) {
            return &tbl->segs[i];
        }
    }
    return NULL;
}

/* Kernel-atomic fork/exec/exit attach probe:
 * Each shmat() holds a shared flock(LOCK_SH) on tdshm_<shmid>.bin (auto-duplicated
 * into forked children and auto-closed on execve/exit via O_CLOEXEC).
 * Testing flock(LOCK_EX | LOCK_NB) on a fresh open() returns -EAGAIN if ANY
 * process (including a forked child!) still has the segment attached. */
static int vshm_seg_has_live_lock(int shmid) {
    char path[200];
    if (vshm_build_path(shmid, path, sizeof(path)) != 0) {
        return 0;
    }
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_RDONLY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        return 0;
    }
    long r = raw_syscall(U_NR_flock, fd, U_LOCK_EX | U_LOCK_NB, 0, 0, 0, 0);
    if (r == 0) {
        raw_syscall(U_NR_flock, fd, U_LOCK_UN, 0, 0, 0, 0);
    }
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    return (r == -U_EAGAIN) ? 1 : 0;
}

static uint64_t vshm_count_nattch_locked(vshm_shm_table_t *tbl, int shmid) {
    uint64_t total = 0;
    for (int i = 0; i < VSHM_MAX_GLOBAL_ATT; i++) {
        if (tbl->pid_att[i].in_use && tbl->pid_att[i].shmid == shmid) {
            total += (uint64_t)tbl->pid_att[i].count;
        }
    }
    if (total == 0ULL && vshm_seg_has_live_lock(shmid)) {
        /* A forked child still holds lock_fd (LOCK_SH) even though parent detached/exited! */
        return 1ULL;
    }
    return total;
}

/* Sweep dead PIDs from shared pid_att and reap any IPC_RMID segments with nattch==0. */
static void vshm_sweep_shm_locked(vshm_shm_table_t *tbl) {
    int32_t checked_dead[16];
    int     n_dead = 0;
    int32_t checked_alive[16];
    int     n_alive = 0;

    for (int i = 0; i < VSHM_MAX_GLOBAL_ATT; i++) {
        if (!tbl->pid_att[i].in_use) {
            continue;
        }
        int32_t pid = tbl->pid_att[i].pid;
        int is_dead = -1;
        for (int k = 0; k < n_dead; k++) {
            if (checked_dead[k] == pid) { is_dead = 1; break; }
        }
        if (is_dead < 0) {
            for (int k = 0; k < n_alive; k++) {
                if (checked_alive[k] == pid) { is_dead = 0; break; }
            }
        }
        if (is_dead < 0) {
            is_dead = vshm_pid_is_dead(pid);
            if (is_dead && n_dead < 16) checked_dead[n_dead++] = pid;
            else if (!is_dead && n_alive < 16) checked_alive[n_alive++] = pid;
        }
        if (is_dead) {
            tbl->pid_att[i].in_use = 0U;
            tbl->pid_att[i].count  = 0U;
        }
    }

    for (int i = 0; i < VSHM_MAX_SEGS; i++) {
        if (tbl->segs[i].in_use && tbl->segs[i].removed) {
            if (vshm_count_nattch_locked(tbl, tbl->segs[i].shmid) == 0ULL) {
                char path[200];
                if (vshm_build_path(tbl->segs[i].shmid, path, sizeof(path)) == 0) {
                    raw_syscall(U_NR_unlinkat, U_AT_FDCWD,
                                (long)(uintptr_t)path, 0, 0, 0, 0);
                }
                tbl->segs[i].in_use = 0U;
            }
        }
    }
}

static int vshm_alloc_shmid_locked(vshm_shm_table_t *tbl, int is_private) {
    if (is_private) {
        for (uint32_t tries = 0; tries < 1024U; tries++) {
            uint32_t id = tbl->next_priv_id++;
            if (id < VSHM_PRIV_ID_BASE || id > 0x7fffffffU) {
                id = VSHM_PRIV_ID_BASE;
                tbl->next_priv_id = VSHM_PRIV_ID_BASE + 1U;
            }
            if (vshm_find_seg_locked(tbl, (int)id) == NULL) {
                return (int)id;
            }
        }
        return -U_ENOMEM;
    }

    for (uint32_t tries = 0; tries < 1024U; tries++) {
        uint32_t id = tbl->next_key_id++;
        if (id == 0U || id >= VSHM_PRIV_ID_BASE) {
            id = 1U;
            tbl->next_key_id = 2U;
        }
        if (vshm_find_seg_locked(tbl, (int)id) == NULL) {
            return (int)id;
        }
    }
    return -U_ENOMEM;
}

static void vshm_inc_pid_att_locked(vshm_shm_table_t *tbl, int shmid, int32_t pid) {
    int free_idx = -1;
    for (int i = 0; i < VSHM_MAX_GLOBAL_ATT; i++) {
        if (tbl->pid_att[i].in_use &&
            tbl->pid_att[i].shmid == shmid &&
            tbl->pid_att[i].pid == pid) {
            tbl->pid_att[i].count++;
            return;
        }
        if (free_idx < 0 && !tbl->pid_att[i].in_use) {
            free_idx = i;
        }
    }
    if (free_idx >= 0) {
        tbl->pid_att[free_idx].in_use = 1U;
        tbl->pid_att[free_idx].shmid  = shmid;
        tbl->pid_att[free_idx].pid    = pid;
        tbl->pid_att[free_idx].count  = 1U;
    }
}

static void vshm_dec_pid_att_locked(vshm_shm_table_t *tbl, int shmid, int32_t pid) {
    for (int i = 0; i < VSHM_MAX_GLOBAL_ATT; i++) {
        if (tbl->pid_att[i].in_use &&
            tbl->pid_att[i].shmid == shmid &&
            tbl->pid_att[i].pid == pid) {
            if (tbl->pid_att[i].count > 1U) {
                tbl->pid_att[i].count--;
            } else {
                tbl->pid_att[i].count  = 0U;
                tbl->pid_att[i].in_use = 0U;
            }
            return;
        }
    }
}

long vshm_shmget(long key, long size, long shmflg) {
    if (size < 0 || vshm_bad_key(key)) {
        return -U_EINVAL;
    }
    int32_t key32 = (int32_t)key;

    vshm_shm_table_t *tbl = vshm_ensure_shm_table();
    if (!tbl) {
        return -U_ENOMEM;
    }

    int32_t  pid = (int32_t)u_host_pid();
    int64_t  now = vshm_now_sec();
    uint32_t caller_euid = 0U, caller_egid = 0U;
    vshm_get_euid_egid(&caller_euid, &caller_egid);
    uint32_t raw_mode = (uint32_t)(shmflg & 0777L);

    uint64_t saved_mask;
    u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
    vshm_sweep_shm_locked(tbl);

    if (key32 != (int32_t)U_IPC_PRIVATE) {
        vshm_seg_t *existing = vshm_find_key_locked(tbl, key32);
        if (existing != NULL) {
            if ((shmflg & U_IPC_CREAT) && (shmflg & U_IPC_EXCL)) {
                u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                return -U_EEXIST;
            }
            /* Reject lookup requesting larger size than existing segment (no silent resize!). */
            if (size > 0 && (uint64_t)size > existing->size) {
                u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                return -U_EINVAL;
            }
            uint32_t req = ((raw_mode >> 6) | (raw_mode >> 3) | raw_mode) & 7U;
            if (vshm_ipc_check_perm(existing->uid, existing->gid,
                                    existing->cuid, existing->cgid,
                                    existing->mode,
                                    caller_euid, caller_egid, req) < 0) {
                u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                return -U_EACCES;
            }
            long id = (long)existing->shmid;
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return id;
        }
        if (!(shmflg & U_IPC_CREAT)) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_ENOENT;
        }
    }

    /* Creating a new segment: size == 0 MUST fail with -EINVAL (prevents SIGBUS). */
    if (size <= 0) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return -U_EINVAL;
    }

    vshm_seg_t *slot = NULL;
    for (int i = 0; i < VSHM_MAX_SEGS; i++) {
        if (!tbl->segs[i].in_use) {
            slot = &tbl->segs[i];
            break;
        }
    }
    if (slot == NULL) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return -U_ENOMEM;
    }

    int shmid = vshm_alloc_shmid_locked(tbl, (key32 == (int32_t)U_IPC_PRIVATE) ? 1 : 0);
    if (shmid < 0) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return (long)shmid;
    }

    char path[200];
    int perr = vshm_build_path(shmid, path, sizeof(path));
    if (perr < 0) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return (long)perr;
    }

    raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)path, 0, 0, 0, 0);
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_RDWR | U_O_CREAT | U_O_EXCL | U_O_NOFOLLOW | U_O_CLOEXEC,
                          0600, 0, 0);
    if (fd < 0) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return fd;
    }

    long tr = raw_syscall(U_NR_ftruncate, fd, size, 0, 0, 0, 0);
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    if (tr < 0) {
        raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)path, 0, 0, 0, 0);
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return tr;
    }

    u_memset(slot, 0, sizeof(*slot));
    slot->in_use  = 1U;
    slot->removed = 0U;
    slot->shmid   = shmid;
    slot->key     = key32;
    slot->size    = (uint64_t)size;
    slot->cpid    = pid;
    slot->lpid    = pid;
    slot->mode    = raw_mode;
    slot->uid     = caller_euid;
    slot->gid     = caller_egid;
    slot->cuid    = caller_euid;
    slot->cgid    = caller_egid;
    slot->ctime   = now;

    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
    return (long)shmid;
}

/* Helper to clean up a pre-reserved pid_att pin on shmat() failure (eliminates TOCTOU). */
static void vshm_unpin_att_on_err(vshm_shm_table_t *tbl, int shmid, int32_t pid) {
    uint64_t sm;
    u_shared_futex_lock(&tbl->lock_owner, &sm);
    vshm_dec_pid_att_locked(tbl, shmid, pid);
    vshm_seg_t *seg = vshm_find_seg_locked(tbl, shmid);
    if (seg != NULL && seg->removed && vshm_count_nattch_locked(tbl, shmid) == 0ULL) {
        char path[200];
        if (vshm_build_path(shmid, path, sizeof(path)) == 0) {
            raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)path, 0, 0, 0, 0);
        }
        seg->in_use = 0U;
    }
    u_shared_futex_unlock(&tbl->lock_owner, sm);
}

long vshm_shmat(long shmid, long shmaddr, long shmflg) {
    if (vshm_bad_id(shmid)) {
        return -U_EINVAL;
    }

    vshm_shm_table_t *tbl = vshm_ensure_shm_table();
    if (!tbl) {
        return -U_ENOMEM;
    }

    size_t pg = g_state.page_size ? g_state.page_size : 4096U;
    long req_addr = shmaddr;
    if (req_addr == 0 && (shmflg & U_SHM_REMAP)) {
        return -U_EINVAL;
    }
    if (req_addr != 0) {
        if (shmflg & U_SHM_RND) {
            req_addr = (long)((uint64_t)req_addr & ~((uint64_t)pg - 1ULL));
            if (req_addr == 0) {
                return -U_EINVAL;
            }
        } else if (((uint64_t)req_addr & ((uint64_t)pg - 1ULL)) != 0ULL) {
            return -U_EINVAL;
        }
    }

    uint32_t caller_euid = 0U, caller_egid = 0U;
    vshm_get_euid_egid(&caller_euid, &caller_egid);

    int      rdonly  = (shmflg & U_SHM_RDONLY) ? 1 : 0;
    uint32_t req_rwx = rdonly ? 4U : 6U;
    if (shmflg & U_SHM_EXEC) {
        req_rwx |= 1U;
    }

    int32_t pid = (int32_t)u_host_pid();
    uint64_t seg_size = 0;
    uint64_t saved_mask;
    u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
    vshm_sweep_shm_locked(tbl);
    vshm_seg_t *seg = vshm_find_seg_locked(tbl, (int)shmid);
    if (seg == NULL) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return -U_EINVAL;
    }
    if (vshm_ipc_check_perm(seg->uid, seg->gid, seg->cuid, seg->cgid,
                            seg->mode, caller_euid, caller_egid, req_rwx) < 0) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return -U_EACCES;
    }
    seg_size = seg->size;
    /* TOCTOU fix: pin pid_att BEFORE releasing lock so concurrent IPC_RMID
     * cannot unlink backing file or clear seg->in_use during openat/mmap! */
    vshm_inc_pid_att_locked(tbl, (int)shmid, pid);
    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);

    size_t map_sz = (seg_size > 0ULL) ? (size_t)seg_size : pg;
    size_t aligned_sz = (map_sz + pg - 1U) & ~(pg - 1U);
    if (aligned_sz < map_sz ||
        (req_addr != 0 && sigsys_range_overlaps_internal((uintptr_t)req_addr, aligned_sz))) {
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return -U_EINVAL;
    }

    char path[200];
    int perr = vshm_build_path((int)shmid, path, sizeof(path));
    if (perr < 0) {
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return (long)perr;
    }

    long oflags = (rdonly ? U_O_RDONLY : U_O_RDWR) | U_O_NOFOLLOW | U_O_CLOEXEC;
    long fd     = raw_syscall(U_NR_openat, U_AT_FDCWD,
                              (long)(uintptr_t)path, oflags, 0, 0, 0);
    if (fd < 0) {
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return (fd == -U_ENOENT) ? -U_EINVAL : fd;
    }

    /* Acquire blocking shared flock(LOCK_SH) on backing fd so concurrent LOCK_EX
     * probes can never silently drop our pin while forked children remain attached. */
    long flr = vshm_flock_retry((int)fd, U_LOCK_SH);
    if (flr < 0 && flr != -U_ENOSYS && flr != -U_EOPNOTSUPP) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return flr;
    }

    long prot = rdonly ? U_PROT_READ : (U_PROT_READ | U_PROT_WRITE);
    if (shmflg & U_SHM_EXEC) {
        prot |= U_PROT_EXEC;
    }
    long mflags = U_MAP_SHARED;
    if (req_addr != 0) {
        if (shmflg & U_SHM_REMAP) {
            mflags |= U_MAP_FIXED;
        } else {
            mflags |= U_MAP_FIXED_NOREPLACE;
        }
    }

    long addr = u_sys_mmap(req_addr, map_sz, prot, mflags, (int)fd, 0);
    if ((uintptr_t)addr >= (uintptr_t)(-4095L)) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return (addr == -U_EEXIST) ? -U_EINVAL : addr;
    }

    /* On Linux < 4.17 (e.g. Android 4.14), MAP_FIXED_NOREPLACE is ignored as hint-only:
     * if kernel placed mapping elsewhere because req_addr was occupied, refuse to overwrite! */
    if (req_addr != 0 && !(shmflg & U_SHM_REMAP) && addr != req_addr) {
        raw_syscall(U_NR_munmap, addr, (long)map_sz, 0, 0, 0, 0);
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return -U_EINVAL;
    }

    /* Move lock_fd to the VSHM FD band [ULEXEC_VSHM_FD_BASE..ULEXEC_VSHM_FD_END]
     * (O_CLOEXEC, avoiding cfg_fd and other reserved slots) so it stays out of the
     * way of normal low guest fds while still holding LOCK_SH across fork(). */
    int lock_fd = (int)fd;
    long hfd = raw_syscall(U_NR_fcntl, fd, U_F_DUPFD_CLOEXEC,
                           (long)ULEXEC_VSHM_FD_BASE, 0, 0, 0);
    if (hfd >= 0) {
        if (hfd > (long)ULEXEC_VSHM_FD_END || (int)hfd == g_state.cfg_fd) {
            raw_syscall(U_NR_close, hfd, 0, 0, 0, 0, 0);
            hfd = -1L;
        }
        if (hfd >= 0 && (int)hfd != g_state.cfg_fd) {
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            lock_fd = (int)hfd;
        }
    }

    int64_t now = vshm_now_sec();
    int recorded = 0;
    uint64_t new_s = (uint64_t)(uintptr_t)addr, new_e = new_s + (uint64_t)aligned_sz;
    for (;;) {
        int evict_shmid[16], evict_fd[16], n_evict = 0;
        int32_t evict_owner[16];
        vshm_local_lock(&saved_mask);
        if (req_addr != 0 && (shmflg & U_SHM_REMAP)) {
            for (int i = 0; i < VSHM_MAX_ATTACH && n_evict < 16; i++) {
                if (!g_shm_attach[i].in_use) continue;
                uint64_t os = g_shm_attach[i].addr;
                uint64_t oe = os + (uint64_t)((g_shm_attach[i].size + pg - 1U) & ~(pg - 1U));
                if (os < new_e && new_s < oe) {
                    if (g_shm_attach[i].lock_fd >= 0) {
                        u_atomic_store32_rel(&g_shm_lock_fds[i], 0U);
                        uint32_t cur = u_atomic_load32_acq(&g_active_lock_fds);
                        if (cur > 0U) {
                            u_atomic_store32_rel(&g_active_lock_fds, cur - 1U);
                        }
                    }
                    evict_shmid[n_evict] = g_shm_attach[i].shmid;
                    evict_fd[n_evict]    = g_shm_attach[i].lock_fd;
                    evict_owner[n_evict] = g_shm_attach[i].owner_pid;
                    n_evict++;
                    g_shm_attach[i].in_use = 0;
                }
            }
        }
        if (n_evict == 0) {
            for (int i = 0; i < VSHM_MAX_ATTACH; i++) {
                if (!g_shm_attach[i].in_use) {
                    g_shm_attach[i].in_use    = 1;
                    g_shm_attach[i].shmid     = (int)shmid;
                    g_shm_attach[i].owner_pid = pid;
                    g_shm_attach[i].lock_fd   = lock_fd;
                    g_shm_attach[i].addr      = (uint64_t)(uintptr_t)addr;
                    g_shm_attach[i].size      = map_sz;
                    if (lock_fd >= 0) {
                        u_atomic_store32_rel(&g_shm_lock_fds[i], (uint32_t)lock_fd + 1U);
                        u_atomic_store32_rel(&g_active_lock_fds,
                                             u_atomic_load32_acq(&g_active_lock_fds) + 1U);
                    }
                    recorded = 1;
                    break;
                }
            }
            vshm_local_unlock(saved_mask);
            break;
        }
        vshm_local_unlock(saved_mask);
        for (int i = 0; i < n_evict; i++) {
            if (evict_fd[i] >= 0) raw_syscall(U_NR_close, evict_fd[i], 0, 0, 0, 0, 0);
            if (evict_owner[i] == pid) vshm_unpin_att_on_err(tbl, evict_shmid[i], pid);
        }
    }

    if (!recorded) {
        raw_syscall(U_NR_munmap, addr, (long)map_sz, 0, 0, 0, 0);
        raw_syscall(U_NR_close, lock_fd, 0, 0, 0, 0, 0);
        vshm_unpin_att_on_err(tbl, (int)shmid, pid);
        return -U_ENOMEM;
    }

    u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
    seg = vshm_find_seg_locked(tbl, (int)shmid);
    if (seg != NULL) {
        seg->atime = now;
        seg->lpid  = pid;
    }
    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);

    return addr;
}

long vshm_shmdt(long shmaddr) {
    if (shmaddr == 0) {
        return -U_EINVAL;
    }

    size_t  map_sz    = 0;
    int     shmid     = 0;
    int32_t owner_pid = 0;
    int     lock_fd   = -1;
    int     found     = 0;
    uint64_t saved_mask;

    vshm_local_lock(&saved_mask);
    for (int i = 0; i < VSHM_MAX_ATTACH; i++) {
        if (g_shm_attach[i].in_use && g_shm_attach[i].addr == (uint64_t)(uintptr_t)shmaddr) {
            map_sz    = g_shm_attach[i].size;
            shmid     = g_shm_attach[i].shmid;
            owner_pid = g_shm_attach[i].owner_pid;
            lock_fd   = g_shm_attach[i].lock_fd;
            g_shm_attach[i].lock_fd = -1;
            g_shm_attach[i].in_use  = 0;
            u_atomic_store32_rel(&g_shm_lock_fds[i], 0U);
            if (lock_fd >= 0) {
                uint32_t cur = u_atomic_load32_acq(&g_active_lock_fds);
                if (cur > 0U) {
                    u_atomic_store32_rel(&g_active_lock_fds, cur - 1U);
                }
            }
            found = 1;
            break;
        }
    }
    vshm_local_unlock(saved_mask);

    if (!found) {
        return -U_EINVAL;
    }

    long ur = raw_syscall(U_NR_munmap, shmaddr, (long)map_sz, 0, 0, 0, 0);
    if (lock_fd >= 0) {
        raw_syscall(U_NR_close, lock_fd, 0, 0, 0, 0, 0);
    }

    vshm_shm_table_t *tbl = vshm_ensure_shm_table();
    if (tbl != NULL) {
        int32_t pid = (int32_t)u_host_pid();
        int64_t now = vshm_now_sec();
        u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
        if (owner_pid == pid) {
            vshm_dec_pid_att_locked(tbl, shmid, pid);
        }
        vshm_seg_t *seg = vshm_find_seg_locked(tbl, shmid);
        if (seg != NULL) {
            seg->dtime = now;
            seg->lpid  = pid;
            if (seg->removed && vshm_count_nattch_locked(tbl, shmid) == 0ULL) {
                char path[200];
                if (vshm_build_path(shmid, path, sizeof(path)) == 0) {
                    raw_syscall(U_NR_unlinkat, U_AT_FDCWD,
                                (long)(uintptr_t)path, 0, 0, 0, 0);
                }
                seg->in_use = 0U;
            }
        }
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
    }

    return (ur < 0) ? ur : 0;
}

/* Protect active vshm lock_fds from guest close()/close_range()/dup2()/dup3()
 * via lock-free atomic snapshot (async-signal-safe for svc_fast_bridge/sigsys_handler). */
int vshm_is_lock_fd(int fd) {
    if (fd < 0 || !(g_state.cfg.flags & ULEXEC_FLAG_VSHM) ||
        u_atomic_load32_acq(&g_active_lock_fds) == 0U) {
        return 0;
    }
    uint32_t target = (uint32_t)fd + 1U;
    for (int i = 0; i < VSHM_MAX_ATTACH; i++) {
        if (u_atomic_load32_acq(&g_shm_lock_fds[i]) == target) {
            return 1;
        }
    }
    return 0;
}

int vshm_has_attachments(void) {
    if (!(g_state.cfg.flags & ULEXEC_FLAG_VSHM)) {
        return 0;
    }
    return (u_atomic_load32_acq(&g_active_lock_fds) != 0U) ? 1 : 0;
}

int vshm_collect_lock_fds(unsigned int first, unsigned int last,
                          unsigned int *out_fds, int cap) {
    if (!(g_state.cfg.flags & ULEXEC_FLAG_VSHM) ||
        u_atomic_load32_acq(&g_active_lock_fds) == 0U ||
        !out_fds || cap <= 0) {
        return 0;
    }
    uint64_t saved_mask;
    int count = 0;
    vshm_local_lock(&saved_mask);
    for (int i = 0; i < VSHM_MAX_ATTACH && count < cap; i++) {
        if (g_shm_attach[i].in_use && g_shm_attach[i].lock_fd >= 0) {
            unsigned int ufd = (unsigned int)g_shm_attach[i].lock_fd;
            if (ufd >= first && ufd <= last) {
                out_fds[count++] = ufd;
            }
        }
    }
    vshm_local_unlock(saved_mask);
    return count;
}

/* Called on chained execve (_TDOCKER_CHAIN=1) to clear stale
 * tbl->pid_att[my_pid] entries when the previous process image called execve()
 * without shmdt() (kernel already unmapped SHM and closed O_CLOEXEC lock_fds). */
void vshm_on_execve_cleanup(void) {
    if (!(g_state.cfg.flags & ULEXEC_FLAG_VSHM)) {
        return;
    }
    char path[200];
    if (vshm_build_dir_file(".shm_table.bin", path, sizeof(path)) < 0) {
        return;
    }
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_RDWR | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        return;
    }
    uint8_t stbuf[160];
    int64_t cur_sz = 0;
    if (raw_syscall(U_NR_fstat, fd, (long)(uintptr_t)stbuf, 0, 0, 0, 0) != 0) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return;
    }
    u_memcpy(&cur_sz, stbuf + U_STAT_SIZE_OFFSET, sizeof(cur_sz));
    size_t pg = g_state.page_size ? g_state.page_size : 4096U;
    size_t map_sz = (sizeof(vshm_shm_table_t) + pg - 1U) & ~(pg - 1U);
    if (cur_sz < (int64_t)sizeof(vshm_shm_table_t)) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        return;
    }
    long addr = u_sys_mmap(0, map_sz, U_PROT_READ | U_PROT_WRITE,
                           U_MAP_SHARED, (int)fd, 0);
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    if ((uintptr_t)addr >= (uintptr_t)(-4095L)) {
        return;
    }

    vshm_shm_table_t *tbl = (vshm_shm_table_t *)(uintptr_t)addr;
    if (u_atomic_load32_acq(&tbl->magic) == VSHM_SHM_MAGIC) {
        int32_t my_pid = (int32_t)u_host_pid();
        uint64_t saved_mask;
        u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
        int cleared = 0;
        for (int i = 0; i < VSHM_MAX_GLOBAL_ATT; i++) {
            if (tbl->pid_att[i].in_use && tbl->pid_att[i].pid == my_pid) {
                tbl->pid_att[i].in_use = 0U;
                tbl->pid_att[i].count  = 0U;
                cleared = 1;
            }
        }
        if (cleared) {
            vshm_sweep_shm_locked(tbl);
        }
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
    }

    raw_syscall(U_NR_munmap, addr, (long)map_sz, 0, 0, 0, 0);
}

long vshm_shmctl(long shmid, long cmd, long buf) {
    long real_cmd = cmd & ~U_IPC_64;
#if defined(__arm__)
    int is_ipc64 = (cmd & U_IPC_64) ? 1 : 0;
#endif
    if (real_cmd == U_SHM_STAT || real_cmd == U_SHM_STAT_ANY) {
        if (shmid < 0 || shmid >= (long)VSHM_MAX_SEGS) {
            return -U_EINVAL;
        }
    } else if (vshm_bad_id(shmid)) {
        return -U_EINVAL;
    }

    vshm_shm_table_t *tbl = vshm_ensure_shm_table();
    if (!tbl) {
        return -U_ENOMEM;
    }

    uint32_t caller_euid = 0U, caller_egid = 0U;
    vshm_get_euid_egid(&caller_euid, &caller_egid);
    uint64_t saved_mask;

    if (real_cmd == U_IPC_RMID) {
        u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
        vshm_sweep_shm_locked(tbl);
        vshm_seg_t *seg = vshm_find_seg_locked(tbl, (int)shmid);
        if (seg == NULL) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_EINVAL;
        }
        if (!vshm_ipc_is_owner_or_root(seg->uid, seg->cuid, caller_euid)) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_EPERM;
        }
        /* Mark SHM_DEST / deferred unlink: keep backing file & metadata alive
         * while nattch > 0 (including forked children via LOCK_SH), unlink once 0. */
        seg->removed = 1U;
        seg->key     = 0;
        if (vshm_count_nattch_locked(tbl, (int)shmid) == 0ULL) {
            char path[200];
            if (vshm_build_path((int)shmid, path, sizeof(path)) == 0) {
                raw_syscall(U_NR_unlinkat, U_AT_FDCWD,
                            (long)(uintptr_t)path, 0, 0, 0, 0);
            }
            seg->in_use = 0U;
        }
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return 0;
    }

    if (real_cmd == U_IPC_SET) {
        if (buf == 0) {
            return -U_EFAULT;
        }
        u_shmid64_ds_t in;
        u_memset(&in, 0, sizeof(in));
#if defined(__arm__)
        if (!is_ipc64) {
            int oerr = vshm_arm_copy_old_set((uintptr_t)buf, sizeof(u_shmid_old_ds_t), &in.shm_perm);
            if (oerr < 0) return (long)oerr;
        } else
#endif
        {
            if (u_safe_copy_from_user(&in, (uintptr_t)buf, sizeof(in)) < 0) return -U_EFAULT;
            if (in.shm_perm.uid == 0xffffffffU || in.shm_perm.gid == 0xffffffffU) return -U_EINVAL;
        }

        u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
        vshm_sweep_shm_locked(tbl);
        vshm_seg_t *seg = vshm_find_seg_locked(tbl, (int)shmid);
        if (seg == NULL) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_EINVAL;
        }
        if (!vshm_ipc_is_owner_or_root(seg->uid, seg->cuid, caller_euid)) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_EPERM;
        }
        seg->uid   = in.shm_perm.uid;
        seg->gid   = in.shm_perm.gid;
        seg->mode  = (uint32_t)in.shm_perm.mode & 0777U;
        seg->ctime = vshm_now_sec();
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        return 0;
    }

    if (real_cmd == U_IPC_STAT || real_cmd == U_SHM_STAT || real_cmd == U_SHM_STAT_ANY) {
        vshm_seg_t snap;
        uint64_t   nattch = 0;

        u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
        vshm_sweep_shm_locked(tbl);
        vshm_seg_t *seg = (real_cmd == U_IPC_STAT)
                              ? vshm_find_seg_locked(tbl, (int)shmid)
                              : (tbl->segs[shmid].in_use ? &tbl->segs[shmid] : NULL);
        if (seg == NULL) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_EINVAL;
        }
        if (real_cmd != U_SHM_STAT_ANY &&
            vshm_ipc_check_perm(seg->uid, seg->gid, seg->cuid, seg->cgid,
                                seg->mode, caller_euid, caller_egid, 4U) < 0) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            return -U_EACCES;
        }
        snap   = *seg;
        nattch = vshm_count_nattch_locked(tbl, snap.shmid);
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);

        if (buf == 0) {
            return -U_EFAULT;
        }

        u_shmid64_ds_t ds;
        u_memset(&ds, 0, sizeof(ds));

        ds.shm_perm.key  = snap.key;
        ds.shm_perm.uid  = snap.uid;
        ds.shm_perm.gid  = snap.gid;
        ds.shm_perm.cuid = snap.cuid;
        ds.shm_perm.cgid = snap.cgid;
        uint32_t perm_mode = (snap.mode & 0777U) | (snap.removed ? U_SHM_DEST : 0U);
#if defined(__arm__)
        ds.shm_perm.mode  = (uint16_t)perm_mode;
        ds.shm_segsz      = (uint32_t)snap.size;
        ds.shm_atime      = (uint32_t)((uint64_t)snap.atime & 0xffffffffULL);
        ds.shm_atime_high = (uint32_t)((uint64_t)snap.atime >> 32);
        ds.shm_dtime      = (uint32_t)((uint64_t)snap.dtime & 0xffffffffULL);
        ds.shm_dtime_high = (uint32_t)((uint64_t)snap.dtime >> 32);
        ds.shm_ctime      = (uint32_t)((uint64_t)snap.ctime & 0xffffffffULL);
        ds.shm_ctime_high = (uint32_t)((uint64_t)snap.ctime >> 32);
        ds.shm_nattch     = (uint32_t)nattch;
#else
        ds.shm_perm.mode  = perm_mode;
        ds.shm_segsz      = snap.size;
        ds.shm_atime      = snap.atime;
        ds.shm_dtime      = snap.dtime;
        ds.shm_ctime      = snap.ctime;
        ds.shm_nattch     = nattch;
#endif
        ds.shm_perm.seq   = (uint16_t)snap.seq;
        ds.shm_cpid       = vshm_to_vpid(snap.cpid);
        ds.shm_lpid       = vshm_to_vpid(snap.lpid);

#if defined(__arm__)
        if (!is_ipc64) {
            u_shmid_old_ds_t ods;
            u_memset(&ods, 0, sizeof(ods));
            vshm_pack_old_perm(&ods.shm_perm, &ds.shm_perm);
            ods.shm_segsz = (int32_t)snap.size; ods.shm_atime = (int32_t)snap.atime;
            ods.shm_dtime = (int32_t)snap.dtime; ods.shm_ctime = (int32_t)snap.ctime;
            ods.shm_cpid = (uint16_t)ds.shm_cpid; ods.shm_lpid = (uint16_t)ds.shm_lpid;
            ods.shm_nattch = (uint16_t)((nattch > 0xffffULL) ? 0xffffU : nattch);
            if (u_safe_copy_to_user((uintptr_t)buf, &ods, sizeof(ods)) < 0) return -U_EFAULT;
            return (real_cmd == U_IPC_STAT) ? 0L : (long)snap.shmid;
        }
#endif
        if (u_safe_copy_to_user((uintptr_t)buf, &ds, sizeof(ds)) < 0) {
            return -U_EFAULT;
        }
        return (real_cmd == U_IPC_STAT) ? 0L : (long)snap.shmid;
    }

    return -U_EINVAL;
}

int vshm_collect_internal_vmas(ulexec_vma_range_t *out, int cap) {
    if (!out || cap <= 0) {
        return 0;
    }
    int n = 0;
    size_t pg = g_state.page_size ? g_state.page_size : 4096U;
    vshm_shm_table_t *stbl = __atomic_load_n(&g_shm_tbl, __ATOMIC_ACQUIRE);
    if (stbl != NULL && n < cap) {
        size_t sz = (sizeof(vshm_shm_table_t) + pg - 1U) & ~(pg - 1U);
        out[n].start = (uintptr_t)stbl;
        out[n].end   = (uintptr_t)stbl + sz;
        n++;
    }
    vshm_sem_table_t *mtbl = __atomic_load_n(&g_sem_tbl, __ATOMIC_ACQUIRE);
    if (mtbl != NULL && n < cap) {
        size_t sz = (sizeof(vshm_sem_table_t) + pg - 1U) & ~(pg - 1U);
        out[n].start = (uintptr_t)mtbl;
        out[n].end   = (uintptr_t)mtbl + sz;
        n++;
    }
    return n;
}
