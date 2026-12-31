/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * util.c - Freestanding Runtime State, Lock-Free Scratch Pool & Helpers
 *
 * Compiled with -nostdlib -ffreestanding -fno-builtin. Zero libc calls.
 * All helpers are async-signal-safe and tiny-stack-safe for SIGSYS usage.
 * ========================================================================= */

#include "ulexec.h"

/* Global runtime state (zero-initialized in .bss). */
ulexec_state_t g_state;
int            g_init_pid = 0;

/* Lock-free scratch pool for async-signal-safe SIGSYS path handling. */
static ulexec_scratch_t g_scratch_pool[ULEXEC_SCRATCH_SLOTS] __attribute__((aligned(64)));
/* Single-word fast-path PID cache (dedicated 64B cacheline, separate from g_scratch_pool):
 *   0             = uninitialized (or reset after fork); slow path populates via CAS(0 -> pid)
 *   1..0x7FFFFFFF = cached host PID (normal private-VM process; 0-syscall, 1-ldar fast path)
 *   0x80000001..0xFFFFFFFE = active vfork refcount (bit 31 set -> slow path calls u_host_pid())
 *   0xFFFFFFFFU   = permanent non-thread CLONE_VM shared VM until COW fork reset */
#define ULEXEC_SCRATCH_PID_SHARED_BASE 0x80000000U
#define ULEXEC_SCRATCH_PID_SHARED_PERM 0xFFFFFFFFU
static volatile uint32_t g_scratch_fast_pid __attribute__((aligned(64))) = 0U;

uint32_t u_atomic_inc_u32(volatile uint32_t *ptr) {
    return u_atomic_add32_acqrel(ptr, 1U) + 1U;
}

void u_mask_async_signals(uint64_t *saved_mask) {
    /* Block all async signals while preserving synchronous fault/trap signals
     * (SIGILL=4, SIGTRAP=5, SIGBUS=7, SIGFPE=8, SIGSEGV=11, SIGSYS=31). */
    uint64_t block = ~(
        (1ULL << (4 - 1))  |
        (1ULL << (5 - 1))  |
        (1ULL << (7 - 1))  |
        (1ULL << (8 - 1))  |
        (1ULL << (11 - 1)) |
        (1ULL << (U_SIGSYS_NUM - 1))
    );
    uint64_t prev  = 0ULL;
    raw_syscall(U_NR_rt_sigprocmask, U_SIG_SETMASK,
                (long)(uintptr_t)&block,
                (long)(uintptr_t)(saved_mask ? saved_mask : &prev), 8, 0, 0);
}

void u_restore_signals(uint64_t saved_mask) {
    raw_syscall(U_NR_rt_sigprocmask, U_SIG_SETMASK,
                (long)(uintptr_t)&saved_mask, 0, 8, 0, 0);
}

__attribute__((noinline)) int u_pid_is_dead_or_zombie(uint32_t pid) {
    if (pid == 0U || pid == 0xFFFFFFFFU) return 0;
    if (raw_syscall(U_NR_kill, (long)pid, 0, 0, 0, 0, 0) == -U_ESRCH) return 1;
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return 0;
    int dead = 0;
#ifdef U_NR_waitid
    int32_t *si = (int32_t *)(void *)sc->path_a;
    u_memset(si, 0, 32U * sizeof(int32_t));
    long wr = raw_syscall(U_NR_waitid, 1L /* P_PID */, (long)pid, (long)(uintptr_t)si,
                          4L /* WEXITED */ | 1L /* WNOHANG */ | 0x01000000L /* WNOWAIT */, 0, 0);
    if (wr == 0 && si[0] != 0) {
        ulexec_release_scratch(sc);
        return 1;
    }
#endif
    char *path = sc->path_c;
    u_memcpy(path, "/proc/", 6U);
    char rev[16];
    size_t rlen = 0U;
    uint32_t v = pid;
    do { rev[rlen++] = (char)('0' + (v % 10U)); v /= 10U; } while (v != 0U && rlen < sizeof(rev));
    for (size_t i = 0U; i < rlen; i++) path[6U + i] = rev[rlen - 1U - i];
    u_memcpy(path + 6U + rlen, "/stat", 6U);
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path, U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
    if (fd == -U_ENOENT || fd == -U_ESRCH) {
        dead = 1;
    } else if (fd >= 0) {
        char *buf = sc->path_b;
        long nr = raw_syscall(U_NR_read, fd, (long)(uintptr_t)buf, 255L, 0, 0, 0);
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
        if (nr > 0) {
            long rp = nr - 1L;
            while (rp >= 0L && buf[rp] != ')') rp--;
            if (rp >= 0L && rp + 2L < nr) {
                char st = buf[rp + 2L];
                if (st == 'Z' || st == 'X' || st == 'x') dead = 1;
            }
        }
    }
    ulexec_release_scratch(sc);
    return dead;
}

void u_pid_spin_lock_sig(volatile uint32_t *lock, uint64_t *saved_mask) {
    u_mask_async_signals(saved_mask);
    uint32_t my_pid = u_host_pid() & 0x00FFFFFFU;
    if (my_pid == 0U) my_pid = 1U;
    uint32_t cur_gen = u_atomic_load32_acq(&g_state.fork_gen) & 0xFFU;
    uint32_t mine = (cur_gen << 24) | my_pid;
    for (uint32_t spin = 0; ; spin++) {
        uint32_t cur = u_atomic_cas32(lock, 0U, mine);
        if (cur == 0U) {
            return;
        }
        uint32_t owner_gen = cur >> 24;
        uint32_t owner_pid = cur & 0x00FFFFFFU;
        if (owner_gen != cur_gen) {
            /* Stale lock inherited from an earlier COW fork generation. */
            if (u_atomic_cas32(lock, cur, mine) == cur) {
                return;
            }
            continue;
        }
        if (owner_pid != my_pid) {
            if (u_atomic_load32_acq(&g_state.clone_vm_shared) == 0U &&
                u_atomic_load32_acq(&g_state.vfork_active) == 0U) {
                if (u_atomic_cas32(lock, cur, mine) == cur) {
                    return;
                }
                continue;
            }
            if (spin < 64U) {
                if ((spin & 7U) == 7U) {
                    raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
                } else {
                    u_cpu_yield();
                }
                continue;
            }
            if (u_pid_is_dead_or_zombie(owner_pid)) {
                if (u_atomic_cas32(lock, cur, mine) == cur) {
                    return;
                }
                continue;
            }
            u_timespec_t ts;
            ts.tv_sec  = 0;
            ts.tv_nsec = 100000L; /* 100 us */
            raw_syscall(U_NR_nanosleep, (long)(uintptr_t)&ts, 0, 0, 0, 0, 0);
            continue;
        }
        if ((spin & 63U) == 63U) {
            raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
        } else {
            u_cpu_yield();
        }
    }
}

void u_pid_spin_unlock_sig(volatile uint32_t *lock, uint64_t saved_mask) {
    u_atomic_store32_rel(lock, 0U);
    u_restore_signals(saved_mask);
}

long u_flock_ex_nb_retry(long fd) {
    int tries = 0;
    while (tries < 2048) {
        long r = raw_syscall(U_NR_flock, fd, U_LOCK_EX | U_LOCK_NB, 0, 0, 0, 0);
        if (r == 0) return 0;
        if (r == -U_EINTR) continue;
        if (r != -U_EAGAIN) return r;
        if (tries < 64) {
            raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
        } else {
            struct { long sec; long nsec; } ts = { 0, 250000L };
            raw_syscall(U_NR_nanosleep, (long)(uintptr_t)&ts, 0, 0, 0, 0, 0);
        }
        tries++;
    }
    return -U_EAGAIN;
}

void u_flock_unlock_retry(long fd) {
    long r;
    do {
        r = raw_syscall(U_NR_flock, fd, U_LOCK_UN, 0, 0, 0, 0);
    } while (r == -U_EINTR);
}

void u_shared_futex_lock(volatile uint64_t *lock_owner, uint64_t *saved_mask) {
    u_mask_async_signals(saved_mask);
    uint32_t my_tid = u_host_tid();
    uint32_t my_pid = u_host_pid();
    uint64_t mine   = ((uint64_t)my_pid << 32) | (uint64_t)my_tid;
    uint64_t bad_cur = 0ULL;
    uint32_t bad_waits = 0U;

    for (uint32_t spin = 0; ; spin++) {
        uint64_t cur = u_atomic_cas64(lock_owner, 0ULL, mine);
        if (cur == 0ULL) {
            return;
        }
        uint32_t h_tid = (uint32_t)(cur & 0xffffffffULL);
        uint32_t h_pid = (uint32_t)(cur >> 32);
        if (h_tid == 0U || h_pid == 0U) {
            /* Partial/corrupt lock word: every live holder writes non-zero pid and tid.
             * Wait briefly and reclaim via CAS if the same corrupt word persists. */
            if (cur == bad_cur) {
                if (++bad_waits >= 10U) {
                    if (u_atomic_cas64(lock_owner, cur, mine) == cur) {
                        return;
                    }
                    bad_cur = 0ULL;
                    bad_waits = 0U;
                    continue;
                }
            } else {
                bad_cur = cur;
                bad_waits = 1U;
            }
            u_timespec_t wts = {0, 2000000L}; /* 2 ms */
            raw_syscall(U_NR_nanosleep, (long)(uintptr_t)&wts, 0, 0, 0, 0, 0);
            continue;
        }
        bad_cur = 0ULL;
        bad_waits = 0U;
        if (spin < 256U) {
            u_cpu_yield();
            continue;
        }
        /* Reclaim only on -ESRCH (holder gone); never steal on -EPERM (live peer). */
        long tr = raw_syscall(U_NR_tgkill, (long)h_pid, (long)h_tid, 0, 0, 0, 0);
        if (tr == -U_ESRCH) {
            if (u_atomic_cas64(lock_owner, cur, mine) == cur) {
                return;
            }
            continue;
        }
        u_timespec_t wts = {0, 2000000L}; /* 2 ms */
        long fr = raw_syscall(U_NR_futex, (long)(uintptr_t)(volatile uint32_t *)lock_owner,
                              U_FUTEX_WAIT, (long)h_tid, (long)(uintptr_t)&wts, 0, 0);
        if (fr == -U_ENOSYS) {
            raw_syscall(U_NR_nanosleep, (long)(uintptr_t)&wts, 0, 0, 0, 0, 0);
        }
    }
}

void u_shared_futex_unlock(volatile uint64_t *lock_owner, uint64_t saved_mask) {
    u_atomic_store64_rel(lock_owner, 0ULL);
    raw_syscall(U_NR_futex, (long)(uintptr_t)(volatile uint32_t *)lock_owner,
                U_FUTEX_WAKE, 1, 0, 0, 0);
    u_restore_signals(saved_mask);
}

static __attribute__((noinline)) ulexec_scratch_t *ulexec_acquire_scratch_slow(void) {
    unsigned int spins = 0;
    for (;;) {
        uint32_t state = u_atomic_load32_acq(&g_scratch_fast_pid);
        uint32_t my_pid;
        int shared_vm = ((int32_t)state < 0);
        if (shared_vm) {
            my_pid = u_host_pid();
        } else if (state == 0U) {
            my_pid = u_host_pid();
            if (my_pid > 0U && (int32_t)my_pid > 0) {
                (void)u_atomic_cas32(&g_scratch_fast_pid, 0U, my_pid);
            }
        } else {
            my_pid = state;
        }
        for (size_t i = 0; i < ULEXEC_SCRATCH_SLOTS; i++) {
            if (u_atomic_cas32(&g_scratch_pool[i].owner_pid, 0U, my_pid) == 0U) {
                return &g_scratch_pool[i];
            }
        }
        /* Defense-in-depth for non-CLONE_VM raw_clone_trampoline children:
         * when neither vfork nor non-thread CLONE_VM shares memory across PIDs,
         * refresh real host PID before scanning for orphaned parent COW slots. */
        if (!shared_vm && (int32_t)u_atomic_load32_acq(&g_scratch_fast_pid) >= 0) {
            my_pid = u_host_pid();
            if (my_pid > 0U && (int32_t)my_pid > 0) {
                uint32_t cur_s = u_atomic_load32_acq(&g_scratch_fast_pid);
                if ((int32_t)cur_s >= 0) {
                    (void)u_atomic_cas32(&g_scratch_fast_pid, cur_s, my_pid);
                }
            }
            for (size_t i = 0; i < ULEXEC_SCRATCH_SLOTS; i++) {
                uint32_t cur = u_atomic_load32_acq(&g_scratch_pool[i].owner_pid);
                if (cur != 0U && cur != my_pid &&
                    u_atomic_cas32(&g_scratch_pool[i].owner_pid, cur, my_pid) == cur) {
                    return &g_scratch_pool[i];
                }
            }
        }
        spins++;
        if ((spins & 15U) == 0U) {
            raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
        } else {
            u_cpu_yield();
        }
    }
}

ulexec_scratch_t *ulexec_acquire_scratch(void) {
    uint32_t my_pid = u_atomic_load32_acq(&g_scratch_fast_pid);
    if (__builtin_expect((int32_t)my_pid > 0, 1)) {
        for (size_t i = 0; i < ULEXEC_SCRATCH_SLOTS; i++) {
            if (__builtin_expect(u_atomic_cas32_zero_acq(&g_scratch_pool[i].owner_pid, my_pid) == 0U, 1)) {
                return &g_scratch_pool[i];
            }
        }
    }
    return ulexec_acquire_scratch_slow();
}

void ulexec_release_scratch(ulexec_scratch_t *s) {
    if (s != NULL) {
        u_atomic_store32_rel(&s->owner_pid, 0U);
    }
}

void ulexec_reap_scratch_for_pid(uint32_t pid) {
    if (pid == 0U) {
        return;
    }
    for (size_t i = 0; i < ULEXEC_SCRATCH_SLOTS; i++) {
        if (u_atomic_load32_acq(&g_scratch_pool[i].owner_pid) == pid) {
            (void)u_atomic_cas32(&g_scratch_pool[i].owner_pid, pid, 0U);
        }
    }
}

void ulexec_scratch_enter_vfork(void) {
    for (;;) {
        uint32_t cur = u_atomic_load32_acq(&g_scratch_fast_pid);
        if (cur >= (ULEXEC_SCRATCH_PID_SHARED_PERM - 1U)) {
            return;
        }
        uint32_t nxt = ((int32_t)cur < 0) ? (cur + 1U) : (ULEXEC_SCRATCH_PID_SHARED_BASE | 1U);
        if (u_atomic_cas32(&g_scratch_fast_pid, cur, nxt) == cur) {
            return;
        }
    }
}

void ulexec_scratch_leave_vfork(void) {
    for (;;) {
        uint32_t cur = u_atomic_load32_acq(&g_scratch_fast_pid);
        if (cur == ULEXEC_SCRATCH_PID_SHARED_PERM || (int32_t)cur >= 0) {
            return;
        }
        uint32_t nxt = (cur <= (ULEXEC_SCRATCH_PID_SHARED_BASE | 1U)) ? 0U : (cur - 1U);
        if (u_atomic_cas32(&g_scratch_fast_pid, cur, nxt) == cur) {
            return;
        }
    }
}

void ulexec_scratch_mark_shared_vm(void) {
    u_atomic_store32_rel(&g_scratch_fast_pid, ULEXEC_SCRATCH_PID_SHARED_PERM);
}

void ulexec_scratch_invalidate_pid_cache(void) {
    for (;;) {
        uint32_t cur = u_atomic_load32_acq(&g_scratch_fast_pid);
        if ((int32_t)cur <= 0) {
            return;
        }
        if (u_atomic_cas32(&g_scratch_fast_pid, cur, 0U) == cur) {
            return;
        }
    }
}

void ulexec_reset_scratch_on_fork(void) {
    /* Called only in private COW non-CLONE_VM fork children (single thread, new PID). */
    u_atomic_store32_rel(&g_scratch_fast_pid, 0U);
    for (size_t i = 0; i < ULEXEC_SCRATCH_SLOTS; i++) {
        u_atomic_store32_rel(&g_scratch_pool[i].owner_pid, 0U);
    }
}

/* Dedicated alternate signal stacks for clone(CLONE_VM|!CLONE_THREAD) children
 * so they never share or clobber parent's g_main_altstack. */
#define ULEXEC_CVM_ALT_SIZE  32768U
#define ULEXEC_CVM_MM_SIZE   36864U

#if defined(__arm__)
typedef struct {
    void  *ss_sp;
    int    ss_flags;
    size_t ss_size;
} u_cvm_stack_t;
_Static_assert(sizeof(u_cvm_stack_t) == 12, "armv7 stack_t must be 12 bytes");
#else
typedef struct {
    void  *ss_sp;
    int    ss_flags;
    int    _pad;
    size_t ss_size;
} u_cvm_stack_t;
_Static_assert(sizeof(u_cvm_stack_t) == 24, "64-bit stack_t must be 24 bytes");
#endif

#define ULEXEC_CVM_MM_SLOTS 64
typedef struct {
    uintptr_t base;
    size_t    size;
    uint32_t  owner;
} u_cvm_mm_slot_t;

static uint8_t           g_cvm_altstacks[ULEXEC_CVM_ALT_SLOTS][ULEXEC_CVM_ALT_SIZE] __attribute__((aligned(16)));
static u_cvm_stack_t     g_cvm_ss[ULEXEC_CVM_ALT_SLOTS];
static volatile uint32_t g_cvm_slot_owner[ULEXEC_CVM_ALT_SLOTS];
static u_cvm_mm_slot_t   g_cvm_mm_slots[ULEXEC_CVM_MM_SLOTS];
static volatile uint32_t g_cvm_mm_lock = 0U;
static volatile uint32_t g_cvm_mm_count = 0U;

static void ulexec_cvm_mm_recount_locked(void) {
    uint32_t cnt = 0U;
    for (int i = 0; i < ULEXEC_CVM_MM_SLOTS; i++) {
        if (g_cvm_mm_slots[i].base != 0U) cnt++;
    }
    u_atomic_store32_rel(&g_cvm_mm_count, cnt);
}

void ulexec_cvm_altstack_reap(void) {
    if (u_atomic_load32_acq(&g_cvm_mm_count) == 0U) return;
    for (int i = 0; i < ULEXEC_CVM_MM_SLOTS; i++) {
        uint64_t sm = 0ULL;
        u_pid_spin_lock_sig(&g_cvm_mm_lock, &sm);
        uintptr_t b = g_cvm_mm_slots[i].base;
        size_t sz = g_cvm_mm_slots[i].size;
        uint32_t own = g_cvm_mm_slots[i].owner;
        u_pid_spin_unlock_sig(&g_cvm_mm_lock, sm);
        if (b == 0U || own == 0U || own == 0xFFFFFFFFU) continue;
        if (!u_pid_is_dead_or_zombie(own)) continue;
        int freed = 0;
        u_pid_spin_lock_sig(&g_cvm_mm_lock, &sm);
        if (g_cvm_mm_slots[i].base == b && g_cvm_mm_slots[i].owner == own) {
            g_cvm_mm_slots[i].base = 0U;
            g_cvm_mm_slots[i].size = 0U;
            g_cvm_mm_slots[i].owner = 0U;
            ulexec_cvm_mm_recount_locked();
            freed = 1;
        }
        u_pid_spin_unlock_sig(&g_cvm_mm_lock, sm);
        if (freed) {
            raw_syscall(U_NR_munmap, (long)b, (long)sz, 0, 0, 0, 0);
        }
    }
}

int ulexec_cvm_collect_internal_vmas(ulexec_vma_range_t *out, int cap) {
    if (!out || cap <= 0 || u_atomic_load32_acq(&g_cvm_mm_count) == 0U) {
        return 0;
    }
    int n = 0;
    uint64_t sm = 0ULL;
    u_pid_spin_lock_sig(&g_cvm_mm_lock, &sm);
    for (int i = 0; i < ULEXEC_CVM_MM_SLOTS && n < cap; i++) {
        if (g_cvm_mm_slots[i].base != 0U && g_cvm_mm_slots[i].size != 0U) {
            out[n].start = g_cvm_mm_slots[i].base;
            out[n].end   = g_cvm_mm_slots[i].base + g_cvm_mm_slots[i].size;
            n++;
        }
    }
    u_pid_spin_unlock_sig(&g_cvm_mm_lock, sm);
    return n;
}

void ulexec_on_fork_child_state(void) {
    u_atomic_store32_rel(&g_state.clone_vm_shared, 0U);
    u_atomic_store32_rel(&g_state.vfork_active, 0U);
    (void)u_atomic_add32_acqrel(&g_state.fork_gen, 1U);
    for (int i = 0; i < ULEXEC_CVM_ALT_SLOTS; i++) {
        u_atomic_store32_rel(&g_cvm_slot_owner[i], 0U);
    }
    g_cvm_mm_lock = 0U;
    u_memset(g_cvm_mm_slots, 0, sizeof(g_cvm_mm_slots));
    u_atomic_store32_rel(&g_cvm_mm_count, 0U);
    ulexec_reset_scratch_on_fork();
}

uintptr_t ulexec_cvm_altstack_alloc(int *out_slot, void **out_mm, size_t *out_mm_sz) {
    *out_slot = -1;
    *out_mm = NULL;
    *out_mm_sz = 0U;
    ulexec_cvm_altstack_reap();
    for (int i = 0; i < ULEXEC_CVM_ALT_SLOTS; i++) {
        if (u_atomic_cas32(&g_cvm_slot_owner[i], 0U, 0xFFFFFFFFU) == 0U) {
            g_cvm_ss[i].ss_sp    = g_cvm_altstacks[i];
            g_cvm_ss[i].ss_flags = 0;
            g_cvm_ss[i].ss_size  = ULEXEC_CVM_ALT_SIZE;
            *out_slot = i;
            return (uintptr_t)&g_cvm_ss[i];
        }
    }
    /* Reap slots whose previous CLONE_VM child has exited or become a zombie. */
    for (int i = 0; i < ULEXEC_CVM_ALT_SLOTS; i++) {
        uint32_t owner = u_atomic_load32_acq(&g_cvm_slot_owner[i]);
        if (owner != 0U && owner != 0xFFFFFFFFU) {
            if (u_pid_is_dead_or_zombie(owner) &&
                u_atomic_cas32(&g_cvm_slot_owner[i], owner, 0xFFFFFFFFU) == owner) {
                g_cvm_ss[i].ss_sp    = g_cvm_altstacks[i];
                g_cvm_ss[i].ss_flags = 0;
                g_cvm_ss[i].ss_size  = ULEXEC_CVM_ALT_SIZE;
                *out_slot = i;
                return (uintptr_t)&g_cvm_ss[i];
            }
        }
    }
    /* Fallback: anonymous mmap (header page + 32 KB altstack), tracked for reap & hiding. */
    long mr = u_sys_mmap(0, ULEXEC_CVM_MM_SIZE, U_PROT_READ | U_PROT_WRITE,
                         U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
    if ((uintptr_t)mr >= (uintptr_t)(-4095L)) {
        return 0U;
    }
    int midx = -1;
    uint64_t sm = 0ULL;
    u_pid_spin_lock_sig(&g_cvm_mm_lock, &sm);
    for (int i = 0; i < ULEXEC_CVM_MM_SLOTS; i++) {
        if (g_cvm_mm_slots[i].base == 0U) {
            g_cvm_mm_slots[i].base  = (uintptr_t)mr;
            g_cvm_mm_slots[i].size  = ULEXEC_CVM_MM_SIZE;
            g_cvm_mm_slots[i].owner = 0xFFFFFFFFU;
            ulexec_cvm_mm_recount_locked();
            midx = i;
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_cvm_mm_lock, sm);
    if (midx < 0) {
        raw_syscall(U_NR_munmap, mr, (long)ULEXEC_CVM_MM_SIZE, 0, 0, 0, 0);
        return 0U;
    }
    u_cvm_stack_t *ss = (u_cvm_stack_t *)(uintptr_t)mr;
    ss->ss_sp    = (uint8_t *)(uintptr_t)mr + 4096U;
    ss->ss_flags = 0;
    ss->ss_size  = ULEXEC_CVM_ALT_SIZE;
    *out_mm    = (void *)(uintptr_t)mr;
    *out_mm_sz = ULEXEC_CVM_MM_SIZE;
    return (uintptr_t)ss;
}

void ulexec_cvm_altstack_commit(int slot, void *mm, size_t mm_sz, long clone_ret) {
    if (slot >= 0 && slot < ULEXEC_CVM_ALT_SLOTS) {
        uint32_t owner = (clone_ret > 0) ? (uint32_t)clone_ret : 0U;
        u_atomic_store32_rel(&g_cvm_slot_owner[slot], owner);
    } else if (mm != NULL) {
        uintptr_t base = (uintptr_t)mm;
        int do_unmap = (clone_ret <= 0) ? 1 : 0;
        uint64_t sm = 0ULL;
        u_pid_spin_lock_sig(&g_cvm_mm_lock, &sm);
        for (int i = 0; i < ULEXEC_CVM_MM_SLOTS; i++) {
            if (g_cvm_mm_slots[i].base == base) {
                if (clone_ret > 0) {
                    g_cvm_mm_slots[i].owner = (uint32_t)clone_ret;
                } else {
                    g_cvm_mm_slots[i].base  = 0U;
                    g_cvm_mm_slots[i].size  = 0U;
                    g_cvm_mm_slots[i].owner = 0U;
                    ulexec_cvm_mm_recount_locked();
                }
                break;
            }
        }
        u_pid_spin_unlock_sig(&g_cvm_mm_lock, sm);
        if (do_unmap) {
            raw_syscall(U_NR_munmap, (long)base, (long)mm_sz, 0, 0, 0, 0);
        }
    }
}

int ulexec_is_cvm_altstack(const void *sp) {
    if (!sp) return 0;
    uintptr_t a = (uintptr_t)sp;
    uintptr_t base = (uintptr_t)g_cvm_altstacks;
    if (a >= base && a < base + sizeof(g_cvm_altstacks)) {
        return 1;
    }
    if (u_atomic_load32_acq(&g_cvm_mm_count) == 0U) return 0;
    int hit = 0;
    uint64_t sm = 0ULL;
    u_pid_spin_lock_sig(&g_cvm_mm_lock, &sm);
    for (int i = 0; i < ULEXEC_CVM_MM_SLOTS; i++) {
        uintptr_t mb = g_cvm_mm_slots[i].base;
        if (mb != 0U && a >= mb && a < mb + g_cvm_mm_slots[i].size) {
            hit = 1;
            break;
        }
    }
    u_pid_spin_unlock_sig(&g_cvm_mm_lock, sm);
    return hit;
}

int ulexec_cvm_altstack_slot(uintptr_t addr, uintptr_t *lo_out, uintptr_t *hi_out) {
    uintptr_t base = (uintptr_t)g_cvm_altstacks;
    if (addr >= base && addr < base + sizeof(g_cvm_altstacks)) {
        size_t idx = (addr - base) / ULEXEC_CVM_ALT_SIZE;
        if (idx < ULEXEC_CVM_ALT_SLOTS) {
            if (lo_out) *lo_out = base + idx * ULEXEC_CVM_ALT_SIZE;
            if (hi_out) *hi_out = base + (idx + 1U) * ULEXEC_CVM_ALT_SIZE;
            return (int)idx;
        }
    }
    return -1;
}

/* =========================================================================
 * String & Memory Primitives
 * ========================================================================= */

size_t u_strlen(const char *s) {
    if (s == NULL) {
        return 0;
    }
    const char *p = s;
    while (*p != '\0') {
        p++;
    }
    return (size_t)(p - s);
}

int u_strcmp(const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (*pa != '\0' && *pa == *pb) {
        pa++;
        pb++;
    }
    return (int)*pa - (int)*pb;
}

int u_strncmp(const char *a, const char *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
        if (pa[i] == '\0') {
            return 0;
        }
    }
    return 0;
}

void *u_memcpy(void *dst, const void *src, size_t n) {
    unsigned char       *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *u_memmove(void *dst, const void *src, size_t n) {
    unsigned char       *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    uintptr_t            du = (uintptr_t)d;
    uintptr_t            su = (uintptr_t)s;

    if (du == su || n == 0) {
        return dst;
    }
    if (du < su) {
        for (size_t i = 0; i < n; i++) {
            d[i] = s[i];
        }
    } else {
        for (size_t i = n; i > 0; i--) {
            d[i - 1] = s[i - 1];
        }
    }
    return dst;
}

void *u_memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    unsigned char  v = (unsigned char)c;
    for (size_t i = 0; i < n; i++) {
        d[i] = v;
    }
    return dst;
}

int u_memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

char *u_strcpy_safe(char *dst, size_t dst_sz, const char *src) {
    if (dst == NULL || dst_sz == 0) {
        return dst;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return dst;
    }
    size_t i = 0;
    while (i + 1 < dst_sz && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    return dst;
}

/* =========================================================================
 * Integer Parsing & Formatting
 * ========================================================================= */

int u_parse_int(const char *s, int *out) {
    if (s == NULL || out == NULL || *s == '\0') {
        return -U_EINVAL;
    }

    int neg = 0;
    if (*s == '-') {
        neg = 1;
        s++;
    } else if (*s == '+') {
        s++;
    }

    if (*s < '0' || *s > '9') {
        return -U_EINVAL;
    }

    uint64_t limit = neg ? 2147483648ULL : 2147483647ULL;
    uint64_t acc = 0;

    while (*s != '\0') {
        if (*s < '0' || *s > '9') {
            return -U_EINVAL;
        }
        uint64_t digit = (uint64_t)(*s - '0');
        acc = acc * 10ULL + digit;
        if (acc > limit) {
            return -U_ERANGE;
        }
        s++;
    }

    if (neg) {
        if (acc == 2147483648ULL) {
            *out = (-2147483647 - 1);
        } else {
            *out = -(int)acc;
        }
    } else {
        *out = (int)acc;
    }
    return 0;
}

int u_parse_u64(const char *s, uint64_t *out) {
    if (s == NULL || out == NULL || *s == '\0') {
        return -U_EINVAL;
    }
    if (*s == '+') {
        s++;
    }
    if (*s < '0' || *s > '9') {
        return -U_EINVAL;
    }
    uint64_t acc = 0ULL;
    while (*s != '\0') {
        if (*s < '0' || *s > '9') {
            return -U_EINVAL;
        }
        uint64_t digit = (uint64_t)(*s - '0');
        if (acc > (0xffffffffffffffffULL - digit) / 10ULL) {
            return -U_ERANGE;
        }
        acc = acc * 10ULL + digit;
        s++;
    }
    *out = acc;
    return 0;
}

void u_fmt_int(int val, char *buf, size_t buf_sz) {
    if (buf == NULL || buf_sz == 0) {
        return;
    }
    if (buf_sz == 1) {
        buf[0] = '\0';
        return;
    }

    char     tmp[16];
    size_t   tlen = 0;
    int      neg = (val < 0);
    uint32_t mag = neg ? (uint32_t)(-(int64_t)val) : (uint32_t)val;

    if (mag == 0) {
        tmp[tlen++] = '0';
    } else {
        while (mag > 0 && tlen < sizeof(tmp)) {
            tmp[tlen++] = (char)('0' + (mag % 10U));
            mag /= 10U;
        }
    }

    size_t pos = 0;
    if (neg && pos + 1 < buf_sz) {
        buf[pos++] = '-';
    }
    while (tlen > 0 && pos + 1 < buf_sz) {
        buf[pos++] = tmp[--tlen];
    }
    buf[pos] = '\0';
}

void u_fmt_uint(uint32_t val, char *buf, size_t buf_sz) {
    if (buf == NULL || buf_sz == 0) {
        return;
    }
    if (buf_sz == 1) {
        buf[0] = '\0';
        return;
    }

    char   tmp[16];
    size_t tlen = 0;
    if (val == 0U) {
        tmp[tlen++] = '0';
    } else {
        while (val > 0U && tlen < sizeof(tmp)) {
            tmp[tlen++] = (char)('0' + (val % 10U));
            val /= 10U;
        }
    }

    size_t pos = 0;
    while (tlen > 0 && pos + 1 < buf_sz) {
        buf[pos++] = tmp[--tlen];
    }
    buf[pos] = '\0';
}

void u_fmt_u64(uint64_t val, char *buf, size_t buf_sz) {
    if (buf == NULL || buf_sz == 0) {
        return;
    }
    if (buf_sz == 1) {
        buf[0] = '\0';
        return;
    }

    char   tmp[24];
    size_t tlen = 0;
    if (val == 0ULL) {
        tmp[tlen++] = '0';
    } else {
        while (val > 0ULL && tlen < sizeof(tmp)) {
            tmp[tlen++] = (char)('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }

    size_t pos = 0;
    while (tlen > 0 && pos + 1 < buf_sz) {
        buf[pos++] = tmp[--tlen];
    }
    buf[pos] = '\0';
}

/* =========================================================================
 * Low-Level Stderr Logging & Fatal Exit
 * ========================================================================= */

static void write_stderr_all(const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        long r = raw_syscall(U_NR_write, 2, (long)(buf + off), (long)(len - off), 0, 0, 0);
        if (r > 0) {
            off += (size_t)r;
        } else if (r == -U_EINTR) {
            continue;
        } else {
            break;
        }
    }
}

void u_log(const char *msg) {
    if (msg == NULL) {
        return;
    }
    size_t len = u_strlen(msg);
    if (len > 0) {
        write_stderr_all(msg, len);
    }
}

void u_log_hex(const char *prefix, uint64_t val) {
    static const char hex[] = "0123456789abcdef";
    char              line[256];
    char              hbuf[19];

    hbuf[0] = '0';
    hbuf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        hbuf[2 + i] = hex[(val >> ((15 - i) * 4)) & 0xFU];
    }
    hbuf[18] = '\n';

    size_t plen = prefix ? u_strlen(prefix) : 0;
    if (plen + sizeof(hbuf) <= sizeof(line)) {
        if (plen > 0) {
            u_memcpy(line, prefix, plen);
        }
        u_memcpy(line + plen, hbuf, sizeof(hbuf));
        write_stderr_all(line, plen + sizeof(hbuf));
    } else {
        if (plen > 0) {
            write_stderr_all(prefix, plen);
        }
        write_stderr_all(hbuf, sizeof(hbuf));
    }
}

void u_die(const char *msg, int code) {
    if (msg != NULL && msg[0] != '\0') {
        size_t len = u_strlen(msg);
        write_stderr_all(msg, len);
        if (msg[len - 1] != '\n') {
            write_stderr_all("\n", 1);
        }
    }
    raw_syscall(U_NR_exit_group, (long)code, 0, 0, 0, 0, 0);
    for (;;) {
        raw_syscall(U_NR_exit, (long)code, 0, 0, 0, 0, 0);
        u_cpu_trap();
    }
}

/* =========================================================================
 * Compiler-Implicit Standard Memory Symbols (freestanding -O2 requirement)
 * ========================================================================= */

void *memcpy(void *dst, const void *src, size_t n) {
    return u_memcpy(dst, src, n);
}

void *memmove(void *dst, const void *src, size_t n) {
    return u_memmove(dst, src, n);
}

void *memset(void *dst, int c, size_t n) {
    return u_memset(dst, c, n);
}

int memcmp(const void *a, const void *b, size_t n) {
    return u_memcmp(a, b, n);
}

void u_sync_icache(uintptr_t start, uintptr_t end) {
    if (end <= start) {
        return;
    }
#if defined(__aarch64__)
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xFU);
    uint64_t iline = 4ULL << (ctr & 0xFU);
    if (dline == 0ULL) {
        dline = 64ULL;
    }
    if (iline == 0ULL) {
        iline = 64ULL;
    }
    for (uint64_t addr = (uint64_t)start & ~(dline - 1ULL);
         addr < (uint64_t)end; addr += dline) {
        __asm__ volatile("dc cvau, %0" :: "r"(addr) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (uint64_t addr = (uint64_t)start & ~(iline - 1ULL);
         addr < (uint64_t)end; addr += iline) {
        __asm__ volatile("ic ivau, %0" :: "r"(addr) : "memory");
    }
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
#elif defined(__arm__)
    raw_syscall(U_ARM_NR_cacheflush, (long)start, (long)end, 0, 0, 0, 0);
#else
    /* x86_64 has coherent I/D caches. */
    (void)start;
    (void)end;
#endif
}

void u_stat_to_statx(const struct u_stat *st, u_statx_t *stx) {
    u_memset(stx, 0, sizeof(*stx));
    stx->stx_mask            = U_STATX_BASIC_STATS;
    stx->stx_blksize         = (uint32_t)st->st_blksize;
    stx->stx_attributes      = 0ULL;
    stx->stx_nlink           = (uint32_t)st->st_nlink;
    stx->stx_uid             = st->st_uid;
    stx->stx_gid             = st->st_gid;
    stx->stx_mode            = (uint16_t)st->st_mode;
    stx->stx_ino             = st->st_ino;
    stx->stx_size            = (uint64_t)st->st_size;
    stx->stx_blocks          = (uint64_t)st->st_blocks;
    stx->stx_attributes_mask = 0ULL;
#if defined(__arm__)
    stx->stx_atime.tv_sec    = (int64_t)(int32_t)st->st_atime;
    stx->stx_mtime.tv_sec    = (int64_t)(int32_t)st->st_mtime;
    stx->stx_ctime.tv_sec    = (int64_t)(int32_t)st->st_ctime;
#else
    stx->stx_atime.tv_sec    = (int64_t)st->st_atime;
    stx->stx_mtime.tv_sec    = (int64_t)st->st_mtime;
    stx->stx_ctime.tv_sec    = (int64_t)st->st_ctime;
#endif
    stx->stx_atime.tv_nsec   = (uint32_t)st->st_atime_nsec;
    stx->stx_mtime.tv_nsec   = (uint32_t)st->st_mtime_nsec;
    stx->stx_ctime.tv_nsec   = (uint32_t)st->st_ctime_nsec;
    stx->stx_rdev_major      = u_dev_major(st->st_rdev);
    stx->stx_rdev_minor      = u_dev_minor(st->st_rdev);
    stx->stx_dev_major       = u_dev_major(st->st_dev);
    stx->stx_dev_minor       = u_dev_minor(st->st_dev);
}

#if defined(__arm__)
void __aeabi_memcpy(void *dst, const void *src, size_t n) { u_memcpy(dst, src, n); }
void __aeabi_memcpy4(void *dst, const void *src, size_t n) { u_memcpy(dst, src, n); }
void __aeabi_memcpy8(void *dst, const void *src, size_t n) { u_memcpy(dst, src, n); }
void __aeabi_memmove(void *dst, const void *src, size_t n) { u_memmove(dst, src, n); }
void __aeabi_memmove4(void *dst, const void *src, size_t n) { u_memmove(dst, src, n); }
void __aeabi_memmove8(void *dst, const void *src, size_t n) { u_memmove(dst, src, n); }
void __aeabi_memset(void *dst, size_t n, int c) { u_memset(dst, c, n); }
void __aeabi_memset4(void *dst, size_t n, int c) { u_memset(dst, c, n); }
void __aeabi_memset8(void *dst, size_t n, int c) { u_memset(dst, c, n); }
void __aeabi_memclr(void *dst, size_t n) { u_memset(dst, 0, n); }
void __aeabi_memclr4(void *dst, size_t n) { u_memset(dst, 0, n); }
void __aeabi_memclr8(void *dst, size_t n) { u_memset(dst, 0, n); }

/* Freestanding ARM EABI 32/64-bit div/mod helpers (no hardware udiv required). */
__attribute__((used))
static void u_divmod64_helper(uint32_t nlo, uint32_t nhi,
                              uint32_t dlo, uint32_t dhi,
                              uint32_t out[4]) {
    uint64_t num = ((uint64_t)nhi << 32) | (uint64_t)nlo;
    uint64_t den = ((uint64_t)dhi << 32) | (uint64_t)dlo;
    uint64_t q = 0;
    uint64_t r = 0;
    if (den != 0) {
        for (int i = 63; i >= 0; i--) {
            r = (r << 1) | ((num >> i) & 1ULL);
            if (r >= den) {
                r -= den;
                q |= (1ULL << i);
            }
        }
    }
    out[0] = (uint32_t)q;
    out[1] = (uint32_t)(q >> 32);
    out[2] = (uint32_t)r;
    out[3] = (uint32_t)(r >> 32);
}

__attribute__((naked)) void __aeabi_uldivmod(void) {
    __asm__ volatile(
        "push {lr}\n\t"
        "sub  sp, sp, #20\n\t"
        "add  r12, sp, #4\n\t"
        "str  r12, [sp]\n\t"
        "bl   u_divmod64_helper\n\t"
        "ldmib sp, {r0, r1, r2, r3}\n\t"
        "add  sp, sp, #20\n\t"
        "pop  {pc}\n\t"
    );
}

__attribute__((used))
static void u_udivmod32_helper(uint32_t num, uint32_t den, uint32_t out[2]) {
    uint32_t q = 0;
    uint32_t r = 0;
    if (den != 0) {
        for (int i = 31; i >= 0; i--) {
            r = (r << 1) | ((num >> i) & 1U);
            if (r >= den) {
                r -= den;
                q |= (1U << i);
            }
        }
    }
    out[0] = q;
    out[1] = r;
}

uint32_t __aeabi_uidiv(uint32_t num, uint32_t den) {
    uint32_t out[2];
    u_udivmod32_helper(num, den, out);
    return out[0];
}

__attribute__((naked)) void __aeabi_uidivmod(void) {
    __asm__ volatile(
        "push {lr}\n\t"
        "sub  sp, sp, #12\n\t"
        "mov  r2, sp\n\t"
        "bl   u_udivmod32_helper\n\t"
        "ldmia sp, {r0, r1}\n\t"
        "add  sp, sp, #12\n\t"
        "pop  {pc}\n\t"
    );
}

int32_t __aeabi_idiv(int32_t num, int32_t den) {
    uint32_t un = (num < 0) ? (uint32_t)(-(int64_t)num) : (uint32_t)num;
    uint32_t ud = (den < 0) ? (uint32_t)(-(int64_t)den) : (uint32_t)den;
    uint32_t out[2];
    u_udivmod32_helper(un, ud, out);
    int neg = ((num < 0) ^ (den < 0));
    return neg ? -(int32_t)out[0] : (int32_t)out[0];
}
#endif
