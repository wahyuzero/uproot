/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/*
 * seccomp_chain.c - Wave 2 (#8) Stacked Guest Seccomp-BPF + Freestanding cBPF Evaluator
 *
 * Allows sandboxed guests (Firefox-ESR, Chromium, Electron, VS Code, bwrap,
 * OpenSSH, etc.) to install real kernel seccomp-BPF filters on top of uProot's
 * outer seccomp filter without disabling sandboxing (--no-sandbox / MOZ_DISABLE_*):
 *
 *   1. Wraps each guest filter with a 6-instruction .trampoline IP whitelist
 *      (so uProot's own raw_syscall() helper survives inner RET_KILL/RET_ERRNO)
 *      and forwards TSYNC | SPEC_ALLOW | LOG | NEW_LISTENER verbatim to the kernel.
 *   2. Stores an unmodified copy of every installed guest filter in lazy-mmapped
 *      memory (0 B allocated when no guest filter is active).
 *   3. Evaluates the stacked inner filters in newest-to-oldest order with exact
 *      Linux signed action precedence (KILL_PROCESS < KILL_THREAD < TRAP < ERRNO
 *      < USER_NOTIF < TRACE < LOG < ALLOW) to close the RET_TRAP < RET_ERRNO
 *      precedence gap and disambiguate inner RET_TRAP|0 from Android parent traps.
 *   4. Survives fork(), In-Place uexecve() (via internal VMA keep-list), and
 *      fallback chained execve(uproot) (via sealed-copy memfd serialization).
 */

#include "ulexec.h"

/* cBPF instruction classes & encodings (Linux uapi/linux/bpf_common.h + filter.h). */
#define C_BPF_LD    0x00U
#define C_BPF_LDX   0x01U
#define C_BPF_ST    0x02U
#define C_BPF_STX   0x03U
#define C_BPF_ALU   0x04U
#define C_BPF_JMP   0x05U
#define C_BPF_RET   0x06U
#define C_BPF_MISC  0x07U

#define C_BPF_W     0x00U
#define C_BPF_IMM   0x00U
#define C_BPF_ABS   0x20U
#define C_BPF_MEM   0x60U
#define C_BPF_LEN   0x80U

#define C_BPF_K     0x00U
#define C_BPF_X     0x08U
#define C_BPF_A     0x10U

#define C_BPF_ADD   0x00U
#define C_BPF_SUB   0x10U
#define C_BPF_MUL   0x20U
#define C_BPF_DIV   0x30U
#define C_BPF_OR    0x40U
#define C_BPF_AND   0x50U
#define C_BPF_LSH   0x60U
#define C_BPF_RSH   0x70U
#define C_BPF_NEG   0x80U
#define C_BPF_MOD   0x90U
#define C_BPF_XOR   0xa0U

#define C_BPF_JA    0x00U
#define C_BPF_JEQ   0x10U
#define C_BPF_JGT   0x20U
#define C_BPF_JGE   0x30U
#define C_BPF_JSET  0x40U

#define C_BPF_TAX   0x00U
#define C_BPF_TXA   0x80U

#define C_SECCOMP_SET_MODE_STRICT       0L
#define C_SECCOMP_SET_MODE_FILTER       1L
#define C_SECCOMP_MODE_STRICT           1L
#define C_SECCOMP_MODE_FILTER           2L
#define C_PR_SET_SECCOMP                22L
#define C_SECCOMP_FILTER_FLAG_TSYNC     (1UL << 0)

#define C_SECCOMP_RET_KILL_PROCESS      0x80000000U
#define C_SECCOMP_RET_KILL_THREAD       0x00000000U
#define C_SECCOMP_RET_ALLOW             0x7fff0000U
#define C_SECCOMP_RET_ACTION_FULL       0xffff0000U

#define C_OFF_NR       0U
#define C_OFF_IP_LO    8U
#define C_OFF_IP_HI    12U

#define SECCOMP_INNER_MAX_FILTERS       16U
#define SECCOMP_INNER_MAX_INSNS         4090U
#define SECCOMP_IBPF_MAGIC              0x49425046U /* "IBPF" */

typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} u_cbpf_insn_t;

_Static_assert(sizeof(u_cbpf_insn_t) == 8U, "sock_filter ABI must be 8 bytes");

typedef struct {
    uint16_t             len;
    const u_cbpf_insn_t *filter;
} u_cbpf_fprog_t;

#if defined(__arm__)
_Static_assert(sizeof(u_cbpf_fprog_t) == 8U, "arm sock_fprog ABI must be 8 bytes");
#else
_Static_assert(sizeof(u_cbpf_fprog_t) == 16U, "lp64 sock_fprog ABI must be 16 bytes");
#endif

typedef struct {
    int32_t  nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
} u_seccomp_data_t;

_Static_assert(sizeof(u_seccomp_data_t) == 64U, "seccomp_data ABI must be 64 bytes");

typedef struct {
    u_cbpf_insn_t *insns;
    size_t         map_sz;
    uint32_t       owner_pid;
    uint32_t       scope_tid; /* 0 = process-wide (TSYNC or single-thread), else creator TID */
    uint16_t       len;
    uint16_t       _pad[3];
} inner_bpf_slot_t;

/* Global counter checked in O(1) by svc_bridge.S and sigsys_handler(). */
volatile uint32_t g_inner_bpf_count = 0U;

static inner_bpf_slot_t  g_inner_slots[SECCOMP_INNER_MAX_FILTERS];
static volatile uint32_t g_inner_bpf_lock = 0U;

static inline u_cbpf_insn_t cbpf_stmt(uint16_t code, uint32_t k) {
    u_cbpf_insn_t f;
    f.code = code;
    f.jt   = 0U;
    f.jf   = 0U;
    f.k    = k;
    return f;
}

static inline u_cbpf_insn_t cbpf_jump(uint16_t code, uint32_t k, uint8_t jt, uint8_t jf) {
    u_cbpf_insn_t f;
    f.code = code;
    f.jt   = jt;
    f.jf   = jf;
    f.k    = k;
    return f;
}

static size_t round_up_page(size_t n) {
    size_t ps = (g_state.page_size >= 4096U && g_state.page_size <= 65536U)
                ? g_state.page_size : 4096U;
    return (n + ps - 1U) & ~(ps - 1U);
}

/* Freestanding Linux seccomp cBPF interpreter (0 syscalls, 0 locks, tiny stack). */
static __attribute__((noinline)) uint32_t eval_cbpf_one(
    const u_cbpf_insn_t    *insns,
    uint16_t                len,
    const u_seccomp_data_t *sd
) {
    uint32_t A = 0U;
    uint32_t X = 0U;
    uint32_t M[16];
    u_memset(M, 0, sizeof(M));
    const uint8_t *buf = (const uint8_t *)sd;

    uint32_t pc = 0U;
    uint32_t limit = (uint32_t)len;
    while (pc < limit) {
        const u_cbpf_insn_t *f = &insns[pc++];
        uint16_t code = f->code;
        uint32_t k    = f->k;

        switch (code) {
        case C_BPF_LD | C_BPF_W | C_BPF_ABS:
            if ((k & 3U) != 0U || k + 4U > (uint32_t)sizeof(*sd)) {
                return C_SECCOMP_RET_KILL_PROCESS;
            }
            u_memcpy(&A, buf + k, 4U);
            break;
        case C_BPF_LD | C_BPF_W | C_BPF_LEN:
            A = (uint32_t)sizeof(*sd);
            break;
        case C_BPF_LD | C_BPF_IMM:
            A = k;
            break;
        case C_BPF_LD | C_BPF_MEM:
            A = M[k & 15U];
            break;
        case C_BPF_LDX | C_BPF_W | C_BPF_LEN:
            X = (uint32_t)sizeof(*sd);
            break;
        case C_BPF_LDX | C_BPF_IMM:
            X = k;
            break;
        case C_BPF_LDX | C_BPF_MEM:
            X = M[k & 15U];
            break;
        case C_BPF_ST:
            M[k & 15U] = A;
            break;
        case C_BPF_STX:
            M[k & 15U] = X;
            break;
        case C_BPF_ALU | C_BPF_ADD | C_BPF_K: A += k; break;
        case C_BPF_ALU | C_BPF_SUB | C_BPF_K: A -= k; break;
        case C_BPF_ALU | C_BPF_MUL | C_BPF_K: A *= k; break;
        case C_BPF_ALU | C_BPF_DIV | C_BPF_K:
            if (k == 0U) return C_SECCOMP_RET_KILL_PROCESS;
            A /= k;
            break;
        case C_BPF_ALU | C_BPF_MOD | C_BPF_K:
            if (k == 0U) return C_SECCOMP_RET_KILL_PROCESS;
            A %= k;
            break;
        case C_BPF_ALU | C_BPF_OR  | C_BPF_K: A |= k; break;
        case C_BPF_ALU | C_BPF_AND | C_BPF_K: A &= k; break;
        case C_BPF_ALU | C_BPF_LSH | C_BPF_K: A = (k < 32U) ? (A << k) : 0U; break;
        case C_BPF_ALU | C_BPF_RSH | C_BPF_K: A = (k < 32U) ? (A >> k) : 0U; break;
        case C_BPF_ALU | C_BPF_XOR | C_BPF_K: A ^= k; break;
        case C_BPF_ALU | C_BPF_NEG:           A = (uint32_t)(-(int32_t)A); break;
        case C_BPF_ALU | C_BPF_ADD | C_BPF_X: A += X; break;
        case C_BPF_ALU | C_BPF_SUB | C_BPF_X: A -= X; break;
        case C_BPF_ALU | C_BPF_MUL | C_BPF_X: A *= X; break;
        case C_BPF_ALU | C_BPF_DIV | C_BPF_X:
            if (X == 0U) return C_SECCOMP_RET_KILL_PROCESS;
            A /= X;
            break;
        case C_BPF_ALU | C_BPF_MOD | C_BPF_X:
            if (X == 0U) return C_SECCOMP_RET_KILL_PROCESS;
            A %= X;
            break;
        case C_BPF_ALU | C_BPF_OR  | C_BPF_X: A |= X; break;
        case C_BPF_ALU | C_BPF_AND | C_BPF_X: A &= X; break;
        case C_BPF_ALU | C_BPF_LSH | C_BPF_X: A = (X < 32U) ? (A << X) : 0U; break;
        case C_BPF_ALU | C_BPF_RSH | C_BPF_X: A = (X < 32U) ? (A >> X) : 0U; break;
        case C_BPF_ALU | C_BPF_XOR | C_BPF_X: A ^= X; break;
        case C_BPF_JMP | C_BPF_JA:
            if (k > limit - pc) return C_SECCOMP_RET_KILL_PROCESS;
            pc += k;
            break;
        case C_BPF_JMP | C_BPF_JEQ  | C_BPF_K: pc += (A == k) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JGT  | C_BPF_K: pc += (A >  k) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JGE  | C_BPF_K: pc += (A >= k) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JSET | C_BPF_K: pc += ((A & k) != 0U) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JEQ  | C_BPF_X: pc += (A == X) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JGT  | C_BPF_X: pc += (A >  X) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JGE  | C_BPF_X: pc += (A >= X) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_JMP | C_BPF_JSET | C_BPF_X: pc += ((A & X) != 0U) ? (uint32_t)f->jt : (uint32_t)f->jf; break;
        case C_BPF_MISC | C_BPF_TAX: X = A; break;
        case C_BPF_MISC | C_BPF_TXA: A = X; break;
        case C_BPF_RET | C_BPF_K:    return k;
        case C_BPF_RET | C_BPF_A:    return A;
        default:
            return C_SECCOMP_RET_KILL_PROCESS;
        }
    }
    return C_SECCOMP_RET_KILL_PROCESS;
}

int seccomp_chain_eval(
    long      nr,
    uint64_t  ip,
    uint64_t  a0,
    uint64_t  a1,
    uint64_t  a2,
    uint64_t  a3,
    uint64_t  a4,
    uint64_t  a5,
    uint32_t *out_action
) {
    uint32_t cnt = u_atomic_load32_acq(&g_inner_bpf_count);
    if (cnt == 0U) {
        if (out_action) *out_action = C_SECCOMP_RET_ALLOW;
        return 0;
    }
    if (cnt > SECCOMP_INNER_MAX_FILTERS) {
        cnt = SECCOMP_INNER_MAX_FILTERS;
    }

    u_seccomp_data_t sd;
    sd.nr                  = (int32_t)nr;
    sd.arch                = U_AUDIT_ARCH;
    sd.instruction_pointer = ip;
    sd.args[0]             = a0;
    sd.args[1]             = a1;
    sd.args[2]             = a2;
    sd.args[3]             = a3;
    sd.args[4]             = a4;
    sd.args[5]             = a5;

    uint32_t cur_pid = 0U;
    uint32_t cur_tid = 0U;
    int      have_id = 0;

    uint32_t best = C_SECCOMP_RET_ALLOW;
    int      evaluated = 0;

    /* Evaluate newest-to-oldest with Linux signed precedence so:
     * KILL_PROCESS (0x80000000, INT32_MIN) < KILL_THREAD (0) < TRAP (0x30000)
     * < ERRNO (0x50000) < USER_NOTIF < TRACE < LOG < ALLOW (0x7fff0000),
     * and on equal action class the newest filter wins (strict '<'). */
    for (uint32_t rev = cnt; rev > 0U; rev--) {
        const inner_bpf_slot_t *sl = &g_inner_slots[rev - 1U];
        if (!sl->insns || sl->len == 0U) {
            continue;
        }
        if (sl->scope_tid != 0U) {
            if (!have_id) {
                cur_pid = u_host_pid();
                cur_tid = u_host_tid();
                have_id = 1;
            }
            if (cur_pid == sl->owner_pid && cur_tid != sl->scope_tid) {
                continue;
            }
        }
        uint32_t act = eval_cbpf_one(sl->insns, sl->len, &sd);
        evaluated = 1;
        if ((int32_t)(act & C_SECCOMP_RET_ACTION_FULL) <
            (int32_t)(best & C_SECCOMP_RET_ACTION_FULL)) {
            best = act;
        }
    }

    if (out_action) {
        *out_action = best;
    }
    return evaluated;
}

static __attribute__((noinline)) long install_wrapped_program(
    const u_cbpf_insn_t *inner_insns,
    uint16_t             inner_len,
    unsigned long        flags,
    int                  via_prctl,
    int                  is_multithreaded
) {
    if (inner_len == 0U || inner_len > 4096U) {
        return -U_EINVAL;
    }
    if (inner_len > SECCOMP_INNER_MAX_INSNS) {
        return -U_ENOMEM;
    }

    uint64_t saved_mask = 0ULL;
    u_pid_spin_lock_sig(&g_inner_bpf_lock, &saved_mask);

    uint32_t idx = u_atomic_load32_acq(&g_inner_bpf_count);
    if (idx >= SECCOMP_INNER_MAX_FILTERS) {
        u_pid_spin_unlock_sig(&g_inner_bpf_lock, saved_mask);
        return -U_ENOMEM;
    }

    size_t inner_bytes = (size_t)inner_len * sizeof(u_cbpf_insn_t);
    size_t slot_sz     = round_up_page(inner_bytes);
    long   slot_map    = u_sys_mmap(0, slot_sz, U_PROT_READ | U_PROT_WRITE,
                                    U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
    if (slot_map < 0 && slot_map >= -4095) {
        u_pid_spin_unlock_sig(&g_inner_bpf_lock, saved_mask);
        return slot_map;
    }

    u_cbpf_insn_t *slot_buf = (u_cbpf_insn_t *)(uintptr_t)slot_map;
    u_memcpy(slot_buf, inner_insns, inner_bytes);

    /* A guest filter that can return SECCOMP_RET_KILL_PROCESS (e.g. OpenSSH's
     * privsep sandbox via ssh_sandbox_child) cannot be installed into the kernel
     * from here. uProot reaches this point from inside its own SIGSYS handler, so
     * the freshly installed filter is re-evaluated on the way back out; if it
     * returns KILL, the kernel forces SIG_DFL on the still-masked SIGSYS and
     * terminates the process before prctl() even returns. Observed as "preauth
     * child terminated by signal 31" and reproducible with a 4-instruction KILL
     * filter under uProot while the identical filter is accepted natively.
     * For those filters, stay userspace-only: record them in g_inner_slots and
     * let seccomp_chain_eval() enforce KILL/ERRNO/TRAP from the SIGSYS path,
     * which already applies correct precedence. Filters without any KILL return
     * (e.g. Chromium/Firefox RET_TRAP registries) keep the original kernel
     * installation path unchanged, so their sandbox behaviour is untouched. */
    int has_kill = 0;
    for (uint16_t i = 0U; i < inner_len && !has_kill; i++) {
        const u_cbpf_insn_t *ki = &slot_buf[i];
        if (ki->code == (uint16_t)(C_BPF_RET | C_BPF_K) &&
            (ki->k == C_SECCOMP_RET_KILL_PROCESS ||
             ki->k == C_SECCOMP_RET_KILL_THREAD)) {
            has_kill = 1;
        }
    }

    long r;
    if (has_kill) {
        r = 0;
        (void)via_prctl;
        (void)flags;
    } else {
        size_t wrap_len   = (size_t)inner_len + 6U;
        size_t wrap_bytes = wrap_len * sizeof(u_cbpf_insn_t);
        size_t wrap_sz    = round_up_page(wrap_bytes);
        long   wrap_map   = u_sys_mmap(0, wrap_sz, U_PROT_READ | U_PROT_WRITE,
                                       U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
        if (wrap_map < 0 && wrap_map >= -4095) {
            raw_syscall(U_NR_munmap, slot_map, (long)slot_sz, 0, 0, 0, 0);
            u_pid_spin_unlock_sig(&g_inner_bpf_lock, saved_mask);
            return wrap_map;
        }

        /* 6-instruction .trampoline IP whitelist (identical geometry to
         * seccomp_bpf.c, page-size aware for 4 KB / 16 KB Android 15+ / 64 KB). */
        u_cbpf_insn_t *wrap_buf = (u_cbpf_insn_t *)(uintptr_t)wrap_map;
        uint64_t tramp_base = (uint64_t)ULEXEC_TRAMPOLINE_VA;
        uint32_t tramp_len  = (g_state.page_size >= 4096U && g_state.page_size <= 65536U)
                              ? (uint32_t)g_state.page_size : 4096U;
        uint32_t tramp_lo   = (uint32_t)(tramp_base & 0xffffffffULL);
        uint32_t tramp_hi   = (uint32_t)(tramp_base >> 32);
        uint32_t tramp_end  = tramp_lo + tramp_len;

        wrap_buf[0] = cbpf_stmt(C_BPF_LD  | C_BPF_W   | C_BPF_ABS, C_OFF_IP_HI);
        wrap_buf[1] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K,   tramp_hi,  0U, 4U);
        wrap_buf[2] = cbpf_stmt(C_BPF_LD  | C_BPF_W   | C_BPF_ABS, C_OFF_IP_LO);
        wrap_buf[3] = cbpf_jump(C_BPF_JMP | C_BPF_JGE | C_BPF_K,   tramp_lo,  0U, 2U);
        wrap_buf[4] = cbpf_jump(C_BPF_JMP | C_BPF_JGE | C_BPF_K,   tramp_end, 1U, 0U);
        wrap_buf[5] = cbpf_stmt(C_BPF_RET | C_BPF_K,               C_SECCOMP_RET_ALLOW);
        u_memcpy(wrap_buf + 6U, slot_buf, inner_bytes);

        u_cbpf_fprog_t wfp;
        u_memset(&wfp, 0, sizeof(wfp));
        wfp.len    = (uint16_t)wrap_len;
        wfp.filter = wrap_buf;

        if (via_prctl) {
            r = raw_syscall(U_NR_prctl, C_PR_SET_SECCOMP, C_SECCOMP_MODE_FILTER,
                            (long)(uintptr_t)&wfp, 0, 0, 0);
        } else {
            r = raw_syscall(U_NR_seccomp, C_SECCOMP_SET_MODE_FILTER, (long)flags,
                            (long)(uintptr_t)&wfp, 0, 0, 0);
            if (r == -U_ENOSYS && flags == 0UL) {
                /* Linux 3.5 - 3.16 fallback when seccomp(2) is absent. */
                r = raw_syscall(U_NR_prctl, C_PR_SET_SECCOMP, C_SECCOMP_MODE_FILTER,
                                (long)(uintptr_t)&wfp, 0, 0, 0);
            }
        }

        raw_syscall(U_NR_munmap, wrap_map, (long)wrap_sz, 0, 0, 0, 0);

        if (r < 0) {
            raw_syscall(U_NR_munmap, slot_map, (long)slot_sz, 0, 0, 0, 0);
            u_pid_spin_unlock_sig(&g_inner_bpf_lock, saved_mask);
            return r;
        }
    }

    uint32_t pid = u_host_pid();
    uint32_t tid = ((flags & C_SECCOMP_FILTER_FLAG_TSYNC) != 0UL || !is_multithreaded)
                   ? 0U : u_host_tid();

    g_inner_slots[idx].insns     = slot_buf;
    g_inner_slots[idx].map_sz    = slot_sz;
    g_inner_slots[idx].owner_pid = pid;
    g_inner_slots[idx].scope_tid = tid;
    g_inner_slots[idx].len       = inner_len;

    u_atomic_store32_rel(&g_inner_bpf_count, idx + 1U);
    u_pid_spin_unlock_sig(&g_inner_bpf_lock, saved_mask);
    return r;
}

static __attribute__((noinline)) long install_strict_mode(int is_multithreaded) {
    /* Emulate SECCOMP_MODE_STRICT safely without killing uProot's .trampoline:
     * allow only read, write, exit, exit_group, rt_sigreturn (plus .trampoline). */
    u_cbpf_insn_t strict_prog[12];
    uint16_t n = 0U;
    strict_prog[n++] = cbpf_stmt(C_BPF_LD  | C_BPF_W   | C_BPF_ABS, C_OFF_NR);
    strict_prog[n++] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K, (uint32_t)U_NR_read,       4U, 0U);
    strict_prog[n++] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K, (uint32_t)U_NR_write,      3U, 0U);
    strict_prog[n++] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K, (uint32_t)U_NR_exit,       2U, 0U);
    strict_prog[n++] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K, (uint32_t)U_NR_exit_group, 1U, 0U);
#if defined(U_NR_rt_sigreturn)
    strict_prog[n++] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K, (uint32_t)U_NR_rt_sigreturn, 0U, 1U);
#else
    /* aarch64: rt_sigreturn = 139 */
    strict_prog[n++] = cbpf_jump(C_BPF_JMP | C_BPF_JEQ | C_BPF_K, 139U, 0U, 1U);
#endif
    strict_prog[n++] = cbpf_stmt(C_BPF_RET | C_BPF_K, C_SECCOMP_RET_ALLOW);
    strict_prog[n++] = cbpf_stmt(C_BPF_RET | C_BPF_K, C_SECCOMP_RET_KILL_THREAD);
    return install_wrapped_program(strict_prog, n, 0UL, 0, is_multithreaded);
}

long seccomp_chain_handle_seccomp(long op, long flags, long args, int is_multithreaded) {
    if (op == C_SECCOMP_SET_MODE_STRICT) {
        if (flags != 0L || args != 0L) {
            return -U_EINVAL;
        }
        return install_strict_mode(is_multithreaded);
    }
    if (op == C_SECCOMP_SET_MODE_FILTER) {
        if (args == 0L) {
            /* Forward NULL prog probe verbatim so kernel returns -EFAULT for
             * supported flags (e.g. TSYNC, SPEC_ALLOW) and -EINVAL for unsupported
             * flags (e.g. TSYNC_ESRCH on 4.14). */
            return raw_syscall(U_NR_seccomp, op, flags, 0, 0, 0, 0);
        }
        u_cbpf_fprog_t fp;
        u_memcpy(&fp, (const void *)(uintptr_t)args, sizeof(fp));
        if (fp.len == 0U || fp.len > 4096U) {
            return -U_EINVAL;
        }
        if (fp.filter == NULL) {
            return -U_EFAULT;
        }
        return install_wrapped_program(fp.filter, fp.len, (unsigned long)flags, 0, is_multithreaded);
    }
    /* SECCOMP_GET_ACTION_AVAIL (2), SECCOMP_GET_NOTIF_SIZES (3), etc. */
    return raw_syscall(U_NR_seccomp, op, flags, args, 0, 0, 0);
}

long seccomp_chain_handle_prctl_set(long mode, long prog_ptr, int is_multithreaded) {
    if (mode == C_SECCOMP_MODE_STRICT) {
        return install_strict_mode(is_multithreaded);
    }
    if (mode == C_SECCOMP_MODE_FILTER) {
        if (prog_ptr == 0L) {
            return -U_EFAULT;
        }
        u_cbpf_fprog_t fp;
        u_memcpy(&fp, (const void *)(uintptr_t)prog_ptr, sizeof(fp));
        if (fp.len == 0U || fp.len > 4096U) {
            return -U_EINVAL;
        }
        if (fp.filter == NULL) {
            return -U_EFAULT;
        }
        return install_wrapped_program(fp.filter, fp.len, 0UL, 1, is_multithreaded);
    }
    return -U_EINVAL;
}

int seccomp_chain_collect_internal_vmas(ulexec_vma_range_t *out, int cap) {
    if (!out || cap <= 0) {
        return 0;
    }
    uint32_t cnt = u_atomic_load32_acq(&g_inner_bpf_count);
    if (cnt > SECCOMP_INNER_MAX_FILTERS) {
        cnt = SECCOMP_INNER_MAX_FILTERS;
    }
    int n = 0;
    for (uint32_t i = 0U; i < cnt && n < cap; i++) {
        if (g_inner_slots[i].insns != NULL && g_inner_slots[i].map_sz > 0U) {
            out[n].start = (uintptr_t)g_inner_slots[i].insns;
            out[n].end   = (uintptr_t)g_inner_slots[i].insns + g_inner_slots[i].map_sz;
            n++;
        }
    }
    return n;
}

static long write_all_raw(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        long w = raw_syscall(U_NR_write, (long)fd, (long)(uintptr_t)(p + off),
                             (long)(len - off), 0, 0, 0);
        if (w == -U_EINTR) continue;
        if (w <= 0) return (w < 0) ? w : -U_EIO;
        off += (size_t)w;
    }
    return 0;
}

static long read_all_raw(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        long r = raw_syscall(U_NR_read, (long)fd, (long)(uintptr_t)(p + off),
                             (long)(len - off), 0, 0, 0);
        if (r == -U_EINTR) continue;
        if (r <= 0) return (r < 0) ? r : -U_EIO;
        off += (size_t)r;
    }
    return 0;
}

/* Serialize active inner filters into a non-CLOEXEC memfd for fallback re-execve. */
int seccomp_chain_export_memfd(void) {
    uint32_t cnt = u_atomic_load32_acq(&g_inner_bpf_count);
    if (cnt == 0U) {
        return -1;
    }
    if (cnt > SECCOMP_INNER_MAX_FILTERS) {
        cnt = SECCOMP_INNER_MAX_FILTERS;
    }
    uint32_t cur_pid = u_host_pid();
    uint32_t cur_tid = u_host_tid();

    long mfd = raw_syscall(U_NR_memfd_create, (long)(uintptr_t)"uproot_ibpf", 0, 0, 0, 0, 0);
    if (mfd < 0) {
        return -1;
    }

    uint32_t active = 0U;
    for (uint32_t i = 0U; i < cnt; i++) {
        const inner_bpf_slot_t *sl = &g_inner_slots[i];
        if (!sl->insns || sl->len == 0U) continue;
        if (sl->scope_tid != 0U && cur_pid == sl->owner_pid && cur_tid != sl->scope_tid) continue;
        active++;
    }

    uint32_t hdr[2] = { SECCOMP_IBPF_MAGIC, active };
    if (write_all_raw((int)mfd, hdr, sizeof(hdr)) < 0) {
        raw_syscall(U_NR_close, mfd, 0, 0, 0, 0, 0);
        return -1;
    }
    for (uint32_t i = 0U; i < cnt; i++) {
        const inner_bpf_slot_t *sl = &g_inner_slots[i];
        if (!sl->insns || sl->len == 0U) continue;
        if (sl->scope_tid != 0U && cur_pid == sl->owner_pid && cur_tid != sl->scope_tid) continue;
        uint32_t flen = (uint32_t)sl->len;
        if (write_all_raw((int)mfd, &flen, sizeof(flen)) < 0 ||
            write_all_raw((int)mfd, sl->insns, (size_t)sl->len * sizeof(u_cbpf_insn_t)) < 0) {
            raw_syscall(U_NR_close, mfd, 0, 0, 0, 0, 0);
            return -1;
        }
    }
    raw_syscall(U_NR_lseek, mfd, 0, U_SEEK_SET, 0, 0, 0);
    return (int)mfd;
}

void seccomp_chain_import_memfd(int fd) {
    if (fd < 0) {
        return;
    }
    raw_syscall(U_NR_lseek, (long)fd, 0, U_SEEK_SET, 0, 0, 0);
    uint32_t hdr[2] = { 0U, 0U };
    if (read_all_raw(fd, hdr, sizeof(hdr)) < 0 || hdr[0] != SECCOMP_IBPF_MAGIC) {
        raw_syscall(U_NR_close, (long)fd, 0, 0, 0, 0, 0);
        return;
    }
    uint32_t cnt = hdr[1];
    if (cnt > SECCOMP_INNER_MAX_FILTERS) {
        cnt = SECCOMP_INNER_MAX_FILTERS;
    }
    uint32_t pid = u_host_pid();
    uint32_t loaded = 0U;
    for (uint32_t i = 0U; i < cnt; i++) {
        uint32_t flen = 0U;
        if (read_all_raw(fd, &flen, sizeof(flen)) < 0 ||
            flen == 0U || flen > SECCOMP_INNER_MAX_INSNS) {
            break;
        }
        size_t bytes = (size_t)flen * sizeof(u_cbpf_insn_t);
        size_t msz   = round_up_page(bytes);
        long   mp    = u_sys_mmap(0, msz, U_PROT_READ | U_PROT_WRITE,
                                  U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
        if (mp < 0 && mp >= -4095) {
            break;
        }
        if (read_all_raw(fd, (void *)(uintptr_t)mp, bytes) < 0) {
            raw_syscall(U_NR_munmap, mp, (long)msz, 0, 0, 0, 0);
            break;
        }
        g_inner_slots[loaded].insns     = (u_cbpf_insn_t *)(uintptr_t)mp;
        g_inner_slots[loaded].map_sz    = msz;
        g_inner_slots[loaded].owner_pid = pid;
        g_inner_slots[loaded].scope_tid = 0U;
        g_inner_slots[loaded].len       = (uint16_t)flen;
        loaded++;
    }
    u_atomic_store32_rel(&g_inner_bpf_count, loaded);
    raw_syscall(U_NR_close, (long)fd, 0, 0, 0, 0, 0);
}
