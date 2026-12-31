/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * uaccess.c - Zero-syscall, zero-FD, lock-safe exception-table (extable)
 * guest memory access + virtualized SIGSEGV/SIGBUS/SIGSYS signal state.
 */

#include "ulexec.h"

extern const char __uproot_img_start[];
extern const char __uproot_img_end[];
extern const char __uproot_tramp_start[];
extern const char __uproot_tramp_end[];

#if defined(__aarch64__)
#define UACCESS_UCTX_REGS_OFF     184U
#define UACCESS_UCTX_SIGMASK_OFF  40U
#define UACCESS_ARM64_REG_SP      31U
#elif defined(__x86_64__)
#define UACCESS_UCTX_GREGS_OFF    40U
#define UACCESS_UCTX_SIGMASK_OFF  296U
#define UACCESS_X64_REG_RSP       15U
#define UACCESS_X64_REG_RIP       16U
#elif defined(__arm__)
#define UACCESS_UCTX_SC_OFF       20U
#define UACCESS_UCTX_SIGMASK_OFF  104U
#define UACCESS_ARM_SC_SP         16U
#define UACCESS_ARM_SC_PC         18U
#endif

#define UACCESS_SIGBUS       7
#define UACCESS_SIGKILL      9
#define UACCESS_SIGSEGV      11
#define UACCESS_SIGSTOP      19
#define UACCESS_SIGSYS       31

#define UACCESS_SA_SIGINFO   0x00000004UL
#define UACCESS_SA_RESTORER  0x04000000UL
#define UACCESS_SA_ONSTACK   0x08000000UL
#define UACCESS_SA_NODEFER   0x40000000UL
#define UACCESS_SA_RESETHAND 0x80000000UL

#define UACCESS_SEGV_BUS_MASK ((1ULL << (UACCESS_SIGSEGV - 1)) | (1ULL << (UACCESS_SIGBUS - 1)))
#define UACCESS_UNCATCHABLE   ((1ULL << (UACCESS_SIGSYS - 1))  | \
                               (1ULL << (UACCESS_SIGKILL - 1)) | \
                               (1ULL << (UACCESS_SIGSTOP - 1)))

/* =========================================================================
 * 1. Three-Arch Pure-ASM Leaf Extable Primitives (0-syscall, 0-FD, 0-frame)
 * ========================================================================= */

extern int  uaccess_copy_from_raw(void *dst, uintptr_t src, size_t len);
extern int  uaccess_copy_to_raw(uintptr_t dst, const void *src, size_t len);
extern long uaccess_cstr_raw(char *dst, size_t cap, uintptr_t src);
extern long uaccess_strnlen_raw(uintptr_t src, size_t max_len);

extern const char uaccess_copy_from_start[];
extern const char uaccess_copy_from_end[];
extern const char uaccess_copy_from_fixup[];

extern const char uaccess_copy_to_start[];
extern const char uaccess_copy_to_end[];
extern const char uaccess_copy_to_fixup[];

extern const char uaccess_cstr_start[];
extern const char uaccess_cstr_end[];
extern const char uaccess_cstr_fixup[];

extern const char uaccess_strnlen_start[];
extern const char uaccess_strnlen_end[];
extern const char uaccess_strnlen_fixup[];

#if defined(__aarch64__)
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".global uaccess_copy_from_raw\n"
    ".global uaccess_copy_from_start\n"
    ".global uaccess_copy_from_end\n"
    ".global uaccess_copy_from_fixup\n"
    ".type uaccess_copy_from_raw, %function\n"
    "uaccess_copy_from_raw:\n"
    "  hint #34\n"
    "  cbz x2, 2f\n"
    "uaccess_copy_from_start:\n"
    "1:\n"
    "  ldrb w3, [x1], #1\n"
    "  strb w3, [x0], #1\n"
    "  subs x2, x2, #1\n"
    "  b.ne 1b\n"
    "uaccess_copy_from_end:\n"
    "2:\n"
    "  mov w0, #0\n"
    "  ret\n"
    "uaccess_copy_from_fixup:\n"
    "  mov w0, #-14\n"
    "  ret\n"
    ".size uaccess_copy_from_raw, .-uaccess_copy_from_raw\n"

    ".p2align 2\n"
    ".global uaccess_copy_to_raw\n"
    ".global uaccess_copy_to_start\n"
    ".global uaccess_copy_to_end\n"
    ".global uaccess_copy_to_fixup\n"
    ".type uaccess_copy_to_raw, %function\n"
    "uaccess_copy_to_raw:\n"
    "  hint #34\n"
    "  cbz x2, 2f\n"
    "uaccess_copy_to_start:\n"
    "1:\n"
    "  ldrb w3, [x1], #1\n"
    "  strb w3, [x0], #1\n"
    "  subs x2, x2, #1\n"
    "  b.ne 1b\n"
    "uaccess_copy_to_end:\n"
    "2:\n"
    "  mov w0, #0\n"
    "  ret\n"
    "uaccess_copy_to_fixup:\n"
    "  mov w0, #-14\n"
    "  ret\n"
    ".size uaccess_copy_to_raw, .-uaccess_copy_to_raw\n"

    ".p2align 2\n"
    ".global uaccess_cstr_raw\n"
    ".global uaccess_cstr_start\n"
    ".global uaccess_cstr_end\n"
    ".global uaccess_cstr_fixup\n"
    ".type uaccess_cstr_raw, %function\n"
    "uaccess_cstr_raw:\n"
    "  hint #34\n"
    "  mov x3, #0\n"
    "uaccess_cstr_start:\n"
    "1:\n"
    "  ldrb w4, [x2, x3]\n"
    "  strb w4, [x0, x3]\n"
    "  cbz w4, 2f\n"
    "  add x3, x3, #1\n"
    "  cmp x3, x1\n"
    "  b.lo 1b\n"
    "uaccess_cstr_end:\n"
    "  sub x1, x1, #1\n"
    "  strb wzr, [x0, x1]\n"
    "  mov x0, #-36\n"
    "  ret\n"
    "2:\n"
    "  mov x0, x3\n"
    "  ret\n"
    "uaccess_cstr_fixup:\n"
    "  mov x0, #-14\n"
    "  ret\n"
    ".size uaccess_cstr_raw, .-uaccess_cstr_raw\n"

    ".p2align 2\n"
    ".global uaccess_strnlen_raw\n"
    ".global uaccess_strnlen_start\n"
    ".global uaccess_strnlen_end\n"
    ".global uaccess_strnlen_fixup\n"
    ".type uaccess_strnlen_raw, %function\n"
    "uaccess_strnlen_raw:\n"
    "  hint #34\n"
    "  mov x2, #0\n"
    "  cbz x1, 2f\n"
    "uaccess_strnlen_start:\n"
    "1:\n"
    "  ldrb w3, [x0, x2]\n"
    "  cbz w3, 2f\n"
    "  add x2, x2, #1\n"
    "  cmp x2, x1\n"
    "  b.lo 1b\n"
    "uaccess_strnlen_end:\n"
    "2:\n"
    "  mov x0, x2\n"
    "  ret\n"
    "uaccess_strnlen_fixup:\n"
    "  mov x0, #-14\n"
    "  ret\n"
    ".size uaccess_strnlen_raw, .-uaccess_strnlen_raw\n"
);
#elif defined(__x86_64__)
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".global uaccess_copy_from_raw\n"
    ".global uaccess_copy_from_start\n"
    ".global uaccess_copy_from_end\n"
    ".global uaccess_copy_from_fixup\n"
    ".type uaccess_copy_from_raw, @function\n"
    "uaccess_copy_from_raw:\n"
    "  test %rdx, %rdx\n"
    "  jz 2f\n"
    "uaccess_copy_from_start:\n"
    "1:\n"
    "  movb (%rsi), %al\n"
    "  movb %al, (%rdi)\n"
    "  inc %rsi\n"
    "  inc %rdi\n"
    "  dec %rdx\n"
    "  jnz 1b\n"
    "uaccess_copy_from_end:\n"
    "2:\n"
    "  xor %eax, %eax\n"
    "  ret\n"
    "uaccess_copy_from_fixup:\n"
    "  mov $-14, %eax\n"
    "  ret\n"
    ".size uaccess_copy_from_raw, .-uaccess_copy_from_raw\n"

    ".p2align 4\n"
    ".global uaccess_copy_to_raw\n"
    ".global uaccess_copy_to_start\n"
    ".global uaccess_copy_to_end\n"
    ".global uaccess_copy_to_fixup\n"
    ".type uaccess_copy_to_raw, @function\n"
    "uaccess_copy_to_raw:\n"
    "  test %rdx, %rdx\n"
    "  jz 2f\n"
    "uaccess_copy_to_start:\n"
    "1:\n"
    "  movb (%rsi), %al\n"
    "  movb %al, (%rdi)\n"
    "  inc %rsi\n"
    "  inc %rdi\n"
    "  dec %rdx\n"
    "  jnz 1b\n"
    "uaccess_copy_to_end:\n"
    "2:\n"
    "  xor %eax, %eax\n"
    "  ret\n"
    "uaccess_copy_to_fixup:\n"
    "  mov $-14, %eax\n"
    "  ret\n"
    ".size uaccess_copy_to_raw, .-uaccess_copy_to_raw\n"

    ".p2align 4\n"
    ".global uaccess_cstr_raw\n"
    ".global uaccess_cstr_start\n"
    ".global uaccess_cstr_end\n"
    ".global uaccess_cstr_fixup\n"
    ".type uaccess_cstr_raw, @function\n"
    "uaccess_cstr_raw:\n"
    "  xor %rcx, %rcx\n"
    "uaccess_cstr_start:\n"
    "1:\n"
    "  movb (%rdx,%rcx,1), %al\n"
    "  movb %al, (%rdi,%rcx,1)\n"
    "  test %al, %al\n"
    "  jz 2f\n"
    "  inc %rcx\n"
    "  cmp %rsi, %rcx\n"
    "  jb 1b\n"
    "uaccess_cstr_end:\n"
    "  movb $0, -1(%rdi,%rsi,1)\n"
    "  mov $-36, %rax\n"
    "  ret\n"
    "2:\n"
    "  mov %rcx, %rax\n"
    "  ret\n"
    "uaccess_cstr_fixup:\n"
    "  mov $-14, %rax\n"
    "  ret\n"
    ".size uaccess_cstr_raw, .-uaccess_cstr_raw\n"

    ".p2align 4\n"
    ".global uaccess_strnlen_raw\n"
    ".global uaccess_strnlen_start\n"
    ".global uaccess_strnlen_end\n"
    ".global uaccess_strnlen_fixup\n"
    ".type uaccess_strnlen_raw, @function\n"
    "uaccess_strnlen_raw:\n"
    "  xor %rcx, %rcx\n"
    "  test %rsi, %rsi\n"
    "  jz 2f\n"
    "uaccess_strnlen_start:\n"
    "1:\n"
    "  movb (%rdi,%rcx,1), %al\n"
    "  test %al, %al\n"
    "  jz 2f\n"
    "  inc %rcx\n"
    "  cmp %rsi, %rcx\n"
    "  jb 1b\n"
    "uaccess_strnlen_end:\n"
    "2:\n"
    "  mov %rcx, %rax\n"
    "  ret\n"
    "uaccess_strnlen_fixup:\n"
    "  mov $-14, %rax\n"
    "  ret\n"
    ".size uaccess_strnlen_raw, .-uaccess_strnlen_raw\n"
);
#elif defined(__arm__)
__asm__(
    ".text\n"
    ".arm\n"
    ".p2align 2\n"
    ".global uaccess_copy_from_raw\n"
    ".global uaccess_copy_from_start\n"
    ".global uaccess_copy_from_end\n"
    ".global uaccess_copy_from_fixup\n"
    ".type uaccess_copy_from_raw, %function\n"
    "uaccess_copy_from_raw:\n"
    "  cmp r2, #0\n"
    "  beq 2f\n"
    "uaccess_copy_from_start:\n"
    "1:\n"
    "  ldrb r3, [r1], #1\n"
    "  strb r3, [r0], #1\n"
    "  subs r2, r2, #1\n"
    "  bne 1b\n"
    "uaccess_copy_from_end:\n"
    "2:\n"
    "  mov r0, #0\n"
    "  bx lr\n"
    "uaccess_copy_from_fixup:\n"
    "  mvn r0, #13\n"
    "  bx lr\n"
    ".size uaccess_copy_from_raw, .-uaccess_copy_from_raw\n"

    ".p2align 2\n"
    ".global uaccess_copy_to_raw\n"
    ".global uaccess_copy_to_start\n"
    ".global uaccess_copy_to_end\n"
    ".global uaccess_copy_to_fixup\n"
    ".type uaccess_copy_to_raw, %function\n"
    "uaccess_copy_to_raw:\n"
    "  cmp r2, #0\n"
    "  beq 2f\n"
    "uaccess_copy_to_start:\n"
    "1:\n"
    "  ldrb r3, [r1], #1\n"
    "  strb r3, [r0], #1\n"
    "  subs r2, r2, #1\n"
    "  bne 1b\n"
    "uaccess_copy_to_end:\n"
    "2:\n"
    "  mov r0, #0\n"
    "  bx lr\n"
    "uaccess_copy_to_fixup:\n"
    "  mvn r0, #13\n"
    "  bx lr\n"
    ".size uaccess_copy_to_raw, .-uaccess_copy_to_raw\n"

    ".p2align 2\n"
    ".global uaccess_cstr_raw\n"
    ".global uaccess_cstr_start\n"
    ".global uaccess_cstr_end\n"
    ".global uaccess_cstr_fixup\n"
    ".type uaccess_cstr_raw, %function\n"
    "uaccess_cstr_raw:\n"
    "  mov r3, #0\n"
    "uaccess_cstr_start:\n"
    "1:\n"
    "  ldrb r12, [r2, r3]\n"
    "  strb r12, [r0, r3]\n"
    "  cmp r12, #0\n"
    "  beq 2f\n"
    "  add r3, r3, #1\n"
    "  cmp r3, r1\n"
    "  blo 1b\n"
    "uaccess_cstr_end:\n"
    "  sub r1, r1, #1\n"
    "  mov r12, #0\n"
    "  strb r12, [r0, r1]\n"
    "  mvn r0, #35\n"
    "  bx lr\n"
    "2:\n"
    "  mov r0, r3\n"
    "  bx lr\n"
    "uaccess_cstr_fixup:\n"
    "  mvn r0, #13\n"
    "  bx lr\n"
    ".size uaccess_cstr_raw, .-uaccess_cstr_raw\n"

    ".p2align 2\n"
    ".global uaccess_strnlen_raw\n"
    ".global uaccess_strnlen_start\n"
    ".global uaccess_strnlen_end\n"
    ".global uaccess_strnlen_fixup\n"
    ".type uaccess_strnlen_raw, %function\n"
    "uaccess_strnlen_raw:\n"
    "  mov r2, #0\n"
    "  cmp r1, #0\n"
    "  beq 2f\n"
    "uaccess_strnlen_start:\n"
    "1:\n"
    "  ldrb r3, [r0, r2]\n"
    "  cmp r3, #0\n"
    "  beq 2f\n"
    "  add r2, r2, #1\n"
    "  cmp r2, r1\n"
    "  blo 1b\n"
    "uaccess_strnlen_end:\n"
    "2:\n"
    "  mov r0, r2\n"
    "  bx lr\n"
    "uaccess_strnlen_fixup:\n"
    "  mvn r0, #13\n"
    "  bx lr\n"
    ".size uaccess_strnlen_raw, .-uaccess_strnlen_raw\n"
);
#endif

/* =========================================================================
 * 2. Virtualized Signal State
 * ========================================================================= */

static volatile uint32_t     g_sigact_lock = 0U;
static u_kernel_sigaction_t  g_guest_sigsys_act;
static u_kernel_sigaction_t  g_guest_segv_act;
static u_kernel_sigaction_t  g_guest_bus_act;
static volatile uint32_t     g_guest_sigsys_installed = 0U;
static volatile uint64_t     g_guest_caught_sigmask = 0ULL;
static volatile uint32_t     g_segv_bus_possibly_blocked = 0U;

/* Per-internal-altstack nested guest-signal (top, floor) stack. When a guest
 * signal handler runs on uProot's static altstack, uaccess_altstack_guest_enter
 * pushes a narrowed ceiling (top) below the outer sigsys_handler frame, and
 * uaccess_altstack_reconcile records the exact guest SP (floor = uctx->sp) on
 * SIGSYS entry (cleared on SIGSYS exit). u_safe_copy_to_user() permits writes
 * ONLY within [floor, top], blocking overwrites of live SIGSYS rt_sigframe /
 * sigsys_handler frames below guest_sp and any middle/outer frames above top. */
#define UACCESS_ALTSTACK_MAX_DEPTH 32U
#define UACCESS_BMASK_TID_SLOTS    64
#define UACCESS_BMASK_TOTAL_SLOTS  (ULEXEC_INTERNAL_ALTSTACK_SLOTS + UACCESS_BMASK_TID_SLOTS)

typedef struct {
    volatile uintptr_t top;
    volatile uintptr_t floor;
} uaccess_altstack_frame_t;
typedef struct {
    volatile uint32_t        depth;
    uaccess_altstack_frame_t frames[UACCESS_ALTSTACK_MAX_DEPTH];
} uaccess_altstack_slot_t;

typedef struct {
    uint64_t  mask;
    uintptr_t guard_sp;
    uint32_t  sig_depth;
} uaccess_bmask_frame_t;
typedef struct {
    volatile uint32_t     tid;
    volatile uint32_t     depth;
    volatile uint32_t     sig_depth;
    uaccess_bmask_frame_t frames[UACCESS_ALTSTACK_MAX_DEPTH];
} uaccess_bmask_slot_t;

volatile uint32_t              g_uaccess_altstack_active = 0U;
static uaccess_altstack_slot_t g_altstack_slots[ULEXEC_INTERNAL_ALTSTACK_SLOTS];
static volatile uint32_t       g_uaccess_tid_bmask_bits[2];
static uaccess_bmask_slot_t    g_bmask_slots[UACCESS_BMASK_TOTAL_SLOTS];

static inline uint64_t uaccess_guest_sigmask_from_uctx(const void *uctx) {
    uint64_t m = 0ULL;
    u_memcpy(&m, (const uint8_t *)uctx + UACCESS_UCTX_SIGMASK_OFF, sizeof(m));
    m &= ~UACCESS_UNCATCHABLE;
    return m;
}

static inline void uaccess_tid_bmask_set_bit(int tid_idx, int set) {
    unsigned int word = (unsigned int)tid_idx >> 5U;
    uint32_t bit = 1U << ((unsigned int)tid_idx & 31U);
    for (;;) {
        uint32_t cur = u_atomic_load32_acq(&g_uaccess_tid_bmask_bits[word]);
        uint32_t nxt = set ? (cur | bit) : (cur & ~bit);
        if (nxt == cur || u_atomic_cas32(&g_uaccess_tid_bmask_bits[word], cur, nxt) == cur) {
            break;
        }
    }
}

static __attribute__((noinline)) int uaccess_bmask_find_slot(uintptr_t sp, int create) {
    int aidx = sigsys_internal_altstack_slot(sp, NULL, NULL);
    if (aidx >= 0 && aidx < ULEXEC_INTERNAL_ALTSTACK_SLOTS) {
        return aidx;
    }
    uint32_t b0 = u_atomic_load32_acq(&g_uaccess_tid_bmask_bits[0]);
    uint32_t b1 = u_atomic_load32_acq(&g_uaccess_tid_bmask_bits[1]);
    if (!create && (b0 | b1) == 0U) {
        return -1;
    }
    uint32_t my_tid = u_host_tid();
    if (my_tid == 0U) {
        return -1;
    }
    for (int k = 0; k < UACCESS_BMASK_TID_SLOTS; k++) {
        uint32_t word = (k < 32) ? b0 : b1;
        if ((word & (1U << (unsigned int)(k & 31))) == 0U) {
            continue;
        }
        int idx = ULEXEC_INTERNAL_ALTSTACK_SLOTS + k;
        if (u_atomic_load32_acq(&g_bmask_slots[idx].tid) == my_tid) {
            return idx;
        }
    }
    if (!create) {
        return -1;
    }
    for (int k = 0; k < UACCESS_BMASK_TID_SLOTS; k++) {
        int idx = ULEXEC_INTERNAL_ALTSTACK_SLOTS + k;
        if (u_atomic_cas32(&g_bmask_slots[idx].tid, 0U, my_tid) == 0U) {
            u_atomic_store32_rel(&g_bmask_slots[idx].depth, 0U);
            u_atomic_store32_rel(&g_bmask_slots[idx].sig_depth, 0U);
            uaccess_tid_bmask_set_bit(k, 1);
            return idx;
        }
    }
    long my_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
    if (my_pid > 0) {
        for (int k = 0; k < UACCESS_BMASK_TID_SLOTS; k++) {
            int idx = ULEXEC_INTERNAL_ALTSTACK_SLOTS + k;
            uint32_t stid = u_atomic_load32_acq(&g_bmask_slots[idx].tid);
            if (stid != 0U &&
                raw_syscall(U_NR_tgkill, my_pid, (long)stid, 0, 0, 0, 0) == -U_ESRCH) {
                if (u_atomic_cas32(&g_bmask_slots[idx].tid, stid, my_tid) == stid) {
                    u_atomic_store32_rel(&g_bmask_slots[idx].depth, 0U);
                    u_atomic_store32_rel(&g_bmask_slots[idx].sig_depth, 0U);
                    uaccess_tid_bmask_set_bit(k, 1);
                    return idx;
                }
            }
        }
    }
    return -1;
}

static inline void uaccess_altstack_set_bit(int idx, int set) {
    uint32_t bit = 1U << (unsigned int)idx;
    for (;;) {
        uint32_t cur = u_atomic_load32_acq(&g_uaccess_altstack_active);
        uint32_t nxt = set ? (cur | bit) : (cur & ~bit);
        if (nxt == cur || u_atomic_cas32(&g_uaccess_altstack_active, cur, nxt) == cur) {
            break;
        }
    }
}

__attribute__((noinline)) uaccess_altstack_guard_t uaccess_altstack_guest_enter_ex(
    uintptr_t frame_sp,
    size_t    reserve
) {
    uaccess_altstack_guard_t g;
    g.slot = -1;
    g.prev_depth = 0U;
    uintptr_t lo = 0U, hi = 0U;
    int idx = sigsys_internal_altstack_slot(frame_sp, &lo, &hi);
    if (idx < 0 || idx >= ULEXEC_INTERNAL_ALTSTACK_SLOTS) {
        return g;
    }
    uintptr_t top = (frame_sp >= lo && reserve <= (size_t)(frame_sp - lo))
                    ? (frame_sp - reserve)
                    : lo;
    uaccess_altstack_slot_t *slot = &g_altstack_slots[idx];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    while (d > 0U && top >= __atomic_load_n(&slot->frames[d - 1U].top, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&slot->frames[d - 1U].top, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&slot->frames[d - 1U].floor, 0U, __ATOMIC_RELEASE);
        d--;
    }
    if (d >= UACCESS_ALTSTACK_MAX_DEPTH) {
        /* Fail closed on impossible depth overflow: collapse top slot so no write is allowed. */
        __atomic_store_n(&slot->frames[UACCESS_ALTSTACK_MAX_DEPTH - 1U].top, lo, __ATOMIC_RELEASE);
        __atomic_store_n(&slot->frames[UACCESS_ALTSTACK_MAX_DEPTH - 1U].floor, 0U, __ATOMIC_RELEASE);
        return g;
    }
    __atomic_store_n(&slot->frames[d].top, top, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->frames[d].floor, 0U, __ATOMIC_RELEASE);
    u_atomic_store32_rel(&slot->depth, d + 1U);
    uaccess_altstack_set_bit(idx, 1);
    g.slot = idx;
    g.prev_depth = d;
    return g;
}

__attribute__((noinline)) uaccess_altstack_guard_t uaccess_altstack_guest_enter(uintptr_t frame_sp) {
    return uaccess_altstack_guest_enter_ex(frame_sp, UACCESS_ALTSTACK_CALL_HANDLER_RESERVE);
}

__attribute__((noinline)) void uaccess_altstack_guest_leave(uaccess_altstack_guard_t guard) {
    if (guard.slot < 0 || guard.slot >= ULEXEC_INTERNAL_ALTSTACK_SLOTS) {
        return;
    }
    uaccess_altstack_slot_t *slot = &g_altstack_slots[guard.slot];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    if (d > guard.prev_depth) {
        while (d > guard.prev_depth) {
            d--;
            __atomic_store_n(&slot->frames[d].top, 0U, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->frames[d].floor, 0U, __ATOMIC_RELEASE);
        }
        u_atomic_store32_rel(&slot->depth, guard.prev_depth);
        if (guard.prev_depth == 0U) {
            uaccess_altstack_set_bit(guard.slot, 0);
        }
    }
}

__attribute__((noinline)) void uaccess_altstack_reconcile(const void *uctx) {
    if (!uctx) {
        return;
    }
    uintptr_t lo = 0U, hi = 0U;
    int idx = sigsys_internal_altstack_slot(u_current_sp(), &lo, &hi);
    if (idx < 0 || idx >= ULEXEC_INTERNAL_ALTSTACK_SLOTS) {
        return;
    }
    uaccess_altstack_slot_t *slot = &g_altstack_slots[idx];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d == 0U) {
        return;
    }
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    uintptr_t guest_sp = 0U;
#if defined(__aarch64__)
    const uint64_t *regs = (const uint64_t *)(const void *)((const uint8_t *)uctx + UACCESS_UCTX_REGS_OFF);
    guest_sp = (uintptr_t)regs[UACCESS_ARM64_REG_SP];
#elif defined(__x86_64__)
    const uint64_t *gregs = (const uint64_t *)(const void *)((const uint8_t *)uctx + UACCESS_UCTX_GREGS_OFF);
    guest_sp = (uintptr_t)gregs[UACCESS_X64_REG_RSP];
#elif defined(__arm__)
    const uint32_t *sc = (const uint32_t *)(const void *)((const uint8_t *)uctx + UACCESS_UCTX_SC_OFF);
    guest_sp = (uintptr_t)sc[UACCESS_ARM_SC_SP];
#endif
    uaccess_bmask_slot_t *bslot = &g_bmask_slots[idx];
    if (guest_sp < lo || guest_sp >= hi) {
        while (d > 0U) {
            d--;
            __atomic_store_n(&slot->frames[d].top, 0U, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->frames[d].floor, 0U, __ATOMIC_RELEASE);
        }
        u_atomic_store32_rel(&slot->depth, 0U);
        uaccess_altstack_set_bit(idx, 0);
        u_atomic_store32_rel(&bslot->depth, 0U);
        u_atomic_store32_rel(&bslot->sig_depth, 0U);
        return;
    }
    uint32_t old_d = d;
    while (d > 0U && guest_sp >= __atomic_load_n(&slot->frames[d - 1U].top, __ATOMIC_ACQUIRE)) {
        d--;
        __atomic_store_n(&slot->frames[d].top, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&slot->frames[d].floor, 0U, __ATOMIC_RELEASE);
    }
    u_atomic_store32_rel(&slot->depth, d);
    if (d < old_d) {
        uint32_t bd = u_atomic_load32_acq(&bslot->depth);
        if (bd > UACCESS_ALTSTACK_MAX_DEPTH) {
            bd = UACCESS_ALTSTACK_MAX_DEPTH;
        }
        while (bd > 0U && bslot->frames[bd - 1U].guard_sp <= guest_sp) {
            bd--;
        }
        u_atomic_store32_rel(&bslot->depth, bd);
        if (d == 0U || bd == 0U) {
            u_atomic_store32_rel(&bslot->sig_depth, 0U);
        } else {
            u_atomic_store32_rel(&bslot->sig_depth, bslot->frames[bd - 1U].sig_depth + 1U);
        }
    }
    if (d == 0U) {
        uaccess_altstack_set_bit(idx, 0);
        return;
    }
    __atomic_store_n(&slot->frames[d - 1U].floor, guest_sp, __ATOMIC_RELEASE);
}

__attribute__((noinline)) uaccess_bmask_guard_t uaccess_blocking_mask_push(
    const void *uctx,
    uintptr_t   guard_sp
) {
    uaccess_bmask_guard_t g = uaccess_bmask_guard_none();
    if (!uctx) {
        return g;
    }
    int idx = uaccess_bmask_find_slot(guard_sp, 1);
    if (idx < 0 || idx >= UACCESS_BMASK_TOTAL_SLOTS) {
        return g;
    }
    uaccess_bmask_slot_t *slot = &g_bmask_slots[idx];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    uint32_t old_d = d;
    while (d > 0U && slot->frames[d - 1U].guard_sp <= guard_sp) {
        d--;
    }
    uint32_t cur_sd;
    if (d == 0U) {
        cur_sd = 0U;
        u_atomic_store32_rel(&slot->sig_depth, 0U);
    } else if (d < old_d) {
        cur_sd = slot->frames[d - 1U].sig_depth + 1U;
        u_atomic_store32_rel(&slot->sig_depth, cur_sd);
    } else {
        cur_sd = u_atomic_load32_acq(&slot->sig_depth);
    }
    if (d >= UACCESS_ALTSTACK_MAX_DEPTH) {
        return g;
    }
    slot->frames[d].mask      = uaccess_guest_sigmask_from_uctx(uctx);
    slot->frames[d].guard_sp  = guard_sp;
    slot->frames[d].sig_depth = cur_sd;
    u_atomic_store32_rel(&slot->depth, d + 1U);
    g.slot           = idx;
    g.prev_depth     = d;
    g.prev_sig_depth = cur_sd;
    g.active         = 1U;
    return g;
}

__attribute__((noinline)) void uaccess_blocking_mask_pop(uaccess_bmask_guard_t guard) {
    if (!guard.active || guard.slot < 0 || guard.slot >= UACCESS_BMASK_TOTAL_SLOTS) {
        return;
    }
    uaccess_bmask_slot_t *slot = &g_bmask_slots[guard.slot];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    if (d > guard.prev_depth) {
        u_atomic_store32_rel(&slot->depth, guard.prev_depth);
        u_atomic_store32_rel(&slot->sig_depth, guard.prev_sig_depth);
    }
    if (guard.slot >= ULEXEC_INTERNAL_ALTSTACK_SLOTS && guard.prev_depth == 0U) {
        int tid_idx = guard.slot - ULEXEC_INTERNAL_ALTSTACK_SLOTS;
        uaccess_tid_bmask_set_bit(tid_idx, 0);
        u_atomic_store32_rel(&slot->tid, 0U);
    }
}

static __attribute__((noinline)) long uaccess_raw_syscall_unmasked_mask(
    uint64_t guest_mask,
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    uint64_t hmask = 0ULL;
    uaccess_altstack_guard_t ag = uaccess_altstack_guest_enter_ex(
        u_current_sp(), UACCESS_ALTSTACK_RAW_SYSCALL_RESERVE);
    int restored = (raw_syscall(U_NR_rt_sigprocmask, 2 /* SIG_SETMASK */,
                                (long)(uintptr_t)&guest_mask,
                                (long)(uintptr_t)&hmask, 8, 0, 0) == 0) ? 1 : 0;
    if (!restored) {
        uaccess_altstack_guest_leave(ag);
        return raw_syscall(nr, a0, a1, a2, a3, a4, a5);
    }
    long ret = raw_syscall(nr, a0, a1, a2, a3, a4, a5);
    (void)raw_syscall(U_NR_rt_sigprocmask, 2 /* SIG_SETMASK */,
                      (long)(uintptr_t)&hmask, 0, 8, 0, 0);
    uaccess_altstack_guest_leave(ag);
    return ret;
}

__attribute__((noinline)) long uaccess_raw_syscall_unmasked_uctx(
    const void *uctx,
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    if (!uctx) {
        return raw_syscall(nr, a0, a1, a2, a3, a4, a5);
    }
    return uaccess_raw_syscall_unmasked_mask(
        uaccess_guest_sigmask_from_uctx(uctx), nr, a0, a1, a2, a3, a4, a5);
}

__attribute__((noinline)) long uaccess_raw_syscall_blocking(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5
) {
    uintptr_t sp = u_current_sp();
    int idx = uaccess_bmask_find_slot(sp, 0);
    if (idx < 0 || idx >= UACCESS_BMASK_TOTAL_SLOTS) {
        return raw_syscall(nr, a0, a1, a2, a3, a4, a5);
    }
    uaccess_bmask_slot_t *slot = &g_bmask_slots[idx];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d == 0U) {
        return raw_syscall(nr, a0, a1, a2, a3, a4, a5);
    }
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    uaccess_bmask_frame_t top = slot->frames[d - 1U];
    uint32_t cur_sd = u_atomic_load32_acq(&slot->sig_depth);
    if (sp >= top.guard_sp || cur_sd != top.sig_depth) {
        return raw_syscall(nr, a0, a1, a2, a3, a4, a5);
    }
    u_atomic_store32_rel(&slot->sig_depth, cur_sd + 1U);
    long ret = uaccess_raw_syscall_unmasked_mask(top.mask, nr, a0, a1, a2, a3, a4, a5);
    u_atomic_store32_rel(&slot->sig_depth, cur_sd);
    return ret;
}

__attribute__((noinline)) void uaccess_altstack_syscall_leave(void) {
    uintptr_t lo = 0U, hi = 0U;
    int idx = sigsys_internal_altstack_slot(u_current_sp(), &lo, &hi);
    if (idx < 0 || idx >= ULEXEC_INTERNAL_ALTSTACK_SLOTS) {
        return;
    }
    uaccess_altstack_slot_t *slot = &g_altstack_slots[idx];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    while (d > 0U) {
        d--;
        if (__atomic_load_n(&slot->frames[d].floor, __ATOMIC_ACQUIRE) != 0U) {
            __atomic_store_n(&slot->frames[d].floor, 0U, __ATOMIC_RELEASE);
            return;
        }
    }
}

static __attribute__((noinline)) int uaccess_is_active_guest_altstack_write(
    uintptr_t dst_addr,
    uintptr_t end,
    uintptr_t cur_sp
) {
    if (u_atomic_load32_acq(&g_uaccess_altstack_active) == 0U) {
        return 0;
    }
    uintptr_t lo = 0U, hi = 0U;
    int idx = sigsys_internal_altstack_slot(cur_sp, &lo, &hi);
    if (idx < 0 || idx >= ULEXEC_INTERNAL_ALTSTACK_SLOTS) {
        return 0;
    }
    uaccess_altstack_slot_t *slot = &g_altstack_slots[idx];
    uint32_t d = u_atomic_load32_acq(&slot->depth);
    if (d == 0U) {
        return 0;
    }
    if (d > UACCESS_ALTSTACK_MAX_DEPTH) {
        d = UACCESS_ALTSTACK_MAX_DEPTH;
    }
    while (d > 0U) {
        d--;
        uintptr_t floor = __atomic_load_n(&slot->frames[d].floor, __ATOMIC_ACQUIRE);
        uintptr_t top   = __atomic_load_n(&slot->frames[d].top, __ATOMIC_ACQUIRE);
        if (floor != 0U) {
            if (floor < lo || floor >= top || top > hi) {
                return 0;
            }
            if (cur_sp >= floor) {
                return 0;
            }
            return (dst_addr >= floor && end <= top) ? 1 : 0;
        }
    }
    return 0;
}

#define UACCESS_DEFER_SLOTS 32
typedef struct {
    volatile uint32_t tid;
    volatile uint32_t blocked;
    volatile uint32_t deferred;
} uaccess_defer_slot_t;
static uaccess_defer_slot_t g_uaccess_defer[UACCESS_DEFER_SLOTS];

static __attribute__((noinline)) int uaccess_defer_try_record(int sig) {
    uint32_t my_tid = u_host_tid();
    uint32_t sbit   = 1U << (unsigned int)sig;
    for (int i = 0; i < UACCESS_DEFER_SLOTS; i++) {
        if (u_atomic_load32_acq(&g_uaccess_defer[i].tid) == my_tid &&
            (u_atomic_load32_acq(&g_uaccess_defer[i].blocked) & sbit) != 0U) {
            for (;;) {
                uint32_t cur = u_atomic_load32_acq(&g_uaccess_defer[i].deferred);
                if ((cur & sbit) != 0U) {
                    return 1;
                }
                if (u_atomic_cas32(&g_uaccess_defer[i].deferred, cur, cur | sbit) == cur) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

/* PID-tagged, full-signal-masking spinlock for g_guest_*_act .bss slots.
 * Critical sections ONLY copy 32-byte .bss structs (0 guest derefs), so masking
 * ALL catchable signals INCLUDING SIGSEGV/SIGBUS/SIGUSR1 prevents same-thread
 * self-deadlock while PID-tagging prevents stale lock inheritance across clone. */
static __attribute__((noinline)) void uaccess_sigact_lock(uint64_t *saved_mask) {
    uint64_t block = ~UACCESS_UNCATCHABLE;
    uint64_t prev  = 0ULL;
    (void)raw_syscall(U_NR_rt_sigprocmask, U_SIG_SETMASK,
                      (long)(uintptr_t)&block,
                      (long)(uintptr_t)(saved_mask ? saved_mask : &prev), 8, 0, 0);
    uint32_t my_pid = u_host_pid() & 0x00FFFFFFU;
    if (my_pid == 0U) my_pid = 1U;
    uint32_t cur_gen = u_atomic_load32_acq(&g_state.fork_gen) & 0xFFU;
    uint32_t mine = (cur_gen << 24) | my_pid;
    for (uint32_t spin = 0U; ; spin++) {
        uint32_t cur = u_atomic_cas32(&g_sigact_lock, 0U, mine);
        if (cur == 0U) {
            return;
        }
        uint32_t owner_gen = cur >> 24;
        uint32_t owner_pid = cur & 0x00FFFFFFU;
        if (owner_gen != cur_gen) {
            if (u_atomic_cas32(&g_sigact_lock, cur, mine) == cur) {
                return;
            }
            continue;
        }
        if (owner_pid != my_pid) {
            if (u_atomic_load32_acq(&g_state.clone_vm_shared) == 0U &&
                u_atomic_load32_acq(&g_state.vfork_active) == 0U) {
                if (u_atomic_cas32(&g_sigact_lock, cur, mine) == cur) {
                    return;
                }
                continue;
            }
            if (spin < 64U) {
                if ((spin & 7U) == 7U) {
                    (void)raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
                } else {
                    u_cpu_yield();
                }
                continue;
            }
            if (u_pid_is_dead_or_zombie(owner_pid)) {
                if (u_atomic_cas32(&g_sigact_lock, cur, mine) == cur) {
                    return;
                }
                continue;
            }
            u_timespec_t ts;
            ts.tv_sec  = 0;
            ts.tv_nsec = 100000L;
            (void)raw_syscall(U_NR_nanosleep, (long)(uintptr_t)&ts, 0, 0, 0, 0, 0);
            continue;
        }
        if ((spin & 63U) == 63U) {
            (void)raw_syscall(U_NR_sched_yield, 0, 0, 0, 0, 0, 0);
        } else {
            u_cpu_yield();
        }
    }
}

static __attribute__((noinline)) void uaccess_sigact_unlock(uint64_t saved_mask) {
    u_atomic_store32_rel(&g_sigact_lock, 0U);
    (void)raw_syscall(U_NR_rt_sigprocmask, U_SIG_SETMASK,
                      (long)(uintptr_t)&saved_mask, 0, 8, 0, 0);
}

static inline void uaccess_update_caught_bit(int sig, int caught) {
    if (sig < 1 || sig > 64) {
        return;
    }
    uint64_t bit = 1ULL << (unsigned int)(sig - 1);
    for (;;) {
        uint64_t cur = u_atomic_load64_acq(&g_guest_caught_sigmask);
        uint64_t nxt = caught ? (cur | bit) : (cur & ~bit);
        if (u_atomic_cas64(&g_guest_caught_sigmask, cur, nxt) == cur) {
            break;
        }
    }
}

static inline uint64_t uaccess_ksa_get_mask(const u_kernel_sigaction_t *ksa) {
#if defined(__arm__)
    return (uint64_t)ksa->sa_mask_lo | ((uint64_t)ksa->sa_mask_hi << 32);
#else
    return ksa->sa_mask;
#endif
}

static inline void uaccess_ksa_set_mask(u_kernel_sigaction_t *ksa, uint64_t mask) {
#if defined(__arm__)
    ksa->sa_mask_lo = (uint32_t)mask;
    ksa->sa_mask_hi = (uint32_t)(mask >> 32);
#else
    ksa->sa_mask = mask;
#endif
}

/* Slow path: only called when a guest previously blocked SIGSEGV or SIGBUS.
 * Temporarily unblocks {SIGSEGV, SIGBUS} around the extable instruction so
 * synchronous faults always reach uaccess_fault_handler instead of SIG_DFL kill,
 * while deferring any async SIGSEGV/SIGBUS arriving during the brief window. */
static __attribute__((noinline)) int uaccess_unblock_segv_bus(uint64_t *saved_out, int *slot_out) {
    *slot_out = -1;
    uint64_t cur = 0ULL;
    if (raw_syscall(U_NR_rt_sigprocmask, 0, 0, (long)(uintptr_t)&cur, 8, 0, 0) < 0) {
        return 0;
    }
    uint32_t blk = 0U;
    if ((cur & (1ULL << (UACCESS_SIGSEGV - 1))) != 0ULL) {
        blk |= (1U << UACCESS_SIGSEGV);
    }
    if ((cur & (1ULL << (UACCESS_SIGBUS - 1))) != 0ULL) {
        blk |= (1U << UACCESS_SIGBUS);
    }
    if (blk == 0U) {
        return 0;
    }
    *saved_out = cur;
    uint32_t my_tid = u_host_tid();
    uint32_t claim  = my_tid | 0x80000000U;
    for (int i = 0; i < UACCESS_DEFER_SLOTS; i++) {
        if (u_atomic_cas32(&g_uaccess_defer[i].tid, 0U, claim) == 0U) {
            u_atomic_store32_rel(&g_uaccess_defer[i].blocked, blk);
            u_atomic_store32_rel(&g_uaccess_defer[i].deferred, 0U);
            u_atomic_store32_rel(&g_uaccess_defer[i].tid, my_tid);
            *slot_out = i;
            break;
        }
    }
    uint64_t unb = cur & UACCESS_SEGV_BUS_MASK;
    (void)raw_syscall(U_NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)(uintptr_t)&unb, 0, 8, 0, 0);
    return 1;
}

static __attribute__((noinline)) void uaccess_restore_segv_bus(uint64_t saved, int slot_idx) {
    (void)raw_syscall(U_NR_rt_sigprocmask, 2 /* SIG_SETMASK */, (long)(uintptr_t)&saved, 0, 8, 0, 0);
    if (slot_idx >= 0) {
        uint32_t def = u_atomic_load32_acq(&g_uaccess_defer[slot_idx].deferred);
        u_atomic_store32_rel(&g_uaccess_defer[slot_idx].blocked, 0U);
        u_atomic_store32_rel(&g_uaccess_defer[slot_idx].deferred, 0U);
        u_atomic_store32_rel(&g_uaccess_defer[slot_idx].tid, 0U);
        if (def != 0U) {
            long pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
            long tid = raw_syscall(U_NR_gettid, 0, 0, 0, 0, 0, 0);
            if ((def & (1U << UACCESS_SIGSEGV)) != 0U) {
                (void)raw_syscall(U_NR_tgkill, pid, tid, UACCESS_SIGSEGV, 0, 0, 0);
            }
            if ((def & (1U << UACCESS_SIGBUS)) != 0U) {
                (void)raw_syscall(U_NR_tgkill, pid, tid, UACCESS_SIGBUS, 0, 0, 0);
            }
        }
    }
}

/* =========================================================================
 * 3. Public Fault-Safe Guest Memory Copy API (0-syscall, 0-FD common path)
 * ========================================================================= */

__attribute__((noinline)) int u_safe_copy_from_user(
    void     *dst,
    uintptr_t src_addr,
    size_t    len
) {
    if (len == 0U) {
        return 0;
    }
    if (!dst || src_addr == 0U) {
        return -U_EFAULT;
    }
    if (src_addr + len < src_addr) {
        return -U_EFAULT;
    }
    uint64_t saved = 0ULL;
    int restored = 0;
    int slot_idx = -1;
    if (u_atomic_load32_acq(&g_segv_bus_possibly_blocked) != 0U) {
        restored = uaccess_unblock_segv_bus(&saved, &slot_idx);
    }
    int rc = uaccess_copy_from_raw(dst, src_addr, len);
    if (restored) {
        uaccess_restore_segv_bus(saved, slot_idx);
    }
    return rc;
}

__attribute__((noinline)) int u_safe_copy_to_user(
    uintptr_t   dst_addr,
    const void *src,
    size_t      len
) {
    if (len == 0U) {
        return 0;
    }
    if (!src || dst_addr == 0U) {
        return -U_EFAULT;
    }
    uintptr_t end = dst_addr + len;
    if (end < dst_addr) {
        return -U_EFAULT;
    }
    /* Never allow guest syscalls to write into uProot's own image or trampoline,
     * except a guest signal handler's live stack slice when executing on an
     * internal altstack below the outer sigsys_handler frame. */
    if (dst_addr < (uintptr_t)__uproot_tramp_end && end > (uintptr_t)__uproot_tramp_start) {
        return -U_EFAULT;
    }
    if (dst_addr < (uintptr_t)__uproot_img_end && end > (uintptr_t)__uproot_img_start) {
        if (!uaccess_is_active_guest_altstack_write(dst_addr, end, u_current_sp())) {
            return -U_EFAULT;
        }
    }
    uint64_t saved = 0ULL;
    int restored = 0;
    int slot_idx = -1;
    if (u_atomic_load32_acq(&g_segv_bus_possibly_blocked) != 0U) {
        restored = uaccess_unblock_segv_bus(&saved, &slot_idx);
    }
    int rc = uaccess_copy_to_raw(dst_addr, src, len);
    if (restored) {
        uaccess_restore_segv_bus(saved, slot_idx);
    }
    return rc;
}

__attribute__((noinline)) long u_safe_copy_cstr(
    char     *dst,
    size_t    cap,
    uintptr_t src_addr
) {
    if (!dst || cap == 0U) {
        return -U_EINVAL;
    }
    if (src_addr == 0U) {
        return -U_EFAULT;
    }
    uint64_t saved = 0ULL;
    int restored = 0;
    int slot_idx = -1;
    if (u_atomic_load32_acq(&g_segv_bus_possibly_blocked) != 0U) {
        restored = uaccess_unblock_segv_bus(&saved, &slot_idx);
    }
    long rc = uaccess_cstr_raw(dst, cap, src_addr);
    if (restored) {
        uaccess_restore_segv_bus(saved, slot_idx);
    }
    return rc;
}

__attribute__((noinline)) long u_safe_cstr_len(
    uintptr_t src_addr,
    size_t    max_len
) {
    if (src_addr == 0U) {
        return -U_EFAULT;
    }
    if (max_len == 0U) {
        return 0;
    }
    uint64_t saved = 0ULL;
    int restored = 0;
    int slot_idx = -1;
    if (u_atomic_load32_acq(&g_segv_bus_possibly_blocked) != 0U) {
        restored = uaccess_unblock_segv_bus(&saved, &slot_idx);
    }
    long rc = uaccess_strnlen_raw(src_addr, max_len);
    if (restored) {
        uaccess_restore_segv_bus(saved, slot_idx);
    }
    return rc;
}

__attribute__((noinline)) int u_safe_cstr_eq(uintptr_t user_ptr, const char *lit) {
    if (user_ptr == 0U || !lit) {
        return -U_EFAULT;
    }
    char buf[64];
    size_t l = u_strlen(lit);
    if (l >= sizeof(buf)) {
        return 0;
    }
    long n = u_safe_copy_cstr(buf, sizeof(buf), user_ptr);
    if (n == -U_EFAULT) {
        return -U_EFAULT;
    }
    if (n < 0 || (size_t)n != l) {
        return 0;
    }
    return (u_memcmp(buf, lit, l) == 0) ? 1 : 0;
}

__attribute__((noinline)) int u_safe_probe_read(uintptr_t src_addr, size_t len) {
    char tmp[64];
    while (len > 0U) {
        size_t chunk = (len < sizeof(tmp)) ? len : sizeof(tmp);
        if (u_safe_copy_from_user(tmp, src_addr, chunk) < 0) {
            return -U_EFAULT;
        }
        src_addr += chunk;
        len -= chunk;
    }
    return 0;
}

/* =========================================================================
 * 4. SIGSEGV / SIGBUS Extable Handler + POSIX Guest Handler Chaining
 * ========================================================================= */

static void uaccess_fault_handler(int sig, void *si_p, void *uc_p) {
    int32_t si_code = 1;
    if (si_p != NULL) {
        u_memcpy(&si_code, (const uint8_t *)si_p + 8U, sizeof(si_code));
    }

    if (uc_p != NULL && si_code > 0) {
#if defined(__aarch64__)
        uint64_t *regs = (uint64_t *)((uint8_t *)uc_p + UACCESS_UCTX_REGS_OFF);
        uintptr_t pc = (uintptr_t)regs[32];
#elif defined(__x86_64__)
        uint64_t *gregs = (uint64_t *)((uint8_t *)uc_p + UACCESS_UCTX_GREGS_OFF);
        uintptr_t pc = (uintptr_t)gregs[UACCESS_X64_REG_RIP];
#elif defined(__arm__)
        uint32_t *sc = (uint32_t *)((uint8_t *)uc_p + UACCESS_UCTX_SC_OFF);
        uintptr_t pc = (uintptr_t)sc[UACCESS_ARM_SC_PC];
#endif
        uintptr_t fixup = 0U;
        if (pc >= (uintptr_t)uaccess_copy_from_start && pc < (uintptr_t)uaccess_copy_from_end) {
            fixup = (uintptr_t)uaccess_copy_from_fixup;
        } else if (pc >= (uintptr_t)uaccess_copy_to_start && pc < (uintptr_t)uaccess_copy_to_end) {
            fixup = (uintptr_t)uaccess_copy_to_fixup;
        } else if (pc >= (uintptr_t)uaccess_cstr_start && pc < (uintptr_t)uaccess_cstr_end) {
            fixup = (uintptr_t)uaccess_cstr_fixup;
        } else if (pc >= (uintptr_t)uaccess_strnlen_start && pc < (uintptr_t)uaccess_strnlen_end) {
            fixup = (uintptr_t)uaccess_strnlen_fixup;
        }
        if (fixup != 0U) {
#if defined(__aarch64__)
            regs[32] = (uint64_t)fixup;
#elif defined(__x86_64__)
            gregs[UACCESS_X64_REG_RIP] = (uint64_t)fixup;
#elif defined(__arm__)
            sc[UACCESS_ARM_SC_PC] = (uint32_t)fixup;
#endif
            return;
        }
    }

    if (si_code <= 0 &&
        (sig == UACCESS_SIGSEGV || sig == UACCESS_SIGBUS) &&
        u_atomic_load32_acq(&g_segv_bus_possibly_blocked) != 0U) {
        if (uaccess_defer_try_record(sig)) {
            return;
        }
    }

    /* Non-extable fault: chain to guest's registered SIGSEGV/SIGBUS action. */
    u_kernel_sigaction_t gact;
    uint64_t lock_mask = 0ULL;
    uaccess_sigact_lock(&lock_mask);
    u_kernel_sigaction_t *slot = (sig == UACCESS_SIGSEGV) ? &g_guest_segv_act : &g_guest_bus_act;
    gact = *slot;
    int call_guest = ((uintptr_t)gact.sa_handler_fn > 1U);
    int resethand  = (call_guest && (gact.sa_flags & UACCESS_SA_RESETHAND) != 0U);
    if (resethand) {
        u_memset(slot, 0, sizeof(*slot));
    }
    uint64_t unlock_mask = lock_mask;
    if (call_guest) {
        uint64_t uc_mask = lock_mask;
        if (uc_p != NULL) {
            u_memcpy(&uc_mask, (const uint8_t *)uc_p + UACCESS_UCTX_SIGMASK_OFF, sizeof(uc_mask));
        }
        uint64_t add = uaccess_ksa_get_mask(&gact);
        if ((gact.sa_flags & UACCESS_SA_NODEFER) == 0U && sig >= 1 && sig <= 64) {
            add |= (1ULL << (unsigned int)(sig - 1));
        }
        unlock_mask = (uc_mask | add) & ~UACCESS_UNCATCHABLE;
        if ((unlock_mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
            u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
        }
    }
    uaccess_sigact_unlock(unlock_mask);

    if (resethand) {
        uaccess_update_caught_bit(sig, 0);
    }

    if (call_guest) {
        uaccess_altstack_guard_t ag = uaccess_altstack_guest_enter(u_current_sp());
        gact.sa_handler_fn(sig, si_p, uc_p);
        uaccess_altstack_guest_leave(ag);
        if ((gact.sa_flags & UACCESS_SA_NODEFER) != 0U && sig >= 1 && sig <= 64) {
            uint64_t blk = 1ULL << (unsigned int)(sig - 1);
            (void)raw_syscall(U_NR_rt_sigprocmask, 0 /* SIG_BLOCK */,
                              (long)(uintptr_t)&blk, 0, 8, 0, 0);
        }
        return;
    }

    /* Async SIG_IGN (si_code <= 0): silently ignore. Synchronous fault with SIG_IGN -> SIG_DFL. */
    if ((uintptr_t)gact.sa_handler_fn == 1U) {
        if (si_code <= 0) {
            return;
        }
    }

    /* SIG_DFL: restore kernel SIG_DFL, unblock sig, and terminate via tgkill. */
    u_kernel_sigaction_t dfl;
    u_memset(&dfl, 0, sizeof(dfl));
    (void)raw_syscall(U_NR_rt_sigaction, sig, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
    if (sig >= 1 && sig <= 64) {
        uint64_t unb = 1ULL << (unsigned int)(sig - 1);
        (void)raw_syscall(U_NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)(uintptr_t)&unb, 0, 8, 0, 0);
    }
    long pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = raw_syscall(U_NR_gettid, 0, 0, 0, 0, 0, 0);
    (void)raw_syscall(U_NR_tgkill, pid, tid, sig, 0, 0, 0);
}

int uaccess_install_handlers(void) {
    uint64_t init_mask = 0ULL;
    if (raw_syscall(U_NR_rt_sigprocmask, 0, 0, (long)(uintptr_t)&init_mask, 8, 0, 0) == 0 &&
        (init_mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
        u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
    }
    u_kernel_sigaction_t ksa;
    u_memset(&ksa, 0, sizeof(ksa));
    ksa.sa_handler_fn = uaccess_fault_handler;
#if defined(__aarch64__)
    ksa.sa_flags    = UACCESS_SA_SIGINFO | UACCESS_SA_ONSTACK;
    ksa.sa_restorer = NULL;
#else
    ksa.sa_flags    = UACCESS_SA_SIGINFO | UACCESS_SA_ONSTACK | UACCESS_SA_RESTORER;
    ksa.sa_restorer = ulexec_sigreturn_restorer;
#endif
    long r1 = raw_syscall(U_NR_rt_sigaction, UACCESS_SIGSEGV, (long)(uintptr_t)&ksa, 0, 8, 0, 0);
    if (r1 < 0) {
        return (int)r1;
    }
    long r2 = raw_syscall(U_NR_rt_sigaction, UACCESS_SIGBUS, (long)(uintptr_t)&ksa, 0, 8, 0, 0);
    return (int)r2;
}

__attribute__((noinline)) void uaccess_note_segv_bus_blocked(void) {
    if (u_atomic_load32_acq(&g_segv_bus_possibly_blocked) == 0U) {
        u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
    }
}

/* =========================================================================
 * 5. Virtualized rt_sigaction & rt_sigprocmask
 * ========================================================================= */

__attribute__((noinline)) long uaccess_handle_rt_sigaction(
    int  sig,
    long act_ptr,
    long oldact_ptr,
    long sigsetsize,
    int  is_vfork_child
) {
    if (sig == UACCESS_SIGSYS || sig == UACCESS_SIGSEGV || sig == UACCESS_SIGBUS) {
        if (sigsetsize != 8) {
            return -U_EINVAL;
        }
        u_kernel_sigaction_t new_act;
        if (act_ptr != 0) {
            if (u_safe_copy_from_user(&new_act, (uintptr_t)act_ptr, sizeof(new_act)) < 0) {
                return -U_EFAULT;
            }
        }
        uint64_t lock_mask = 0ULL;
        uaccess_sigact_lock(&lock_mask);
        u_kernel_sigaction_t *slot = (sig == UACCESS_SIGSYS)  ? &g_guest_sigsys_act :
                                     (sig == UACCESS_SIGSEGV) ? &g_guest_segv_act   :
                                                                &g_guest_bus_act;
        u_kernel_sigaction_t prev = *slot;
        uaccess_sigact_unlock(lock_mask);
        if (oldact_ptr != 0) {
            if (u_safe_copy_to_user((uintptr_t)oldact_ptr, &prev, sizeof(prev)) < 0) {
                return -U_EFAULT;
            }
        }
        if (act_ptr != 0 && !is_vfork_child) {
            uaccess_sigact_lock(&lock_mask);
            u_kernel_sigaction_t prev2 = *slot;
            *slot = new_act;
            if (sig == UACCESS_SIGSYS) {
                u_atomic_store32_rel(&g_guest_sigsys_installed,
                                     (new_act.sa_handler_fn != NULL) ? 1U : 0U);
            }
            uaccess_sigact_unlock(lock_mask);
            if (oldact_ptr != 0 && u_memcmp(&prev2, &prev, sizeof(prev)) != 0) {
                (void)u_safe_copy_to_user((uintptr_t)oldact_ptr, &prev2, sizeof(prev2));
            }
            uaccess_update_caught_bit(sig, (uintptr_t)new_act.sa_handler_fn > 1U);
            if ((uaccess_ksa_get_mask(&new_act) & UACCESS_SEGV_BUS_MASK) != 0ULL) {
                u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
            }
        }
        return 0;
    }

    if (act_ptr != 0 && sigsetsize == 8) {
        u_kernel_sigaction_t ksa;
        if (u_safe_copy_from_user(&ksa, (uintptr_t)act_ptr, sizeof(ksa)) < 0) {
            return -U_EFAULT;
        }
        if (sig < 1 || sig > 64 || sig == UACCESS_SIGKILL || sig == UACCESS_SIGSTOP) {
            return -U_EINVAL;
        }
        uint64_t mask = uaccess_ksa_get_mask(&ksa);
        mask &= ~(1ULL << (UACCESS_SIGSYS - 1));
        uaccess_ksa_set_mask(&ksa, mask);
        if ((mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
            u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
        }
        /* If oldact_ptr is provided, verify writability BEFORE mutating kernel disposition. */
        if (oldact_ptr != 0) {
            u_kernel_sigaction_t kold;
            long qr = raw_syscall(U_NR_rt_sigaction, sig, 0, (long)(uintptr_t)&kold, sigsetsize, 0, 0);
            if (qr < 0) {
                return qr;
            }
            if (u_safe_copy_to_user((uintptr_t)oldact_ptr, &kold, sizeof(kold)) < 0) {
                return -U_EFAULT;
            }
        }
        /* Passing stack &ksa to kernel is safe even when act_ptr == oldact_ptr. */
        long ret = raw_syscall(U_NR_rt_sigaction, sig, (long)(uintptr_t)&ksa,
                               oldact_ptr, sigsetsize, 0, 0);
        if (ret == 0 && !is_vfork_child) {
            uaccess_update_caught_bit(sig, (uintptr_t)ksa.sa_handler_fn > 1U);
        }
        return ret;
    }

    return raw_syscall(U_NR_rt_sigaction, sig, act_ptr, oldact_ptr, sigsetsize, 0, 0);
}

__attribute__((noinline)) long uaccess_handle_rt_sigprocmask(
    void *uctx,
    long  how,
    long  set_ptr,
    long  oldset_ptr,
    long  sigsetsize
) {
    if (sigsetsize != 8) {
        return -U_EINVAL;
    }
    uint8_t *uc_mask_ptr = (uint8_t *)uctx + UACCESS_UCTX_SIGMASK_OFF;
    uint64_t cur = 0ULL;
    u_memcpy(&cur, uc_mask_ptr, sizeof(cur));

    uint64_t req = 0ULL;
    if (set_ptr != 0) {
        if (how != 0 && how != 1 && how != 2) {
            return -U_EINVAL;
        }
        if (u_safe_copy_from_user(&req, (uintptr_t)set_ptr, sizeof(req)) < 0) {
            return -U_EFAULT;
        }
    }
    if (oldset_ptr != 0) {
        if (u_safe_copy_to_user((uintptr_t)oldset_ptr, &cur, sizeof(cur)) < 0) {
            return -U_EFAULT;
        }
    }
    if (set_ptr != 0) {
        uint64_t next = cur;
        if (how == 0 /* SIG_BLOCK */) {
            next = (cur | req) & ~UACCESS_UNCATCHABLE;
        } else if (how == 1 /* SIG_UNBLOCK */) {
            next = cur & ~req;
        } else {
            next = req & ~UACCESS_UNCATCHABLE;
        }
        if ((next & UACCESS_SEGV_BUS_MASK) != 0ULL) {
            u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
        }
        u_memcpy(uc_mask_ptr, &next, sizeof(next));
    }
    return 0;
}

__attribute__((noinline)) long uaccess_handle_rt_sigsuspend(
    long mask_ptr,
    long sigsetsize
) {
    if (sigsetsize != 8) {
        return -U_EINVAL;
    }
    uint64_t mask = 0ULL;
    if (u_safe_copy_from_user(&mask, (uintptr_t)mask_ptr, sizeof(mask)) < 0) {
        return -U_EFAULT;
    }
    mask &= ~UACCESS_UNCATCHABLE;
    if ((mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
        u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
    }
    uaccess_altstack_guard_t ag = uaccess_altstack_guest_enter_ex(
        u_current_sp(), UACCESS_ALTSTACK_RAW_SYSCALL_RESERVE);
    long r = raw_syscall(U_NR_rt_sigsuspend, (long)(uintptr_t)&mask, 8, 0, 0, 0, 0);
    uaccess_altstack_guest_leave(ag);
    return r;
}

__attribute__((noinline)) long uaccess_handle_sigmask_wait(
    long        nr,
    const void *uctx,
    long a0, long a1, long a2, long a3, long a4, long a5
) {
    uint64_t gmask = 0ULL;
    if (uctx != NULL) {
        u_memcpy(&gmask, (const uint8_t *)uctx + UACCESS_UCTX_SIGMASK_OFF, sizeof(gmask));
        gmask &= ~UACCESS_UNCATCHABLE;
    }
    if (nr == U_NR_ppoll
#if defined(__arm__)
        || nr == U_NR_ppoll_time64
#endif
    ) {
        uint64_t mask = gmask;
        if (a3 != 0) {
            if (a4 != 8) {
                return -U_EINVAL;
            }
            if (u_safe_copy_from_user(&mask, (uintptr_t)a3, sizeof(mask)) < 0) {
                return -U_EFAULT;
            }
            mask &= ~UACCESS_UNCATCHABLE;
            if ((mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
                u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
            }
        }
        uaccess_altstack_guard_t ag = uaccess_altstack_guest_enter_ex(
            u_current_sp(), UACCESS_ALTSTACK_RAW_SYSCALL_RESERVE);
        long r = raw_syscall(nr, a0, a1, a2, (long)(uintptr_t)&mask, 8, 0);
        uaccess_altstack_guest_leave(ag);
        return r;
    }
    if (nr == U_NR_epoll_pwait) {
        uint64_t mask = gmask;
        if (a4 != 0) {
            if (a5 != 8) {
                return -U_EINVAL;
            }
            if (u_safe_copy_from_user(&mask, (uintptr_t)a4, sizeof(mask)) < 0) {
                return -U_EFAULT;
            }
            mask &= ~UACCESS_UNCATCHABLE;
            if ((mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
                u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
            }
        }
        uaccess_altstack_guard_t ag = uaccess_altstack_guest_enter_ex(
            u_current_sp(), UACCESS_ALTSTACK_RAW_SYSCALL_RESERVE);
        long r = raw_syscall(nr, a0, a1, a2, a3, (long)(uintptr_t)&mask, 8);
        uaccess_altstack_guest_leave(ag);
        return r;
    }
    /* U_NR_pselect6 / U_NR_pselect6_time64 */
    struct {
        uintptr_t ss;
        size_t    ss_len;
    } psarg;
    psarg.ss     = 0U;
    psarg.ss_len = 0U;
    uint64_t mask = gmask;
    if (a5 != 0) {
        if (u_safe_copy_from_user(&psarg, (uintptr_t)a5, sizeof(psarg)) < 0) {
            return -U_EFAULT;
        }
        if (psarg.ss != 0U) {
            if (psarg.ss_len != 8U) {
                return -U_EINVAL;
            }
            if (u_safe_copy_from_user(&mask, psarg.ss, sizeof(mask)) < 0) {
                return -U_EFAULT;
            }
            mask &= ~UACCESS_UNCATCHABLE;
            if ((mask & UACCESS_SEGV_BUS_MASK) != 0ULL) {
                u_atomic_store32_rel(&g_segv_bus_possibly_blocked, 1U);
            }
        }
    }
    psarg.ss     = (uintptr_t)&mask;
    psarg.ss_len = 8U;
    uaccess_altstack_guard_t ag = uaccess_altstack_guest_enter_ex(
        u_current_sp(), UACCESS_ALTSTACK_RAW_SYSCALL_RESERVE);
    long r = raw_syscall(nr, a0, a1, a2, a3, a4, (long)(uintptr_t)&psarg);
    uaccess_altstack_guest_leave(ag);
    return r;
}

/* =========================================================================
 * 6. Guest SIGSYS Dispatch / Execve / Fork Hooks
 * ========================================================================= */

uint32_t uaccess_guest_sigsys_installed(void) {
    return u_atomic_load32_acq(&g_guest_sigsys_installed);
}

void uaccess_take_guest_sigsys(u_kernel_sigaction_t *out) {
    uint64_t lock_mask = 0ULL;
    uaccess_sigact_lock(&lock_mask);
    *out = g_guest_sigsys_act;
    if ((uintptr_t)out->sa_handler_fn > 1U && (out->sa_flags & UACCESS_SA_RESETHAND)) {
        u_memset(&g_guest_sigsys_act, 0, sizeof(g_guest_sigsys_act));
        u_atomic_store32_rel(&g_guest_sigsys_installed, 0U);
    }
    uaccess_sigact_unlock(lock_mask);
}

void uaccess_on_execve_reset(void) {
    uint64_t caught = u_atomic_load64_acq(&g_guest_caught_sigmask);
    if (caught != 0ULL) {
        u_kernel_sigaction_t dfl;
        u_memset(&dfl, 0, sizeof(dfl));
        for (int s = 1; s <= 64; s++) {
            if (s == UACCESS_SIGSYS || s == UACCESS_SIGSEGV || s == UACCESS_SIGBUS) {
                continue;
            }
            if ((caught & (1ULL << (unsigned int)(s - 1))) != 0ULL) {
                (void)raw_syscall(U_NR_rt_sigaction, s, (long)(uintptr_t)&dfl, 0, 8, 0, 0);
            }
        }
        u_atomic_store64_rel(&g_guest_caught_sigmask, 0ULL);
    }
    uint64_t lock_mask = 0ULL;
    uaccess_sigact_lock(&lock_mask);
    if ((uintptr_t)g_guest_sigsys_act.sa_handler_fn > 1U) {
        u_memset(&g_guest_sigsys_act, 0, sizeof(g_guest_sigsys_act));
        u_atomic_store32_rel(&g_guest_sigsys_installed, 0U);
    }
    if ((uintptr_t)g_guest_segv_act.sa_handler_fn > 1U) {
        u_memset(&g_guest_segv_act, 0, sizeof(g_guest_segv_act));
    }
    if ((uintptr_t)g_guest_bus_act.sa_handler_fn > 1U) {
        u_memset(&g_guest_bus_act, 0, sizeof(g_guest_bus_act));
    }
    uaccess_sigact_unlock(lock_mask);
    for (int i = 0; i < UACCESS_DEFER_SLOTS; i++) {
        u_atomic_store32_rel(&g_uaccess_defer[i].blocked, 0U);
        u_atomic_store32_rel(&g_uaccess_defer[i].deferred, 0U);
        u_atomic_store32_rel(&g_uaccess_defer[i].tid, 0U);
    }
    for (int i = 0; i < ULEXEC_INTERNAL_ALTSTACK_SLOTS; i++) {
        u_atomic_store32_rel(&g_altstack_slots[i].depth, 0U);
        for (uint32_t j = 0U; j < UACCESS_ALTSTACK_MAX_DEPTH; j++) {
            __atomic_store_n(&g_altstack_slots[i].frames[j].top, 0U, __ATOMIC_RELEASE);
            __atomic_store_n(&g_altstack_slots[i].frames[j].floor, 0U, __ATOMIC_RELEASE);
        }
    }
    u_atomic_store32_rel(&g_uaccess_altstack_active, 0U);
    u_atomic_store32_rel(&g_uaccess_tid_bmask_bits[0], 0U);
    u_atomic_store32_rel(&g_uaccess_tid_bmask_bits[1], 0U);
    for (int i = 0; i < UACCESS_BMASK_TOTAL_SLOTS; i++) {
        u_atomic_store32_rel(&g_bmask_slots[i].depth, 0U);
        u_atomic_store32_rel(&g_bmask_slots[i].sig_depth, 0U);
        u_atomic_store32_rel(&g_bmask_slots[i].tid, 0U);
    }
}

void uaccess_on_fork_child(void) {
    u_atomic_store32_rel(&g_sigact_lock, 0U);
    for (int i = 0; i < UACCESS_DEFER_SLOTS; i++) {
        u_atomic_store32_rel(&g_uaccess_defer[i].blocked, 0U);
        u_atomic_store32_rel(&g_uaccess_defer[i].deferred, 0U);
        u_atomic_store32_rel(&g_uaccess_defer[i].tid, 0U);
    }
    int my_slot = sigsys_internal_altstack_slot(u_current_sp(), NULL, NULL);
    for (int i = 0; i < ULEXEC_INTERNAL_ALTSTACK_SLOTS; i++) {
        if (i == my_slot) {
            continue;
        }
        u_atomic_store32_rel(&g_altstack_slots[i].depth, 0U);
        for (uint32_t j = 0U; j < UACCESS_ALTSTACK_MAX_DEPTH; j++) {
            __atomic_store_n(&g_altstack_slots[i].frames[j].top, 0U, __ATOMIC_RELEASE);
            __atomic_store_n(&g_altstack_slots[i].frames[j].floor, 0U, __ATOMIC_RELEASE);
        }
        u_atomic_store32_rel(&g_bmask_slots[i].depth, 0U);
        u_atomic_store32_rel(&g_bmask_slots[i].sig_depth, 0U);
        u_atomic_store32_rel(&g_bmask_slots[i].tid, 0U);
    }
    u_atomic_store32_rel(&g_uaccess_tid_bmask_bits[0], 0U);
    u_atomic_store32_rel(&g_uaccess_tid_bmask_bits[1], 0U);
    for (int i = ULEXEC_INTERNAL_ALTSTACK_SLOTS; i < UACCESS_BMASK_TOTAL_SLOTS; i++) {
        u_atomic_store32_rel(&g_bmask_slots[i].depth, 0U);
        u_atomic_store32_rel(&g_bmask_slots[i].sig_depth, 0U);
        u_atomic_store32_rel(&g_bmask_slots[i].tid, 0U);
    }
    uint32_t active_mask = (my_slot >= 0 && my_slot < ULEXEC_INTERNAL_ALTSTACK_SLOTS &&
                            u_atomic_load32_acq(&g_altstack_slots[my_slot].depth) > 0U)
                           ? (1U << (unsigned int)my_slot)
                           : 0U;
    u_atomic_store32_rel(&g_uaccess_altstack_active, active_mask);
}
