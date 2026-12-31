/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef ULEXEC_VSHM_INTERNAL_H
#define ULEXEC_VSHM_INTERNAL_H

#include "ulexec.h"

/* =========================================================================
 * Multi-Arch Linux SysV IPC ABI Constants & Verified Struct Layouts
 * ========================================================================= */

#define U_IPC_PRIVATE         0L
#define U_IPC_CREAT           01000L
#define U_IPC_EXCL            02000L
#define U_IPC_NOWAIT          04000L
#define U_IPC_RMID            0L
#define U_IPC_SET             1L
#define U_IPC_STAT            2L
#define U_IPC_64              0x100L

#define U_SHM_DEST            01000U
#define U_SHM_RDONLY          010000L
#define U_SHM_RND             020000L
#define U_SHM_REMAP           040000L
#define U_SHM_EXEC            0100000L
#define U_SHM_STAT            13L
#define U_SHM_STAT_ANY        15L

#define U_SEM_UNDO            010000
#define U_GETPID              11L
#define U_GETVAL              12L
#define U_GETALL              13L
#define U_GETNCNT             14L
#define U_GETZCNT             15L
#define U_SETVAL              16L
#define U_SETALL              17L
#define U_SEM_STAT            18L
#define U_SEM_STAT_ANY        20L

#define U_CLOCK_REALTIME      0L
#define U_CLOCK_MONOTONIC     1L

#define U_LOCK_SH             1L
#define U_LOCK_EX             2L
#define U_LOCK_NB             4L
#define U_LOCK_UN             8L

#define VSHM_MAX_SEGS         64
#define VSHM_MAX_ATTACH       64
#define VSHM_MAX_GLOBAL_ATT   256
#define VSHM_MAX_SEMSETS      32
#define VSHM_MAX_NSEMS        64
#define VSHM_MAX_SEMOPS       32
#define VSHM_MAX_UNDOS        256
#define VSHM_MAX_WAITERS      128
#define VSHM_SEMVMX           32767

#define VSHM_SHM_MAGIC        0x53484D34U /* "SHM4" */
#define VSHM_SEM_MAGIC        0x53454D34U /* "SEM4" */

#define VSHM_PRIV_ID_BASE     0x40000001U

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} u_timespec64_t;

#if defined(__arm__)
/* Linux 32-bit ARM EABI <asm-generic/ipcbuf.h>, <asm-generic/shmbuf.h>, <asm-generic/sembuf.h>. */
typedef struct {
    int32_t  key;            /* offset 0  */
    uint32_t uid;            /* offset 4  */
    uint32_t gid;            /* offset 8  */
    uint32_t cuid;           /* offset 12 */
    uint32_t cgid;           /* offset 16 */
    uint16_t mode;           /* offset 20 */
    uint16_t _pad1;          /* offset 22 */
    uint16_t seq;            /* offset 24 */
    uint16_t _pad2;          /* offset 26 */
    uint32_t _unused1;       /* offset 28 */
    uint32_t _unused2;       /* offset 32 */
} u_ipc64_perm_t;

typedef struct {
    u_ipc64_perm_t shm_perm;       /* offset 0  */
    uint32_t       shm_segsz;      /* offset 36 */
    uint32_t       shm_atime;      /* offset 40 */
    uint32_t       shm_atime_high; /* offset 44 */
    uint32_t       shm_dtime;      /* offset 48 */
    uint32_t       shm_dtime_high; /* offset 52 */
    uint32_t       shm_ctime;      /* offset 56 */
    uint32_t       shm_ctime_high; /* offset 60 */
    int32_t        shm_cpid;       /* offset 64 */
    int32_t        shm_lpid;       /* offset 68 */
    uint32_t       shm_nattch;     /* offset 72 */
    uint32_t       _unused4;       /* offset 76 */
    uint32_t       _unused5;       /* offset 80 */
} u_shmid64_ds_t;

typedef struct {
    u_ipc64_perm_t sem_perm;       /* offset 0  */
    uint32_t       sem_otime;      /* offset 36 */
    uint32_t       sem_otime_high; /* offset 40 */
    uint32_t       sem_ctime;      /* offset 44 */
    uint32_t       sem_ctime_high; /* offset 48 */
    uint32_t       sem_nsems;      /* offset 52 */
    uint32_t       _unused3;       /* offset 56 */
    uint32_t       _unused4;       /* offset 60 */
} u_semid64_ds_t;

_Static_assert(sizeof(u_ipc64_perm_t) == 36, "arm u_ipc64_perm_t size mismatch");
_Static_assert(sizeof(u_shmid64_ds_t) == 84, "arm u_shmid64_ds_t size mismatch");
_Static_assert(offsetof(u_shmid64_ds_t, shm_segsz) == 36, "arm shm_segsz offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_atime) == 40, "arm shm_atime offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_atime_high) == 44, "arm shm_atime_high offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_cpid) == 64, "arm shm_cpid offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_lpid) == 68, "arm shm_lpid offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_nattch) == 72, "arm shm_nattch offset");
_Static_assert(sizeof(u_semid64_ds_t) == 64, "arm u_semid64_ds_t size mismatch");
_Static_assert(offsetof(u_semid64_ds_t, sem_otime) == 36, "arm sem_otime offset");
_Static_assert(offsetof(u_semid64_ds_t, sem_ctime) == 44, "arm sem_ctime offset");
_Static_assert(offsetof(u_semid64_ds_t, sem_nsems) == 52, "arm sem_nsems offset");

typedef struct { int32_t key; uint16_t uid, gid, cuid, cgid, mode, seq; } u_ipc_old_perm_t;
typedef struct {
    u_ipc_old_perm_t shm_perm;
    int32_t shm_segsz, shm_atime, shm_dtime, shm_ctime;
    uint16_t shm_cpid, shm_lpid, shm_nattch, shm_unused;
    uint32_t shm_unused2, shm_unused3;
} u_shmid_old_ds_t;
typedef struct {
    u_ipc_old_perm_t sem_perm;
    int32_t sem_otime, sem_ctime;
    uint32_t sem_base, sem_pending, sem_pending_last, undo;
    uint16_t sem_nsems, _pad;
} u_semid_old_ds_t;
_Static_assert(sizeof(u_ipc_old_perm_t) == 16 && sizeof(u_shmid_old_ds_t) == 48 &&
               sizeof(u_semid_old_ds_t) == 44, "arm legacy ipc struct sizes");
static inline uint16_t vshm_old_u16(uint32_t v) { return (v > 0xffffU) ? 0xfffeU : (uint16_t)v; }
static inline void vshm_pack_old_perm(u_ipc_old_perm_t *o, const u_ipc64_perm_t *p) {
    o->key = p->key; o->uid = vshm_old_u16(p->uid); o->gid = vshm_old_u16(p->gid);
    o->cuid = vshm_old_u16(p->cuid); o->cgid = vshm_old_u16(p->cgid); o->mode = p->mode; o->seq = p->seq;
}
int vshm_arm_copy_old_set(uintptr_t uptr, size_t sz, u_ipc64_perm_t *dst);
#else
/* Verified against host AArch64/x86_64 <linux/ipc.h>: sizeof = 48. */
typedef struct {
    int32_t  key;       /* offset 0  */
    uint32_t uid;       /* offset 4  */
    uint32_t gid;       /* offset 8  */
    uint32_t cuid;      /* offset 12 */
    uint32_t cgid;      /* offset 16 */
    uint32_t mode;      /* offset 20 */
    uint16_t seq;       /* offset 24 */
    uint16_t _pad1;     /* offset 26 */
    uint32_t _pad2;     /* offset 28 */
    uint64_t _unused1;  /* offset 32 */
    uint64_t _unused2;  /* offset 40 */
} u_ipc64_perm_t;

/* Verified against host AArch64/x86_64 <linux/shm.h>: sizeof = 112. */
typedef struct {
    u_ipc64_perm_t shm_perm;    /* offset 0   */
    uint64_t       shm_segsz;   /* offset 48  */
    int64_t        shm_atime;   /* offset 56  */
    int64_t        shm_dtime;   /* offset 64  */
    int64_t        shm_ctime;   /* offset 72  */
    int32_t        shm_cpid;    /* offset 80  */
    int32_t        shm_lpid;    /* offset 84  */
    uint64_t       shm_nattch;  /* offset 88  */
    uint64_t       _unused4;    /* offset 96  */
    uint64_t       _unused5;    /* offset 104 */
} u_shmid64_ds_t;

_Static_assert(sizeof(u_ipc64_perm_t) == 48, "u_ipc64_perm_t size mismatch");
_Static_assert(sizeof(u_shmid64_ds_t) == 112, "u_shmid64_ds_t size mismatch");
_Static_assert(offsetof(u_shmid64_ds_t, shm_segsz) == 48, "shm_segsz offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_cpid) == 80, "shm_cpid offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_lpid) == 84, "shm_lpid offset");
_Static_assert(offsetof(u_shmid64_ds_t, shm_nattch) == 88, "shm_nattch offset");

#if defined(__x86_64__)
/* Linux x86_64 <asm/sembuf.h>: sizeof = 104, sem_ctime @ 64, sem_nsems @ 80. */
typedef struct {
    u_ipc64_perm_t sem_perm;    /* offset 0  */
    int64_t        sem_otime;   /* offset 48 */
    uint64_t       __unused1;   /* offset 56 */
    int64_t        sem_ctime;   /* offset 64 */
    uint64_t       __unused2;   /* offset 72 */
    uint64_t       sem_nsems;   /* offset 80 */
    uint64_t       __unused3;   /* offset 88 */
    uint64_t       __unused4;   /* offset 96 */
} u_semid64_ds_t;

_Static_assert(sizeof(u_semid64_ds_t) == 104, "x86_64 u_semid64_ds_t size mismatch");
_Static_assert(offsetof(u_semid64_ds_t, sem_otime) == 48, "x86_64 sem_otime offset");
_Static_assert(offsetof(u_semid64_ds_t, sem_ctime) == 64, "x86_64 sem_ctime offset");
_Static_assert(offsetof(u_semid64_ds_t, sem_nsems) == 80, "x86_64 sem_nsems offset");
#else
/* Verified against host AArch64 <asm-generic/sembuf.h>: sizeof = 88. */
typedef struct {
    u_ipc64_perm_t sem_perm;    /* offset 0  */
    int64_t        sem_otime;   /* offset 48 */
    int64_t        sem_ctime;   /* offset 56 */
    uint64_t       sem_nsems;   /* offset 64 */
    uint64_t       _unused3;    /* offset 72 */
    uint64_t       _unused4;    /* offset 80 */
} u_semid64_ds_t;

_Static_assert(sizeof(u_semid64_ds_t) == 88, "aarch64 u_semid64_ds_t size mismatch");
_Static_assert(offsetof(u_semid64_ds_t, sem_ctime) == 56, "aarch64 sem_ctime offset");
_Static_assert(offsetof(u_semid64_ds_t, sem_nsems) == 64, "aarch64 sem_nsems offset");
#endif
#endif

/* Verified against Linux <linux/sem.h>: sizeof = 6 on all arches. */
typedef struct {
    uint16_t sem_num;   /* offset 0 */
    int16_t  sem_op;    /* offset 2 */
    int16_t  sem_flg;   /* offset 4 */
} u_sembuf_t;

_Static_assert(sizeof(u_sembuf_t) == 6, "u_sembuf_t size mismatch");

typedef struct {
    uint32_t          in_use;
    int32_t           semid;
    int32_t           key;
    int32_t           nsems;
    uint32_t          mode;
    int32_t           last_pid;
    volatile uint32_t seq;           /* shared futex wait/wake generation counter */
    uint32_t          _pad;
    uint32_t          uid;
    uint32_t          gid;
    uint32_t          cuid;
    uint32_t          cgid;
    int64_t           otime;
    int64_t           ctime;
    int32_t           vals[VSHM_MAX_NSEMS];
} vshm_semset_t;

typedef struct {
    uint32_t in_use;
    int32_t  semid;
    int32_t  pid;       /* host PID */
    uint16_t sem_num;
    int16_t  adj;       /* signed adjustment applied if pid exits */
} vshm_semundo_t;

typedef struct {
    uint32_t in_use;
    int32_t  semid;
    int32_t  pid;       /* host PID */
    int32_t  tid;       /* host TID */
    uint16_t sem_num;
    uint8_t  is_zero;   /* 1 = zcnt waiter, 0 = ncnt waiter */
    uint8_t  _pad;
} vshm_semwaiter_t;

typedef struct {
    volatile uint32_t magic;
    uint32_t          _pad0;
    volatile uint64_t lock_owner __attribute__((aligned(8))); /* ((uint64_t)pid << 32) | tid */
    uint32_t          next_id;
    uint32_t          _pad1;
    vshm_semset_t     sets[VSHM_MAX_SEMSETS];
    vshm_semundo_t    undos[VSHM_MAX_UNDOS];
    vshm_semwaiter_t  waiters[VSHM_MAX_WAITERS];
} vshm_sem_table_t;

static inline int32_t vshm_to_vpid(int32_t host_pid) {
    if (g_state.init_pid > 0 && host_pid == g_state.init_pid) {
        return 1;
    }
    return host_pid;
}

static inline int vshm_bad_key(long key) {
#if defined(__LP64__) || defined(__aarch64__) || defined(__x86_64__)
    return (key < -2147483648L || key > 0xffffffffL) ? 1 : 0;
#else
    (void)key; return 0;
#endif
}

static inline int vshm_bad_id(long id) {
#if defined(__LP64__) || defined(__aarch64__) || defined(__x86_64__)
    return (id <= 0L || id > 0x7fffffffL) ? 1 : 0;
#else
    return (id <= 0L) ? 1 : 0;
#endif
}

static inline int vshm_ipc_is_owner_or_root(uint32_t uid, uint32_t cuid, uint32_t caller_euid) {
    return (caller_euid == 0U || caller_euid == uid || caller_euid == cuid) ? 1 : 0;
}

int     vshm_pid_is_dead(int32_t pid);
int     vshm_tid_is_dead(int32_t pid, int32_t tid);
int64_t vshm_now_sec(void);
void    vshm_now_mono(int64_t *out_sec, int64_t *out_nsec);
void    vshm_get_euid_egid(uint32_t *out_euid, uint32_t *out_egid);
int     vshm_ipc_check_perm(uint32_t uid, uint32_t gid,
                            uint32_t cuid, uint32_t cgid,
                            uint32_t mode,
                            uint32_t caller_euid, uint32_t caller_egid,
                            uint32_t req_rwx);
vshm_sem_table_t *vshm_ensure_sem_table(void);

#endif /* ULEXEC_VSHM_INTERNAL_H */
