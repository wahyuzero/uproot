/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * vshm_sem.c - SysV Semaphore Emulation (Shared File-Backed, Futex, SEM_UNDO)
 *
 * Extracted cohesively from src/vshm.c (Issue #12 monolith budget).
 * Freestanding AArch64/x86_64/ARMv7 (-nostdlib -ffreestanding -fno-builtin).
 * ========================================================================= */

#include "vshm_internal.h"

static vshm_semset_t *vshm_find_sem_by_id_locked(vshm_sem_table_t *tbl, int semid) {
    for (int i = 0; i < VSHM_MAX_SEMSETS; i++) {
        if (tbl->sets[i].in_use && tbl->sets[i].semid == semid) {
            return &tbl->sets[i];
        }
    }
    return NULL;
}

/* Sweep dead-PID SEM_UNDO entries, applying adjustments and waking affected sets. */
static void vshm_sweep_dead_undos_locked(vshm_sem_table_t *tbl, uint32_t *woke_mask) {
    int32_t checked_dead[16];
    int     n_dead = 0;
    int32_t checked_alive[16];
    int     n_alive = 0;

    for (int i = 0; i < VSHM_MAX_UNDOS; i++) {
        if (!tbl->undos[i].in_use) {
            continue;
        }
        int32_t pid = tbl->undos[i].pid;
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
        if (!is_dead) {
            continue;
        }

        /* Apply undo adjustment if target semaphore set still exists. */
        int32_t  sid = tbl->undos[i].semid;
        uint16_t num = tbl->undos[i].sem_num;
        int16_t  adj = tbl->undos[i].adj;
        tbl->undos[i].in_use = 0U;
        tbl->undos[i].adj    = 0;

        for (int s = 0; s < VSHM_MAX_SEMSETS; s++) {
            if (tbl->sets[s].in_use && tbl->sets[s].semid == sid &&
                (int32_t)num < tbl->sets[s].nsems) {
                int32_t nv = tbl->sets[s].vals[num] + (int32_t)adj;
                if (nv < 0) nv = 0;
                if (nv > VSHM_SEMVMX) nv = VSHM_SEMVMX;
                tbl->sets[s].vals[num] = nv;
                u_atomic_add32_acqrel(&tbl->sets[s].seq, 1U);
                if (woke_mask != NULL && s < 32) {
                    *woke_mask |= (1U << (uint32_t)s);
                }
                break;
            }
        }
    }
}

static void vshm_wake_sem_mask(vshm_sem_table_t *tbl, uint32_t woke_mask) {
    for (int s = 0; s < VSHM_MAX_SEMSETS && woke_mask != 0U; s++) {
        if (woke_mask & (1U << (uint32_t)s)) {
            raw_syscall(U_NR_futex, (long)(uintptr_t)&tbl->sets[s].seq,
                        U_FUTEX_WAKE, 0x7fffffffL, 0, 0, 0);
            woke_mask &= ~(1U << (uint32_t)s);
        }
    }
}

static void vshm_clear_undos_for_sem_locked(vshm_sem_table_t *tbl, int semid, int semnum_or_all) {
    for (int i = 0; i < VSHM_MAX_UNDOS; i++) {
        if (tbl->undos[i].in_use && tbl->undos[i].semid == semid) {
            if (semnum_or_all < 0 || (int)tbl->undos[i].sem_num == semnum_or_all) {
                tbl->undos[i].in_use = 0U;
                tbl->undos[i].adj    = 0;
            }
        }
    }
}

/* Sweep dead waiter threads (SIGKILLed during semop wait) so ncnt/zcnt never leak. */
static void vshm_sweep_dead_waiters_locked(vshm_sem_table_t *tbl) {
    for (int i = 0; i < VSHM_MAX_WAITERS; i++) {
        if (!tbl->waiters[i].in_use) {
            continue;
        }
        if (vshm_tid_is_dead(tbl->waiters[i].pid, tbl->waiters[i].tid)) {
            tbl->waiters[i].in_use = 0U;
        }
    }
}

static void vshm_clear_waiters_for_sem_locked(vshm_sem_table_t *tbl, int semid) {
    for (int i = 0; i < VSHM_MAX_WAITERS; i++) {
        if (tbl->waiters[i].in_use && tbl->waiters[i].semid == semid) {
            tbl->waiters[i].in_use = 0U;
        }
    }
}

static int vshm_register_waiter_locked(vshm_sem_table_t *tbl, int semid,
                                       int32_t pid, int32_t tid,
                                       uint16_t sem_num, int is_zero) {
    int slot = -1;
    for (int i = 0; i < VSHM_MAX_WAITERS; i++) {
        if (!tbl->waiters[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        vshm_sweep_dead_waiters_locked(tbl);
        for (int i = 0; i < VSHM_MAX_WAITERS; i++) {
            if (!tbl->waiters[i].in_use) {
                slot = i;
                break;
            }
        }
    }
    if (slot >= 0) {
        tbl->waiters[slot].in_use  = 1U;
        tbl->waiters[slot].semid   = semid;
        tbl->waiters[slot].pid     = pid;
        tbl->waiters[slot].tid     = tid;
        tbl->waiters[slot].sem_num = sem_num;
        tbl->waiters[slot].is_zero = is_zero ? 1U : 0U;
    }
    return slot;
}

static uint32_t vshm_count_waiters_locked(vshm_sem_table_t *tbl, int semid,
                                          uint16_t sem_num, int is_zero) {
    vshm_sweep_dead_waiters_locked(tbl);
    uint32_t cnt = 0U;
    for (int i = 0; i < VSHM_MAX_WAITERS; i++) {
        if (tbl->waiters[i].in_use &&
            tbl->waiters[i].semid == semid &&
            tbl->waiters[i].sem_num == sem_num &&
            (int)tbl->waiters[i].is_zero == (is_zero ? 1 : 0)) {
            cnt++;
        }
    }
    return cnt;
}

/* Check or apply SEM_UNDO adjustment for (semid, pid, sem_num, delta).
 * If commit == 0: only checks range & capacity. Returns 0 on ok, negative errno on error. */
static int vshm_undo_adjust_locked(vshm_sem_table_t *tbl, int semid, int32_t pid,
                                   uint16_t sem_num, int32_t delta, int commit) {
    if (delta == 0) {
        return 0;
    }
    int free_idx = -1;
    for (int i = 0; i < VSHM_MAX_UNDOS; i++) {
        if (tbl->undos[i].in_use &&
            tbl->undos[i].semid == semid &&
            tbl->undos[i].pid == pid &&
            tbl->undos[i].sem_num == sem_num) {
            int32_t nv = (int32_t)tbl->undos[i].adj + delta;
            if (nv < -VSHM_SEMVMX || nv > VSHM_SEMVMX) {
                return -U_ERANGE;
            }
            if (commit) {
                if (nv == 0) {
                    tbl->undos[i].in_use = 0U;
                    tbl->undos[i].adj    = 0;
                } else {
                    tbl->undos[i].adj = (int16_t)nv;
                }
            }
            return 0;
        }
        if (free_idx < 0 && !tbl->undos[i].in_use) {
            free_idx = i;
        }
    }
    if (delta < -VSHM_SEMVMX || delta > VSHM_SEMVMX) {
        return -U_ERANGE;
    }
    if (free_idx < 0) {
        return -U_ENOMEM;
    }
    if (commit) {
        tbl->undos[free_idx].in_use  = 1U;
        tbl->undos[free_idx].semid   = semid;
        tbl->undos[free_idx].pid     = pid;
        tbl->undos[free_idx].sem_num = sem_num;
        tbl->undos[free_idx].adj     = (int16_t)delta;
    }
    return 0;
}

long vshm_semget(long key, long nsems, long semflg) {
    if (nsems < 0 || nsems > VSHM_MAX_NSEMS || vshm_bad_key(key)) {
        return -U_EINVAL;
    }
    int32_t key32 = (int32_t)key;

    vshm_sem_table_t *tbl = vshm_ensure_sem_table();
    if (!tbl) {
        return -U_ENOMEM;
    }

    int64_t  now = vshm_now_sec();
    uint32_t caller_euid = 0U, caller_egid = 0U;
    vshm_get_euid_egid(&caller_euid, &caller_egid);
    uint32_t raw_mode = (uint32_t)(semflg & 0777L);
    uint64_t saved_mask;
    uint32_t woke_mask = 0U;

    u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
    vshm_sweep_dead_undos_locked(tbl, &woke_mask);

    if (key32 != (int32_t)U_IPC_PRIVATE) {
        for (int i = 0; i < VSHM_MAX_SEMSETS; i++) {
            if (tbl->sets[i].in_use && tbl->sets[i].key == key32) {
                if ((semflg & U_IPC_CREAT) && (semflg & U_IPC_EXCL)) {
                    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                    vshm_wake_sem_mask(tbl, woke_mask);
                    return -U_EEXIST;
                }
                if (nsems > 0 && nsems > tbl->sets[i].nsems) {
                    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                    vshm_wake_sem_mask(tbl, woke_mask);
                    return -U_EINVAL;
                }
                uint32_t req = ((raw_mode >> 6) | (raw_mode >> 3) | raw_mode) & 7U;
                if (vshm_ipc_check_perm(tbl->sets[i].uid, tbl->sets[i].gid,
                                        tbl->sets[i].cuid, tbl->sets[i].cgid,
                                        tbl->sets[i].mode,
                                        caller_euid, caller_egid, req) < 0) {
                    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                    vshm_wake_sem_mask(tbl, woke_mask);
                    return -U_EACCES;
                }
                long id = (long)tbl->sets[i].semid;
                u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                vshm_wake_sem_mask(tbl, woke_mask);
                return id;
            }
        }
        if (!(semflg & U_IPC_CREAT)) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            vshm_wake_sem_mask(tbl, woke_mask);
            return -U_ENOENT;
        }
    }

    if (nsems <= 0) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        vshm_wake_sem_mask(tbl, woke_mask);
        return -U_EINVAL;
    }

    vshm_semset_t *slot = NULL;
    for (int i = 0; i < VSHM_MAX_SEMSETS; i++) {
        if (!tbl->sets[i].in_use) {
            slot = &tbl->sets[i];
            break;
        }
    }
    if (slot == NULL) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        vshm_wake_sem_mask(tbl, woke_mask);
        return -U_ENOMEM;
    }

    uint32_t next_id = tbl->next_id++;
    if (next_id == 0U || next_id > 0x7fffffffU) {
        next_id = 1U;
        tbl->next_id = 2U;
    }
    /* Avoid colliding with an active semid if sequence wrapped. */
    while (vshm_find_sem_by_id_locked(tbl, (int)next_id) != NULL) {
        next_id++;
        if (next_id == 0U || next_id > 0x7fffffffU) {
            next_id = 1U;
        }
    }
    tbl->next_id = next_id + 1U;

    uint32_t old_seq = slot->seq;
    u_memset(slot, 0, sizeof(*slot));
    slot->in_use = 1U;
    slot->semid  = (int32_t)next_id;
    slot->key    = key32;
    slot->nsems  = (int32_t)nsems;
    slot->mode   = raw_mode;
    slot->uid    = caller_euid;
    slot->gid    = caller_egid;
    slot->cuid   = caller_euid;
    slot->cgid   = caller_egid;
    slot->ctime  = now;
    slot->seq    = old_seq + 1U;

    long id = (long)slot->semid;
    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
    vshm_wake_sem_mask(tbl, woke_mask);
    return id;
}

long vshm_semctl(long semid, long semnum, long cmd, long arg) {
    long real_cmd = cmd & ~U_IPC_64;
#if defined(__arm__)
    int is_ipc64 = (cmd & U_IPC_64) ? 1 : 0;
#endif
    if (real_cmd == U_SEM_STAT || real_cmd == U_SEM_STAT_ANY) {
        if (semid < 0 || semid >= (long)VSHM_MAX_SEMSETS) {
            return -U_EINVAL;
        }
    } else if (vshm_bad_id(semid)) {
        return -U_EINVAL;
    }

    vshm_sem_table_t *tbl = vshm_ensure_sem_table();
    if (!tbl) {
        return -U_ENOMEM;
    }

    uint32_t caller_euid = 0U, caller_egid = 0U;
    vshm_get_euid_egid(&caller_euid, &caller_egid);

    u_semid64_ds_t set_in, stat_ds;
    int has_stat_ds = 0;
    if (real_cmd == U_IPC_SET) {
        if (arg == 0) return -U_EFAULT;
        u_memset(&set_in, 0, sizeof(set_in));
#if defined(__arm__)
        if (!is_ipc64) {
            int oerr = vshm_arm_copy_old_set((uintptr_t)arg, sizeof(u_semid_old_ds_t), &set_in.sem_perm);
            if (oerr < 0) return (long)oerr;
        } else
#endif
        {
            int cerr = u_safe_copy_from_user(&set_in, (uintptr_t)arg, sizeof(set_in));
            if (cerr < 0) return (long)cerr;
        }
    }

    long     ret = -U_EINVAL;
    uint64_t saved_mask;
    uint32_t woke_mask = 0U;
    volatile uint32_t *wake_seq = NULL;
    uint16_t getall_buf[VSHM_MAX_NSEMS];
    int      getall_n = 0;

    u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
    vshm_sweep_dead_undos_locked(tbl, &woke_mask);

    vshm_semset_t *set = (real_cmd == U_SEM_STAT || real_cmd == U_SEM_STAT_ANY)
                             ? (tbl->sets[semid].in_use ? &tbl->sets[semid] : NULL)
                             : vshm_find_sem_by_id_locked(tbl, (int)semid);
    if (set == NULL) {
        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        vshm_wake_sem_mask(tbl, woke_mask);
        return -U_EINVAL;
    }

    switch (real_cmd) {
    case U_IPC_RMID:
        if (!vshm_ipc_is_owner_or_root(set->uid, set->cuid, caller_euid)) {
            ret = -U_EPERM;
        } else {
            vshm_clear_undos_for_sem_locked(tbl, (int)set->semid, -1);
            vshm_clear_waiters_for_sem_locked(tbl, (int)set->semid);
            set->in_use = 0U;
            u_atomic_add32_acqrel(&set->seq, 1U);
            wake_seq = &set->seq;
            ret = 0;
        }
        break;

    case U_IPC_SET:
        if (set_in.sem_perm.uid == 0xffffffffU || set_in.sem_perm.gid == 0xffffffffU) {
            ret = -U_EINVAL;
        } else if (!vshm_ipc_is_owner_or_root(set->uid, set->cuid, caller_euid)) {
            ret = -U_EPERM;
        } else {
            set->uid   = set_in.sem_perm.uid;
            set->gid   = set_in.sem_perm.gid;
            set->mode  = (uint32_t)set_in.sem_perm.mode & 0777U;
            set->ctime = vshm_now_sec();
            ret = 0;
        }
        break;

    case U_IPC_STAT:
    case U_SEM_STAT:
    case U_SEM_STAT_ANY:
        if (real_cmd != U_SEM_STAT_ANY &&
            vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 4U) < 0) {
            ret = -U_EACCES;
        } else if (arg == 0) {
            ret = -U_EFAULT;
        } else {
            u_memset(&stat_ds, 0, sizeof(stat_ds));
            stat_ds.sem_perm.key  = set->key;
            stat_ds.sem_perm.uid  = set->uid;
            stat_ds.sem_perm.gid  = set->gid;
            stat_ds.sem_perm.cuid = set->cuid;
            stat_ds.sem_perm.cgid = set->cgid;
            stat_ds.sem_perm.seq  = (uint16_t)set->seq;
#if defined(__arm__)
            stat_ds.sem_perm.mode  = (uint16_t)(set->mode & 0777U);
            stat_ds.sem_otime      = (uint32_t)((uint64_t)set->otime & 0xffffffffULL);
            stat_ds.sem_otime_high = (uint32_t)((uint64_t)set->otime >> 32);
            stat_ds.sem_ctime      = (uint32_t)((uint64_t)set->ctime & 0xffffffffULL);
            stat_ds.sem_ctime_high = (uint32_t)((uint64_t)set->ctime >> 32);
            stat_ds.sem_nsems      = (uint32_t)set->nsems;
#else
            stat_ds.sem_perm.mode  = set->mode & 0777U;
            stat_ds.sem_otime      = set->otime;
            stat_ds.sem_ctime      = set->ctime;
            stat_ds.sem_nsems      = (uint64_t)set->nsems;
#endif
            has_stat_ds = 1;
            ret = (real_cmd == U_IPC_STAT) ? 0L : (long)set->semid;
        }
        break;

    case U_GETPID:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 4U) < 0) {
            ret = -U_EACCES;
        } else if (semnum < 0 || semnum >= set->nsems) {
            ret = -U_EINVAL;
        } else {
            ret = (long)vshm_to_vpid(set->last_pid);
        }
        break;

    case U_GETVAL:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 4U) < 0) {
            ret = -U_EACCES;
        } else if (semnum < 0 || semnum >= set->nsems) {
            ret = -U_EINVAL;
        } else {
            ret = (long)set->vals[semnum];
        }
        break;

    case U_SETVAL:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 2U) < 0) {
            ret = -U_EACCES;
        } else if (semnum < 0 || semnum >= set->nsems) {
            ret = -U_EINVAL;
        } else {
            int val = (int)arg;
            if (val < 0 || val > VSHM_SEMVMX) {
                ret = -U_ERANGE;
            } else {
                set->vals[semnum] = val;
                set->ctime = vshm_now_sec();
                vshm_clear_undos_for_sem_locked(tbl, (int)set->semid, (int)semnum);
                u_atomic_add32_acqrel(&set->seq, 1U);
                wake_seq = &set->seq;
                ret = 0;
            }
        }
        break;

    case U_GETALL:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 4U) < 0) {
            ret = -U_EACCES;
        } else if (arg == 0) {
            ret = -U_EFAULT;
        } else if (set->nsems <= 0 || set->nsems > VSHM_MAX_NSEMS) {
            ret = -U_EINVAL;
        } else {
            for (int i = 0; i < set->nsems; i++) {
                getall_buf[i] = (uint16_t)set->vals[i];
            }
            getall_n = set->nsems;
            ret = 0;
        }
        break;

    case U_SETALL:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 2U) < 0) {
            ret = -U_EACCES;
        } else if (arg == 0) {
            ret = -U_EFAULT;
        } else if (set->nsems <= 0 || set->nsems > VSHM_MAX_NSEMS) {
            ret = -U_EINVAL;
        } else {
            int nsems = set->nsems;
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            uint16_t karr[VSHM_MAX_NSEMS];
            int cerr = u_safe_copy_from_user(karr, (uintptr_t)arg, (size_t)nsems * sizeof(uint16_t));
            if (cerr < 0) { vshm_wake_sem_mask(tbl, woke_mask); return cerr; }
            for (int i = 0; i < nsems; i++) {
                if ((int)karr[i] > VSHM_SEMVMX) { vshm_wake_sem_mask(tbl, woke_mask); return -U_ERANGE; }
            }
            u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
            set = vshm_find_sem_by_id_locked(tbl, (int)semid);
            if (!set || set->nsems != nsems) {
                ret = -U_EIDRM;
            } else if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                           set->mode, caller_euid, caller_egid, 2U) < 0) {
                ret = -U_EACCES;
            } else {
                for (int i = 0; i < nsems; i++) set->vals[i] = (int32_t)karr[i];
                set->ctime = vshm_now_sec();
                vshm_clear_undos_for_sem_locked(tbl, (int)set->semid, -1);
                u_atomic_add32_acqrel(&set->seq, 1U);
                wake_seq = &set->seq;
                ret = 0;
            }
        }
        break;

    case U_GETNCNT:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 4U) < 0) {
            ret = -U_EACCES;
        } else if (semnum < 0 || semnum >= set->nsems) {
            ret = -U_EINVAL;
        } else {
            ret = (long)vshm_count_waiters_locked(tbl, (int)set->semid, (uint16_t)semnum, 0);
        }
        break;

    case U_GETZCNT:
        if (vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                                set->mode, caller_euid, caller_egid, 4U) < 0) {
            ret = -U_EACCES;
        } else if (semnum < 0 || semnum >= set->nsems) {
            ret = -U_EINVAL;
        } else {
            ret = (long)vshm_count_waiters_locked(tbl, (int)set->semid, (uint16_t)semnum, 1);
        }
        break;

    default:
        ret = -U_EINVAL;
        break;
    }

    u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
    if (has_stat_ds) {
#if defined(__arm__)
        if (!is_ipc64) {
            u_semid_old_ds_t ods;
            u_memset(&ods, 0, sizeof(ods));
            vshm_pack_old_perm(&ods.sem_perm, &stat_ds.sem_perm);
            ods.sem_otime = (int32_t)stat_ds.sem_otime; ods.sem_ctime = (int32_t)stat_ds.sem_ctime;
            ods.sem_nsems = (uint16_t)stat_ds.sem_nsems;
            if (u_safe_copy_to_user((uintptr_t)arg, &ods, sizeof(ods)) < 0) ret = -U_EFAULT;
        } else
#endif
        if (u_safe_copy_to_user((uintptr_t)arg, &stat_ds, sizeof(stat_ds)) < 0) ret = -U_EFAULT;
    }
    if (getall_n > 0) {
        if (u_safe_copy_to_user((uintptr_t)arg, getall_buf, (size_t)getall_n * sizeof(uint16_t)) < 0) {
            ret = -U_EFAULT;
        }
    }
    if (wake_seq != NULL) {
        raw_syscall(U_NR_futex, (long)(uintptr_t)wake_seq,
                    U_FUTEX_WAKE, 0x7fffffffL, 0, 0, 0);
    }
    vshm_wake_sem_mask(tbl, woke_mask);
    return ret;
}

static __attribute__((noinline)) int vshm_semop_check_perm_locked(
    const vshm_semset_t *set,
    const u_sembuf_t    *ops,
    long                 nsops
) {
    uint32_t caller_euid = 0U, caller_egid = 0U;
    vshm_get_euid_egid(&caller_euid, &caller_egid);
    uint32_t req_rwx = 0U;
    for (long i = 0; i < nsops; i++) {
        req_rwx |= (ops[i].sem_op != 0) ? 2U : 4U;
    }
    return vshm_ipc_check_perm(set->uid, set->gid, set->cuid, set->cgid,
                               set->mode, caller_euid, caller_egid, req_rwx);
}

/* Internal semtimedop core with 64-bit monotonic deadline support. */
static long vshm_semtimedop_core(long semid, long sops_ptr, long nsops,
                                 int has_timeout, int64_t rel_sec, int64_t rel_nsec) {
    if (vshm_bad_id(semid) || nsops <= 0) {
        return -U_EINVAL;
    }
    if (nsops > VSHM_MAX_SEMOPS) {
        return -U_ERANGE;
    }
    if (sops_ptr == 0) {
        return -U_EFAULT;
    }
    if (has_timeout) {
        if (rel_sec < 0 || rel_nsec < 0 || rel_nsec >= 1000000000LL) {
            return -U_EINVAL;
        }
    }

    vshm_sem_table_t *tbl = vshm_ensure_sem_table();
    if (!tbl) {
        return -U_ENOMEM;
    }

    int64_t dl_sec = 0, dl_nsec = 0;
    if (has_timeout) {
        int64_t now_s = 0, now_ns = 0;
        vshm_now_mono(&now_s, &now_ns);
        dl_sec  = now_s + rel_sec;
        dl_nsec = now_ns + rel_nsec;
        if (dl_nsec >= 1000000000LL) {
            dl_sec++;
            dl_nsec -= 1000000000LL;
        }
    }

    u_sembuf_t local_ops[VSHM_MAX_SEMOPS];
    int cerr = u_safe_copy_from_user(local_ops, (uintptr_t)sops_ptr,
                                     (size_t)nsops * sizeof(u_sembuf_t));
    if (cerr < 0) {
        return (long)cerr;
    }
    const u_sembuf_t *ops = local_ops;
    int32_t pid = (int32_t)u_host_pid();
    int32_t tid = (int32_t)u_host_tid();

    for (uint32_t attempt = 0; ; attempt++) {
        uint64_t saved_mask;
        uint32_t woke_mask = 0U;
        u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
        vshm_sweep_dead_undos_locked(tbl, &woke_mask);

        vshm_semset_t *set = vshm_find_sem_by_id_locked(tbl, (int)semid);
        if (set == NULL) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            vshm_wake_sem_mask(tbl, woke_mask);
            return (attempt == 0U) ? -U_EINVAL : -U_EIDRM;
        }
        if (set->nsems <= 0 || set->nsems > VSHM_MAX_NSEMS) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            vshm_wake_sem_mask(tbl, woke_mask);
            return -U_EINVAL;
        }

        if (attempt == 0U && vshm_semop_check_perm_locked(set, ops, nsops) < 0) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            vshm_wake_sem_mask(tbl, woke_mask);
            return -U_EACCES;
        }

        /* Validate all semaphore indices first. */
        for (long i = 0; i < nsops; i++) {
            if ((int32_t)ops[i].sem_num >= set->nsems) {
                u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                vshm_wake_sem_mask(tbl, woke_mask);
                return -U_EINVAL;
            }
        }

        /* Try applying atomically; roll back on block, overflow, or undo error. */
        long failed_idx = -1;
        long fail_err   = 0;
        int  nowait     = 0;
        int  any_change = 0;

        for (long i = 0; i < nsops; i++) {
            uint16_t num = ops[i].sem_num;
            int16_t  op  = ops[i].sem_op;
            int16_t  flg = ops[i].sem_flg;

            if (op > 0) {
                int32_t nv = set->vals[num] + (int32_t)op;
                if (nv > VSHM_SEMVMX) {
                    failed_idx = i;
                    fail_err   = -U_ERANGE;
                    break;
                }
                set->vals[num] = nv;
                any_change = 1;
            } else if (op < 0) {
                int32_t nv = set->vals[num] + (int32_t)op;
                if (nv < 0) {
                    failed_idx = i;
                    fail_err   = -U_EAGAIN;
                    nowait     = (flg & U_IPC_NOWAIT) ? 1 : 0;
                    break;
                }
                set->vals[num] = nv;
                any_change = 1;
            } else {
                if (set->vals[num] != 0) {
                    failed_idx = i;
                    fail_err   = -U_EAGAIN;
                    nowait     = (flg & U_IPC_NOWAIT) ? 1 : 0;
                    break;
                }
            }
        }

        /* Cumulative multi-op SEM_UNDO dry-run validation!
         * Aggregate cumulative deltas per unique sem_num across the entire batch,
         * verify EVERY cumulative adj stays within [-SEMVMX, +SEMVMX], AND verify
         * total net new undo slots fit in tbl->undos[] BEFORE committing. */
        uint16_t undo_nums[VSHM_MAX_SEMOPS];
        int32_t  undo_deltas[VSHM_MAX_SEMOPS];
        uint8_t  undo_frees[VSHM_MAX_SEMOPS];
        int      n_undo_uniq = 0;

        if (failed_idx < 0) {
            for (long i = 0; i < nsops; i++) {
                if ((ops[i].sem_flg & U_SEM_UNDO) && ops[i].sem_op != 0) {
                    uint16_t num = ops[i].sem_num;
                    int32_t  del = -(int32_t)ops[i].sem_op;
                    int found_k = -1;
                    for (int k = 0; k < n_undo_uniq; k++) {
                        if (undo_nums[k] == num) {
                            found_k = k;
                            break;
                        }
                    }
                    if (found_k >= 0) {
                        undo_deltas[found_k] += del;
                    } else {
                        undo_nums[n_undo_uniq]   = num;
                        undo_deltas[n_undo_uniq] = del;
                        undo_frees[n_undo_uniq]  = 0U;
                        n_undo_uniq++;
                    }
                }
            }

            if (n_undo_uniq > 0) {
                int free_slots = 0;
                for (int u = 0; u < VSHM_MAX_UNDOS; u++) {
                    if (!tbl->undos[u].in_use) {
                        free_slots++;
                    }
                }
                int need_slots = 0;
                for (int k = 0; k < n_undo_uniq; k++) {
                    if (undo_deltas[k] == 0) {
                        continue;
                    }
                    int existing = -1;
                    for (int u = 0; u < VSHM_MAX_UNDOS; u++) {
                        if (tbl->undos[u].in_use &&
                            tbl->undos[u].semid == (int32_t)semid &&
                            tbl->undos[u].pid == pid &&
                            tbl->undos[u].sem_num == undo_nums[k]) {
                            existing = u;
                            break;
                        }
                    }
                    if (existing >= 0) {
                        int32_t nv = (int32_t)tbl->undos[existing].adj + undo_deltas[k];
                        if (nv < -VSHM_SEMVMX || nv > VSHM_SEMVMX) {
                            failed_idx = nsops;
                            fail_err   = -U_ERANGE;
                            break;
                        }
                        if (nv == 0) {
                            undo_frees[k] = 1U;
                            free_slots++;
                        }
                    } else {
                        if (undo_deltas[k] < -VSHM_SEMVMX || undo_deltas[k] > VSHM_SEMVMX) {
                            failed_idx = nsops;
                            fail_err   = -U_ERANGE;
                            break;
                        }
                        need_slots++;
                    }
                }
                if (failed_idx < 0 && need_slots > free_slots) {
                    failed_idx = nsops;
                    fail_err   = -U_ENOMEM;
                }
            }
        }

        if (failed_idx < 0) {
            /* Commit frees first (nv == 0) so slots are recycled before allocations,
             * and propagate any unexpected error defensively. */
            int commit_err = 0;
            int committed = 0;
            for (int pass = 0; pass < 2 && commit_err == 0; pass++) {
                for (int k = 0; k < n_undo_uniq; k++) {
                    if (undo_deltas[k] == 0) continue;
                    if ((pass == 0 && !undo_frees[k]) || (pass == 1 && undo_frees[k])) continue;
                    int uerr = vshm_undo_adjust_locked(tbl, (int)semid, pid,
                                                       undo_nums[k], undo_deltas[k], 1);
                    if (uerr < 0) {
                        commit_err = uerr;
                        break;
                    }
                    committed++;
                }
            }
            if (commit_err < 0) {
                /* Roll back any already-committed undo entries and semaphore values. */
                int undone = 0;
                for (int pass = 0; pass < 2 && undone < committed; pass++) {
                    for (int k = 0; k < n_undo_uniq && undone < committed; k++) {
                        if (undo_deltas[k] == 0) continue;
                        if ((pass == 0 && !undo_frees[k]) || (pass == 1 && undo_frees[k])) continue;
                        vshm_undo_adjust_locked(tbl, (int)semid, pid,
                                                undo_nums[k], -undo_deltas[k], 1);
                        undone++;
                    }
                }
                failed_idx = nsops;
                fail_err   = (long)commit_err;
            }
        }

        if (failed_idx < 0) {
            set->last_pid = pid;
            set->otime    = vshm_now_sec();
            volatile uint32_t *wake_seq = NULL;
            if (any_change) {
                u_atomic_add32_acqrel(&set->seq, 1U);
                wake_seq = &set->seq;
            }
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            if (wake_seq != NULL) {
                raw_syscall(U_NR_futex, (long)(uintptr_t)wake_seq,
                            U_FUTEX_WAKE, 0x7fffffffL, 0, 0, 0);
            }
            vshm_wake_sem_mask(tbl, woke_mask);
            return 0;
        }

        /* Roll back partial updates from 0..failed_idx-1. */
        for (long j = failed_idx - 1; j >= 0; j--) {
            if (ops[j].sem_op != 0) {
                set->vals[ops[j].sem_num] -= (int32_t)ops[j].sem_op;
            }
        }

        if (fail_err != -U_EAGAIN || nowait) {
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
            vshm_wake_sem_mask(tbl, woke_mask);
            return fail_err;
        }

        /* Compute remaining time before sleeping. */
        u_timespec_t wts;
        wts.tv_sec  = 0;
        wts.tv_nsec = 50000000L; /* 50 ms periodic wakeup for dead-PID SEM_UNDO sweep */

        if (has_timeout) {
            int64_t now_s = 0, now_ns = 0;
            vshm_now_mono(&now_s, &now_ns);
            int64_t rem_s  = dl_sec - now_s;
            int64_t rem_ns = dl_nsec - now_ns;
            if (rem_ns < 0) {
                rem_s--;
                rem_ns += 1000000000LL;
            }
            if (rem_s < 0 || (rem_s == 0 && rem_ns <= 0)) {
                u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
                vshm_wake_sem_mask(tbl, woke_mask);
                return -U_EAGAIN;
            }
            if (rem_s == 0 && rem_ns < 50000000LL) {
                wts.tv_nsec = (long)rem_ns;
            }
        }

        uint32_t wait_seq  = u_atomic_load32_acq(&set->seq);
        uint16_t block_num = ops[failed_idx].sem_num;
        int      wait_zero = (ops[failed_idx].sem_op == 0) ? 1 : 0;
        volatile uint32_t *seq_ptr = &set->seq;

        int wslot = vshm_register_waiter_locked(tbl, (int)semid, pid, tid,
                                                block_num, wait_zero);

        u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        vshm_wake_sem_mask(tbl, woke_mask);

        /* Real kernel futex wait (shared across processes via MAP_SHARED). */
        long fr = uaccess_raw_syscall_blocking(U_NR_futex, (long)(uintptr_t)seq_ptr,
                                               U_FUTEX_WAIT, (long)wait_seq,
                                               (long)(uintptr_t)&wts, 0, 0);
        if (fr == -U_ENOSYS) {
            u_timespec_t nts = {0, (wts.tv_nsec < 2000000L) ? wts.tv_nsec : 2000000L};
            fr = uaccess_raw_syscall_blocking(U_NR_nanosleep, (long)(uintptr_t)&nts, 0, 0, 0, 0, 0);
        }

        /* Clear waiter registration. */
        if (wslot >= 0) {
            u_shared_futex_lock(&tbl->lock_owner, &saved_mask);
            if (tbl->waiters[wslot].in_use &&
                tbl->waiters[wslot].pid == pid &&
                tbl->waiters[wslot].tid == tid) {
                tbl->waiters[wslot].in_use = 0U;
            }
            u_shared_futex_unlock(&tbl->lock_owner, saved_mask);
        }

        if (fr == -U_EINTR) {
            return -U_EINTR;
        }
    }
}

long vshm_semtimedop(long semid, long sops, long nsops, long timeout_ptr) {
    if (timeout_ptr != 0) {
        u_timespec_t ts;
        if (u_safe_copy_from_user(&ts, (uintptr_t)timeout_ptr, sizeof(ts)) < 0) {
            return -U_EFAULT;
        }
        return vshm_semtimedop_core(semid, sops, nsops, 1,
                                    (int64_t)ts.tv_sec, (int64_t)ts.tv_nsec);
    }
    return vshm_semtimedop_core(semid, sops, nsops, 0, 0, 0);
}

long vshm_semtimedop_time64(long semid, long sops, long nsops, long timeout64_ptr) {
    if (timeout64_ptr != 0) {
        u_timespec64_t ts64;
        if (u_safe_copy_from_user(&ts64, (uintptr_t)timeout64_ptr, sizeof(ts64)) < 0) {
            return -U_EFAULT;
        }
        return vshm_semtimedop_core(semid, sops, nsops, 1, ts64.tv_sec, ts64.tv_nsec);
    }
    return vshm_semtimedop_core(semid, sops, nsops, 0, 0, 0);
}

long vshm_semop(long semid, long sops, long nsops) {
    return vshm_semtimedop(semid, sops, nsops, 0);
}
