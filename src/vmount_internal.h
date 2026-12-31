/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * vmount_internal.h - Internal shared declarations for vmount.c & vmount_pivot.c
 */

#ifndef UPROOT_VMOUNT_INTERNAL_H
#define UPROOT_VMOUNT_INTERNAL_H

#include "ovl_engine.h"

#define VMNT_MAGIC         0x544E4D56U /* "VMNT" */
#define VMNT_MAX_ENTRIES   64U
#define VMNT_MAX_LOWERS    ULEXEC_MAX_OVL_LOWERS
#define VMNT_MAX_OVL_SPECS VMNT_MAX_ENTRIES
#define VMNT_PATH_MAX      768U

#define U_S_IFMT           0170000U
#define U_S_IFDIR          0040000U
#define U_S_IFLNK          0120000U
#ifndef U_EBUSY
#define U_EBUSY            16
#endif

#define U_MS_RDONLY        (1UL << 0)
#define U_MS_NOSUID        (1UL << 1)
#define U_MS_NODEV         (1UL << 2)
#define U_MS_NOEXEC        (1UL << 3)
#define U_MS_REMOUNT       (1UL << 5)
#define U_MS_NOATIME       (1UL << 10)
#define U_MS_BIND          (1UL << 12)
#define U_MS_MOVE          (1UL << 13)
#define U_MS_REC           (1UL << 14)
#define U_MS_UNBINDABLE    (1UL << 17)
#define U_MS_PRIVATE       (1UL << 18)
#define U_MS_SLAVE         (1UL << 19)
#define U_MS_SHARED        (1UL << 20)
#define U_MS_PROP_MASK     (U_MS_UNBINDABLE | U_MS_PRIVATE | U_MS_SLAVE | U_MS_SHARED)
#define U_MS_PERSIST_MASK  (U_MS_RDONLY | U_MS_NOSUID | U_MS_NODEV | U_MS_NOEXEC | U_MS_NOATIME)
#define U_MS_SYNTH_REMOUNT (1U << 30) /* internal: synthetic remount of static mount */
#define U_MS_LOCKED_RO     (1U << 31) /* internal: cannot strip MS_RDONLY on remount */

#define U_MNT_DETACH       2
#define U_UMOUNT_NOFOLLOW  8

#define U_TMPFS_MAGIC      0x01021994ULL
#define U_PROC_MAGIC       0x00009fa0ULL
#define U_SYSFS_MAGIC      0x62656572ULL
#define U_DEVPTS_MAGIC     0x00001cd1ULL
#define U_OVERLAYFS_MAGIC  0x794c7630ULL

#define U_ST_RDONLY        0x0001ULL
#define U_ST_NOSUID        0x0002ULL
#define U_ST_NODEV         0x0004ULL
#define U_ST_NOEXEC        0x0008ULL

typedef struct {
    uint8_t  n_lowers;
    uint8_t  _pad0[3];
    uint16_t lower_lens[VMNT_MAX_LOWERS];
    char     lowers[VMNT_MAX_LOWERS][VMNT_PATH_MAX];
} vmnt_ovl_spec_t;

typedef struct {
    uint8_t  active;
    uint8_t  type;
    uint8_t  is_file;
    uint8_t  ovl_spec_id; /* 0 = none, 1..VMNT_MAX_OVL_SPECS = tbl->ovl_specs[id-1] */
    uint32_t mnt_id;
    uint32_t flags;
    uint16_t dst_len;
    uint16_t host_src_len;
    uint64_t size_bytes;
    char     dst[VMNT_PATH_MAX];
    char     host_src[VMNT_PATH_MAX];
    char     source_label[96];
} vmnt_entry_t;
_Static_assert(sizeof(vmnt_entry_t) <= 2048U, "vmnt_entry_t must stay compact");

typedef struct {
    vmnt_entry_t    entry;
    vmnt_ovl_spec_t spec;
} vmnt_ovl_snap_t;
_Static_assert(sizeof(vmnt_ovl_snap_t) <= 16384U,
               "vmnt_ovl_snap_t must fit inside one ulexec_scratch_t payload");
_Static_assert(offsetof(ulexec_scratch_t, misc) +
               sizeof(((ulexec_scratch_t *)0)->misc) -
               offsetof(ulexec_scratch_t, path_a) == 16384U,
               "ulexec_scratch_t path_a..misc must be 16384 contiguous bytes");

typedef struct __attribute__((aligned(64))) {
    uint32_t          magic;
    uint32_t          _pad0;
    volatile uint64_t lock;
    volatile uint32_t seq;
    volatile uint32_t count;
    volatile uint32_t ovl_count;
    volatile uint32_t vproc_count;
    volatile uint32_t next_id;
    volatile uint32_t pivot_gen;
    uint8_t           pivot_active;
    uint8_t           pivot_is_fdinfo;
    uint16_t          pivot_len;
    char              pivot_vpath[VMNT_PATH_MAX];
    uint8_t           pivot_old_stacked;
    uint8_t           _pad1;
    uint16_t          pivot_old_len;
    char              pivot_old_vpath[VMNT_PATH_MAX];
    vmnt_entry_t      entries[VMNT_MAX_ENTRIES];
    vmnt_ovl_spec_t   ovl_specs[VMNT_MAX_OVL_SPECS];
} vmnt_table_t;

/* Primitives provided by src/vmount.c for src/vmount_pivot.c */
vmnt_table_t *vmnt_tbl_get_ext(void);
size_t        vm_trim_len(const char *p);
int           vm_prefix_match(const char *path, size_t plen, const char *pfx, size_t pfx_len);
int           vm_join_path(const char *base, size_t blen, const char *tail, size_t tlen,
                           char *out, size_t cap, size_t *out_len);
void          vm_recount_locked(vmnt_table_t *tbl);
int           vm_find_best_locked(const vmnt_table_t *tbl, const char *vpath, size_t vlen,
                                  size_t min_dst_len, size_t *out_dlen);
int           vm_push_entry_locked(vmnt_table_t *tbl, const vmnt_entry_t *src);
int           vm_alloc_ovl_spec_locked(vmnt_table_t *tbl, const vmnt_ovl_spec_t *spec);
void          vm_snap_to_view(const vmnt_ovl_snap_t *snap, ovl_view_t *out);
int           vm_stat_lstat(const char *host_path, struct u_stat *st);

/* Helpers provided by src/vmount_pivot.c for src/vmount.c */
long          vmnt_handle_mount_bind(const char *source, unsigned long flags,
                                     int target_is_dir, size_t dst_len,
                                     ulexec_scratch_t *sc, ulexec_scratch_t *sc2);
int           vmnt_umount2_detach_locked(vmnt_table_t *tbl, const char *dpath, size_t dlen);

#endif /* UPROOT_VMOUNT_INTERNAL_H */
