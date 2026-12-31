/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * ovl_engine.h - Unified freestanding OverlayFS engine shared across
 *                dynamic overlay mounts (vmount.c / vmount_pivot.c)
 *                and global OverlayFS primitives (vfs.c / ovl_diff.c).
 */

#ifndef UPROOT_OVL_ENGINE_H
#define UPROOT_OVL_ENGINE_H

#include "vfs_internal.h"

#define OVL_RENAME_NOREPLACE 1U
#define OVL_RENAME_EXCHANGE  2U
#define OVL_PREP_TRUNC       1
#define OVL_PREP_CREAT       2

typedef struct {
    const char *upper;
    size_t      upper_len;
    const char *lowers[ULEXEC_MAX_OVL_LOWERS];
    uint16_t    lower_lens[ULEXEC_MAX_OVL_LOWERS];
    uint8_t     n_lowers;
    uint8_t     rdonly;
} ovl_view_t;

int  ovl_eng_has_reserved_comp(const char *rel, size_t rel_len);
int  ovl_eng_stat_lstat(const char *host_path, struct u_stat *st);
int  ovl_eng_join_path(const char *base, size_t blen, const char *tail, size_t tlen,
                       char *out, size_t cap, size_t *out_len);
int  ovl_eng_check_wh_file(const char *dir_host, size_t dir_len,
                           const char *comp, size_t comp_len,
                           char *tmp, size_t tmp_sz);
int  ovl_eng_check_opq(const char *dir_host, size_t dir_len,
                       char *tmp, size_t tmp_sz);
int  ovl_eng_path_blocked(const char *base_host, size_t base_len,
                          const char *rel, size_t rel_len,
                          int *out_non_dir_ancestor);

int  ovl_eng_lookup(const ovl_view_t *v, const char *rel, size_t rel_len,
                    char *out_host, size_t out_sz, size_t *out_len,
                    uint32_t *out_mode, int *out_lower_idx);

int  ovl_eng_prepare_write(const ovl_view_t *v, const char *rel, size_t rel_len,
                           int is_trunc, char *out_host, size_t out_host_sz);
long ovl_eng_mkdir(const ovl_view_t *v, const char *rel, size_t rel_len, uint32_t mode);
long ovl_eng_unlink(const ovl_view_t *v, const char *rel, size_t rel_len, int is_rmdir);
long ovl_eng_rename(const ovl_view_t *v, const char *old_rel, size_t old_len,
                    const char *new_rel, size_t new_len, unsigned int flags);
long ovl_eng_open_merged_dir(const ovl_view_t *v, const char *rel, size_t rel_len,
                             int cloexec, uint32_t *out_total_bytes);

#endif /* UPROOT_OVL_ENGINE_H */
