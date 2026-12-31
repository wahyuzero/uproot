/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef UPROOT_VOWN_INTERNAL_H
#define UPROOT_VOWN_INTERNAL_H

#include "ulexec.h"

#define VOWN_SLOTS_TOTAL         1024U
#define VOWN_F_EXPLICIT_OWNER_BIT (1U << 3)

#define VOWN_MOVE_NONE           0U
#define VOWN_MOVE_SET_UID_GID    1U
#define VOWN_MOVE_SET_ROOT_EXPL  2U

typedef struct {
    uint8_t  action;
    uint32_t uid;
    uint32_t gid;
} vown_move_plan_t;

const char *vown_host_to_vpath(const char *hp);
int         vown_match_home_vpath(const char *vp, uint32_t *out_uid, uint32_t *out_gid);
int         vown_match_home_host(const char *hp, uint32_t *out_uid, uint32_t *out_gid);
int         vown_lookup_ex(uint64_t dev, uint64_t ino, uint32_t *out_uid,
                           uint32_t *out_gid, uint32_t *out_flags);
int         vown_set_ex(uint64_t dev, uint64_t ino, uint32_t uid, uint32_t gid,
                        uint32_t mode, uint32_t flags);
uint32_t    vown_table_count(void);
uint32_t    vown_home_count_fast(void);

void vown_prepare_move_plan(const char *old_host, const char *new_host,
                            vown_move_plan_t *out_plan);
void vown_commit_move_plan(const char *post_host, const vown_move_plan_t *plan);

#endif /* UPROOT_VOWN_INTERNAL_H */
