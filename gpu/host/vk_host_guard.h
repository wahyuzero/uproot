/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#ifndef UPROOT_VK_HOST_GUARD_H
#define UPROOT_VK_HOST_GUARD_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan_core.h>

#include "../common/uproot_gpu_ring.h"
#include "../common/vk_proto.h"

#define UVK_HOST_WAIT_SLICE_NS 100000000ULL /* 100 ms wait slice for peer-liveness polling */
#define UVK_REFTAB_MAX_CAP     (1U << 20)
#define UVK_ALIGN_POOL_INLINE  4096U

/* -------- Aligned per-dispatch wire-reader scratch arena -------- */
typedef struct uvk_align_slab {
    struct uvk_align_slab *next;
    size_t                 cap;
    _Alignas(16) uint8_t   data[];
} uvk_align_slab_t;

typedef struct uvk_align_pool {
    _Alignas(16) uint8_t inline_buf[UVK_ALIGN_POOL_INLINE];
    size_t               inline_used;
    uvk_align_slab_t    *slabs;
} uvk_align_pool_t;

void              uvk_align_pool_init(uvk_align_pool_t *ap);
void              uvk_align_pool_reset(uvk_align_pool_t *ap);
uvk_align_pool_t *uvk_align_pool_get(void **slot);
void              uvk_align_pool_destroy_slot(void **slot);
void             *uvk_align_pool_alloc(uvk_align_pool_t *ap, size_t nbytes, size_t align);
const void *uvk_rd_aligned_bytes(uvk_rd_t *rd, uvk_align_pool_t *ap, size_t nbytes, size_t align);
const void *uvk_rd_aligned_arr(uvk_rd_t *rd, uvk_align_pool_t *ap,
                               size_t count, size_t elem_sz, size_t align);

#define UVK_RD_ARR(rd, ap, T, cnt) \
    ((const T *)uvk_rd_aligned_arr((rd), (ap), (size_t)(cnt), sizeof(T), _Alignof(T)))
#define UVK_RD_BYTES_ALIGNED(rd, ap, nbytes, align) \
    uvk_rd_aligned_bytes((rd), (ap), (size_t)(nbytes), (align))

/* -------- Refcounted handle table with deferred destroy (caller holds device mutex) -------- */
#define UVK_REF_Q_NONE (-1)
#define UVK_REF_Q_ANY  (-2)

typedef struct {
    uint64_t handle;   /* Underlying Vk* handle (0 = empty) */
    uint64_t aux;      /* Optional owning ID (e.g. cmd_pool_id for cmd_bufs) */
    uint64_t last_seq; /* Last GPU submit seq using this handle (0 = idle/signaled) */
    uint32_t refcnt;   /* Active unlocked-call borrowers */
    uint8_t  zombie;   /* 1 = destroy requested while refcnt > 0; hidden from new lookups */
    int8_t   last_q;   /* UVK_REF_Q_NONE, 0..UGPU_VK_MAX_QUEUES-1, or UVK_REF_Q_ANY */
    uint8_t  _pad[2];
} uvk_ref_slot_t;

typedef struct {
    uvk_ref_slot_t *slots;
    uint32_t        cap;
} uvk_ref_tab_t;

typedef enum {
    UVK_RETIRE_FENCE = 1,
    UVK_RETIRE_SEM   = 2,
    UVK_RETIRE_CB    = 3,
    UVK_RETIRE_POOL  = 4
} uvk_retire_kind_t;

typedef struct {
    uint64_t handle;
    uint64_t seq;
    uint32_t pool_id;
    uint8_t  kind;
    int8_t   q_idx;
    uint8_t  _pad[2];
} uvk_retire_item_t;

typedef struct {
    uvk_retire_item_t *items;
    uint32_t           cnt;
    uint32_t           cap;
    uint64_t           cur_seq;
    uint64_t           dev_idle_seq;
    uint64_t           q_idle_seq[UGPU_VK_MAX_QUEUES];
    uint32_t           q_active_submits[UGPU_VK_MAX_QUEUES];
} uvk_retire_q_t;

void     uvk_reftab_free(uvk_ref_tab_t *t);
uint32_t uvk_reftab_add(uvk_ref_tab_t *t, uint64_t handle, uint64_t aux);
uint64_t uvk_reftab_get(const uvk_ref_tab_t *t, uint32_t id);
uint64_t uvk_reftab_get_aux(const uvk_ref_tab_t *t, uint32_t id);
uint32_t uvk_reftab_in_flight(const uvk_ref_tab_t *t, uint32_t id);
int      uvk_reftab_is_zombie(const uvk_ref_tab_t *t, uint32_t id);
uint64_t uvk_reftab_acquire(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux);
/* Decrements refcnt; returns non-zero handle iff refcnt hit 0 AND zombie==1 (caller destroys it). */
uint64_t uvk_reftab_release(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux);
/* Marks handle destroyed; returns handle immediately if refcnt==0, else 0 (deferred to release). */
uint64_t uvk_reftab_mark_destroy(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux);
/* Returns raw handle including zombie entries (for pool handle lookup during deferred CB free). */
uint64_t uvk_reftab_raw_handle(const uvk_ref_tab_t *t, uint32_t id);
/* Detach all CB slots owned by cpid (used on DESTROY_CMD_POOL): clears idle, marks in-flight zombie with aux=0. */
void     uvk_reftab_detach_by_aux(uvk_ref_tab_t *t, uint64_t aux_val);
void     uvk_reftab_note_submit(uvk_ref_tab_t *t, uint32_t id, uint64_t seq, int8_t q_idx);
void     uvk_reftab_clear_busy(uvk_ref_tab_t *t, uint32_t id);

/* -------- Compact ref-tracker for unlocked vkQueueSubmit -------- */
typedef struct {
    uint32_t *ids;
    uint32_t  cnt;
    uint32_t  cap;
    uint32_t  inline_ids[32];
} uvk_id_vec_t;

typedef struct {
    uint32_t     fence_id;
    uvk_id_vec_t sem_ids;
    uvk_id_vec_t cb_ids;
    uvk_id_vec_t pool_ids;
} uvk_submit_refs_t;

void uvk_submit_refs_init(uvk_submit_refs_t *sr);
void uvk_submit_refs_free(uvk_submit_refs_t *sr);
int  uvk_submit_refs_push_sem(uvk_submit_refs_t *sr, uint32_t sem_id);
int  uvk_submit_refs_push_cb_pool(uvk_submit_refs_t *sr, uint32_t cb_id, uint32_t pool_id);

typedef struct {
    VkDevice                 dev;
    PFN_vkGetFenceStatus     get_fence_status;
    PFN_vkDestroyFence       destroy_fence;
    PFN_vkDestroySemaphore   destroy_sem;
    PFN_vkFreeCommandBuffers free_cbs;
    PFN_vkDestroyCommandPool destroy_pool;
    uvk_retire_q_t          *retire;
    uvk_ref_tab_t           *cmd_pools;
} uvk_ref_dtors_t;

void uvk_retire_free(uvk_retire_q_t *rq);
void uvk_retire_submit_begin(uvk_retire_q_t *rq, int8_t q_idx);
void uvk_retire_on_dev_idle(const uvk_ref_dtors_t *dt, uint64_t seq);
void uvk_retire_on_q_idle(const uvk_ref_dtors_t *dt, int8_t q_idx, uint64_t seq);
void uvk_retire_drain(const uvk_ref_dtors_t *dt);
void uvk_retire_flush_all(const uvk_ref_dtors_t *dt);

void uvk_reftab_note_fence_signaled(uvk_ref_tab_t *fences, uint32_t fid, const uvk_ref_dtors_t *dt);
int  uvk_reftab_fence_can_reset(uvk_ref_tab_t *fences, uint32_t fid, const uvk_ref_dtors_t *dt);
VkResult uvk_reftab_reset_fences(uvk_ref_tab_t *fences, const uint32_t *fids, uint32_t cnt,
                                 PFN_vkResetFences fn_reset, const uvk_ref_dtors_t *dt);
void uvk_reftab_destroy_fence(uvk_ref_tab_t *fences, uint32_t fid, const uvk_ref_dtors_t *dt);
void uvk_reftab_destroy_sem(uvk_ref_tab_t *sems, uint32_t sid, const uvk_ref_dtors_t *dt);
void uvk_reftab_free_cb(uvk_ref_tab_t *cmd_bufs, uint32_t cid, const uvk_ref_dtors_t *dt);
void uvk_reftab_destroy_pool(uvk_ref_tab_t *cmd_pools, uint32_t cpid, const uvk_ref_dtors_t *dt);
void uvk_reftab_release_fences(uvk_ref_tab_t *fences, const uint32_t *ids, uint32_t cnt,
                               const uvk_ref_dtors_t *dt);
void uvk_reftab_release_sems(uvk_ref_tab_t *sems, const uint32_t *ids, uint32_t cnt,
                             const uvk_ref_dtors_t *dt);
void uvk_reftab_release_sems_submitted(uvk_ref_tab_t *sems, const uint32_t *ids, uint32_t cnt,
                                       int8_t q_idx, int submitted_ok, const uvk_ref_dtors_t *dt);
void uvk_reftab_release_signal_submit(uvk_ref_tab_t *fences, uint32_t fid,
                                      uvk_ref_tab_t *sems, uint32_t sid,
                                      int8_t q_idx, int did_sub, int submitted_ok,
                                      const uvk_ref_dtors_t *dt);
void uvk_reftab_release_submit(uvk_ref_tab_t *fences, uvk_ref_tab_t *sems,
                               uvk_ref_tab_t *cmd_bufs, uvk_ref_tab_t *cmd_pools,
                               const uvk_submit_refs_t *sr, const uvk_ref_dtors_t *dt,
                               int8_t q_idx, int submitted_ok);

/* -------- Sliced blocking Vulkan waits (<= 100 ms per slice, abort on peer death/teardown) -------- */
VkResult uvk_wait_fences_sliced(ugpu_ring_t *r, PFN_vkWaitForFences fn, VkDevice vkdev,
                                uint32_t cnt, const VkFence *fs, VkBool32 wait_all,
                                uint64_t timeout,
                                const _Atomic int *dev_destroying,
                                const _Atomic int *host_stopping);

VkResult uvk_wait_semaphores_sliced(ugpu_ring_t *r, PFN_vkWaitSemaphores fn, VkDevice vkdev,
                                    const VkSemaphoreWaitInfo *wi, uint64_t timeout,
                                    const _Atomic int *dev_destroying,
                                    const _Atomic int *host_stopping);

#endif /* UPROOT_VK_HOST_GUARD_H */
