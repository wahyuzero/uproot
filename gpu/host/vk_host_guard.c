/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#define _GNU_SOURCE
#include "vk_host_guard.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * 1. Aligned per-dispatch wire-reader scratch arena
 * ========================================================================= */

void uvk_align_pool_init(uvk_align_pool_t *ap) {
    if (!ap) return;
    ap->inline_used = 0;
    ap->slabs = NULL;
}

void uvk_align_pool_reset(uvk_align_pool_t *ap) {
    if (!ap) return;
    ap->inline_used = 0;
    uvk_align_slab_t *s = ap->slabs;
    ap->slabs = NULL;
    while (s) {
        uvk_align_slab_t *nxt = s->next;
        free(s);
        s = nxt;
    }
}

uvk_align_pool_t *uvk_align_pool_get(void **slot) {
    if (!slot) return NULL;
    uvk_align_pool_t *ap = (uvk_align_pool_t *)*slot;
    if (!ap) {
        ap = (uvk_align_pool_t *)malloc(sizeof(*ap));
        if (!ap) return NULL;
        uvk_align_pool_init(ap);
        *slot = ap;
    }
    return ap;
}

void uvk_align_pool_destroy_slot(void **slot) {
    if (!slot || !*slot) return;
    uvk_align_pool_t *ap = (uvk_align_pool_t *)*slot;
    uvk_align_pool_reset(ap);
    free(ap);
    *slot = NULL;
}

void *uvk_align_pool_alloc(uvk_align_pool_t *ap, size_t nbytes, size_t align) {
    if (!ap || nbytes == 0U) return NULL;
    if (align == 0U || (align & (align - 1U)) != 0U) align = 8U;
    if (align > 16U) align = 16U;

    size_t mask = align - 1U;
    size_t off = (ap->inline_used + mask) & ~mask;
    if (off >= ap->inline_used && nbytes <= UVK_ALIGN_POOL_INLINE &&
        off <= UVK_ALIGN_POOL_INLINE - nbytes) {
        ap->inline_used = off + nbytes;
        return &ap->inline_buf[off];
    }

    size_t total = 0;
    if (__builtin_add_overflow(sizeof(uvk_align_slab_t), nbytes, &total)) return NULL;
    uvk_align_slab_t *slab = (uvk_align_slab_t *)malloc(total);
    if (!slab) return NULL;
    slab->cap = nbytes;
    slab->next = ap->slabs;
    ap->slabs = slab;
    return slab->data;
}

const void *uvk_rd_aligned_bytes(uvk_rd_t *rd, uvk_align_pool_t *ap, size_t nbytes, size_t align) {
    if (!rd || rd->err || nbytes > rd->len - rd->pos) {
        if (rd) rd->err = 1;
        return NULL;
    }
    if (nbytes == 0U) return NULL;
    const uint8_t *src = rd->ptr + rd->pos;
    rd->pos += nbytes;

    if (align <= 1U || ((align & (align - 1U)) == 0U && (((uintptr_t)src & (align - 1U)) == 0U))) {
        return src;
    }
    void *dst = uvk_align_pool_alloc(ap, nbytes, align);
    if (!dst) {
        rd->err = 1;
        return NULL;
    }
    memcpy(dst, src, nbytes);
    return dst;
}

const void *uvk_rd_aligned_arr(uvk_rd_t *rd, uvk_align_pool_t *ap,
                               size_t count, size_t elem_sz, size_t align) {
    if (!rd || rd->err) return NULL;
    if (count == 0U) return NULL;
    size_t total = 0;
    if (__builtin_mul_overflow(count, elem_sz, &total)) {
        rd->err = 1;
        return NULL;
    }
    return uvk_rd_aligned_bytes(rd, ap, total, align);
}

/* =========================================================================
 * 2. Refcounted Vulkan handle table (deferred destroy)
 * ========================================================================= */

void uvk_reftab_free(uvk_ref_tab_t *t) {
    if (!t) return;
    free(t->slots);
    t->slots = NULL;
    t->cap = 0;
}

uint32_t uvk_reftab_add(uvk_ref_tab_t *t, uint64_t handle, uint64_t aux) {
    if (!t || handle == 0ULL) return 0U;
    for (uint32_t i = 1U; i < t->cap; i++) {
        if (t->slots[i].handle == 0ULL && t->slots[i].refcnt == 0U) {
            t->slots[i].handle = handle;
            t->slots[i].aux = aux;
            t->slots[i].last_seq = 0ULL;
            t->slots[i].refcnt = 0U;
            t->slots[i].zombie = 0U;
            t->slots[i].last_q = UVK_REF_Q_NONE;
            return i;
        }
    }
    uint32_t old_cap = t->cap;
    if (old_cap >= UVK_REFTAB_MAX_CAP) return 0U;
    uint32_t new_cap = old_cap ? (old_cap * 2U) : 64U;
    if (new_cap > UVK_REFTAB_MAX_CAP) new_cap = UVK_REFTAB_MAX_CAP;
    uvk_ref_slot_t *ns = (uvk_ref_slot_t *)realloc(t->slots, (size_t)new_cap * sizeof(*ns));
    if (!ns) return 0U;
    memset(ns + old_cap, 0, (size_t)(new_cap - old_cap) * sizeof(*ns));
    t->slots = ns;
    t->cap = new_cap;
    uint32_t idx = old_cap ? old_cap : 1U;
    t->slots[idx].handle = handle;
    t->slots[idx].aux = aux;
    t->slots[idx].last_seq = 0ULL;
    t->slots[idx].refcnt = 0U;
    t->slots[idx].zombie = 0U;
    t->slots[idx].last_q = UVK_REF_Q_NONE;
    return idx;
}

uint64_t uvk_reftab_get(const uvk_ref_tab_t *t, uint32_t id) {
    if (!t || id == 0U || id >= t->cap) return 0ULL;
    if (t->slots[id].zombie) return 0ULL;
    return t->slots[id].handle;
}

uint64_t uvk_reftab_get_aux(const uvk_ref_tab_t *t, uint32_t id) {
    if (!t || id == 0U || id >= t->cap) return 0ULL;
    if (t->slots[id].zombie || t->slots[id].handle == 0ULL) return 0ULL;
    return t->slots[id].aux;
}

uint32_t uvk_reftab_in_flight(const uvk_ref_tab_t *t, uint32_t id) {
    if (!t || id == 0U || id >= t->cap) return 0U;
    return t->slots[id].refcnt;
}

int uvk_reftab_is_zombie(const uvk_ref_tab_t *t, uint32_t id) {
    if (!t || id == 0U || id >= t->cap) return 1;
    return t->slots[id].zombie ? 1 : 0;
}

uint64_t uvk_reftab_raw_handle(const uvk_ref_tab_t *t, uint32_t id) {
    if (!t || id == 0U || id >= t->cap) return 0ULL;
    return t->slots[id].handle;
}

uint64_t uvk_reftab_acquire(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux) {
    if (out_aux) *out_aux = 0ULL;
    if (!t || id == 0U || id >= t->cap) return 0ULL;
    uvk_ref_slot_t *s = &t->slots[id];
    if (s->handle == 0ULL || s->zombie || s->refcnt == UINT32_MAX) return 0ULL;
    s->refcnt++;
    if (out_aux) *out_aux = s->aux;
    return s->handle;
}

static uint64_t reftab_release_ex(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux,
                                  uint64_t *out_seq, int8_t *out_q) {
    if (out_aux) *out_aux = 0ULL;
    if (out_seq) *out_seq = 0ULL;
    if (out_q) *out_q = UVK_REF_Q_NONE;
    if (!t || id == 0U || id >= t->cap) return 0ULL;
    uvk_ref_slot_t *s = &t->slots[id];
    if (s->refcnt == 0U) return 0ULL;
    s->refcnt--;
    if (s->refcnt == 0U && s->zombie) {
        uint64_t h = s->handle;
        if (out_aux) *out_aux = s->aux;
        if (out_seq) *out_seq = s->last_seq;
        if (out_q) *out_q = s->last_q;
        s->handle = 0ULL;
        s->aux = 0ULL;
        s->last_seq = 0ULL;
        s->zombie = 0U;
        s->last_q = UVK_REF_Q_NONE;
        return h;
    }
    return 0ULL;
}

uint64_t uvk_reftab_release(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux) {
    return reftab_release_ex(t, id, out_aux, NULL, NULL);
}

static uint64_t reftab_mark_destroy_ex(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux,
                                       uint64_t *out_seq, int8_t *out_q) {
    if (out_aux) *out_aux = 0ULL;
    if (out_seq) *out_seq = 0ULL;
    if (out_q) *out_q = UVK_REF_Q_NONE;
    if (!t || id == 0U || id >= t->cap) return 0ULL;
    uvk_ref_slot_t *s = &t->slots[id];
    if (s->handle == 0ULL || s->zombie) return 0ULL;
    if (s->refcnt == 0U) {
        uint64_t h = s->handle;
        if (out_aux) *out_aux = s->aux;
        if (out_seq) *out_seq = s->last_seq;
        if (out_q) *out_q = s->last_q;
        s->handle = 0ULL;
        s->aux = 0ULL;
        s->last_seq = 0ULL;
        s->zombie = 0U;
        s->last_q = UVK_REF_Q_NONE;
        return h;
    }
    s->zombie = 1U;
    return 0ULL;
}

uint64_t uvk_reftab_mark_destroy(uvk_ref_tab_t *t, uint32_t id, uint64_t *out_aux) {
    return reftab_mark_destroy_ex(t, id, out_aux, NULL, NULL);
}

void uvk_reftab_detach_by_aux(uvk_ref_tab_t *t, uint64_t aux_val) {
    if (!t || aux_val == 0ULL) return;
    for (uint32_t i = 1U; i < t->cap; i++) {
        uvk_ref_slot_t *s = &t->slots[i];
        if (s->aux == aux_val && s->handle != 0ULL) {
            if (s->refcnt == 0U) {
                s->handle = 0ULL;
                s->aux = 0ULL;
                s->last_seq = 0ULL;
                s->zombie = 0U;
                s->last_q = UVK_REF_Q_NONE;
            } else {
                /* Pool destruction will free this CB once the pool's refcnt drops to 0. */
                s->aux = 0ULL;
                s->zombie = 1U;
            }
        }
    }
}

void uvk_reftab_note_submit(uvk_ref_tab_t *t, uint32_t id, uint64_t seq, int8_t q_idx) {
    if (!t || id == 0U || id >= t->cap || seq == 0ULL) return;
    uvk_ref_slot_t *s = &t->slots[id];
    if (s->handle == 0ULL) return;
    s->last_seq = seq;
    if (s->last_q == UVK_REF_Q_NONE || s->last_q == q_idx) s->last_q = q_idx;
    else s->last_q = UVK_REF_Q_ANY;
}

void uvk_reftab_clear_busy(uvk_ref_tab_t *t, uint32_t id) {
    if (!t || id == 0U || id >= t->cap) return;
    t->slots[id].last_seq = 0ULL;
    t->slots[id].last_q = UVK_REF_Q_NONE;
}

/* =========================================================================
 * 3. GPU-execution-aware deferred retire queue & submit ref-tracker
 * ========================================================================= */

static int retire_is_idle(const uvk_retire_q_t *rq, uint64_t seq, int8_t q_idx) {
    if (!rq || seq == 0ULL) return 1;
    if (seq <= rq->dev_idle_seq) return 1;
    if (q_idx >= 0 && q_idx < (int8_t)UGPU_VK_MAX_QUEUES && seq <= rq->q_idle_seq[q_idx]) return 1;
    return 0;
}

static void retire_note_q_idle(uvk_retire_q_t *rq, int8_t q_idx, uint64_t seq) {
    if (!rq || seq == 0ULL) return;
    if (q_idx >= 0 && q_idx < (int8_t)UGPU_VK_MAX_QUEUES &&
        rq->q_active_submits[q_idx] == 0U && seq > rq->q_idle_seq[q_idx]) {
        rq->q_idle_seq[q_idx] = seq;
    }
}

static void retire_note_dev_idle(uvk_retire_q_t *rq, uint64_t seq) {
    if (!rq || seq == 0ULL) return;
    if (seq > rq->dev_idle_seq) rq->dev_idle_seq = seq;
    for (uint32_t i = 0; i < UGPU_VK_MAX_QUEUES; i++) {
        if (seq > rq->q_idle_seq[i]) rq->q_idle_seq[i] = seq;
    }
}

static int retire_push(uvk_retire_q_t *rq, uint8_t kind, uint64_t handle,
                       uint32_t pool_id, uint64_t seq, int8_t q_idx) {
    if (!rq || handle == 0ULL) return -1;
    if (rq->cnt >= rq->cap) {
        uint32_t ncap = rq->cap ? (rq->cap * 2U) : 32U;
        if (ncap < rq->cap || ncap > UVK_REFTAB_MAX_CAP) return -1;
        size_t nb = 0;
        if (__builtin_mul_overflow((size_t)ncap, sizeof(*rq->items), &nb)) return -1;
        uvk_retire_item_t *ni = (uvk_retire_item_t *)realloc(rq->items, nb);
        if (!ni) return -1;
        rq->items = ni;
        rq->cap = ncap;
    }
    rq->items[rq->cnt++] = (uvk_retire_item_t){
        .handle = handle, .seq = seq, .pool_id = pool_id, .kind = kind, .q_idx = q_idx
    };
    return 0;
}

void uvk_retire_free(uvk_retire_q_t *rq) {
    if (!rq) return;
    free(rq->items);
    memset(rq, 0, sizeof(*rq));
}

void uvk_retire_submit_begin(uvk_retire_q_t *rq, int8_t q_idx) {
    if (rq && q_idx >= 0 && q_idx < (int8_t)UGPU_VK_MAX_QUEUES) {
        rq->q_active_submits[q_idx]++;
    }
}

static int retire_fence_is_dev_idle(const uvk_retire_q_t *rq, uint64_t seq) {
    if (!rq || seq == 0ULL) return 1;
    return (seq <= rq->dev_idle_seq);
}

static void retire_fence_or_destroy(const uvk_ref_dtors_t *dt, VkFence f, uint64_t seq, int8_t q_idx) {
    if (!f || !dt || !dt->destroy_fence) return;
    if (retire_fence_is_dev_idle(dt->retire, seq)) {
        dt->destroy_fence(dt->dev, f, NULL);
        return;
    }
    if (dt->get_fence_status) {
        VkResult st = dt->get_fence_status(dt->dev, f);
        if (st == VK_SUCCESS || st == VK_ERROR_DEVICE_LOST) {
            if (st == VK_SUCCESS) retire_note_q_idle(dt->retire, q_idx, seq);
            dt->destroy_fence(dt->dev, f, NULL);
            uvk_retire_drain(dt);
            return;
        }
    } else if (retire_is_idle(dt->retire, seq, q_idx)) {
        dt->destroy_fence(dt->dev, f, NULL);
        return;
    }
    if (dt->retire && retire_push(dt->retire, UVK_RETIRE_FENCE, (uint64_t)f, 0U, seq, q_idx) == 0) {
        return;
    }
    dt->destroy_fence(dt->dev, f, NULL);
}

static void retire_sem_or_destroy(const uvk_ref_dtors_t *dt, VkSemaphore s, uint64_t seq, int8_t q_idx) {
    if (!s || !dt || !dt->destroy_sem) return;
    if (retire_is_idle(dt->retire, seq, q_idx)) {
        dt->destroy_sem(dt->dev, s, NULL);
        return;
    }
    if (dt->retire && retire_push(dt->retire, UVK_RETIRE_SEM, (uint64_t)s, 0U, seq, q_idx) == 0) {
        return;
    }
    dt->destroy_sem(dt->dev, s, NULL);
}

static void retire_pool_or_destroy(const uvk_ref_dtors_t *dt, VkCommandPool cp, uint64_t seq, int8_t q_idx) {
    if (!cp || !dt || !dt->destroy_pool) return;
    if (retire_is_idle(dt->retire, seq, q_idx)) {
        dt->destroy_pool(dt->dev, cp, NULL);
        return;
    }
    if (dt->retire && retire_push(dt->retire, UVK_RETIRE_POOL, (uint64_t)cp, 0U, seq, q_idx) == 0) {
        return;
    }
    dt->destroy_pool(dt->dev, cp, NULL);
}

static void retire_cb_or_free(const uvk_ref_dtors_t *dt, VkCommandBuffer cb,
                              uint32_t pool_id, uint64_t seq, int8_t q_idx) {
    if (!cb || !pool_id || !dt || !dt->free_cbs || !dt->cmd_pools) return;
    if (retire_is_idle(dt->retire, seq, q_idx)) {
        VkCommandPool cp = (VkCommandPool)uvk_reftab_raw_handle(dt->cmd_pools, pool_id);
        if (cp) dt->free_cbs(dt->dev, cp, 1, &cb);
        return;
    }
    if (dt->retire) {
        if (uvk_reftab_is_zombie(dt->cmd_pools, pool_id)) {
            /* Owning pool is already queued for destruction; vkDestroyCommandPool frees cb. */
            return;
        }
        if (uvk_reftab_acquire(dt->cmd_pools, pool_id, NULL) != 0ULL) {
            if (retire_push(dt->retire, UVK_RETIRE_CB, (uint64_t)(uintptr_t)cb, pool_id, seq, q_idx) == 0) {
                return;
            }
            (void)uvk_reftab_release(dt->cmd_pools, pool_id, NULL);
        }
    }
    VkCommandPool cp = (VkCommandPool)uvk_reftab_raw_handle(dt->cmd_pools, pool_id);
    if (cp) dt->free_cbs(dt->dev, cp, 1, &cb);
}

void uvk_retire_drain(const uvk_ref_dtors_t *dt) {
    if (!dt || !dt->retire || dt->retire->cnt == 0U) return;
    uvk_retire_q_t *rq = dt->retire;

    /* Pass 1: poll retired fences non-blockingly; signaled fences advance q_idle_seq. */
    if (dt->get_fence_status) {
        for (uint32_t i = 0; i < rq->cnt; i++) {
            uvk_retire_item_t *it = &rq->items[i];
            if (it->kind == UVK_RETIRE_FENCE && it->handle && !retire_fence_is_dev_idle(rq, it->seq)) {
                VkResult st = dt->get_fence_status(dt->dev, (VkFence)it->handle);
                if (st == VK_SUCCESS || st == VK_ERROR_DEVICE_LOST) {
                    if (st == VK_SUCCESS) retire_note_q_idle(rq, it->q_idx, it->seq);
                    if (dt->destroy_fence) dt->destroy_fence(dt->dev, (VkFence)it->handle, NULL);
                    it->handle = 0ULL;
                }
            }
        }
    }

    /* Pass 2: free ready CBs first (may release zombie cmd_pools), then fences/sems/pools. */
    int progress = 1;
    while (progress) {
        progress = 0;
        uint32_t n = rq->cnt;
        for (uint32_t i = 0; i < n; i++) {
            uvk_retire_item_t *it = &rq->items[i];
            if (it->kind != UVK_RETIRE_CB || !it->handle || !retire_is_idle(rq, it->seq, it->q_idx)) continue;
            VkCommandBuffer cb = (VkCommandBuffer)(uintptr_t)it->handle;
            uint32_t pid = it->pool_id;
            it->handle = 0ULL;
            progress = 1;
            if (dt->cmd_pools && pid) {
                VkCommandPool cp = (VkCommandPool)uvk_reftab_raw_handle(dt->cmd_pools, pid);
                if (cp && dt->free_cbs) dt->free_cbs(dt->dev, cp, 1, &cb);
                uint64_t pseq = 0ULL;
                int8_t pq = UVK_REF_Q_NONE;
                VkCommandPool dead_cp = (VkCommandPool)reftab_release_ex(dt->cmd_pools, pid, NULL, &pseq, &pq);
                if (dead_cp) retire_pool_or_destroy(dt, dead_cp, pseq, pq);
            }
        }
        n = rq->cnt;
        for (uint32_t i = 0; i < n; i++) {
            uvk_retire_item_t *it = &rq->items[i];
            if (!it->handle || it->kind == UVK_RETIRE_CB) continue;
            int ready = (it->kind == UVK_RETIRE_FENCE)
                ? (retire_fence_is_dev_idle(rq, it->seq) ||
                   (!dt->get_fence_status && retire_is_idle(rq, it->seq, it->q_idx)))
                : retire_is_idle(rq, it->seq, it->q_idx);
            if (!ready) continue;
            uint64_t h = it->handle;
            uint8_t k = it->kind;
            it->handle = 0ULL;
            progress = 1;
            if (k == UVK_RETIRE_FENCE && dt->destroy_fence) dt->destroy_fence(dt->dev, (VkFence)h, NULL);
            else if (k == UVK_RETIRE_SEM && dt->destroy_sem) dt->destroy_sem(dt->dev, (VkSemaphore)h, NULL);
            else if (k == UVK_RETIRE_POOL && dt->destroy_pool) dt->destroy_pool(dt->dev, (VkCommandPool)h, NULL);
        }
    }

    uint32_t wr = 0U;
    for (uint32_t i = 0; i < rq->cnt; i++) {
        if (rq->items[i].handle != 0ULL) rq->items[wr++] = rq->items[i];
    }
    rq->cnt = wr;
}

void uvk_retire_flush_all(const uvk_ref_dtors_t *dt) {
    if (!dt || !dt->retire) return;
    retire_note_dev_idle(dt->retire, UINT64_MAX);
    uvk_retire_drain(dt);
    uvk_retire_free(dt->retire);
}

void uvk_retire_on_dev_idle(const uvk_ref_dtors_t *dt, uint64_t seq) {
    if (!dt || !dt->retire) return;
    retire_note_dev_idle(dt->retire, seq);
    uvk_retire_drain(dt);
}

void uvk_retire_on_q_idle(const uvk_ref_dtors_t *dt, int8_t q_idx, uint64_t seq) {
    if (!dt || !dt->retire) return;
    if (q_idx >= 0 && q_idx < (int8_t)UGPU_VK_MAX_QUEUES && seq > dt->retire->q_idle_seq[q_idx]) {
        dt->retire->q_idle_seq[q_idx] = seq;
    }
    uvk_retire_drain(dt);
}

void uvk_reftab_note_fence_signaled(uvk_ref_tab_t *fences, uint32_t fid, const uvk_ref_dtors_t *dt) {
    if (!fences || fid == 0U || fid >= fences->cap) return;
    uvk_ref_slot_t *s = &fences->slots[fid];
    if (dt && dt->retire && s->last_seq != 0ULL) {
        retire_note_q_idle(dt->retire, s->last_q, s->last_seq);
    }
    s->last_seq = 0ULL;
    s->last_q = UVK_REF_Q_NONE;
    if (dt) uvk_retire_drain(dt);
}

int uvk_reftab_fence_can_reset(uvk_ref_tab_t *fences, uint32_t fid, const uvk_ref_dtors_t *dt) {
    if (!fences || fid == 0U || fid >= fences->cap) return 0;
    uvk_ref_slot_t *s = &fences->slots[fid];
    if (s->handle == 0ULL || s->zombie || s->refcnt != 0U) return 0;
    if (s->last_seq == 0ULL) return 1;
    if (dt && dt->retire && retire_fence_is_dev_idle(dt->retire, s->last_seq)) {
        s->last_seq = 0ULL;
        s->last_q = UVK_REF_Q_NONE;
        return 1;
    }
    if (dt && dt->get_fence_status) {
        VkResult st = dt->get_fence_status(dt->dev, (VkFence)s->handle);
        if (st == VK_SUCCESS) {
            uvk_reftab_note_fence_signaled(fences, fid, dt);
            return 1;
        }
        return 0;
    }
    return (dt && dt->retire && retire_is_idle(dt->retire, s->last_seq, s->last_q)) ? 1 : 0;
}

VkResult uvk_reftab_reset_fences(uvk_ref_tab_t *fences, const uint32_t *fids, uint32_t cnt,
                                 PFN_vkResetFences fn_reset, const uvk_ref_dtors_t *dt) {
    if (!fences || !fids || cnt == 0U || cnt > 256U || !fn_reset || !dt) return VK_ERROR_UNKNOWN;
    VkFence fs[256];
    for (uint32_t i = 0; i < cnt; i++) {
        fs[i] = (VkFence)uvk_reftab_get(fences, fids[i]);
        if (!fs[i] || !uvk_reftab_fence_can_reset(fences, fids[i], dt)) return VK_ERROR_UNKNOWN;
    }
    VkResult vr = fn_reset(dt->dev, cnt, fs);
    if (vr == VK_SUCCESS) {
        for (uint32_t i = 0; i < cnt; i++) uvk_reftab_clear_busy(fences, fids[i]);
    }
    return vr;
}

void uvk_reftab_destroy_fence(uvk_ref_tab_t *fences, uint32_t fid, const uvk_ref_dtors_t *dt) {
    uint64_t seq = 0ULL;
    int8_t q = UVK_REF_Q_NONE;
    VkFence f = (VkFence)reftab_mark_destroy_ex(fences, fid, NULL, &seq, &q);
    if (f) retire_fence_or_destroy(dt, f, seq, q);
    if (dt) uvk_retire_drain(dt);
}

void uvk_reftab_destroy_sem(uvk_ref_tab_t *sems, uint32_t sid, const uvk_ref_dtors_t *dt) {
    uint64_t seq = 0ULL;
    int8_t q = UVK_REF_Q_NONE;
    VkSemaphore s = (VkSemaphore)reftab_mark_destroy_ex(sems, sid, NULL, &seq, &q);
    if (s) retire_sem_or_destroy(dt, s, seq, q);
    if (dt) uvk_retire_drain(dt);
}

void uvk_reftab_free_cb(uvk_ref_tab_t *cmd_bufs, uint32_t cid, const uvk_ref_dtors_t *dt) {
    uint64_t aux_cp = 0ULL, seq = 0ULL;
    int8_t q = UVK_REF_Q_NONE;
    VkCommandBuffer cb = (VkCommandBuffer)(uintptr_t)reftab_mark_destroy_ex(cmd_bufs, cid, &aux_cp, &seq, &q);
    if (cb && aux_cp) retire_cb_or_free(dt, cb, (uint32_t)aux_cp, seq, q);
    if (dt) uvk_retire_drain(dt);
}

void uvk_reftab_destroy_pool(uvk_ref_tab_t *cmd_pools, uint32_t cpid, const uvk_ref_dtors_t *dt) {
    uint64_t seq = 0ULL;
    int8_t q = UVK_REF_Q_NONE;
    VkCommandPool cp = (VkCommandPool)reftab_mark_destroy_ex(cmd_pools, cpid, NULL, &seq, &q);
    if (cp) retire_pool_or_destroy(dt, cp, seq, q);
    if (dt) uvk_retire_drain(dt);
}

static void id_vec_init(uvk_id_vec_t *v) {
    v->ids = v->inline_ids;
    v->cnt = 0U;
    v->cap = (uint32_t)(sizeof(v->inline_ids) / sizeof(v->inline_ids[0]));
}

static void id_vec_free(uvk_id_vec_t *v) {
    if (v->ids && v->ids != v->inline_ids) free(v->ids);
    v->ids = v->inline_ids;
    v->cnt = 0U;
    v->cap = (uint32_t)(sizeof(v->inline_ids) / sizeof(v->inline_ids[0]));
}

static int id_vec_push(uvk_id_vec_t *v, uint32_t id) {
    if (v->cnt >= v->cap) {
        if (v->cap > (UINT32_MAX / 2U)) return -1;
        uint32_t ncap = v->cap * 2U;
        size_t nbytes = 0;
        if (__builtin_mul_overflow((size_t)ncap, sizeof(uint32_t), &nbytes)) return -1;
        uint32_t *nb = (uint32_t *)malloc(nbytes);
        if (!nb) return -1;
        memcpy(nb, v->ids, (size_t)v->cnt * sizeof(uint32_t));
        if (v->ids != v->inline_ids) free(v->ids);
        v->ids = nb;
        v->cap = ncap;
    }
    v->ids[v->cnt++] = id;
    return 0;
}

void uvk_submit_refs_init(uvk_submit_refs_t *sr) {
    if (!sr) return;
    sr->fence_id = 0U;
    id_vec_init(&sr->sem_ids);
    id_vec_init(&sr->cb_ids);
    id_vec_init(&sr->pool_ids);
}

void uvk_submit_refs_free(uvk_submit_refs_t *sr) {
    if (!sr) return;
    sr->fence_id = 0U;
    id_vec_free(&sr->sem_ids);
    id_vec_free(&sr->cb_ids);
    id_vec_free(&sr->pool_ids);
}

int uvk_submit_refs_push_sem(uvk_submit_refs_t *sr, uint32_t sem_id) {
    return sr ? id_vec_push(&sr->sem_ids, sem_id) : -1;
}

int uvk_submit_refs_push_cb_pool(uvk_submit_refs_t *sr, uint32_t cb_id, uint32_t pool_id) {
    if (!sr) return -1;
    if (id_vec_push(&sr->cb_ids, cb_id) != 0) return -1;
    if (id_vec_push(&sr->pool_ids, pool_id) != 0) {
        sr->cb_ids.cnt--;
        return -1;
    }
    return 0;
}

void uvk_reftab_release_fences(uvk_ref_tab_t *fences, const uint32_t *ids, uint32_t cnt,
                               const uvk_ref_dtors_t *dt) {
    if (!fences || !ids) return;
    for (uint32_t i = 0; i < cnt; i++) {
        uint64_t seq = 0ULL;
        int8_t q = UVK_REF_Q_NONE;
        VkFence f = (VkFence)reftab_release_ex(fences, ids[i], NULL, &seq, &q);
        if (f) retire_fence_or_destroy(dt, f, seq, q);
    }
}

void uvk_reftab_release_sems(uvk_ref_tab_t *sems, const uint32_t *ids, uint32_t cnt,
                             const uvk_ref_dtors_t *dt) {
    if (!sems || !ids) return;
    for (uint32_t i = 0; i < cnt; i++) {
        uint64_t seq = 0ULL;
        int8_t q = UVK_REF_Q_NONE;
        VkSemaphore s = (VkSemaphore)reftab_release_ex(sems, ids[i], NULL, &seq, &q);
        if (s) retire_sem_or_destroy(dt, s, seq, q);
    }
}

void uvk_reftab_release_sems_submitted(uvk_ref_tab_t *sems, const uint32_t *ids, uint32_t cnt,
                                       int8_t q_idx, int submitted_ok, const uvk_ref_dtors_t *dt) {
    if (!sems || !ids) return;
    if (submitted_ok && dt && dt->retire) {
        uint64_t rseq = ++dt->retire->cur_seq;
        for (uint32_t i = 0; i < cnt; i++) uvk_reftab_note_submit(sems, ids[i], rseq, q_idx);
    }
    uvk_reftab_release_sems(sems, ids, cnt, dt);
}

void uvk_reftab_release_signal_submit(uvk_ref_tab_t *fences, uint32_t fid,
                                      uvk_ref_tab_t *sems, uint32_t sid,
                                      int8_t q_idx, int did_sub, int submitted_ok,
                                      const uvk_ref_dtors_t *dt) {
    if (did_sub && dt && dt->retire && q_idx >= 0 && q_idx < (int8_t)UGPU_VK_MAX_QUEUES &&
        dt->retire->q_active_submits[q_idx] > 0U) {
        dt->retire->q_active_submits[q_idx]--;
    }
    if (submitted_ok && dt && dt->retire) {
        uint64_t rseq = ++dt->retire->cur_seq;
        if (fid) uvk_reftab_note_submit(fences, fid, rseq, q_idx);
        if (sid) uvk_reftab_note_submit(sems, sid, rseq, q_idx);
    }
    if (fid) uvk_reftab_release_fences(fences, &fid, 1U, dt);
    if (sid) uvk_reftab_release_sems(sems, &sid, 1U, dt);
    if (dt) uvk_retire_drain(dt);
}

void uvk_reftab_release_submit(uvk_ref_tab_t *fences, uvk_ref_tab_t *sems,
                               uvk_ref_tab_t *cmd_bufs, uvk_ref_tab_t *cmd_pools,
                               const uvk_submit_refs_t *sr, const uvk_ref_dtors_t *dt,
                               int8_t q_idx, int submitted_ok) {
    if (!sr) return;
    if (dt && dt->retire && q_idx >= 0 && q_idx < (int8_t)UGPU_VK_MAX_QUEUES &&
        dt->retire->q_active_submits[q_idx] > 0U) {
        dt->retire->q_active_submits[q_idx]--;
    }
    if (submitted_ok && dt && dt->retire) {
        uint64_t rseq = ++dt->retire->cur_seq;
        if (sr->fence_id) uvk_reftab_note_submit(fences, sr->fence_id, rseq, q_idx);
        for (uint32_t i = 0; i < sr->sem_ids.cnt; i++) uvk_reftab_note_submit(sems, sr->sem_ids.ids[i], rseq, q_idx);
        for (uint32_t i = 0; i < sr->cb_ids.cnt; i++) uvk_reftab_note_submit(cmd_bufs, sr->cb_ids.ids[i], rseq, q_idx);
        for (uint32_t i = 0; i < sr->pool_ids.cnt; i++) uvk_reftab_note_submit(cmd_pools, sr->pool_ids.ids[i], rseq, q_idx);
    }
    if (sr->fence_id) uvk_reftab_release_fences(fences, &sr->fence_id, 1U, dt);
    uvk_reftab_release_sems(sems, sr->sem_ids.ids, sr->sem_ids.cnt, dt);
    for (uint32_t i = 0; i < sr->cb_ids.cnt; i++) {
        uint64_t aux_cp = 0ULL, seq = 0ULL;
        int8_t q = UVK_REF_Q_NONE;
        VkCommandBuffer cb = (VkCommandBuffer)(uintptr_t)reftab_release_ex(cmd_bufs, sr->cb_ids.ids[i], &aux_cp, &seq, &q);
        if (cb && aux_cp) retire_cb_or_free(dt, cb, (uint32_t)aux_cp, seq, q);
    }
    for (uint32_t i = 0; i < sr->pool_ids.cnt; i++) {
        uint64_t seq = 0ULL;
        int8_t q = UVK_REF_Q_NONE;
        VkCommandPool cp = (VkCommandPool)reftab_release_ex(cmd_pools, sr->pool_ids.ids[i], NULL, &seq, &q);
        if (cp) retire_pool_or_destroy(dt, cp, seq, q);
    }
    if (dt) uvk_retire_drain(dt);
}

/* =========================================================================
 * 4. Sliced blocking Vulkan waits (100 ms intervals + peer/teardown abort)
 * ========================================================================= */

static int uvk_wait_should_abort(ugpu_ring_t *r,
                                 const _Atomic int *dev_destroying,
                                 const _Atomic int *host_stopping) {
    if (dev_destroying && atomic_load_explicit(dev_destroying, memory_order_acquire) != 0) return 1;
    if (host_stopping && atomic_load_explicit(host_stopping, memory_order_acquire) != 0) return 1;
    if (r && ugpu_ring_check_peer_dead(r)) return 1;
    return 0;
}

VkResult uvk_wait_fences_sliced(ugpu_ring_t *r, PFN_vkWaitForFences fn, VkDevice vkdev,
                                uint32_t cnt, const VkFence *fs, VkBool32 wait_all,
                                uint64_t timeout,
                                const _Atomic int *dev_destroying,
                                const _Atomic int *host_stopping) {
    if (!fn) return VK_ERROR_DEVICE_LOST;
    if (timeout == 0ULL) return fn(vkdev, cnt, fs, wait_all, 0ULL);

    uint64_t t0 = (timeout == UINT64_MAX) ? 0ULL : ugpu_now_ns();
    for (;;) {
        uint64_t slice = UVK_HOST_WAIT_SLICE_NS;
        if (timeout != UINT64_MAX) {
            uint64_t elapsed = ugpu_now_ns() - t0;
            if (elapsed >= timeout) return VK_TIMEOUT;
            uint64_t rem = timeout - elapsed;
            if (rem < slice) slice = rem;
        }
        VkResult vr = fn(vkdev, cnt, fs, wait_all, slice);
        if (vr != VK_TIMEOUT) return vr;
        if (timeout != UINT64_MAX && (ugpu_now_ns() - t0) >= timeout) return VK_TIMEOUT;
        if (uvk_wait_should_abort(r, dev_destroying, host_stopping)) return VK_ERROR_DEVICE_LOST;
    }
}

VkResult uvk_wait_semaphores_sliced(ugpu_ring_t *r, PFN_vkWaitSemaphores fn, VkDevice vkdev,
                                    const VkSemaphoreWaitInfo *wi, uint64_t timeout,
                                    const _Atomic int *dev_destroying,
                                    const _Atomic int *host_stopping) {
    if (!fn || !wi) return VK_ERROR_DEVICE_LOST;
    if (timeout == 0ULL) return fn(vkdev, wi, 0ULL);

    uint64_t t0 = (timeout == UINT64_MAX) ? 0ULL : ugpu_now_ns();
    for (;;) {
        uint64_t slice = UVK_HOST_WAIT_SLICE_NS;
        if (timeout != UINT64_MAX) {
            uint64_t elapsed = ugpu_now_ns() - t0;
            if (elapsed >= timeout) return VK_TIMEOUT;
            uint64_t rem = timeout - elapsed;
            if (rem < slice) slice = rem;
        }
        VkResult vr = fn(vkdev, wi, slice);
        if (vr != VK_TIMEOUT) return vr;
        if (timeout != UINT64_MAX && (ugpu_now_ns() - t0) >= timeout) return VK_TIMEOUT;
        if (uvk_wait_should_abort(r, dev_destroying, host_stopping)) return VK_ERROR_DEVICE_LOST;
    }
}
