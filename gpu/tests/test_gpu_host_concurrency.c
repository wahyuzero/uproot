/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Host GPU Concurrency, Deferred-Destroy, Sliced-Wait & Alignment Unit Tests.
 * Links directly against real common/uproot_gpu_ring.c, host/vk_host_guard.c,
 * and host/host_sync_img.c with lightweight host driver stubs.
 */
#define _GNU_SOURCE
#define VK_NO_PROTOTYPES

#include "../host/uproot_gpud.h"
#include "../host/host_sync_img.h"
#include "../host/vk_host_guard.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* -------- Minimal host runtime globals required by host_sync_img.c -------- */
ugpu_host_api_t  g_api;
pthread_mutex_t  g_reg_mtx = PTHREAD_MUTEX_INITIALIZER;
_Atomic int      g_ugpu_host_stop = 0;

void ugpu_bus_push_cleanup(ugpu_bus_cleanup_fn fn, void *ctx) { (void)fn; (void)ctx; }
void ugpu_bus_pop_cleanup(void) {}
void ugpu_bus_remove_cleanup(ugpu_bus_cleanup_fn fn, void *ctx) { (void)fn; (void)ctx; }
void ugpu_bus_run_cleanups(void) {}
void ugpu_bus_unlock_mtx_cb(void *mtx) {
    if (mtx) pthread_mutex_unlock((pthread_mutex_t *)mtx);
}

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

/* -------- Mock Vulkan destructors & order recorder -------- */
static _Atomic int g_destroy_fence_cnt = 0;
static _Atomic int g_destroy_sem_cnt = 0;
static _Atomic int g_free_cb_cnt = 0;
static _Atomic int g_destroy_pool_cnt = 0;
static char        g_order_log[256];
static size_t      g_order_len = 0;

static void log_event(char tag) {
    if (g_order_len + 1 < sizeof(g_order_log)) {
        g_order_log[g_order_len++] = tag;
        g_order_log[g_order_len] = '\0';
    }
}

static VKAPI_ATTR void VKAPI_CALL mock_destroy_fence(VkDevice d, VkFence f, const VkAllocationCallbacks *a) {
    (void)d; (void)a;
    CHECK(f != VK_NULL_HANDLE);
    atomic_fetch_add(&g_destroy_fence_cnt, 1);
    log_event('F');
}

static VKAPI_ATTR void VKAPI_CALL mock_destroy_sem(VkDevice d, VkSemaphore s, const VkAllocationCallbacks *a) {
    (void)d; (void)a;
    CHECK(s != VK_NULL_HANDLE);
    atomic_fetch_add(&g_destroy_sem_cnt, 1);
    log_event('S');
}

static VKAPI_ATTR void VKAPI_CALL mock_free_cbs(VkDevice d, VkCommandPool p, uint32_t cnt, const VkCommandBuffer *cbs) {
    (void)d;
    CHECK(p != VK_NULL_HANDLE && cnt == 1U && cbs && cbs[0] != VK_NULL_HANDLE);
    atomic_fetch_add(&g_free_cb_cnt, 1);
    log_event('C');
}

static VKAPI_ATTR void VKAPI_CALL mock_destroy_pool(VkDevice d, VkCommandPool p, const VkAllocationCallbacks *a) {
    (void)d; (void)a;
    CHECK(p != VK_NULL_HANDLE);
    atomic_fetch_add(&g_destroy_pool_cnt, 1);
    log_event('P');
}

/* -------- Test 1: Vulkan reftab deferred destroy + CB/pool ordering + stress -------- */
typedef struct {
    pthread_mutex_t *mtx;
    uvk_ref_tab_t   *tab;
    const uvk_ref_dtors_t *dt;
    _Atomic int     *stop;
    _Atomic int     *created;
    uint32_t        *cur_id;
} reftab_stress_arg_t;

static void *reftab_borrower_thr(void *arg) {
    reftab_stress_arg_t *a = (reftab_stress_arg_t *)arg;
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        pthread_mutex_lock(a->mtx);
        uint32_t id = *a->cur_id;
        uint64_t h = id ? uvk_reftab_acquire(a->tab, id, NULL) : 0ULL;
        pthread_mutex_unlock(a->mtx);
        if (h) {
            sched_yield();
            pthread_mutex_lock(a->mtx);
            uvk_reftab_release_fences(a->tab, &id, 1U, a->dt);
            pthread_mutex_unlock(a->mtx);
        }
    }
    return NULL;
}

static _Atomic int g_mock_fence_ready = 0;
static _Atomic uint64_t g_mock_unsignaled_fence = 0ULL;
static _Atomic int g_reset_fence_cnt = 0;

static VKAPI_ATTR VkResult VKAPI_CALL mock_get_fence_status(VkDevice d, VkFence f) {
    (void)d;
    uint64_t uf = atomic_load(&g_mock_unsignaled_fence);
    if (uf != 0ULL && (uint64_t)f == uf) return VK_NOT_READY;
    return atomic_load(&g_mock_fence_ready) ? VK_SUCCESS : VK_NOT_READY;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_reset_fences(VkDevice d, uint32_t cnt, const VkFence *fs) {
    (void)d; (void)fs;
    CHECK(cnt > 0U && fs != NULL);
    atomic_fetch_add(&g_reset_fence_cnt, (int)cnt);
    return VK_SUCCESS;
}

static void test_uvk_reftab_deferred_and_pool_order(void) {
    uvk_ref_tab_t fences = {0}, sems = {0}, cbs = {0}, pools = {0};
    uvk_retire_q_t retire = {0};
    uvk_ref_dtors_t dt = {
        (VkDevice)(uintptr_t)0x1000, mock_get_fence_status,
        mock_destroy_fence, mock_destroy_sem, mock_free_cbs, mock_destroy_pool,
        &retire, &pools
    };

    /* 1a. Fence refcount + deferred destroy */
    atomic_store(&g_destroy_fence_cnt, 0);
    g_order_len = 0; g_order_log[0] = '\0';
    uint32_t fid = uvk_reftab_add(&fences, 0x1111ULL, 0ULL);
    CHECK(fid == 1U);
    CHECK(uvk_reftab_acquire(&fences, fid, NULL) == 0x1111ULL);
    CHECK(uvk_reftab_acquire(&fences, fid, NULL) == 0x1111ULL);
    CHECK(uvk_reftab_in_flight(&fences, fid) == 2U);
    CHECK(uvk_reftab_mark_destroy(&fences, fid, NULL) == 0ULL); /* deferred */
    CHECK(uvk_reftab_is_zombie(&fences, fid) == 1);
    CHECK(uvk_reftab_get(&fences, fid) == 0ULL);
    CHECK(uvk_reftab_acquire(&fences, fid, NULL) == 0ULL);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 0);
    uvk_reftab_release_fences(&fences, &fid, 1U, &dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 0);
    uvk_reftab_release_fences(&fences, &fid, 1U, &dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 1);
    /* Slot reuse after final release */
    CHECK(uvk_reftab_add(&fences, 0x2222ULL, 0ULL) == fid);
    CHECK(uvk_reftab_mark_destroy(&fences, fid, NULL) == 0x2222ULL);

    /* 1b. Case A: FREE_CMD_BUFS while CB in flight (pool stays alive) -> CB freed, pool kept */
    atomic_store(&g_free_cb_cnt, 0);
    atomic_store(&g_destroy_pool_cnt, 0);
    g_order_len = 0; g_order_log[0] = '\0';
    uint32_t pid1 = uvk_reftab_add(&pools, 0xA001ULL, 0ULL);
    uint32_t cid1 = uvk_reftab_add(&cbs, 0xB001ULL, (uint64_t)pid1);
    uvk_submit_refs_t sr;
    uvk_submit_refs_init(&sr);
    uint64_t aux = 0;
    CHECK(uvk_reftab_acquire(&cbs, cid1, &aux) == 0xB001ULL && aux == pid1);
    CHECK(uvk_reftab_acquire(&pools, pid1, NULL) == 0xA001ULL);
    CHECK(uvk_submit_refs_push_cb_pool(&sr, cid1, pid1) == 0);
    CHECK(uvk_reftab_mark_destroy(&cbs, cid1, NULL) == 0ULL); /* deferred */
    uvk_reftab_release_submit(&fences, &sems, &cbs, &pools, &sr, &dt, UVK_REF_Q_NONE, 0);
    uvk_submit_refs_free(&sr);
    CHECK(atomic_load(&g_free_cb_cnt) == 1);
    CHECK(atomic_load(&g_destroy_pool_cnt) == 0);
    CHECK(strcmp(g_order_log, "C") == 0);

    /* 1c. Case B: DESTROY_CMD_POOL while CB in flight -> skip vkFreeCommandBuffers, destroy pool */
    atomic_store(&g_free_cb_cnt, 0);
    atomic_store(&g_destroy_pool_cnt, 0);
    g_order_len = 0; g_order_log[0] = '\0';
    uint32_t cid2 = uvk_reftab_add(&cbs, 0xB002ULL, (uint64_t)pid1);
    uvk_submit_refs_init(&sr);
    CHECK(uvk_reftab_acquire(&cbs, cid2, &aux) == 0xB002ULL && aux == pid1);
    CHECK(uvk_reftab_acquire(&pools, pid1, NULL) == 0xA001ULL);
    CHECK(uvk_submit_refs_push_cb_pool(&sr, cid2, pid1) == 0);
    uvk_reftab_detach_by_aux(&cbs, (uint64_t)pid1);
    CHECK(uvk_reftab_mark_destroy(&pools, pid1, NULL) == 0ULL);
    uvk_reftab_release_submit(&fences, &sems, &cbs, &pools, &sr, &dt, UVK_REF_Q_NONE, 0);
    uvk_submit_refs_free(&sr);
    CHECK(atomic_load(&g_free_cb_cnt) == 0);
    CHECK(atomic_load(&g_destroy_pool_cnt) == 1);
    CHECK(strcmp(g_order_log, "P") == 0);

    /* 1d. Case C: FREE_CMD_BUFS then DESTROY_CMD_POOL while CB in flight -> no double-free, pool destroyed once */
    atomic_store(&g_free_cb_cnt, 0);
    atomic_store(&g_destroy_pool_cnt, 0);
    g_order_len = 0; g_order_log[0] = '\0';
    uint32_t pid2 = uvk_reftab_add(&pools, 0xA002ULL, 0ULL);
    uint32_t cid3 = uvk_reftab_add(&cbs, 0xB003ULL, (uint64_t)pid2);
    uvk_submit_refs_init(&sr);
    CHECK(uvk_reftab_acquire(&cbs, cid3, &aux) == 0xB003ULL);
    CHECK(uvk_reftab_acquire(&pools, pid2, NULL) == 0xA002ULL);
    CHECK(uvk_submit_refs_push_cb_pool(&sr, cid3, pid2) == 0);
    CHECK(uvk_reftab_mark_destroy(&cbs, cid3, NULL) == 0ULL);
    uvk_reftab_detach_by_aux(&cbs, (uint64_t)pid2);
    CHECK(uvk_reftab_mark_destroy(&pools, pid2, NULL) == 0ULL);
    uvk_reftab_release_submit(&fences, &sems, &cbs, &pools, &sr, &dt, UVK_REF_Q_NONE, 0);
    uvk_submit_refs_free(&sr);
    CHECK(atomic_load(&g_free_cb_cnt) == 0);
    CHECK(atomic_load(&g_destroy_pool_cnt) == 1);

    /* 1f. GPU-in-flight retirement: fence/CB/pool/sem submitted on q0 stay alive until fence signals or dev idle */
    atomic_store(&g_mock_fence_ready, 0);
    atomic_store(&g_destroy_fence_cnt, 0);
    atomic_store(&g_destroy_sem_cnt, 0);
    atomic_store(&g_free_cb_cnt, 0);
    atomic_store(&g_destroy_pool_cnt, 0);
    g_order_len = 0; g_order_log[0] = '\0';
    uint32_t rfid = uvk_reftab_add(&fences, 0xF101ULL, 0ULL);
    uint32_t rsid = uvk_reftab_add(&sems, 0x5101ULL, 0ULL);
    uint32_t rpid = uvk_reftab_add(&pools, 0xA101ULL, 0ULL);
    uint32_t rcid = uvk_reftab_add(&cbs, 0xB101ULL, (uint64_t)rpid);
    uvk_submit_refs_init(&sr);
    sr.fence_id = rfid;
    CHECK(uvk_reftab_acquire(&fences, rfid, NULL) == 0xF101ULL);
    CHECK(uvk_reftab_acquire(&sems, rsid, NULL) == 0x5101ULL);
    CHECK(uvk_submit_refs_push_sem(&sr, rsid) == 0);
    CHECK(uvk_reftab_acquire(&cbs, rcid, &aux) == 0xB101ULL);
    CHECK(uvk_reftab_acquire(&pools, rpid, NULL) == 0xA101ULL);
    CHECK(uvk_submit_refs_push_cb_pool(&sr, rcid, rpid) == 0);
    uvk_retire_submit_begin(&retire, 0);
    /* Destroy fence while submit is in flight -> still deferred after submit returns because GPU unsignaled */
    uvk_reftab_destroy_fence(&fences, rfid, &dt);
    uvk_reftab_release_submit(&fences, &sems, &cbs, &pools, &sr, &dt, 0, 1);
    uvk_submit_refs_free(&sr);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 0);
    /* Destroy sem, free CB, destroy pool immediately after submit -> all deferred, CB pins pool */
    uvk_reftab_destroy_sem(&sems, rsid, &dt);
    uvk_reftab_free_cb(&cbs, rcid, &dt);
    uvk_reftab_destroy_pool(&pools, rpid, &dt);
    CHECK(atomic_load(&g_destroy_sem_cnt) == 0);
    CHECK(atomic_load(&g_free_cb_cnt) == 0);
    CHECK(atomic_load(&g_destroy_pool_cnt) == 0);
    /* Once fence signals, drain destroys fence, advances q0 idle, frees CB BEFORE destroying pool! */
    atomic_store(&g_mock_fence_ready, 1);
    uvk_retire_drain(&dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 1);
    CHECK(atomic_load(&g_destroy_sem_cnt) == 1);
    CHECK(atomic_load(&g_free_cb_cnt) == 1);
    CHECK(atomic_load(&g_destroy_pool_cnt) == 1);
    CHECK(retire.cnt == 0U);
    CHECK(strchr(g_order_log, 'C') != NULL && strchr(g_order_log, 'P') != NULL &&
          strchr(g_order_log, 'C') < strchr(g_order_log, 'P'));
    uvk_retire_flush_all(&dt);

    /* 1g. ACQUIRE_SIGNAL submit tracking: fence + sem deferred until signaled */
    atomic_store(&g_mock_fence_ready, 0);
    atomic_store(&g_mock_unsignaled_fence, 0ULL);
    atomic_store(&g_destroy_fence_cnt, 0);
    atomic_store(&g_destroy_sem_cnt, 0);
    uint32_t afid = uvk_reftab_add(&fences, 0xF201ULL, 0ULL);
    uint32_t asid = uvk_reftab_add(&sems, 0x5201ULL, 0ULL);
    CHECK(uvk_reftab_acquire(&fences, afid, NULL) == 0xF201ULL);
    CHECK(uvk_reftab_acquire(&sems, asid, NULL) == 0x5201ULL);
    uvk_retire_submit_begin(&retire, 0);
    uvk_reftab_release_signal_submit(&fences, afid, &sems, asid, 0, 1, 1, &dt);
    uvk_reftab_destroy_fence(&fences, afid, &dt);
    uvk_reftab_destroy_sem(&sems, asid, &dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 0);
    CHECK(atomic_load(&g_destroy_sem_cnt) == 0);
    atomic_store(&g_mock_fence_ready, 1);
    uvk_retire_drain(&dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 1);
    CHECK(atomic_load(&g_destroy_sem_cnt) == 1);
    CHECK(retire.cnt == 0U);

    /* 1h. RESET_FENCES rejects GPU-in-flight fence without clearing last_seq, allows once signaled */
    atomic_store(&g_mock_fence_ready, 0);
    atomic_store(&g_destroy_fence_cnt, 0);
    atomic_store(&g_reset_fence_cnt, 0);
    uint32_t zfid = uvk_reftab_add(&fences, 0xF301ULL, 0ULL);
    CHECK(uvk_reftab_acquire(&fences, zfid, NULL) == 0xF301ULL);
    uvk_retire_submit_begin(&retire, 0);
    uvk_reftab_release_signal_submit(&fences, zfid, &sems, 0U, 0, 1, 1, &dt);
    CHECK(uvk_reftab_reset_fences(&fences, &zfid, 1U, mock_reset_fences, &dt) == VK_ERROR_UNKNOWN);
    CHECK(atomic_load(&g_reset_fence_cnt) == 0);
    /* Destroy immediately after rejected reset MUST STILL defer while GPU unsignaled */
    uvk_reftab_destroy_fence(&fences, zfid, &dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 0);
    atomic_store(&g_mock_fence_ready, 1);
    uvk_retire_drain(&dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 1);
    /* Legitimate reset once fence signals via vkGetFenceStatus (without prior WAIT_FENCES) */
    uint32_t okfid = uvk_reftab_add(&fences, 0xF302ULL, 0ULL);
    CHECK(uvk_reftab_acquire(&fences, okfid, NULL) == 0xF302ULL);
    uvk_retire_submit_begin(&retire, 0);
    uvk_reftab_release_signal_submit(&fences, okfid, &sems, 0U, 0, 1, 1, &dt);
    CHECK(uvk_reftab_reset_fences(&fences, &okfid, 1U, mock_reset_fences, &dt) == VK_SUCCESS);
    CHECK(atomic_load(&g_reset_fence_cnt) == 1);
    uvk_reftab_destroy_fence(&fences, okfid, &dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 2);

    /* 1i. Out-of-order fences on same queue: signaling F2 must NOT destroy still-unsignaled F1 */
    atomic_store(&g_mock_fence_ready, 1);
    atomic_store(&g_mock_unsignaled_fence, 0xF401ULL);
    atomic_store(&g_destroy_fence_cnt, 0);
    uint32_t o1 = uvk_reftab_add(&fences, 0xF401ULL, 0ULL);
    uint32_t o2 = uvk_reftab_add(&fences, 0xF402ULL, 0ULL);
    CHECK(uvk_reftab_acquire(&fences, o1, NULL) == 0xF401ULL);
    uvk_retire_submit_begin(&retire, 0);
    uvk_reftab_release_signal_submit(&fences, o1, &sems, 0U, 0, 1, 1, &dt);
    CHECK(uvk_reftab_acquire(&fences, o2, NULL) == 0xF402ULL);
    uvk_retire_submit_begin(&retire, 0);
    uvk_reftab_release_signal_submit(&fences, o2, &sems, 0U, 0, 1, 1, &dt);
    uvk_reftab_destroy_fence(&fences, o2, &dt); /* F2 is signaled -> advances q_idle_seq */
    CHECK(atomic_load(&g_destroy_fence_cnt) == 1);
    CHECK(uvk_reftab_reset_fences(&fences, &o1, 1U, mock_reset_fences, &dt) == VK_ERROR_UNKNOWN);
    uvk_reftab_destroy_fence(&fences, o1, &dt); /* F1 still VK_NOT_READY -> MUST defer! */
    CHECK(atomic_load(&g_destroy_fence_cnt) == 1);
    atomic_store(&g_mock_unsignaled_fence, 0ULL);
    uvk_retire_drain(&dt);
    CHECK(atomic_load(&g_destroy_fence_cnt) == 2);
    CHECK(retire.cnt == 0U);
    uvk_retire_flush_all(&dt);

    /* 1e. Multi-threaded acquire/release vs destroy stress (exact created == destroyed) */
    atomic_store(&g_destroy_fence_cnt, 0);
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    _Atomic int stop = 0;
    _Atomic int created = 0;
    uint32_t cur_id = 0;
    reftab_stress_arg_t sa = { &mtx, &fences, &dt, &stop, &created, &cur_id };
    pthread_t thrs[4];
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&thrs[i], NULL, reftab_borrower_thr, &sa) == 0);
    for (int it = 0; it < 500; it++) {
        pthread_mutex_lock(&mtx);
        uint32_t nid = uvk_reftab_add(&fences, (uint64_t)(0x5000 + it), 0ULL);
        CHECK(nid != 0U);
        atomic_fetch_add(&created, 1);
        cur_id = nid;
        pthread_mutex_unlock(&mtx);
        sched_yield();
        pthread_mutex_lock(&mtx);
        cur_id = 0U;
        VkFence f = (VkFence)uvk_reftab_mark_destroy(&fences, nid, NULL);
        pthread_mutex_unlock(&mtx);
        if (f) mock_destroy_fence(dt.dev, f, NULL);
    }
    atomic_store_explicit(&stop, 1, memory_order_release);
    for (int i = 0; i < 4; i++) pthread_join(thrs[i], NULL);
    CHECK(atomic_load(&g_destroy_fence_cnt) == atomic_load(&created));

    uvk_reftab_free(&fences);
    uvk_reftab_free(&sems);
    uvk_reftab_free(&cbs);
    uvk_reftab_free(&pools);
    pthread_mutex_destroy(&mtx);
}

/* -------- Test 2: Sliced Vulkan fence & semaphore waits -------- */
static _Atomic int      g_wait_calls = 0;
static _Atomic uint64_t g_max_slice_seen = 0;
static _Atomic int     *g_flip_on_call2 = NULL;
static int              g_close_fd_on_call2 = -1;

static VKAPI_ATTR VkResult VKAPI_CALL mock_wait_fences(
    VkDevice dev, uint32_t cnt, const VkFence *fs, VkBool32 all, uint64_t timeout) {
    (void)dev; (void)cnt; (void)fs; (void)all;
    uint64_t prev = atomic_load(&g_max_slice_seen);
    if (timeout > prev) atomic_store(&g_max_slice_seen, timeout);
    int c = atomic_fetch_add(&g_wait_calls, 1) + 1;
    if (c == 2 && g_flip_on_call2) atomic_store_explicit(g_flip_on_call2, 1, memory_order_release);
    if (c == 2 && g_close_fd_on_call2 >= 0) {
        close(g_close_fd_on_call2);
        g_close_fd_on_call2 = -1;
    }
    usleep(5000);
    return VK_TIMEOUT;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_wait_sems(
    VkDevice dev, const VkSemaphoreWaitInfo *wi, uint64_t timeout) {
    (void)dev; (void)wi;
    uint64_t prev = atomic_load(&g_max_slice_seen);
    if (timeout > prev) atomic_store(&g_max_slice_seen, timeout);
    int c = atomic_fetch_add(&g_wait_calls, 1) + 1;
    if (c == 2 && g_flip_on_call2) atomic_store_explicit(g_flip_on_call2, 1, memory_order_release);
    if (c == 2 && g_close_fd_on_call2 >= 0) {
        close(g_close_fd_on_call2);
        g_close_fd_on_call2 = -1;
    }
    usleep(5000);
    return VK_TIMEOUT;
}

static void test_uvk_wait_sliced_and_abort(void) {
    VkFence f = (VkFence)(uintptr_t)0x3001;
    VkSemaphore s = (VkSemaphore)(uintptr_t)0x3002;
    uint64_t val = 1ULL;
    VkSemaphoreWaitInfo wi = { VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, NULL, 0, 1, &s, &val };
    _Atomic int dev_dead = 0, host_stop = 0;

    /* 2a. Abort on dev_destroying during UINT64_MAX fence wait */
    atomic_store(&g_wait_calls, 0);
    atomic_store(&g_max_slice_seen, 0);
    g_flip_on_call2 = &dev_dead;
    g_close_fd_on_call2 = -1;
    VkResult vr = uvk_wait_fences_sliced(NULL, mock_wait_fences, (VkDevice)(uintptr_t)1,
                                         1, &f, VK_TRUE, UINT64_MAX, &dev_dead, &host_stop);
    CHECK(vr == VK_ERROR_DEVICE_LOST);
    CHECK(atomic_load(&g_wait_calls) == 2);
    CHECK(atomic_load(&g_max_slice_seen) <= UVK_HOST_WAIT_SLICE_NS);

    /* 2b. Abort on socketpair peer close during UINT64_MAX semaphore wait */
    int sp[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
    uproot_gpu_ring_hdr_t dummy_hdr;
    memset(&dummy_hdr, 0, sizeof(dummy_hdr));
    ugpu_ring_t r;
    memset(&r, 0, sizeof(r));
    r.hdr = &dummy_hdr;
    r.sock_fd = sp[0];
    atomic_store(&dev_dead, 0);
    atomic_store(&g_wait_calls, 0);
    atomic_store(&g_max_slice_seen, 0);
    g_flip_on_call2 = NULL;
    g_close_fd_on_call2 = sp[1];
    vr = uvk_wait_semaphores_sliced(&r, mock_wait_sems, (VkDevice)(uintptr_t)1,
                                    &wi, UINT64_MAX, &dev_dead, &host_stop);
    CHECK(vr == VK_ERROR_DEVICE_LOST);
    CHECK(atomic_load(&g_wait_calls) == 2);
    CHECK(atomic_load(&g_max_slice_seen) <= UVK_HOST_WAIT_SLICE_NS);
    close(sp[0]);

    /* 2c. Finite timeout expires cleanly with VK_TIMEOUT */
    atomic_store(&g_wait_calls, 0);
    atomic_store(&g_max_slice_seen, 0);
    g_flip_on_call2 = NULL;
    g_close_fd_on_call2 = -1;
    vr = uvk_wait_fences_sliced(NULL, mock_wait_fences, (VkDevice)(uintptr_t)1,
                                1, &f, VK_TRUE, 15000000ULL /* 15 ms */, &dev_dead, &host_stop);
    CHECK(vr == VK_TIMEOUT);
    CHECK(atomic_load(&g_max_slice_seen) <= 15000000ULL);
}

/* -------- Test 3: Aligned wire reader & overflow slab arena (UBSan clean) -------- */
static void test_uvk_align_pool_and_wire_reader(void) {
    void *slot = NULL;
    uvk_align_pool_t *ap = uvk_align_pool_get(&slot);
    CHECK(ap != NULL);

    uint8_t wire[64 + 8 * sizeof(VkBufferCopy)];
    for (size_t off = 1; off < 16; off++) {
        memset(wire, 0xA5, sizeof(wire));
        VkBufferCopy src[3] = {
            { 16ULL + off, 32ULL + off, 128ULL },
            { 256ULL,      512ULL,      1024ULL },
            { 4096ULL,     8192ULL,     64ULL },
        };
        memcpy(wire + off, src, sizeof(src));
        uvk_rd_t rd;
        uvk_rd_init(&rd, wire, off + sizeof(src));
        rd.pos = off;
        const VkBufferCopy *got = UVK_RD_ARR(&rd, ap, VkBufferCopy, 3);
        CHECK(!rd.err && got != NULL);
        CHECK((((uintptr_t)got) % _Alignof(VkBufferCopy)) == 0U);
        for (int i = 0; i < 3; i++) {
            CHECK(got[i].srcOffset == src[i].srcOffset);
            CHECK(got[i].dstOffset == src[i].dstOffset);
            CHECK(got[i].size == src[i].size);
        }
        uvk_align_pool_reset(ap);
    }

    /* Large misaligned allocation forces overflow slab path (> 4096 B) */
    size_t big_n = 300;
    size_t big_bytes = big_n * sizeof(VkBufferCopy);
    uint8_t *big_wire = (uint8_t *)malloc(big_bytes + 8U);
    CHECK(big_wire != NULL);
    for (size_t i = 0; i < big_n; i++) {
        VkBufferCopy bc = { i * 16ULL, i * 32ULL, 4096ULL };
        memcpy(big_wire + 3U + i * sizeof(bc), &bc, sizeof(bc));
    }
    uvk_rd_t rd_big;
    uvk_rd_init(&rd_big, big_wire, 3U + big_bytes);
    rd_big.pos = 3U;
    const VkBufferCopy *big_got = UVK_RD_ARR(&rd_big, ap, VkBufferCopy, big_n);
    CHECK(!rd_big.err && big_got != NULL && ap->slabs != NULL);
    CHECK((((uintptr_t)big_got) % _Alignof(VkBufferCopy)) == 0U);
    CHECK(big_got[299].srcOffset == 299ULL * 16ULL);
    uvk_align_pool_reset(ap);
    CHECK(ap->slabs == NULL);
    free(big_wire);

    /* Mul overflow check */
    uvk_rd_t rd_ovf;
    uvk_rd_init(&rd_ovf, wire, sizeof(wire));
    size_t huge = (SIZE_MAX / sizeof(VkBufferCopy)) + 1U;
    CHECK(UVK_RD_ARR(&rd_ovf, ap, VkBufferCopy, huge) == NULL);
    CHECK(rd_ovf.err == 1);

    uvk_align_pool_destroy_slot(&slot);
    CHECK(slot == NULL);
}

/* -------- Test 4: Bulk SHM snapshot isolation -------- */
static void test_host_bulk_snap_isolation(void) {
    ugpu_host_thread_t th;
    memset(&th, 0, sizeof(th));
    uint8_t fake_bulk[256];
    memset(fake_bulk, 0x42, sizeof(fake_bulk));
    th.ring.bulk_buf = fake_bulk;
    th.ring.bulk_cap = sizeof(fake_bulk);

    const uint8_t *snap = (const uint8_t *)ugpu_host_bulk_snap(&th, 64U);
    CHECK(snap != NULL && snap != fake_bulk);
    memset(fake_bulk, 0xFF, sizeof(fake_bulk)); /* adversarial SHM mutation */
    for (int i = 0; i < 64; i++) CHECK(snap[i] == 0x42);

    memcpy(fake_bulk, "void main(){}", 13);
    const char *sz = ugpu_host_bulk_snap_z(&th, 13U);
    CHECK(sz != NULL && sz[13] == '\0' && strcmp(sz, "void main(){}") == 0);

    CHECK(ugpu_host_bulk_snap(&th, 257U) == NULL);
    CHECK(ugpu_host_bulk_snap(&th, 0U) != NULL);
    th.ring.bulk_buf = NULL;
    CHECK(ugpu_host_bulk_snap(&th, 16U) == NULL);

    free(th.bulk_bounce);
}

/* -------- Test 5: EGLSyncKHR / EGLImageKHR / GLsync refcount & sliced waits -------- */
static _Atomic int g_egl_sync_destroyed = 0;
static _Atomic int g_egl_img_destroyed = 0;
static _Atomic int g_egl_wait_calls = 0;
static _Atomic int g_gl_wait_calls = 0;

static EGLBoolean mock_eglDestroySyncKHR(EGLDisplay d, EGLSyncKHR s) {
    (void)d; CHECK(s != NULL);
    atomic_fetch_add(&g_egl_sync_destroyed, 1);
    return EGL_TRUE;
}

static EGLBoolean mock_eglDestroyImageKHR(EGLDisplay d, EGLImageKHR img) {
    (void)d; CHECK(img != NULL);
    atomic_fetch_add(&g_egl_img_destroyed, 1);
    return EGL_TRUE;
}

static EGLint mock_eglClientWaitSyncKHR(EGLDisplay d, EGLSyncKHR s, EGLint fl, EGLTimeKHR t) {
    (void)d; (void)s; (void)fl;
    CHECK((uint64_t)t <= UGPU_HOST_SYNC_WAIT_SLICE_NS);
    int c = atomic_fetch_add(&g_egl_wait_calls, 1) + 1;
    if (c == 2 && g_close_fd_on_call2 >= 0) {
        close(g_close_fd_on_call2);
        g_close_fd_on_call2 = -1;
    }
    usleep(5000);
    return EGL_TIMEOUT_EXPIRED_KHR;
}

static GLenum mock_glClientWaitSync(GLsync s, GLbitfield fl, GLuint64 t) {
    (void)s; (void)fl;
    CHECK((uint64_t)t <= UGPU_HOST_SYNC_WAIT_SLICE_NS);
    int c = atomic_fetch_add(&g_gl_wait_calls, 1) + 1;
    if (c == 2 && g_close_fd_on_call2 >= 0) {
        close(g_close_fd_on_call2);
        g_close_fd_on_call2 = -1;
    }
    usleep(5000);
    return GL_TIMEOUT_EXPIRED;
}

static void test_host_egl_gl_sync_img_refcount_and_sliced_wait(void) {
    memset(&g_api, 0, sizeof(g_api));
    g_api.dpy = (EGLDisplay)(uintptr_t)0xD1;
    g_api.eglDestroySyncKHR = mock_eglDestroySyncKHR;
    g_api.eglDestroyImageKHR = mock_eglDestroyImageKHR;
    g_api.eglClientWaitSyncKHR = mock_eglClientWaitSyncKHR;

    /* 5a. EGLSyncKHR refcount + wrong-PID -EACCES + deferred destroy */
    atomic_store(&g_egl_sync_destroyed, 0);
    EGLSyncKHR hsync = (EGLSyncKHR)(uintptr_t)0xE101;
    uint32_t sid = ugpu_host_egl_sync_add(hsync, 100);
    CHECK(sid != 0U);
    int denied = 0;
    CHECK(ugpu_host_egl_sync_acquire(sid, 200, &denied) == NULL && denied == 1);
    CHECK(ugpu_host_egl_sync_destroy(sid, 200) == -EACCES);
    CHECK(ugpu_host_egl_sync_acquire(sid, 100, &denied) == hsync && denied == 0);
    CHECK(ugpu_host_egl_sync_destroy(sid, 100) == 0);
    CHECK(atomic_load(&g_egl_sync_destroyed) == 0); /* deferred while acquired */
    CHECK(ugpu_host_egl_sync_acquire(sid, 100, &denied) == NULL && denied == 0);
    ugpu_host_egl_sync_release(sid);
    CHECK(atomic_load(&g_egl_sync_destroyed) == 1);

    /* 5b. EGLClientWaitSyncKHR sliced wait aborts on peer close */
    int sp[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
    uproot_gpu_ring_hdr_t dummy_hdr;
    memset(&dummy_hdr, 0, sizeof(dummy_hdr));
    ugpu_ring_t r;
    memset(&r, 0, sizeof(r));
    r.hdr = &dummy_hdr;
    r.sock_fd = sp[0];
    atomic_store(&g_egl_wait_calls, 0);
    g_close_fd_on_call2 = sp[1];
    CHECK(ugpu_host_egl_client_wait_sliced(&r, hsync, EGL_SYNC_FLUSH_COMMANDS_BIT_KHR, UINT64_MAX) == EGL_FALSE);
    CHECK(atomic_load(&g_egl_wait_calls) == 2);
    close(sp[0]);

    /* 5c. EGLImageKHR refcount + deferred destroy */
    atomic_store(&g_egl_img_destroyed, 0);
    EGLImageKHR himg = (EGLImageKHR)(uintptr_t)0xE201;
    uint32_t iid = ugpu_host_egl_img_add(himg, 100);
    CHECK(iid != 0U);
    CHECK(ugpu_host_egl_img_destroy(iid, 200) == -EACCES);
    CHECK(ugpu_host_egl_img_acquire(iid, 100) == himg);
    CHECK(ugpu_host_egl_img_destroy(iid, 100) == 0);
    CHECK(atomic_load(&g_egl_img_destroyed) == 0);
    CHECK(ugpu_host_egl_img_acquire(iid, 100) == NULL);
    ugpu_host_egl_img_release(iid);
    CHECK(atomic_load(&g_egl_img_destroyed) == 1);

    /* 5d. GLsync refcount + deferred delete + sliced wait abort on peer close */
    GLsync hgl = (GLsync)(uintptr_t)0xE301;
    uint32_t gid = ugpu_host_gl_sync_add(hgl, 100);
    CHECK(gid != 0U);
    CHECK(ugpu_host_gl_sync_acquire(gid, 200) == NULL);
    CHECK(ugpu_host_gl_sync_acquire(gid, 100) == hgl);
    CHECK(ugpu_host_gl_sync_mark_delete(gid, 100) == NULL); /* deferred */
    CHECK(ugpu_host_gl_sync_acquire(gid, 100) == NULL);
    CHECK(ugpu_host_gl_sync_release(gid) == hgl); /* caller deletes on GL context */

    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
    memset(&r, 0, sizeof(r));
    r.hdr = &dummy_hdr;
    r.sock_fd = sp[0];
    atomic_store(&g_gl_wait_calls, 0);
    g_close_fd_on_call2 = sp[1];
    CHECK(ugpu_host_gl_client_wait_sliced(&r, mock_glClientWaitSync, hgl, GL_SYNC_FLUSH_COMMANDS_BIT, UINT64_MAX) == GL_WAIT_FAILED);
    CHECK(atomic_load(&g_gl_wait_calls) == 2);
    close(sp[0]);
}

int main(void) {
    test_uvk_reftab_deferred_and_pool_order();
    test_uvk_wait_sliced_and_abort();
    test_uvk_align_pool_and_wire_reader();
    test_host_bulk_snap_isolation();
    test_host_egl_gl_sync_img_refcount_and_sliced_wait();
    printf("HOST_CONCURRENCY_UNITS_PASS\n");
    return 0;
}
