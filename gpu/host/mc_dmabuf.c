/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/*
 * Host AHardwareBuffer DMA-BUF Surface Allocator (Issue #14).
 *
 * Allocates linear CPU+GPU-accessible AHardwareBuffer BLOBs via lazy dlopen()
 * of Android NDK libandroid.so and exports their real kernel DMA-BUF FD over
 * SCM_RIGHTS so guest VA-API (uproot_drv_video.so) can hand genuine DMA-BUFs
 * to Freedreno/KGSL (Firefox VA-API zero-copy import) while keeping AHB refs
 * tracked per-connection and reclaimed on disconnect or SIGKILL.
 *
 * Architecture note — direct AMediaCodec -> ANativeWindow/ImageReader path:
 * A future zero-copy optimization can attach an AImageReader (AIMAGE_FORMAT_YUV_420_888
 * with AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE) to AMediaCodec_configure() to eliminate
 * the CPU NV12 copy inside host/guest; however, vendor MediaCodec ImageReader buffers
 * frequently use proprietary tiled/UBWC modifiers or non-CPU-mappable stride layouts
 * that break DRM_FORMAT_MOD_LINEAR DRM_PRIME_2 consumers and non-Adreno/libEGL_uproot
 * fallbacks. Linear AHB BLOB + coherent DMA_BUF_IOCTL_SYNC provides universal
 * DRM_FORMAT_MOD_LINEAR compatibility across Adreno/KGSL, Mali, and libEGL_uproot.
 */
#define _GNU_SOURCE
#include "mc_dmabuf.h"
#include "uproot_gpud.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <unistd.h>

#define MC_AHB_FORMAT_BLOB                0x21U
#define MC_AHB_USAGE_CPU_READ_OFTEN       0x00000003ULL
#define MC_AHB_USAGE_CPU_WRITE_OFTEN      0x00000030ULL
#define MC_AHB_USAGE_GPU_DATA_BUFFER      (1ULL << 24)

#define MC_DMA_BUF_IOCTL_SYNC             0x40086200UL
#define MC_DMA_BUF_FS_MAGIC               0x444d4142ULL

#define MC_MAX_SURFS                      256
#define MC_SURF_MAX_BYTES                 (64U << 20)
#define MC_SURF_MAX_TOTAL_BYTES           (256ULL << 20)

typedef struct {
    int      used;
    uint32_t id;
    uint64_t owner_conn;
    void    *ahb;
    int      dmabuf_fd;
    uint32_t size;
} mc_dmabuf_slot_t;

typedef struct {
    int   loaded;
    int   available;
    void *lib;
    int  (*alloc)(const ugpu_ahb_desc_t *, void **);
    void (*desc)(const void *, ugpu_ahb_desc_t *);
    int  (*send_handle)(const void *, int);
    void (*release)(void *);
} mc_ahb_api_t;

static pthread_mutex_t  g_mc_surf_mtx = PTHREAD_MUTEX_INITIALIZER;
static mc_ahb_api_t     g_mc_ahb;
static mc_dmabuf_slot_t g_mc_surfs[MC_MAX_SURFS];
static uint32_t         g_mc_next_surf_id = 1U;
static uint64_t         g_mc_total_surf_bytes = 0ULL;
/* Usage tier latch: 0 = try GPU_DATA_BUFFER first, 1 = CPU_RW_OFTEN only */
static _Atomic int      g_mc_ahb_usage_tier = 0;

static int mc_ahb_load_once(void) {
    ugpu_bus_mtx_lock(&g_mc_surf_mtx);
    if (!g_mc_ahb.loaded) {
        g_mc_ahb.loaded = 1;
        void *lib = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
        if (!lib) lib = dlopen("/system/lib64/libandroid.so", RTLD_NOW | RTLD_LOCAL);
        if (!lib) lib = dlopen("/system/lib/libandroid.so", RTLD_NOW | RTLD_LOCAL);
        if (lib) {
            g_mc_ahb.lib = lib;
            g_mc_ahb.alloc       = (int  (*)(const ugpu_ahb_desc_t *, void **))dlsym(lib, "AHardwareBuffer_allocate");
            g_mc_ahb.desc        = (void (*)(const void *, ugpu_ahb_desc_t *))dlsym(lib, "AHardwareBuffer_describe");
            g_mc_ahb.send_handle = (int  (*)(const void *, int))dlsym(lib, "AHardwareBuffer_sendHandleToUnixSocket");
            g_mc_ahb.release     = (void (*)(void *))dlsym(lib, "AHardwareBuffer_release");
            if (g_mc_ahb.alloc && g_mc_ahb.send_handle && g_mc_ahb.release) {
                g_mc_ahb.available = 1;
            }
        }
    }
    int avail = g_mc_ahb.available;
    ugpu_bus_mtx_unlock(&g_mc_surf_mtx);
    return avail;
}

static int mc_dmabuf_force_memfd(void) {
    if (g_api.force_memfd) return 1;
    const char *env = getenv("UPROOT_GPU_FORCE_MEMFD");
    return (env && env[0] == '1') ? 1 : 0;
}

static int mc_fd_is_dmabuf(int fd) {
    uint64_t sync_start = 1ULL; /* DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ */
    if (ioctl(fd, MC_DMA_BUF_IOCTL_SYNC, &sync_start) == 0) {
        uint64_t sync_end = 5ULL; /* DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ */
        (void)ioctl(fd, MC_DMA_BUF_IOCTL_SYNC, &sync_end);
        return 1;
    }
    struct statfs sfs;
    if (fstatfs(fd, &sfs) == 0 && (uint64_t)sfs.f_type == MC_DMA_BUF_FS_MAGIC) {
        return 1;
    }
    return 0;
}

static int mc_extract_ahb_dmabuf_fd(void *ahb, uint32_t min_bytes, uint32_t *out_sz) {
    *out_sz = 0U;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;
    if (g_mc_ahb.send_handle(ahb, sp[0]) != 0) {
        close(sp[0]);
        close(sp[1]);
        return -1;
    }

    char meta[1024];
    int fds[16];
    int nfds = 0;
    struct iovec iov = { meta, sizeof(meta) };
    char cbuf[CMSG_SPACE(sizeof(int) * 16)];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    ssize_t rn;
    do {
        rn = recvmsg(sp[1], &msg, MSG_CMSG_CLOEXEC);
    } while (rn < 0 && errno == EINTR);
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(0)) {
            int cnt = (int)((cm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            int *src = (int *)CMSG_DATA(cm);
            for (int i = 0; i < cnt && nfds < 16; i++) fds[nfds++] = src[i];
        }
    }
    close(sp[0]);
    close(sp[1]);
    if (rn <= 0 || nfds == 0) return -1;

    int best_fd = -1;
    size_t best_sz = 0U;
    for (int i = 0; i < nfds; i++) {
        size_t sz = ugpu_fd_size(fds[i]);
        if (sz > best_sz) {
            if (best_fd >= 0) close(best_fd);
            best_fd = fds[i];
            best_sz = sz;
        } else {
            close(fds[i]);
        }
    }
    if (best_fd < 0 || best_sz < (size_t)min_bytes || best_sz > (size_t)MC_SURF_MAX_BYTES ||
        !mc_fd_is_dmabuf(best_fd)) {
        if (best_fd >= 0) close(best_fd);
        return -1;
    }
    *out_sz = (uint32_t)best_sz;
    return best_fd;
}

static void *mc_alloc_ahb_blob(uint32_t size) {
    /* VERIFY-ON-DEVICE(Adreno/KGSL-Firefox-VAAPI): confirm linear AHB BLOB DMA-BUF
     * with CPU_RW_OFTEN | GPU_DATA_BUFFER imports cleanly via kgsl_bo_from_dmabuf(). */
    uint64_t cpu_rw = MC_AHB_USAGE_CPU_READ_OFTEN | MC_AHB_USAGE_CPU_WRITE_OFTEN;
    int tier = atomic_load_explicit(&g_mc_ahb_usage_tier, memory_order_acquire);
    void *ahb = NULL;
    if (tier == 0) {
        ugpu_ahb_desc_t d = { size, 1U, 1U, MC_AHB_FORMAT_BLOB,
                              cpu_rw | MC_AHB_USAGE_GPU_DATA_BUFFER, 0U, 0U, 0ULL };
        if (g_mc_ahb.alloc(&d, &ahb) == 0 && ahb) return ahb;
        atomic_store_explicit(&g_mc_ahb_usage_tier, 1, memory_order_release);
    }
    ugpu_ahb_desc_t d2 = { size, 1U, 1U, MC_AHB_FORMAT_BLOB, cpu_rw, 0U, 0U, 0ULL };
    if (g_mc_ahb.alloc(&d2, &ahb) == 0 && ahb) return ahb;
    return NULL;
}

static uint32_t mc_align_host_page(uint32_t sz) {
    long ps = sysconf(_SC_PAGESIZE);
    uint64_t page = (ps >= 4096L && (ps & (ps - 1L)) == 0L) ? (uint64_t)ps : 4096ULL;
    uint64_t aligned = ((uint64_t)sz + page - 1ULL) & ~(page - 1ULL);
    if (aligned > (uint64_t)MC_SURF_MAX_BYTES) return 0U;
    return (uint32_t)aligned;
}

void ugpu_host_mc_handle_alloc_surf(ugpu_ring_t *r, uint64_t owner_conn,
                                    const void *payload, uint32_t plen) {
    ugpu_mc_alloc_surf_rep_t rep;
    memset(&rep, 0, sizeof(rep));

    if (plen < sizeof(ugpu_mc_alloc_surf_req_t)) {
        rep.status = -EINVAL;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }
    ugpu_mc_alloc_surf_req_t req;
    memcpy(&req, payload, sizeof(req));
    if (req.flags != 0U || req.size == 0U || req.size > MC_SURF_MAX_BYTES) {
        rep.status = (req.size > MC_SURF_MAX_BYTES) ? -ENOMEM : -EINVAL;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }
    if (mc_dmabuf_force_memfd() || !mc_ahb_load_once()) {
        rep.status = -ENOTSUP;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }

    uint32_t aligned = mc_align_host_page(req.size);
    if (aligned == 0U) {
        rep.status = -ENOMEM;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }

    /* Fast pre-check under mutex before invoking Android Gralloc Binder IPC */
    int has_room = 0;
    ugpu_bus_mtx_lock(&g_mc_surf_mtx);
    if (g_mc_total_surf_bytes + (uint64_t)aligned <= MC_SURF_MAX_TOTAL_BYTES) {
        for (int i = 0; i < MC_MAX_SURFS; i++) {
            if (!g_mc_surfs[i].used) { has_room = 1; break; }
        }
    }
    ugpu_bus_mtx_unlock(&g_mc_surf_mtx);
    if (!has_room) {
        rep.status = -ENOMEM;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }

    void *ahb = mc_alloc_ahb_blob(aligned);
    if (!ahb) {
        rep.status = -ENOTSUP;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }
    uint32_t fd_sz = 0U;
    int dmabuf_fd = mc_extract_ahb_dmabuf_fd(ahb, aligned, &fd_sz);
    if (dmabuf_fd < 0) {
        g_mc_ahb.release(ahb);
        rep.status = -ENOTSUP;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }

    uint32_t surf_id = 0U;
    ugpu_bus_mtx_lock(&g_mc_surf_mtx);
    int slot = -1;
    if (g_mc_total_surf_bytes + (uint64_t)fd_sz <= MC_SURF_MAX_TOTAL_BYTES) {
        for (int i = 0; i < MC_MAX_SURFS; i++) {
            if (!g_mc_surfs[i].used) { slot = i; break; }
        }
    }
    if (slot >= 0) {
        surf_id = g_mc_next_surf_id++;
        if (surf_id == 0U) surf_id = g_mc_next_surf_id++;
        g_mc_surfs[slot].used = 1;
        g_mc_surfs[slot].id = surf_id;
        g_mc_surfs[slot].owner_conn = owner_conn;
        g_mc_surfs[slot].ahb = ahb;
        g_mc_surfs[slot].dmabuf_fd = dmabuf_fd;
        g_mc_surfs[slot].size = fd_sz;
        g_mc_total_surf_bytes += (uint64_t)fd_sz;
    }
    ugpu_bus_mtx_unlock(&g_mc_surf_mtx);

    if (slot < 0) {
        close(dmabuf_fd);
        g_mc_ahb.release(ahb);
        rep.status = -ENOMEM;
        ugpu_host_reply(r, rep.status, &rep, sizeof(rep), NULL, 0);
        return;
    }

    rep.status = 0;
    rep.surf_id = surf_id;
    rep.buf_size = fd_sz;
    rep.backing_kind = UGPU_MC_SURF_BACKING_AHB_DMABUF;
    ugpu_host_reply(r, 0, &rep, sizeof(rep), &dmabuf_fd, 1);
}

void ugpu_host_mc_handle_free_surf(ugpu_ring_t *r, uint64_t owner_conn,
                                   const void *payload, uint32_t plen) {
    int32_t st = -ENOENT;
    if (plen < sizeof(ugpu_mc_free_surf_req_t)) {
        st = -EINVAL;
        ugpu_host_reply(r, st, &st, sizeof(st), NULL, 0);
        return;
    }
    ugpu_mc_free_surf_req_t req;
    memcpy(&req, payload, sizeof(req));

    void *rel_ahb = NULL;
    int rel_fd = -1;
    ugpu_bus_mtx_lock(&g_mc_surf_mtx);
    for (int i = 0; i < MC_MAX_SURFS; i++) {
        if (g_mc_surfs[i].used && g_mc_surfs[i].id == req.surf_id &&
            g_mc_surfs[i].owner_conn == owner_conn) {
            rel_ahb = g_mc_surfs[i].ahb;
            rel_fd = g_mc_surfs[i].dmabuf_fd;
            if (g_mc_total_surf_bytes >= (uint64_t)g_mc_surfs[i].size) {
                g_mc_total_surf_bytes -= (uint64_t)g_mc_surfs[i].size;
            } else {
                g_mc_total_surf_bytes = 0ULL;
            }
            memset(&g_mc_surfs[i], 0, sizeof(g_mc_surfs[i]));
            g_mc_surfs[i].dmabuf_fd = -1;
            st = 0;
            break;
        }
    }
    ugpu_bus_mtx_unlock(&g_mc_surf_mtx);

    if (rel_fd >= 0) close(rel_fd);
    if (rel_ahb && g_mc_ahb.release) g_mc_ahb.release(rel_ahb);
    ugpu_host_reply(r, st, &st, sizeof(st), NULL, 0);
}

void ugpu_host_mc_dmabuf_gc_conn(uint64_t owner_conn) {
    if (owner_conn == 0ULL) return;
    void *ahbs[MC_MAX_SURFS];
    int fds[MC_MAX_SURFS];
    int n = 0;

    ugpu_bus_mtx_lock(&g_mc_surf_mtx);
    for (int i = 0; i < MC_MAX_SURFS; i++) {
        if (g_mc_surfs[i].used && g_mc_surfs[i].owner_conn == owner_conn) {
            ahbs[n] = g_mc_surfs[i].ahb;
            fds[n] = g_mc_surfs[i].dmabuf_fd;
            n++;
            if (g_mc_total_surf_bytes >= (uint64_t)g_mc_surfs[i].size) {
                g_mc_total_surf_bytes -= (uint64_t)g_mc_surfs[i].size;
            } else {
                g_mc_total_surf_bytes = 0ULL;
            }
            memset(&g_mc_surfs[i], 0, sizeof(g_mc_surfs[i]));
            g_mc_surfs[i].dmabuf_fd = -1;
        }
    }
    ugpu_bus_mtx_unlock(&g_mc_surf_mtx);

    for (int i = 0; i < n; i++) {
        if (fds[i] >= 0) close(fds[i]);
        if (ahbs[i] && g_mc_ahb.release) g_mc_ahb.release(ahbs[i]);
    }
}
