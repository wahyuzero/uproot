/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#define _GNU_SOURCE
#include "vaapi_dmabuf.h"
#include "../common/uproot_gpu_ring.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define VA_DMA_HEAP_IOCTL_ALLOC   0xC0184800UL
#define VA_DMA_BUF_IOCTL_SYNC     0x40086200UL

#define VA_DMA_BUF_SYNC_READ      (1ULL << 0)
#define VA_DMA_BUF_SYNC_WRITE     (2ULL << 0)
#define VA_DMA_BUF_SYNC_RW        (VA_DMA_BUF_SYNC_READ | VA_DMA_BUF_SYNC_WRITE)
#define VA_DMA_BUF_SYNC_START     (0ULL << 2)
#define VA_DMA_BUF_SYNC_END       (1ULL << 2)

typedef struct {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
} va_dma_heap_alloc_t;

static int va_env_is_one(const char *name) {
    const char *v = getenv(name);
    return (v && v[0] == '1') ? 1 : 0;
}

static size_t va_align_page(size_t sz) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page = (ps >= 4096L && (ps & (ps - 1L)) == 0L) ? (size_t)ps : 4096U;
    return (sz + page - 1U) & ~(page - 1U);
}

static void va_dmabuf_sync_ioctl(int fd, uint64_t flags) {
    int rc;
    do {
        rc = ioctl(fd, VA_DMA_BUF_IOCTL_SYNC, &flags);
    } while (rc < 0 && errno == EINTR);
}

void va_dmabuf_sync_begin(int fd, int is_dmabuf, int for_write) {
    if (!is_dmabuf || fd < 0) return;
    uint64_t fl = VA_DMA_BUF_SYNC_START | (for_write ? VA_DMA_BUF_SYNC_RW : VA_DMA_BUF_SYNC_READ);
    va_dmabuf_sync_ioctl(fd, fl);
}

void va_dmabuf_sync_end(int fd, int is_dmabuf, int for_write) {
    if (!is_dmabuf || fd < 0) return;
    uint64_t fl = VA_DMA_BUF_SYNC_END | (for_write ? VA_DMA_BUF_SYNC_RW : VA_DMA_BUF_SYNC_READ);
    va_dmabuf_sync_ioctl(fd, fl);
}

void va_dmabuf_sync_flush_export(int fd, int is_dmabuf) {
    if (!is_dmabuf || fd < 0) return;
    /* Ensure any dirty CPU cache lines (e.g. from derived buffer writes) are flushed
     * to DRAM before handing the DMA-BUF FD to Freedreno/KGSL or host EGL import. */
    va_dmabuf_sync_ioctl(fd, VA_DMA_BUF_SYNC_START | VA_DMA_BUF_SYNC_RW);
    va_dmabuf_sync_ioctl(fd, VA_DMA_BUF_SYNC_END | VA_DMA_BUF_SYNC_RW);
}

void va_dmabuf_pool_init(va_dmabuf_pool_t *pool) {
    if (!pool) return;
    pool->cli = NULL;
    int init_tier = 0;
    if (va_env_is_one("UPROOT_VAAPI_FORCE_MEMFD") || va_env_is_one("UPROOT_GPU_FORCE_MEMFD")) {
        init_tier = 2;
    } else if (va_env_is_one("UPROOT_VAAPI_FORCE_DMA_HEAP")) {
        init_tier = 1;
    }
    atomic_store_explicit(&pool->tier, init_tier, memory_order_release);
}

void va_dmabuf_pool_destroy(va_dmabuf_pool_t *pool) {
    if (!pool) return;
    if (pool->cli) {
        umc_surf_client_close(pool->cli);
        pool->cli = NULL;
    }
}

static int va_try_alloc_ahb(va_dmabuf_pool_t *pool, size_t aligned_sz,
                            uint32_t width, uint32_t height, va_dmabuf_alloc_t *out) {
    if (aligned_sz > 0xFFFFFFFFU) return -ENOMEM;
    if (!pool->cli) {
        pool->cli = umc_surf_client_open();
        if (!pool->cli) {
            atomic_store_explicit(&pool->tier, 1, memory_order_release);
            return -ENOENT;
        }
    }
    int fd = -1;
    uint32_t surf_id = 0U, buf_sz = 0U;
    int rc = umc_surf_alloc_dmabuf(pool->cli, (uint32_t)aligned_sz, width, height,
                                   &fd, &surf_id, &buf_sz);
    if (rc != 0) {
        if (rc == -ENOTSUP || rc == -ENOSYS || rc == -ENOENT || rc == -EACCES || rc == -EPERM) {
            atomic_store_explicit(&pool->tier, 1, memory_order_release);
        }
        return rc;
    }
    if (buf_sz < aligned_sz) {
        close(fd);
        (void)umc_surf_free_dmabuf(pool->cli, surf_id);
        atomic_store_explicit(&pool->tier, 1, memory_order_release);
        return -EINVAL;
    }
    uint8_t *mm = (uint8_t *)mmap(NULL, (size_t)buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mm == MAP_FAILED) {
        int err = -errno;
        close(fd);
        (void)umc_surf_free_dmabuf(pool->cli, surf_id);
        if (err == -EACCES || err == -EPERM || err == -ENODEV || err == -EINVAL) {
            atomic_store_explicit(&pool->tier, 1, memory_order_release);
        }
        return err ? err : -ENOMEM;
    }
    out->fd = fd;
    out->map = mm;
    out->mem_size = (size_t)buf_sz;
    out->host_surf_id = surf_id;
    out->backing_kind = UGPU_MC_SURF_BACKING_AHB_DMABUF;
    out->is_dmabuf = 1;
    return 0;
}

static int va_try_alloc_dma_heap(va_dmabuf_pool_t *pool, size_t aligned_sz, va_dmabuf_alloc_t *out) {
    /* Open O_RDONLY | O_CLOEXEC: Android /dev/dma_heap/system is commonly mode 0444. */
    int hfd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    if (hfd < 0) {
        int e = errno;
        if (e == ENOENT || e == EACCES || e == EPERM || e == ENODEV || e == ENOSYS) {
            atomic_store_explicit(&pool->tier, 2, memory_order_release);
        }
        return -e;
    }
    va_dma_heap_alloc_t ha;
    memset(&ha, 0, sizeof(ha));
    ha.len = (uint64_t)aligned_sz;
    ha.fd_flags = (uint32_t)(O_RDWR | O_CLOEXEC);
    int irc;
    do {
        irc = ioctl(hfd, VA_DMA_HEAP_IOCTL_ALLOC, &ha);
    } while (irc < 0 && errno == EINTR);
    int saved_err = errno;
    close(hfd);
    if (irc < 0 || (int)ha.fd < 0) {
        if (saved_err == ENOTTY || saved_err == ENOSYS || saved_err == EACCES ||
            saved_err == EPERM || saved_err == EINVAL) {
            atomic_store_explicit(&pool->tier, 2, memory_order_release);
        }
        return saved_err ? -saved_err : -EIO;
    }
    int dfd = (int)ha.fd;
    uint8_t *mm = (uint8_t *)mmap(NULL, aligned_sz, PROT_READ | PROT_WRITE, MAP_SHARED, dfd, 0);
    if (mm == MAP_FAILED) {
        int me = errno;
        close(dfd);
        if (me == EACCES || me == EPERM || me == ENODEV || me == EINVAL) {
            atomic_store_explicit(&pool->tier, 2, memory_order_release);
        }
        return me ? -me : -ENOMEM;
    }
    out->fd = dfd;
    out->map = mm;
    out->mem_size = aligned_sz;
    out->host_surf_id = 0U;
    out->backing_kind = UGPU_MC_SURF_BACKING_DMA_HEAP;
    out->is_dmabuf = 1;
    return 0;
}

int va_dmabuf_alloc_surface(va_dmabuf_pool_t *pool, size_t min_bytes,
                            uint32_t width, uint32_t height, va_dmabuf_alloc_t *out) {
    if (!pool || !out || min_bytes == 0U) return -1;
    memset(out, 0, sizeof(*out));
    out->fd = -1;
    size_t aligned = va_align_page(min_bytes);
    if (aligned == 0U) return -1;

    /* VERIFY-ON-DEVICE(Adreno/KGSL-Firefox-VAAPI): confirm tiered AHB -> dma_heap -> memfd
     * VA-API surface export succeeds end-to-end with Firefox + Mesa/Freedreno KGSL. */
    int tier = atomic_load_explicit(&pool->tier, memory_order_acquire);
    if (tier == 0) {
        if (va_try_alloc_ahb(pool, aligned, width, height, out) == 0) return 0;
        tier = atomic_load_explicit(&pool->tier, memory_order_acquire);
        if (tier < 1) tier = 1;
    }
    if (tier == 1) {
        if (va_try_alloc_dma_heap(pool, aligned, out) == 0) return 0;
    }

    int mfd = ugpu_create_memfd("uproot_va_surf", aligned);
    if (mfd < 0) return -1;
    uint8_t *mm = (uint8_t *)mmap(NULL, aligned, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (mm == MAP_FAILED) {
        close(mfd);
        return -1;
    }
    out->fd = mfd;
    out->map = mm;
    out->mem_size = aligned;
    out->host_surf_id = 0U;
    out->backing_kind = UGPU_MC_SURF_BACKING_MEMFD;
    out->is_dmabuf = 0;
    return 0;
}

void va_dmabuf_free_surface(va_dmabuf_pool_t *pool, int fd, uint8_t *map,
                            size_t mem_size, uint32_t host_surf_id) {
    if (map && mem_size > 0U) munmap(map, mem_size);
    if (fd >= 0) close(fd);
    if (pool && pool->cli && host_surf_id != 0U) {
        (void)umc_surf_free_dmabuf(pool->cli, host_surf_id);
    }
}
