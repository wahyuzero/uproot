/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/*
 * Guest VA-API Tiered DMA-BUF Surface Allocator & Cache Coherency Helpers (Issue #14).
 *
 * Tier Ladder (Try-Native -> Fallback -> Atomic Latch):
 *   Tier 0: Host uproot-gpud AHardwareBuffer BLOB DMA-BUF (UGPU_OP_MC_ALLOC_SURF)
 *   Tier 1: Direct Linux /dev/dma_heap/system DMA-BUF (O_RDONLY + DMA_HEAP_IOCTL_ALLOC)
 *   Tier 2: memfd_create("uproot_va_surf") fallback (preserves mpv/Mali/Zink/old kernels)
 */
#ifndef UPROOT_GUEST_VAAPI_DMABUF_H
#define UPROOT_GUEST_VAAPI_DMABUF_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include "uproot_mediacodec.h"

typedef struct {
    umc_surf_client_t *cli;
    _Atomic int        tier; /* 0=AHB, 1=dma_heap, 2=memfd */
} va_dmabuf_pool_t;

typedef struct {
    int      fd;
    uint8_t *map;
    size_t   mem_size;
    uint32_t host_surf_id;
    uint32_t backing_kind;
    int      is_dmabuf;
} va_dmabuf_alloc_t;

void va_dmabuf_pool_init(va_dmabuf_pool_t *pool);
void va_dmabuf_pool_destroy(va_dmabuf_pool_t *pool);

/* Allocate & mmap a linear NV12 surface buffer using the tiered fallback ladder.
 * Returns 0 on success, -1 on failure. */
int  va_dmabuf_alloc_surface(va_dmabuf_pool_t *pool, size_t min_bytes,
                             uint32_t width, uint32_t height,
                             va_dmabuf_alloc_t *out);

/* Unmap, close FD, and release host AHB slot if host_surf_id != 0. */
void va_dmabuf_free_surface(va_dmabuf_pool_t *pool, int fd, uint8_t *map,
                            size_t mem_size, uint32_t host_surf_id);

/* Coherent DMA_BUF_IOCTL_SYNC wrappers (no-op when !is_dmabuf). */
void va_dmabuf_sync_begin(int fd, int is_dmabuf, int for_write);
void va_dmabuf_sync_end(int fd, int is_dmabuf, int for_write);
void va_dmabuf_sync_flush_export(int fd, int is_dmabuf);

#endif /* UPROOT_GUEST_VAAPI_DMABUF_H */
