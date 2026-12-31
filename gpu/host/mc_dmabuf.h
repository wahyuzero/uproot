/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
/*
 * Host AHardwareBuffer DMA-BUF Surface Allocator for VA-API DRM_PRIME_2 Export.
 * Strictly decoupled from EGL initialization so it works identically in both
 * standard --gpu and --gpu=drm (mc_only_thread_main) modes.
 */
#ifndef UPROOT_GPU_MC_DMABUF_H
#define UPROOT_GPU_MC_DMABUF_H

#include <stdint.h>
#include "../common/uproot_gpu_ring.h"
#include "../common/mc_proto.h"

/* Handle UGPU_OP_MC_ALLOC_SURF (returns 1 SCM_RIGHTS DMA-BUF FD on status == 0). */
void ugpu_host_mc_handle_alloc_surf(ugpu_ring_t *r, uint64_t owner_conn,
                                    const void *payload, uint32_t plen);

/* Handle UGPU_OP_MC_FREE_SURF (releases AHB + host FD owned by owner_conn). */
void ugpu_host_mc_handle_free_surf(ugpu_ring_t *r, uint64_t owner_conn,
                                   const void *payload, uint32_t plen);

/* Reclaim all AHB DMA-BUF surfaces owned by a disconnected / SIGKILLed client. */
void ugpu_host_mc_dmabuf_gc_conn(uint64_t owner_conn);

#endif /* UPROOT_GPU_MC_DMABUF_H */
