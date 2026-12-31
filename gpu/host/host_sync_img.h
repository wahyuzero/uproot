/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#ifndef UPROOT_HOST_SYNC_IMG_H
#define UPROOT_HOST_SYNC_IMG_H

#include "uproot_gpud.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define UGPU_HOST_SYNC_WAIT_SLICE_NS 100000000ULL /* 100 ms wait slice */

/* -------- Private aligned snapshot of shared bulk_buf (eliminates bulk TOCTOU) -------- */
const void *ugpu_host_bulk_snap(ugpu_host_thread_t *th, size_t nbytes);
const char *ugpu_host_bulk_snap_z(ugpu_host_thread_t *th, size_t nbytes);
const void *ugpu_host_bulk_or_inline(ugpu_host_thread_t *th, uint32_t flags,
                                     const uint8_t *inline_ptr, size_t nbytes);

/* -------- Refcounted EGLSyncKHR registry (deferred destroy under g_reg_mtx) -------- */
uint32_t    ugpu_host_egl_sync_add(EGLSyncKHR sync, int32_t owner_pid);
/* Returns 0=ok/absent, -EACCES=wrong pid. Destroys outside g_reg_mtx if refcnt==0, else defers. */
int         ugpu_host_egl_sync_destroy(uint32_t sid, int32_t peer_pid);
/* Acquires refcnt++ on sid. Sets *out_denied=1 if wrong pid. Caller MUST call release() if non-NULL. */
EGLSyncKHR  ugpu_host_egl_sync_acquire(uint32_t sid, int32_t peer_pid, int *out_denied);
void        ugpu_host_egl_sync_release(uint32_t sid);
/* Sliced eglClientWaitSyncKHR (<= 100 ms per slice, aborts on peer death/daemon stop). */
uint32_t    ugpu_host_egl_client_wait_sliced(ugpu_ring_t *r, EGLSyncKHR sync,
                                             uint32_t flags, uint64_t timeout);
void        ugpu_host_egl_sync_gc_pid_locked(int32_t pid);

/* -------- Refcounted EGLImageKHR / DMA-BUF image registry -------- */
uint32_t    ugpu_host_egl_img_add(EGLImageKHR img, int32_t owner_pid);
uint32_t    ugpu_host_egl_dmabuf_add(const ugpu_host_dmabuf_img_t *init, int32_t owner_pid);
int         ugpu_host_egl_img_destroy(uint32_t iid, int32_t peer_pid);
EGLImageKHR ugpu_host_egl_img_acquire(uint32_t iid, int32_t peer_pid);
void        ugpu_host_egl_img_release(uint32_t iid);
EGLImageKHR ugpu_host_egl_img_peek_locked(uint32_t iid, int32_t peer_pid);
ugpu_host_dmabuf_img_t *ugpu_host_egl_dmabuf_get_locked(uint32_t iid, int32_t peer_pid);
void        ugpu_host_egl_img_gc_pid_locked(int32_t pid);

/* -------- Refcounted GLsync registry -------- */
uint32_t ugpu_host_gl_sync_add(GLsync s, int32_t owner_pid);
/* Marks GLsync destroyed; returns non-NULL GLsync to delete now if refcnt==0, else NULL (deferred). */
GLsync   ugpu_host_gl_sync_mark_delete(uint32_t hid, int32_t peer_pid);
/* Acquires refcnt++ on GLsync. Caller MUST call ugpu_host_gl_sync_release() if non-NULL. */
GLsync   ugpu_host_gl_sync_acquire(uint32_t hid, int32_t peer_pid);
/* Releases refcnt; returns non-NULL GLsync to delete on caller's GL context iff refcnt==0 && pending_destroy. */
GLsync   ugpu_host_gl_sync_release(uint32_t hid);
/* Sliced glClientWaitSync (<= 100 ms per slice, aborts on peer death/daemon stop). */
GLenum   ugpu_host_gl_client_wait_sliced(ugpu_ring_t *r,
                                         GLenum (*fn)(GLsync, GLbitfield, GLuint64),
                                         GLsync s, GLbitfield flags, GLuint64 timeout);
void     ugpu_host_gl_sync_gc_pid_locked(int32_t pid);

#endif /* UPROOT_HOST_SYNC_IMG_H */
