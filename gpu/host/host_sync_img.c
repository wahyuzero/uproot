/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#define _GNU_SOURCE
#include "host_sync_img.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef EGL_CONDITION_SATISFIED_KHR
#define EGL_CONDITION_SATISFIED_KHR 0x30F6
#endif
#ifndef EGL_TIMEOUT_EXPIRED_KHR
#define EGL_TIMEOUT_EXPIRED_KHR 0x30F5
#endif
#ifndef EGL_SYNC_FLUSH_COMMANDS_BIT_KHR
#define EGL_SYNC_FLUSH_COMMANDS_BIT_KHR 0x0001
#endif
#ifndef GL_SYNC_FLUSH_COMMANDS_BIT
#define GL_SYNC_FLUSH_COMMANDS_BIT 0x00000001U
#endif
#ifndef GL_TIMEOUT_EXPIRED
#define GL_TIMEOUT_EXPIRED 0x911BU
#endif
#ifndef GL_WAIT_FAILED
#define GL_WAIT_FAILED 0x911DU
#endif

/* =========================================================================
 * 1. Private aligned snapshot of shared bulk_buf (eliminates bulk TOCTOU)
 * ========================================================================= */

static const _Alignas(16) uint8_t k_empty_snap[16] = {0};

const void *ugpu_host_bulk_snap(ugpu_host_thread_t *th, size_t nbytes) {
    if (!th) return NULL;
    if (nbytes == 0U) return k_empty_snap;
    if (!th->ring.bulk_buf || nbytes > (size_t)th->ring.bulk_cap) return NULL;
    if (nbytes > th->bulk_bounce_cap) {
        uint8_t *nb = (uint8_t *)realloc(th->bulk_bounce, nbytes);
        if (!nb) return NULL;
        th->bulk_bounce = nb;
        th->bulk_bounce_cap = nbytes;
    }
    memcpy(th->bulk_bounce, th->ring.bulk_buf, nbytes);
    return th->bulk_bounce;
}

const char *ugpu_host_bulk_snap_z(ugpu_host_thread_t *th, size_t nbytes) {
    if (!th) return NULL;
    if (nbytes == 0U) return (const char *)k_empty_snap;
    if (!th->ring.bulk_buf || nbytes > (size_t)th->ring.bulk_cap) return NULL;
    size_t need = 0;
    if (__builtin_add_overflow(nbytes, (size_t)1U, &need)) return NULL;
    if (need > th->bulk_bounce_cap) {
        uint8_t *nb = (uint8_t *)realloc(th->bulk_bounce, need);
        if (!nb) return NULL;
        th->bulk_bounce = nb;
        th->bulk_bounce_cap = need;
    }
    memcpy(th->bulk_bounce, th->ring.bulk_buf, nbytes);
    th->bulk_bounce[nbytes] = '\0';
    return (const char *)th->bulk_bounce;
}

const void *ugpu_host_bulk_or_inline(ugpu_host_thread_t *th, uint32_t flags,
                                     const uint8_t *inline_ptr, size_t nbytes) {
    if (flags & UGPU_FLAG_BULK) return ugpu_host_bulk_snap(th, nbytes);
    return (nbytes == 0U) ? (const void *)k_empty_snap : (const void *)inline_ptr;
}

/* =========================================================================
 * 2. Refcounted EGLSyncKHR registry
 * ========================================================================= */

typedef struct {
    EGLSyncKHR sync;
    int32_t    owner_pid;
    uint32_t   refcnt;
    uint8_t    pending_destroy;
} ugpu_egl_sync_slot_t;

static ugpu_egl_sync_slot_t g_egl_sync_slots[UGPU_MAX_SYNC];

uint32_t ugpu_host_egl_sync_add(EGLSyncKHR sync, int32_t owner_pid) {
    if (!sync) return 0U;
    uint32_t id = 0U;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    for (int i = 1; i < UGPU_MAX_SYNC; i++) {
        if (!g_egl_sync_slots[i].sync && g_egl_sync_slots[i].refcnt == 0U) {
            g_egl_sync_slots[i].sync = sync;
            g_egl_sync_slots[i].owner_pid = owner_pid;
            g_egl_sync_slots[i].refcnt = 0U;
            g_egl_sync_slots[i].pending_destroy = 0U;
            id = (uint32_t)i;
            break;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return id;
}

int ugpu_host_egl_sync_destroy(uint32_t sid, int32_t peer_pid) {
    if (sid == 0U || sid >= UGPU_MAX_SYNC) return 0;
    int denied = 0;
    EGLSyncKHR to_destroy = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_egl_sync_slot_t *sl = &g_egl_sync_slots[sid];
    if (sl->sync && !sl->pending_destroy) {
        if (!ugpu_pid_owns(peer_pid, sl->owner_pid)) {
            denied = 1;
        } else if (sl->refcnt == 0U) {
            to_destroy = sl->sync;
            memset(sl, 0, sizeof(*sl));
        } else {
            sl->pending_destroy = 1U;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    if (to_destroy && g_api.eglDestroySyncKHR) {
        g_api.eglDestroySyncKHR(g_api.dpy, to_destroy);
    }
    return denied ? -EACCES : 0;
}

EGLSyncKHR ugpu_host_egl_sync_acquire(uint32_t sid, int32_t peer_pid, int *out_denied) {
    if (out_denied) *out_denied = 0;
    if (sid == 0U || sid >= UGPU_MAX_SYNC) return NULL;
    EGLSyncKHR sync = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_egl_sync_slot_t *sl = &g_egl_sync_slots[sid];
    if (sl->sync && !sl->pending_destroy) {
        if (!ugpu_pid_owns(peer_pid, sl->owner_pid)) {
            if (out_denied) *out_denied = 1;
        } else if (sl->refcnt < UINT32_MAX) {
            sl->refcnt++;
            sync = sl->sync;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return sync;
}

void ugpu_host_egl_sync_release(uint32_t sid) {
    if (sid == 0U || sid >= UGPU_MAX_SYNC) return;
    EGLSyncKHR to_destroy = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_egl_sync_slot_t *sl = &g_egl_sync_slots[sid];
    if (sl->refcnt > 0U) {
        sl->refcnt--;
        if (sl->refcnt == 0U && sl->pending_destroy) {
            to_destroy = sl->sync;
            memset(sl, 0, sizeof(*sl));
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    if (to_destroy && g_api.eglDestroySyncKHR) {
        g_api.eglDestroySyncKHR(g_api.dpy, to_destroy);
    }
}

uint32_t ugpu_host_egl_client_wait_sliced(ugpu_ring_t *r, EGLSyncKHR sync,
                                          uint32_t flags, uint64_t timeout) {
    if (!sync || !g_api.eglClientWaitSyncKHR) return EGL_FALSE;
    if (timeout == 0ULL) {
        return (uint32_t)g_api.eglClientWaitSyncKHR(g_api.dpy, sync, (EGLint)flags, 0ULL);
    }
    uint64_t t0 = (timeout == UINT64_MAX) ? 0ULL : ugpu_now_ns();
    uint32_t cur_flags = flags;
    for (;;) {
        uint64_t slice = UGPU_HOST_SYNC_WAIT_SLICE_NS;
        if (timeout != UINT64_MAX) {
            uint64_t elapsed = ugpu_now_ns() - t0;
            if (elapsed >= timeout) return EGL_TIMEOUT_EXPIRED_KHR;
            uint64_t rem = timeout - elapsed;
            if (rem < slice) slice = rem;
        }
        uint32_t res = (uint32_t)g_api.eglClientWaitSyncKHR(
            g_api.dpy, sync, (EGLint)cur_flags, (EGLTimeKHR)slice);
        cur_flags &= ~(uint32_t)EGL_SYNC_FLUSH_COMMANDS_BIT_KHR;
        if (res != EGL_TIMEOUT_EXPIRED_KHR) return res;
        if (timeout != UINT64_MAX && (ugpu_now_ns() - t0) >= timeout) {
            return EGL_TIMEOUT_EXPIRED_KHR;
        }
        if ((r && ugpu_ring_check_peer_dead(r)) ||
            atomic_load_explicit(&g_ugpu_host_stop, memory_order_acquire) != 0) {
            return EGL_FALSE;
        }
    }
}

void ugpu_host_egl_sync_gc_pid_locked(int32_t pid) {
    for (int i = 1; i < UGPU_MAX_SYNC; i++) {
        ugpu_egl_sync_slot_t *sl = &g_egl_sync_slots[i];
        if (sl->sync && sl->owner_pid == pid) {
            if (sl->refcnt == 0U) {
                if (g_api.eglDestroySyncKHR) g_api.eglDestroySyncKHR(g_api.dpy, sl->sync);
                memset(sl, 0, sizeof(*sl));
            } else {
                sl->pending_destroy = 1U;
            }
        }
    }
}

/* =========================================================================
 * 3. Refcounted EGLImageKHR / DMA-BUF image registry
 * ========================================================================= */

typedef struct {
    EGLImageKHR            img;
    ugpu_host_dmabuf_img_t dmabuf;
    int32_t                owner_pid;
    uint32_t               refcnt;
    uint8_t                pending_destroy;
} ugpu_egl_img_slot_t;

static ugpu_egl_img_slot_t g_egl_img_slots[UGPU_MAX_IMG];

static void free_dmabuf_img_fields(ugpu_host_dmabuf_img_t *db) {
    if (!db || !db->active) return;
    if (db->ext_egl_img && g_api.eglDestroyImageKHR) {
        g_api.eglDestroyImageKHR(g_api.dpy, db->ext_egl_img);
        db->ext_egl_img = NULL;
    }
    if (db->map[1] && db->map[1] != db->map[0] && db->map_sz[1] > 0) {
        munmap(db->map[1], db->map_sz[1]);
    }
    if (db->map[0] && db->map_sz[0] > 0) {
        munmap(db->map[0], db->map_sz[0]);
    }
    if (db->fd[1] >= 0 && db->fd[1] != db->fd[0]) close(db->fd[1]);
    if (db->fd[0] >= 0) close(db->fd[0]);
    memset(db, 0, sizeof(*db));
    db->fd[0] = -1;
    db->fd[1] = -1;
}

uint32_t ugpu_host_egl_img_add(EGLImageKHR img, int32_t owner_pid) {
    if (!img) return 0U;
    uint32_t id = 0U;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    for (int i = 1; i < UGPU_MAX_IMG; i++) {
        ugpu_egl_img_slot_t *sl = &g_egl_img_slots[i];
        if (!sl->img && !sl->dmabuf.active && sl->refcnt == 0U) {
            memset(sl, 0, sizeof(*sl));
            sl->dmabuf.fd[0] = -1;
            sl->dmabuf.fd[1] = -1;
            sl->img = img;
            sl->owner_pid = owner_pid;
            id = (uint32_t)i;
            break;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return id;
}

uint32_t ugpu_host_egl_dmabuf_add(const ugpu_host_dmabuf_img_t *init, int32_t owner_pid) {
    if (!init || !init->active) return 0U;
    uint32_t id = 0U;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    for (int i = 1; i < UGPU_MAX_IMG; i++) {
        ugpu_egl_img_slot_t *sl = &g_egl_img_slots[i];
        if (!sl->img && !sl->dmabuf.active && sl->refcnt == 0U) {
            memset(sl, 0, sizeof(*sl));
            sl->dmabuf = *init;
            sl->owner_pid = owner_pid;
            id = (uint32_t)i;
            break;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return id;
}

int ugpu_host_egl_img_destroy(uint32_t iid, int32_t peer_pid) {
    if (iid == 0U || iid >= UGPU_MAX_IMG) return 0;
    int denied = 0;
    EGLImageKHR to_destroy = NULL;
    ugpu_host_dmabuf_img_t db_copy;
    memset(&db_copy, 0, sizeof(db_copy));
    db_copy.fd[0] = -1;
    db_copy.fd[1] = -1;

    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_egl_img_slot_t *sl = &g_egl_img_slots[iid];
    if ((sl->img || sl->dmabuf.active) && !sl->pending_destroy) {
        if (!ugpu_pid_owns(peer_pid, sl->owner_pid)) {
            denied = 1;
        } else if (sl->refcnt == 0U) {
            to_destroy = sl->img;
            if (sl->dmabuf.active) db_copy = sl->dmabuf;
            memset(sl, 0, sizeof(*sl));
            sl->dmabuf.fd[0] = -1;
            sl->dmabuf.fd[1] = -1;
        } else {
            sl->pending_destroy = 1U;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);

    if (db_copy.active) free_dmabuf_img_fields(&db_copy);
    if (to_destroy && g_api.eglDestroyImageKHR) {
        g_api.eglDestroyImageKHR(g_api.dpy, to_destroy);
    }
    return denied ? -EACCES : 0;
}

EGLImageKHR ugpu_host_egl_img_acquire(uint32_t iid, int32_t peer_pid) {
    if (iid == 0U || iid >= UGPU_MAX_IMG) return NULL;
    EGLImageKHR img = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_egl_img_slot_t *sl = &g_egl_img_slots[iid];
    if (sl->img && !sl->pending_destroy &&
        ugpu_pid_owns(peer_pid, sl->owner_pid) && sl->refcnt < UINT32_MAX) {
        sl->refcnt++;
        img = sl->img;
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return img;
}

void ugpu_host_egl_img_release(uint32_t iid) {
    if (iid == 0U || iid >= UGPU_MAX_IMG) return;
    EGLImageKHR to_destroy = NULL;
    ugpu_host_dmabuf_img_t db_copy;
    memset(&db_copy, 0, sizeof(db_copy));
    db_copy.fd[0] = -1;
    db_copy.fd[1] = -1;

    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_egl_img_slot_t *sl = &g_egl_img_slots[iid];
    if (sl->refcnt > 0U) {
        sl->refcnt--;
        if (sl->refcnt == 0U && sl->pending_destroy) {
            to_destroy = sl->img;
            if (sl->dmabuf.active) db_copy = sl->dmabuf;
            memset(sl, 0, sizeof(*sl));
            sl->dmabuf.fd[0] = -1;
            sl->dmabuf.fd[1] = -1;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);

    if (db_copy.active) free_dmabuf_img_fields(&db_copy);
    if (to_destroy && g_api.eglDestroyImageKHR) {
        g_api.eglDestroyImageKHR(g_api.dpy, to_destroy);
    }
}

EGLImageKHR ugpu_host_egl_img_peek_locked(uint32_t iid, int32_t peer_pid) {
    if (iid == 0U || iid >= UGPU_MAX_IMG) return NULL;
    ugpu_egl_img_slot_t *sl = &g_egl_img_slots[iid];
    if (!sl->img || sl->pending_destroy) return NULL;
    return ugpu_pid_owns(peer_pid, sl->owner_pid) ? sl->img : NULL;
}

ugpu_host_dmabuf_img_t *ugpu_host_egl_dmabuf_get_locked(uint32_t iid, int32_t peer_pid) {
    if (iid == 0U || iid >= UGPU_MAX_IMG) return NULL;
    ugpu_egl_img_slot_t *sl = &g_egl_img_slots[iid];
    if (!sl->dmabuf.active || sl->pending_destroy) return NULL;
    return ugpu_pid_owns(peer_pid, sl->owner_pid) ? &sl->dmabuf : NULL;
}

void ugpu_host_egl_img_gc_pid_locked(int32_t pid) {
    for (int i = 1; i < UGPU_MAX_IMG; i++) {
        ugpu_egl_img_slot_t *sl = &g_egl_img_slots[i];
        if ((sl->img || sl->dmabuf.active) && sl->owner_pid == pid) {
            if (sl->refcnt == 0U) {
                if (sl->img && g_api.eglDestroyImageKHR) {
                    g_api.eglDestroyImageKHR(g_api.dpy, sl->img);
                }
                free_dmabuf_img_fields(&sl->dmabuf);
                memset(sl, 0, sizeof(*sl));
                sl->dmabuf.fd[0] = -1;
                sl->dmabuf.fd[1] = -1;
            } else {
                sl->pending_destroy = 1U;
            }
        }
    }
}

/* =========================================================================
 * 4. Refcounted GLsync registry
 * ========================================================================= */

typedef struct {
    GLsync   sync;
    int32_t  owner_pid;
    uint32_t refcnt;
    uint8_t  pending_destroy;
} ugpu_gl_sync_slot_t;

static ugpu_gl_sync_slot_t g_gl_sync_slots[UGPU_MAX_SYNC];

uint32_t ugpu_host_gl_sync_add(GLsync s, int32_t owner_pid) {
    if (!s) return 0U;
    uint32_t hid = 0U;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    for (int i = 1; i < UGPU_MAX_SYNC; i++) {
        if (!g_gl_sync_slots[i].sync && g_gl_sync_slots[i].refcnt == 0U) {
            g_gl_sync_slots[i].sync = s;
            g_gl_sync_slots[i].owner_pid = owner_pid;
            g_gl_sync_slots[i].refcnt = 0U;
            g_gl_sync_slots[i].pending_destroy = 0U;
            hid = (uint32_t)i;
            break;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return hid;
}

GLsync ugpu_host_gl_sync_mark_delete(uint32_t hid, int32_t peer_pid) {
    if (hid == 0U || hid >= UGPU_MAX_SYNC) return NULL;
    GLsync to_del = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_gl_sync_slot_t *sl = &g_gl_sync_slots[hid];
    if (sl->sync && !sl->pending_destroy && ugpu_pid_owns(peer_pid, sl->owner_pid)) {
        if (sl->refcnt == 0U) {
            to_del = sl->sync;
            memset(sl, 0, sizeof(*sl));
        } else {
            sl->pending_destroy = 1U;
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return to_del;
}

GLsync ugpu_host_gl_sync_acquire(uint32_t hid, int32_t peer_pid) {
    if (hid == 0U || hid >= UGPU_MAX_SYNC) return NULL;
    GLsync s = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_gl_sync_slot_t *sl = &g_gl_sync_slots[hid];
    if (sl->sync && !sl->pending_destroy &&
        ugpu_pid_owns(peer_pid, sl->owner_pid) && sl->refcnt < UINT32_MAX) {
        sl->refcnt++;
        s = sl->sync;
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return s;
}

GLsync ugpu_host_gl_sync_release(uint32_t hid) {
    if (hid == 0U || hid >= UGPU_MAX_SYNC) return NULL;
    GLsync to_del = NULL;
    ugpu_bus_mtx_lock(&g_reg_mtx);
    ugpu_gl_sync_slot_t *sl = &g_gl_sync_slots[hid];
    if (sl->refcnt > 0U) {
        sl->refcnt--;
        if (sl->refcnt == 0U && sl->pending_destroy) {
            to_del = sl->sync;
            memset(sl, 0, sizeof(*sl));
        }
    }
    ugpu_bus_mtx_unlock(&g_reg_mtx);
    return to_del;
}

GLenum ugpu_host_gl_client_wait_sliced(ugpu_ring_t *r,
                                       GLenum (*fn)(GLsync, GLbitfield, GLuint64),
                                       GLsync s, GLbitfield flags, GLuint64 timeout) {
    if (!fn || !s) return GL_WAIT_FAILED;
    if (timeout == 0ULL) return fn(s, flags, 0ULL);

    uint64_t t0 = (timeout == UINT64_MAX) ? 0ULL : ugpu_now_ns();
    GLbitfield cur_flags = flags;
    for (;;) {
        uint64_t slice = UGPU_HOST_SYNC_WAIT_SLICE_NS;
        if (timeout != UINT64_MAX) {
            uint64_t elapsed = ugpu_now_ns() - t0;
            if (elapsed >= timeout) return GL_TIMEOUT_EXPIRED;
            uint64_t rem = timeout - elapsed;
            if (rem < slice) slice = rem;
        }
        GLenum res = fn(s, cur_flags, (GLuint64)slice);
        cur_flags &= ~(GLbitfield)GL_SYNC_FLUSH_COMMANDS_BIT;
        if (res != GL_TIMEOUT_EXPIRED) return res;
        if (timeout != UINT64_MAX && (ugpu_now_ns() - t0) >= timeout) return GL_TIMEOUT_EXPIRED;
        if ((r && ugpu_ring_check_peer_dead(r)) ||
            atomic_load_explicit(&g_ugpu_host_stop, memory_order_acquire) != 0) {
            return GL_WAIT_FAILED;
        }
    }
}

void ugpu_host_gl_sync_gc_pid_locked(int32_t pid) {
    for (int i = 1; i < UGPU_MAX_SYNC; i++) {
        ugpu_gl_sync_slot_t *sl = &g_gl_sync_slots[i];
        if (sl->sync && sl->owner_pid == pid) {
            if (sl->refcnt == 0U) {
                memset(sl, 0, sizeof(*sl));
            } else {
                sl->pending_destroy = 1U;
            }
        }
    }
}
