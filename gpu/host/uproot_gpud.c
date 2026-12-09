/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#define _GNU_SOURCE
#include "uproot_gpud.h"
#include "soc_bypass.h"
#include "vdrm_host.h"
#include "mc_host.h"
#include "../common/vdrm_proto.h"
#include "../common/vk_proto.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef EFD_SEMAPHORE
#define EFD_SEMAPHORE 1
#endif

ugpu_host_api_t  g_api;
pthread_mutex_t  g_reg_mtx = PTHREAD_MUTEX_INITIALIZER;
ugpu_host_ctx_t  g_ctxs[UGPU_MAX_CTX];
ugpu_host_surf_t g_surfs[UGPU_MAX_SURF];
GLsync           g_gl_syncs[UGPU_MAX_SYNC];
int32_t          g_gl_sync_pids[UGPU_MAX_SYNC];

static volatile sig_atomic_t g_stop = 0;
static int g_vdrm_mode = 0;
static _Atomic uint32_t g_active_threads = 0;
static _Atomic uint32_t g_next_tid = 1;
static uint32_t g_next_ctx_id = 1;
static uint32_t g_next_surf_id = 1;
static EGLSyncKHR g_egl_syncs[UGPU_MAX_SYNC];
static int32_t    g_egl_sync_pids[UGPU_MAX_SYNC];
static EGLImageKHR g_egl_imgs[UGPU_MAX_IMG];
ugpu_host_dmabuf_img_t g_egl_dmabufs[UGPU_MAX_IMG];
static int32_t    g_egl_img_pids[UGPU_MAX_IMG];
static int32_t    g_thread_pids[UGPU_MAX_THREADS];

/* -------- Global host EGL fence-watcher thread (zero per-frame SCM_RIGHTS!) -------- */
#define UGPU_FW_MAX_JOBS 128

typedef struct {
    int fence_fd;   /* Owned and closed exclusively by egl_fw_thread_main */
    int ready_efd;  /* Persistent EFD_SEMAPHORE of target surface slot */
    int canceled;   /* Set to 1 by egl_fw_cancel_efd before slot teardown */
} ugpu_fw_job_t;

static pthread_mutex_t g_fw_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_fw_cv  = PTHREAD_COND_INITIALIZER;
static pthread_t       g_fw_thr;
static int             g_fw_started = 0;
static int             g_fw_stop = 0;
static int             g_fw_wake_efd = -1;
static ugpu_fw_job_t   g_fw_jobs[UGPU_FW_MAX_JOBS];
static int             g_fw_njobs = 0;
static int             g_fw_cancel_waiters = 0;

static void egl_fw_kick(void) {
    if (g_fw_wake_efd >= 0) {
        uint64_t one = 1ULL;
        (void)write(g_fw_wake_efd, &one, sizeof(one));
    }
}

static void *egl_fw_thread_main(void *arg) {
    (void)arg;
    struct pollfd pfds[1 + UGPU_FW_MAX_JOBS];
    int snap_fds[UGPU_FW_MAX_JOBS];

    for (;;) {
        pthread_mutex_lock(&g_fw_mtx);
        int w = 0;
        for (int i = 0; i < g_fw_njobs; i++) {
            if (g_fw_jobs[i].canceled) {
                if (g_fw_jobs[i].fence_fd >= 0) close(g_fw_jobs[i].fence_fd);
                continue;
            }
            if (w != i) g_fw_jobs[w] = g_fw_jobs[i];
            w++;
        }
        g_fw_njobs = w;
        if (g_fw_cancel_waiters > 0) pthread_cond_broadcast(&g_fw_cv);
        if (g_fw_stop && g_fw_njobs == 0) {
            pthread_mutex_unlock(&g_fw_mtx);
            break;
        }
        pfds[0].fd = g_fw_wake_efd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        int n = g_fw_njobs;
        for (int i = 0; i < n; i++) {
            pfds[1 + i].fd = g_fw_jobs[i].fence_fd;
            pfds[1 + i].events = POLLIN;
            pfds[1 + i].revents = 0;
            snap_fds[i] = g_fw_jobs[i].fence_fd;
        }
        pthread_mutex_unlock(&g_fw_mtx);

        int pr;
        do {
            pr = poll(pfds, (nfds_t)(1 + n), -1);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            uint64_t dummy = 0;
            /* Non-semaphore eventfd resets counter to 0 in a single read() */
            (void)read(g_fw_wake_efd, &dummy, sizeof(dummy));
        }

        pthread_mutex_lock(&g_fw_mtx);
        for (int i = 0; i < n; i++) {
            if (!(pfds[1 + i].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) continue;
            int ffd = snap_fds[i];
            for (int j = 0; j < g_fw_njobs; j++) {
                if (g_fw_jobs[j].fence_fd == ffd) {
                    if (!g_fw_jobs[j].canceled && g_fw_jobs[j].ready_efd >= 0) {
                        uint64_t one = 1ULL;
                        (void)write(g_fw_jobs[j].ready_efd, &one, sizeof(one));
                    }
                    close(g_fw_jobs[j].fence_fd);
                    g_fw_jobs[j].fence_fd = -1;
                    g_fw_jobs[j].canceled = 1;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_fw_mtx);
    }
    return NULL;
}

static void egl_fw_init(void) {
    pthread_mutex_lock(&g_fw_mtx);
    if (!g_fw_started) {
        g_fw_wake_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (g_fw_wake_efd >= 0) {
            g_fw_stop = 0;
            if (pthread_create(&g_fw_thr, NULL, egl_fw_thread_main, NULL) == 0) {
                g_fw_started = 1;
            } else {
                close(g_fw_wake_efd);
                g_fw_wake_efd = -1;
            }
        }
    }
    pthread_mutex_unlock(&g_fw_mtx);
}

static void egl_fw_shutdown(void) {
    pthread_mutex_lock(&g_fw_mtx);
    if (!g_fw_started) {
        pthread_mutex_unlock(&g_fw_mtx);
        return;
    }
    for (int i = 0; i < g_fw_njobs; i++) g_fw_jobs[i].canceled = 1;
    g_fw_stop = 1;
    egl_fw_kick();
    pthread_mutex_unlock(&g_fw_mtx);
    pthread_join(g_fw_thr, NULL);
    if (g_fw_wake_efd >= 0) { close(g_fw_wake_efd); g_fw_wake_efd = -1; }
    g_fw_started = 0;
}

/* Takes ownership of fence_fd on success (returns 0); caller retains fence_fd on failure (-1). */
static int egl_fw_enqueue(int fence_fd, int ready_efd) {
    if (fence_fd < 0 || ready_efd < 0) return -1;
    pthread_mutex_lock(&g_fw_mtx);
    if (!g_fw_started || g_fw_njobs >= UGPU_FW_MAX_JOBS) {
        pthread_mutex_unlock(&g_fw_mtx);
        return -1;
    }
    g_fw_jobs[g_fw_njobs].fence_fd = fence_fd;
    g_fw_jobs[g_fw_njobs].ready_efd = ready_efd;
    g_fw_jobs[g_fw_njobs].canceled = 0;
    g_fw_njobs++;
    int wake_fd = g_fw_wake_efd;
    pthread_mutex_unlock(&g_fw_mtx);
    /* Kick AFTER unlock so watcher thread wakes with zero mutex contention */
    if (wake_fd >= 0) {
        uint64_t one = 1ULL;
        (void)write(wake_fd, &one, sizeof(one));
    }
    return 0;
}

static void egl_fw_cancel_efd(int ready_efd) {
    if (ready_efd < 0) return;
    pthread_mutex_lock(&g_fw_mtx);
    if (!g_fw_started) {
        pthread_mutex_unlock(&g_fw_mtx);
        return;
    }
    int matched = 0;
    for (int i = 0; i < g_fw_njobs; i++) {
        if (g_fw_jobs[i].ready_efd == ready_efd) {
            g_fw_jobs[i].canceled = 1;
            matched = 1;
        }
    }
    if (matched) {
        /* Wake any guest waiter on this efd just in case, then wait for watcher to drop reference */
        uint64_t one = 1ULL;
        (void)write(ready_efd, &one, sizeof(one));
        g_fw_cancel_waiters++;
        egl_fw_kick();
        for (;;) {
            int still = 0;
            for (int i = 0; i < g_fw_njobs; i++) {
                if (g_fw_jobs[i].ready_efd == ready_efd) { still = 1; break; }
            }
            if (!still) break;
            pthread_cond_wait(&g_fw_cv, &g_fw_mtx);
        }
        g_fw_cancel_waiters--;
    }
    pthread_mutex_unlock(&g_fw_mtx);
}

static void free_dmabuf_img_locked(ugpu_host_dmabuf_img_t *db) {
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

static void free_surface_slots(ugpu_host_surf_t *s);

static void reap_dead_pid_locked(int32_t pid) {
    if (pid <= 0) return;
    /* Only reap once ALL render threads belonging to this guest PID have disconnected */
    for (int i = 0; i < UGPU_MAX_THREADS; i++) {
        if (g_thread_pids[i] == pid) return;
    }
    for (int i = 0; i < UGPU_MAX_SURF; i++) {
        if (g_surfs[i].used && g_surfs[i].owner_pid == pid) {
            free_surface_slots(&g_surfs[i]);
            g_surfs[i].gl_ready = 0;
            g_surfs[i].used = 0;
        }
    }
    for (int i = 0; i < UGPU_MAX_CTX; i++) {
        if (g_ctxs[i].used && g_ctxs[i].owner_pid == pid) {
            if (g_ctxs[i].egl_ctx) g_api.eglDestroyContext(g_api.dpy, g_ctxs[i].egl_ctx);
            if (g_ctxs[i].dummy_pbuf != EGL_NO_SURFACE) g_api.eglDestroySurface(g_api.dpy, g_ctxs[i].dummy_pbuf);
            g_ctxs[i].used = 0;
        }
    }
    for (int i = 1; i < UGPU_MAX_IMG; i++) {
        if ((g_egl_imgs[i] || g_egl_dmabufs[i].active) && g_egl_img_pids[i] == pid) {
            if (g_egl_imgs[i] && g_api.eglDestroyImageKHR) g_api.eglDestroyImageKHR(g_api.dpy, g_egl_imgs[i]);
            g_egl_imgs[i] = NULL;
            free_dmabuf_img_locked(&g_egl_dmabufs[i]);
            g_egl_img_pids[i] = 0;
        }
    }
    for (int i = 1; i < UGPU_MAX_SYNC; i++) {
        if (g_egl_syncs[i] && g_egl_sync_pids[i] == pid) {
            if (g_api.eglDestroySyncKHR) g_api.eglDestroySyncKHR(g_api.dpy, g_egl_syncs[i]);
            g_egl_syncs[i] = NULL;
            g_egl_sync_pids[i] = 0;
        }
        if (g_gl_syncs[i] && g_gl_sync_pids[i] == pid) {
            /* Underlying GL contexts for pid were destroyed above; clear slot to prevent table exhaustion */
            g_gl_syncs[i] = NULL;
            g_gl_sync_pids[i] = 0;
        }
    }
    ugpu_host_vk_gc_pid(pid);
}

EGLImageKHR ugpu_host_lookup_egl_image(uint32_t id) {
    if (id == 0 || id >= UGPU_MAX_IMG) return NULL;
    pthread_mutex_lock(&g_reg_mtx);
    EGLImageKHR img = g_egl_imgs[id];
    pthread_mutex_unlock(&g_reg_mtx);
    return img;
}

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

void *ugpu_host_gl_sym(const char *name) {
    void *p = NULL;
    if (g_api.libgles) p = dlsym(g_api.libgles, name);
    if (!p && g_api.eglGetProcAddress) p = g_api.eglGetProcAddress(name);
    return p;
}

static int has_ext(const char *exts, const char *needle) {
    if (!exts || !needle) return 0;
    size_t nlen = strlen(needle);
    const char *p = exts;
    while ((p = strstr(p, needle)) != NULL) {
        int start_ok = (p == exts || p[-1] == ' ');
        int end_ok = (p[nlen] == '\0' || p[nlen] == ' ');
        if (start_ok && end_ok) return 1;
        p += nlen;
    }
    return 0;
}

/*
 * Universal cross-device AHardwareBuffer pixel DMA-BUF FD extractor:
 * Sends handle across local socketpair and selects the largest FD via lseek(SEEK_END)
 * (critical on Linux 4.14 Exynos ION where fstat().st_size==0 and Gralloc sends 2 dmabuf FDs!).
 */
static int extract_ahb_pixel_fd(void *ahb, uint32_t expected_min_bytes, uint32_t *out_size) {
    if (out_size) *out_size = 0;
    if (!g_api.AHardwareBuffer_sendHandleToUnixSocket) return -1;

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;
    if (g_api.AHardwareBuffer_sendHandleToUnixSocket(ahb, sp[0]) != 0) {
        close(sp[0]); close(sp[1]);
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
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            int c = (int)((cm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            int *src = (int *)CMSG_DATA(cm);
            for (int i = 0; i < c && nfds < 16; i++) fds[nfds++] = src[i];
        }
    }
    close(sp[0]);
    close(sp[1]);
    if (rn <= 0 || nfds == 0) return -1;

    int best_fd = -1;
    size_t best_sz = 0;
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
    if (best_fd < 0 || best_sz < expected_min_bytes) {
        if (best_fd >= 0) close(best_fd);
        return -1;
    }
    if (out_size) *out_size = (uint32_t)best_sz;
    return best_fd;
}

static int probe_ahb_format(uint32_t ahb_fmt) {
    if (!g_api.AHardwareBuffer_allocate || !g_api.eglGetNativeClientBufferANDROID ||
        !g_api.eglCreateImageKHR || !g_api.glEGLImageTargetTexture2DOES) {
        return 0;
    }
    ugpu_ahb_desc_t d = { 64, 64, 1, ahb_fmt, 0x3ULL | 0x30ULL | 0x100ULL | 0x200ULL, 0, 0, 0 };
    void *ahb = NULL;
    if (g_api.AHardwareBuffer_allocate(&d, &ahb) != 0 || !ahb) return 0;
    ugpu_ahb_desc_t out = {0};
    g_api.AHardwareBuffer_describe(ahb, &out);

    uint32_t fd_sz = 0;
    int dmabuf_fd = extract_ahb_pixel_fd(ahb, out.stride * out.height * 4U, &fd_sz);
    if (dmabuf_fd < 0) {
        g_api.AHardwareBuffer_release(ahb);
        return 0;
    }
    close(dmabuf_fd);

    EGLint attrs[] = { EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE };
    EGLImageKHR img = g_api.eglCreateImageKHR(
        g_api.dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID,
        g_api.eglGetNativeClientBufferANDROID(ahb), attrs);
    if (!img) {
        g_api.AHardwareBuffer_release(ahb);
        return 0;
    }

    void (*pGenTextures)(GLsizei, GLuint *) = ugpu_host_gl_sym("glGenTextures");
    void (*pBindTexture)(GLenum, GLuint) = ugpu_host_gl_sym("glBindTexture");
    void (*pDeleteTextures)(GLsizei, const GLuint *) = ugpu_host_gl_sym("glDeleteTextures");
    void (*pGenFBO)(GLsizei, GLuint *) = ugpu_host_gl_sym("glGenFramebuffers");
    void (*pBindFBO)(GLenum, GLuint) = ugpu_host_gl_sym("glBindFramebuffer");
    void (*pFboTex)(GLenum, GLenum, GLenum, GLuint, GLint) = ugpu_host_gl_sym("glFramebufferTexture2D");
    GLenum (*pCheckFBO)(GLenum) = ugpu_host_gl_sym("glCheckFramebufferStatus");
    void (*pDelFBO)(GLsizei, const GLuint *) = ugpu_host_gl_sym("glDeleteFramebuffers");

    int ok = 0;
    if (pGenTextures && pBindTexture && pGenFBO && pBindFBO && pFboTex && pCheckFBO) {
        GLuint tex = 0, fbo = 0;
        pGenTextures(1, &tex);
        pBindTexture(GL_TEXTURE_2D, tex);
        g_api.glEGLImageTargetTexture2DOES(GL_TEXTURE_2D, img);
        pGenFBO(1, &fbo);
        pBindFBO(GL_FRAMEBUFFER, fbo);
        pFboTex(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
        ok = (pCheckFBO(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE);
        pBindFBO(GL_FRAMEBUFFER, 0);
        pDelFBO(1, &fbo);
        pDeleteTextures(1, &tex);
    }

    g_api.eglDestroyImageKHR(g_api.dpy, img);
    g_api.AHardwareBuffer_release(ahb);
    return ok;
}

static int host_init_ndk(int force_memfd, int verbose) {
    memset(&g_api, 0, sizeof(g_api));
    g_api.force_memfd = force_memfd;
    g_api.verbose = verbose;

    /* Runtime dlopen() of host system / Android NDK libraries (not bundled or linked):
     *   - libEGL.so, libGLESv3.so/libGLESv2.so : Khronos EGL/GLES API (Apache-2.0 / MIT)
     *   - libandroid.so (AHardwareBuffer API)  : Android NDK system ABI (Apache-2.0) */
    const char *egl_paths[] = {
        "/system/lib64/libEGL.so", "/system/lib/libEGL.so", "libEGL.so", "libEGL.so.1", NULL
    };
    for (int i = 0; egl_paths[i] && !g_api.libegl; i++) {
        g_api.libegl = dlopen(egl_paths[i], RTLD_NOW | RTLD_LOCAL);
    }
    const char *gles_paths[] = {
        "/system/lib64/libGLESv3.so", "/system/lib64/libGLESv2.so",
        "/system/lib/libGLESv3.so", "/system/lib/libGLESv2.so",
        "libGLESv3.so", "libGLESv2.so", "libGLESv2.so.2", NULL
    };
    for (int i = 0; gles_paths[i] && !g_api.libgles; i++) {
        g_api.libgles = dlopen(gles_paths[i], RTLD_NOW | RTLD_LOCAL);
    }
    const char *and_paths[] = {
        "/system/lib64/libandroid.so", "/system/lib/libandroid.so", "libandroid.so", NULL
    };
    for (int i = 0; and_paths[i] && !g_api.libandroid; i++) {
        g_api.libandroid = dlopen(and_paths[i], RTLD_NOW | RTLD_LOCAL);
    }

    if (!g_api.libegl || !g_api.libgles) {
        fprintf(stderr, "[uproot-gpud] Failed to dlopen host libEGL/libGLESv3\n");
        return -1;
    }

#define LOAD_EGL(fn) *(void **)(&g_api.fn) = dlsym(g_api.libegl, #fn)
    LOAD_EGL(eglGetDisplay);
    LOAD_EGL(eglInitialize);
    LOAD_EGL(eglTerminate);
    LOAD_EGL(eglQueryString);
    LOAD_EGL(eglBindAPI);
    LOAD_EGL(eglChooseConfig);
    LOAD_EGL(eglGetConfigAttrib);
    LOAD_EGL(eglCreateContext);
    LOAD_EGL(eglDestroyContext);
    LOAD_EGL(eglCreatePbufferSurface);
    LOAD_EGL(eglDestroySurface);
    LOAD_EGL(eglMakeCurrent);
    LOAD_EGL(eglReleaseThread);
    LOAD_EGL(eglGetError);
    LOAD_EGL(eglGetProcAddress);
#undef LOAD_EGL

    if (!g_api.eglGetDisplay || !g_api.eglInitialize || !g_api.eglCreateContext || !g_api.eglMakeCurrent) {
        fprintf(stderr, "[uproot-gpud] Missing core EGL symbols\n");
        return -1;
    }

    g_api.dpy = g_api.eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint maj = 0, min = 0;
    if (g_api.dpy == EGL_NO_DISPLAY || !g_api.eglInitialize(g_api.dpy, &maj, &min)) {
        fprintf(stderr, "[uproot-gpud] eglInitialize failed (err=0x%x)\n",
                g_api.eglGetError ? g_api.eglGetError() : 0);
        return -1;
    }
    g_api.eglBindAPI(EGL_OPENGL_ES_API);

    const char *egl_exts = g_api.eglQueryString ? g_api.eglQueryString(g_api.dpy, EGL_EXTENSIONS) : "";
    if (has_ext(egl_exts, "EGL_KHR_surfaceless_context")) {
        g_api.caps |= UGPU_CAP_SURFACELESS;
    }

    if (g_api.eglGetProcAddress) {
        *(void **)(&g_api.eglGetNativeClientBufferANDROID) = g_api.eglGetProcAddress("eglGetNativeClientBufferANDROID");
        *(void **)(&g_api.eglCreateImageKHR) = g_api.eglGetProcAddress("eglCreateImageKHR");
        *(void **)(&g_api.eglDestroyImageKHR) = g_api.eglGetProcAddress("eglDestroyImageKHR");
        *(void **)(&g_api.eglCreateSyncKHR) = g_api.eglGetProcAddress("eglCreateSyncKHR");
        *(void **)(&g_api.eglDestroySyncKHR) = g_api.eglGetProcAddress("eglDestroySyncKHR");
        *(void **)(&g_api.eglClientWaitSyncKHR) = g_api.eglGetProcAddress("eglClientWaitSyncKHR");
        *(void **)(&g_api.eglWaitSyncKHR) = g_api.eglGetProcAddress("eglWaitSyncKHR");
        *(void **)(&g_api.eglGetSyncAttribKHR) = g_api.eglGetProcAddress("eglGetSyncAttribKHR");
        *(void **)(&g_api.eglDupNativeFenceFDANDROID) = g_api.eglGetProcAddress("eglDupNativeFenceFDANDROID");
        *(void **)(&g_api.glEGLImageTargetTexture2DOES) = g_api.eglGetProcAddress("glEGLImageTargetTexture2DOES");
        *(void **)(&g_api.glEGLImageTargetRenderbufferStorageOES) = g_api.eglGetProcAddress("glEGLImageTargetRenderbufferStorageOES");
    }
    if (!g_api.glEGLImageTargetTexture2DOES)
        *(void **)(&g_api.glEGLImageTargetTexture2DOES) = dlsym(g_api.libgles, "glEGLImageTargetTexture2DOES");
    if (!g_api.glEGLImageTargetRenderbufferStorageOES)
        *(void **)(&g_api.glEGLImageTargetRenderbufferStorageOES) = dlsym(g_api.libgles, "glEGLImageTargetRenderbufferStorageOES");

    if (has_ext(egl_exts, "EGL_ANDROID_native_fence_sync") &&
        g_api.eglCreateSyncKHR && g_api.eglDupNativeFenceFDANDROID && g_api.eglDestroySyncKHR) {
        g_api.caps |= UGPU_CAP_NATIVE_FENCE;
    }

    if (g_api.libandroid && !force_memfd) {
        *(void **)(&g_api.AHardwareBuffer_allocate) = dlsym(g_api.libandroid, "AHardwareBuffer_allocate");
        *(void **)(&g_api.AHardwareBuffer_describe) = dlsym(g_api.libandroid, "AHardwareBuffer_describe");
        *(void **)(&g_api.AHardwareBuffer_sendHandleToUnixSocket) = dlsym(g_api.libandroid, "AHardwareBuffer_sendHandleToUnixSocket");
        *(void **)(&g_api.AHardwareBuffer_release) = dlsym(g_api.libandroid, "AHardwareBuffer_release");
    }

    /* Choose ES3 & ES2 host configs (preferring pbuffer-capable for non-surfaceless fallback) */
    EGLint cfg_attrs_es3[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    EGLint nc = 0;
    g_api.eglChooseConfig(g_api.dpy, cfg_attrs_es3, &g_api.cfg_es3, 1, &nc);
    EGLint cfg_attrs_es2[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    nc = 0;
    g_api.eglChooseConfig(g_api.dpy, cfg_attrs_es2, &g_api.cfg_es2, 1, &nc);
    if (!g_api.cfg_es3) g_api.cfg_es3 = g_api.cfg_es2;
    if (!g_api.cfg_es2) g_api.cfg_es2 = g_api.cfg_es3;

    /* Create temporary probe context to inspect GL strings, GLES version, and AHB FBO support */
    EGLSurface probe_surf = EGL_NO_SURFACE;
    if (!(g_api.caps & UGPU_CAP_SURFACELESS)) {
        EGLint pa[] = { EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE };
        probe_surf = g_api.eglCreatePbufferSurface(g_api.dpy, g_api.cfg_es3, pa);
    }
    EGLint ca3[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
    EGLContext pctx = g_api.eglCreateContext(g_api.dpy, g_api.cfg_es3, EGL_NO_CONTEXT, ca3);
    if (!pctx) {
        EGLint ca2[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
        pctx = g_api.eglCreateContext(g_api.dpy, g_api.cfg_es2, EGL_NO_CONTEXT, ca2);
    }
    if (!pctx || !g_api.eglMakeCurrent(g_api.dpy, probe_surf, probe_surf, pctx)) {
        fprintf(stderr, "[uproot-gpud] Probe context creation/MakeCurrent failed\n");
        return -1;
    }

    ugpu_host_gles_init_procs();

    const GLubyte *(*pGetString)(GLenum) = ugpu_host_gl_sym("glGetString");
    void (*pGetIntegerv)(GLenum, GLint *) = ugpu_host_gl_sym("glGetIntegerv");

    g_api.caps_reply.egl_major = (uint32_t)maj;
    g_api.caps_reply.egl_minor = (uint32_t)min;
    const char *sv = pGetString ? (const char *)pGetString(GL_VENDOR) : "ARM";
    const char *sr = pGetString ? (const char *)pGetString(GL_RENDERER) : "Android GPU";
    const char *sg = pGetString ? (const char *)pGetString(GL_VERSION) : "OpenGL ES 3.0";
    const char *sl = pGetString ? (const char *)pGetString(GL_SHADING_LANGUAGE_VERSION) : "OpenGL ES GLSL ES 3.00";
    const char *se = pGetString ? (const char *)pGetString(GL_EXTENSIONS) : "";

    snprintf(g_api.caps_reply.gl_vendor, sizeof(g_api.caps_reply.gl_vendor), "%s", sv ? sv : "uProot");
    snprintf(g_api.caps_reply.gl_renderer, sizeof(g_api.caps_reply.gl_renderer), "%s", sr ? sr : "uProot GPU");
    snprintf(g_api.caps_reply.gl_version, sizeof(g_api.caps_reply.gl_version), "%s", sg ? sg : "OpenGL ES 3.0");
    snprintf(g_api.caps_reply.glsl_version, sizeof(g_api.caps_reply.glsl_version), "%s", sl ? sl : "OpenGL ES GLSL ES 3.00");
    snprintf(g_api.caps_reply.gl_extensions, sizeof(g_api.caps_reply.gl_extensions), "%s", se ? se : "");

    int gmaj = 2, gmin = 0;
    if (sg && sscanf(sg, "OpenGL ES %d.%d", &gmaj, &gmin) >= 1) {
        /* parsed */
    }
    g_api.caps_reply.gl_major = (uint32_t)gmaj;
    g_api.caps_reply.gl_minor = (uint32_t)gmin;
    if (gmaj >= 3) {
        g_api.caps |= UGPU_CAP_GLES3;
        if (gmin >= 1) g_api.caps |= UGPU_CAP_GLES31;
        if (gmin >= 2) g_api.caps |= UGPU_CAP_GLES32;
    }

    GLint iv = 0;
    if (pGetIntegerv) {
        iv = 4096; pGetIntegerv(GL_MAX_TEXTURE_SIZE, &iv); g_api.caps_reply.max_texture_size = (uint32_t)iv;
        iv = 4096; pGetIntegerv(GL_MAX_RENDERBUFFER_SIZE, &iv); g_api.caps_reply.max_renderbuffer_size = (uint32_t)iv;
        iv = 16;   pGetIntegerv(GL_MAX_VERTEX_ATTRIBS, &iv); g_api.caps_reply.max_vertex_attribs = (uint32_t)iv;
        iv = 4;    if (gmaj >= 3) pGetIntegerv(GL_MAX_COLOR_ATTACHMENTS, &iv); g_api.caps_reply.max_color_attachments = (uint32_t)iv;
        iv = 4;    if (gmaj >= 3) pGetIntegerv(GL_MAX_SAMPLES, &iv); g_api.caps_reply.max_samples = (uint32_t)iv;
    }

    if (!force_memfd && has_ext(egl_exts, "EGL_ANDROID_image_native_buffer")) {
        if (probe_ahb_format(5 /* HAL_PIXEL_FORMAT_BGRA_8888 */)) {
            g_api.caps |= UGPU_CAP_AHB | UGPU_CAP_AHB_BGRA;
        } else if (probe_ahb_format(1 /* HAL_PIXEL_FORMAT_RGBA_8888 */)) {
            g_api.caps |= UGPU_CAP_AHB;
        }
    }
    if (!(g_api.caps & UGPU_CAP_AHB)) {
        g_api.caps |= UGPU_CAP_MEMFD_FALLBACK;
    }
    g_api.caps_reply.host_caps = g_api.caps;

    g_api.eglMakeCurrent(g_api.dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    g_api.eglDestroyContext(g_api.dpy, pctx);
    if (probe_surf != EGL_NO_SURFACE) g_api.eglDestroySurface(g_api.dpy, probe_surf);
    g_api.eglReleaseThread();

    if (verbose) {
        fprintf(stderr, "[uproot-gpud] Ready: %s | %s | %s | caps=0x%x (AHB=%d BGRA=%d FENCE=%d MEMFD=%d)\n",
                g_api.caps_reply.gl_vendor, g_api.caps_reply.gl_renderer, g_api.caps_reply.gl_version,
                g_api.caps,
                !!(g_api.caps & UGPU_CAP_AHB), !!(g_api.caps & UGPU_CAP_AHB_BGRA),
                !!(g_api.caps & UGPU_CAP_NATIVE_FENCE), !!(g_api.caps & UGPU_CAP_MEMFD_FALLBACK));
    }
    return 0;
}

static ugpu_host_ctx_t *find_ctx_locked(uint32_t id) {
    if (id == 0) return NULL;
    for (int i = 0; i < UGPU_MAX_CTX; i++) {
        if (g_ctxs[i].used && g_ctxs[i].id == id) return &g_ctxs[i];
    }
    return NULL;
}

static ugpu_host_surf_t *find_surf_locked(uint32_t id) {
    if (id == 0) return NULL;
    for (int i = 0; i < UGPU_MAX_SURF; i++) {
        if (g_surfs[i].used && g_surfs[i].id == id) return &g_surfs[i];
    }
    return NULL;
}

static void free_surface_slots(ugpu_host_surf_t *s) {
    for (uint32_t i = 0; i < UGPU_SWAP_SLOTS; i++) {
        ugpu_swap_slot_t *sl = &s->slots[i];
        if (sl->memfd_map && sl->memfd_map != MAP_FAILED && sl->buf_size > 0) {
            munmap(sl->memfd_map, sl->buf_size);
        }
        sl->memfd_map = NULL;
        if (sl->egl_img && g_api.eglDestroyImageKHR) {
            g_api.eglDestroyImageKHR(g_api.dpy, sl->egl_img);
        }
        sl->egl_img = NULL;
        if (sl->ahb && g_api.AHardwareBuffer_release) {
            g_api.AHardwareBuffer_release(sl->ahb);
        }
        sl->ahb = NULL;
        if (sl->backing_fd >= 0) {
            close(sl->backing_fd);
            sl->backing_fd = -1;
        }
        if (sl->ready_efd >= 0) {
            egl_fw_cancel_efd(sl->ready_efd);
            close(sl->ready_efd);
            sl->ready_efd = -1;
        }
        sl->stride = 0;
        sl->buf_size = 0;
        sl->present_tex = 0;
        sl->present_fbo = 0;
    }
    free(s->memfd_read_tmp);
    s->memfd_read_tmp = NULL;
    s->memfd_read_tmp_cap = 0;
}

static int alloc_surface_slots(ugpu_host_surf_t *s, uint32_t w, uint32_t h) {
    if (w == 0) w = 1;
    if (h == 0) h = 1;
    if (w > 8192) w = 8192;
    if (h > 8192) h = 8192;
    s->width = w;
    s->height = h;
    s->cur_slot = 0;
    s->gl_ready = 0;

    for (uint32_t i = 0; i < UGPU_SWAP_SLOTS; i++) {
        s->slots[i].backing_fd = -1;
        s->slots[i].ready_efd = -1;
    }

    int use_ahb = (g_api.caps & UGPU_CAP_AHB) && !g_api.force_memfd;
    uint32_t ahb_fmt = (g_api.caps & UGPU_CAP_AHB_BGRA) ? 5U : 1U;

    if (use_ahb) {
        s->backing_type = UGPU_BACKING_AHB_DMABUF;
        s->format = UGPU_FMT_BGRA8888; /* Present shader outputs BGRA even if AHB is RGBA8 */
        int all_ok = 1;
        for (uint32_t i = 0; i < s->num_slots; i++) {
            ugpu_ahb_desc_t d = { w, h, 1, ahb_fmt, 0x3ULL | 0x30ULL | 0x100ULL | 0x200ULL, 0, 0, 0 };
            void *ahb = NULL;
            if (g_api.AHardwareBuffer_allocate(&d, &ahb) != 0 || !ahb) {
                all_ok = 0;
                break;
            }
            ugpu_ahb_desc_t out = {0};
            g_api.AHardwareBuffer_describe(ahb, &out);
            uint32_t bsz = 0;
            int dmabuf_fd = extract_ahb_pixel_fd(ahb, out.stride * h * 4U, &bsz);
            if (dmabuf_fd < 0) {
                g_api.AHardwareBuffer_release(ahb);
                all_ok = 0;
                break;
            }
            EGLint attrs[] = { EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE };
            EGLImageKHR img = g_api.eglCreateImageKHR(
                g_api.dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID,
                g_api.eglGetNativeClientBufferANDROID(ahb), attrs);
            if (!img) {
                close(dmabuf_fd);
                g_api.AHardwareBuffer_release(ahb);
                all_ok = 0;
                break;
            }
            s->slots[i].ahb = ahb;
            s->slots[i].egl_img = img;
            s->slots[i].backing_fd = dmabuf_fd;
            s->slots[i].ready_efd = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
            if (s->slots[i].ready_efd < 0) {
                all_ok = 0;
                break;
            }
            s->slots[i].stride = out.stride;
            s->slots[i].buf_size = bsz;
        }
        if (all_ok) return 0;
        /* Runtime fallback to memfd if AHB allocation failed for this size */
        free_surface_slots(s);
    }

    /* Universal fallback: host-shared memfd backing */
    s->backing_type = UGPU_BACKING_MEMFD;
    s->format = UGPU_FMT_BGRA8888;
    uint32_t bsz = w * h * 4U;
    for (uint32_t i = 0; i < s->num_slots; i++) {
        int mfd = ugpu_create_memfd("uproot_surf_fb", bsz);
        if (mfd < 0) {
            free_surface_slots(s);
            return -1;
        }
        void *mm = mmap(NULL, bsz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (mm == MAP_FAILED) {
            close(mfd);
            free_surface_slots(s);
            return -1;
        }
        s->slots[i].backing_fd = mfd;
        s->slots[i].ready_efd = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
        s->slots[i].memfd_map = mm;
        s->slots[i].stride = w;
        s->slots[i].buf_size = bsz;
        if (s->slots[i].ready_efd < 0) {
            free_surface_slots(s);
            return -1;
        }
    }
    return 0;
}

static void handle_egl_op(ugpu_host_thread_t *th, uint32_t op, const uint8_t *payload, uint32_t plen) {
    ugpu_ring_t *r = &th->ring;

    switch (op) {
    case UGPU_OP_EGL_CREATE_CONTEXT: {
        ugpu_egl_create_ctx_rep_t rep = { 0, EGL_BAD_CONTEXT };
        if (plen < sizeof(ugpu_egl_create_ctx_req_t)) {
            ugpu_host_reply(r, -EINVAL, &rep, sizeof(rep), NULL, 0);
            return;
        }
        ugpu_egl_create_ctx_req_t req;
        memcpy(&req, payload, sizeof(req));

        pthread_mutex_lock(&g_reg_mtx);
        int slot = -1;
        for (int i = 0; i < UGPU_MAX_CTX; i++) {
            if (!g_ctxs[i].used) { slot = i; break; }
        }
        EGLContext share = EGL_NO_CONTEXT;
        if (req.share_ctx_id != 0) {
            ugpu_host_ctx_t *sc = find_ctx_locked(req.share_ctx_id);
            if (sc) share = sc->egl_ctx;
        }
        int major = req.client_major >= 3 ? 3 : 2;
        EGLConfig cfg = (major >= 3) ? g_api.cfg_es3 : g_api.cfg_es2;
        EGLint attrs[] = { EGL_CONTEXT_CLIENT_VERSION, major, EGL_NONE };
        EGLContext ectx = g_api.eglCreateContext(g_api.dpy, cfg, share, attrs);
        if (!ectx && major >= 3) {
            major = 2;
            EGLint attrs2[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
            ectx = g_api.eglCreateContext(g_api.dpy, g_api.cfg_es2, share, attrs2);
        }
        if (slot >= 0 && ectx) {
            ugpu_host_ctx_t *c = &g_ctxs[slot];
            memset(c, 0, sizeof(*c));
            c->used = 1;
            c->id = g_next_ctx_id++;
            c->owner_pid = th->peer_pid;
            c->egl_ctx = ectx;
            c->client_major = major;
            c->client_minor = (int)req.client_minor;
            if (!(g_api.caps & UGPU_CAP_SURFACELESS)) {
                EGLint pa[] = { EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE };
                c->dummy_pbuf = g_api.eglCreatePbufferSurface(g_api.dpy, cfg, pa);
            }
            rep.ctx_id = c->id;
            rep.egl_err = EGL_SUCCESS;
        } else {
            if (ectx) g_api.eglDestroyContext(g_api.dpy, ectx);
            rep.egl_err = g_api.eglGetError ? (uint32_t)g_api.eglGetError() : EGL_BAD_ALLOC;
        }
        pthread_mutex_unlock(&g_reg_mtx);
        ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_DESTROY_CONTEXT: {
        uint32_t ctx_id = 0;
        if (plen >= 4) memcpy(&ctx_id, payload, 4);
        pthread_mutex_lock(&g_reg_mtx);
        ugpu_host_ctx_t *c = find_ctx_locked(ctx_id);
        if (c) {
            if (th->cur_ctx_id == ctx_id) {
                g_api.eglMakeCurrent(g_api.dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                th->cur_ctx_id = 0;
                th->cur_draw_surf_id = 0;
                th->cur_read_surf_id = 0;
            }
            g_api.eglDestroyContext(g_api.dpy, c->egl_ctx);
            if (c->dummy_pbuf != EGL_NO_SURFACE) g_api.eglDestroySurface(g_api.dpy, c->dummy_pbuf);
            c->used = 0;
        }
        pthread_mutex_unlock(&g_reg_mtx);
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return;
    }

    case UGPU_OP_EGL_CREATE_SURFACE: {
        ugpu_egl_create_surf_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.egl_err = EGL_BAD_ALLOC;
        if (plen < sizeof(ugpu_egl_create_surf_req_t)) {
            ugpu_host_reply(r, -EINVAL, &rep, sizeof(rep), NULL, 0);
            return;
        }
        ugpu_egl_create_surf_req_t req;
        memcpy(&req, payload, sizeof(req));

        int send_fds[UGPU_SWAP_SLOTS * 2];
        for (int i = 0; i < UGPU_SWAP_SLOTS * 2; i++) send_fds[i] = -1;
        int nsend = 0;

        pthread_mutex_lock(&g_reg_mtx);
        int slot = -1;
        for (int i = 0; i < UGPU_MAX_SURF; i++) {
            if (!g_surfs[i].used) { slot = i; break; }
        }
        if (slot >= 0) {
            ugpu_host_surf_t *s = &g_surfs[slot];
            memset(s, 0, sizeof(*s));
            s->used = 1;
            s->id = g_next_surf_id++;
            s->owner_pid = th->peer_pid;
            s->depth_bits = req.depth_bits;
            s->stencil_bits = req.stencil_bits;
            s->surf_type = req.surf_type;
            s->num_slots = (req.surf_type == 1U) ? UGPU_SWAP_SLOTS : 1U;
            if (alloc_surface_slots(s, req.width, req.height) == 0) {
                int dup_ok = 1;
                for (uint32_t i = 0; i < s->num_slots; i++) {
                    send_fds[i] = dup(s->slots[i].backing_fd);
                    send_fds[s->num_slots + i] = dup(s->slots[i].ready_efd);
                    if (send_fds[i] < 0 || send_fds[s->num_slots + i] < 0) dup_ok = 0;
                }
                if (dup_ok) {
                    rep.surf_id = s->id;
                    rep.width = s->width;
                    rep.height = s->height;
                    rep.stride = s->slots[0].stride;
                    rep.buf_size = s->slots[0].buf_size;
                    rep.format = s->format;
                    rep.backing_type = s->backing_type;
                    rep.num_slots = s->num_slots;
                    rep.egl_err = EGL_SUCCESS;
                    nsend = (int)(s->num_slots * 2U);
                } else {
                    for (uint32_t i = 0; i < s->num_slots * 2U; i++) {
                        if (send_fds[i] >= 0) { close(send_fds[i]); send_fds[i] = -1; }
                    }
                    free_surface_slots(s);
                    s->used = 0;
                }
            } else {
                s->used = 0;
            }
        }
        pthread_mutex_unlock(&g_reg_mtx);

        ugpu_host_reply(r, 0, &rep, sizeof(rep), nsend > 0 ? send_fds : NULL, nsend);
        for (int i = 0; i < nsend; i++) {
            if (send_fds[i] >= 0) close(send_fds[i]);
        }
        return;
    }

    case UGPU_OP_EGL_DESTROY_SURFACE: {
        uint32_t surf_id = 0;
        if (plen >= 4) memcpy(&surf_id, payload, 4);
        pthread_mutex_lock(&g_reg_mtx);
        ugpu_host_surf_t *s = find_surf_locked(surf_id);
        if (s) {
            if (th->cur_ctx_id && s->owner_ctx_id == th->cur_ctx_id) {
                ugpu_host_destroy_surf_gl(s);
            }
            free_surface_slots(s);
            if (th->cur_draw_surf_id == surf_id) th->cur_draw_surf_id = 0;
            if (th->cur_read_surf_id == surf_id) th->cur_read_surf_id = 0;
            s->used = 0;
        }
        pthread_mutex_unlock(&g_reg_mtx);
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return;
    }

    case UGPU_OP_EGL_MAKE_CURRENT: {
        uint32_t err = EGL_SUCCESS;
        if (plen < sizeof(ugpu_egl_make_current_req_t)) {
            err = EGL_BAD_PARAMETER;
            ugpu_host_reply(r, 0, &err, sizeof(err), NULL, 0);
            return;
        }
        ugpu_egl_make_current_req_t req;
        memcpy(&req, payload, sizeof(req));

        pthread_mutex_lock(&g_reg_mtx);
        if (th->cur_ctx_id != 0) {
            ugpu_host_ctx_t *prev_c = find_ctx_locked(th->cur_ctx_id);
            if (prev_c) {
                prev_c->saved_draw_fbo = th->guest_draw_fbo;
                prev_c->saved_read_fbo = th->guest_read_fbo;
            }
        }
        if (req.ctx_id == 0) {
            g_api.eglMakeCurrent(g_api.dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            th->cur_ctx_id = 0;
            th->cur_draw_surf_id = 0;
            th->cur_read_surf_id = 0;
            th->guest_draw_fbo = 0;
            th->guest_read_fbo = 0;
        } else {
            ugpu_host_ctx_t *c = find_ctx_locked(req.ctx_id);
            if (!c) {
                err = EGL_BAD_CONTEXT;
            } else {
                EGLSurface es = c->dummy_pbuf; /* EGL_NO_SURFACE when surfaceless */
                if (!g_api.eglMakeCurrent(g_api.dpy, es, es, c->egl_ctx)) {
                    err = g_api.eglGetError ? (uint32_t)g_api.eglGetError() : EGL_BAD_MATCH;
                } else {
                    if (!c->ver_probed) {
                        /* Drivers (Mali/Adreno/PowerVR/Mesa) routinely promote an ES 2.0 request
                         * to ES 3.x (e.g. 3.2). Probe the true GL_VERSION once so GLES3 state
                         * save/restore, glBlitFramebuffer present, and GL_R8/GL_RG8 DMA-BUF
                         * uploads match the shaders the guest actually compiles (e.g. mpv!). */
                        const GLubyte *(*pGetString)(GLenum) = ugpu_host_gl_sym("glGetString");
                        if (pGetString) {
                            const char *ver = (const char *)pGetString(GL_VERSION);
                            int pmaj = 0, pmin = 0;
                            if (ver && sscanf(ver, "OpenGL ES %d.%d", &pmaj, &pmin) >= 1 && pmaj > c->client_major) {
                                c->client_major = pmaj;
                                c->client_minor = pmin;
                            }
                        }
                        c->ver_probed = 1;
                    }
                    th->cur_ctx_id = c->id;
                    th->gl_major = c->client_major;
                    th->cur_draw_surf_id = req.draw_surf_id;
                    th->cur_read_surf_id = req.read_surf_id;
                    th->guest_draw_fbo = c->saved_draw_fbo;
                    th->guest_read_fbo = c->saved_read_fbo;
                    ugpu_host_surf_t *ds = find_surf_locked(req.draw_surf_id);
                    ugpu_host_surf_t *rs = find_surf_locked(req.read_surf_id);
                    if (ds) ugpu_host_ensure_surf_gl(th, ds);
                    if (rs && rs != ds) ugpu_host_ensure_surf_gl(th, rs);
                    void (*pBindFBO)(GLenum, GLuint) = ugpu_host_gl_sym("glBindFramebuffer");
                    if (pBindFBO) {
                        if (th->gl_major >= 3) {
                            if (th->guest_draw_fbo == 0)
                                pBindFBO(GL_DRAW_FRAMEBUFFER, ds ? ds->render_fbo : 0U);
                            if (th->guest_read_fbo == 0)
                                pBindFBO(GL_READ_FRAMEBUFFER, rs ? rs->render_fbo : 0U);
                        } else if (th->guest_draw_fbo == 0) {
                            pBindFBO(GL_FRAMEBUFFER, ds ? ds->render_fbo : 0U);
                        }
                    }
                    if (ds && !c->ever_made_current) {
                        void (*pViewport)(GLint, GLint, GLsizei, GLsizei) = ugpu_host_gl_sym("glViewport");
                        void (*pScissor)(GLint, GLint, GLsizei, GLsizei) = ugpu_host_gl_sym("glScissor");
                        if (pViewport) pViewport(0, 0, (GLsizei)ds->width, (GLsizei)ds->height);
                        if (pScissor) pScissor(0, 0, (GLsizei)ds->width, (GLsizei)ds->height);
                        c->ever_made_current = 1;
                    }
                }
            }
        }
        pthread_mutex_unlock(&g_reg_mtx);
        ugpu_host_reply(r, 0, &err, sizeof(err), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_SWAP_BUFFERS: {
        ugpu_egl_swap_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.egl_err = EGL_BAD_SURFACE;
        if (plen < sizeof(ugpu_egl_swap_req_t)) {
            ugpu_host_reply(r, -EINVAL, &rep, sizeof(rep), NULL, 0);
            return;
        }
        ugpu_egl_swap_req_t req;
        memcpy(&req, payload, sizeof(req));

        int send_fds[UGPU_SWAP_SLOTS + 1];
        int nsend = 0;
        int fence_fd = -1;

        pthread_mutex_lock(&g_reg_mtx);
        ugpu_host_surf_t *s = find_surf_locked(req.surf_id);
        if (s && th->cur_ctx_id != 0) {
            /* Honor optional 1-based guest slot hint (bits 8..10, e.g. Wayland mailbox free slot) */
            uint32_t slot_hint = (req.flags >> 8) & 0x7U;
            if (slot_hint > 0U && (slot_hint - 1U) < s->num_slots) {
                s->cur_slot = slot_hint - 1U;
            }
            /* Ensure GL objects exist for current size */
            ugpu_host_ensure_surf_gl(th, s);

            /* Present current rendered frame into back slot (GPU Y-flip + optional RB swizzle!) */
            int flip_y = (req.flags & 2U) ? 1 : 0;
            int want_fence = (req.flags & 1U) ? 1 : 0;
            if (ugpu_host_present_surf(th, s, flip_y, want_fence, &fence_fd) == 0) {
                uint32_t presented_slot = s->cur_slot;
                s->cur_slot = (s->cur_slot + 1U) % s->num_slots;

                rep.slot_idx = presented_slot;
                rep.width = s->width;
                rep.height = s->height;
                rep.stride = s->slots[presented_slot].stride;
                rep.buf_size = s->slots[presented_slot].buf_size;
                rep.format = s->format;
                rep.backing_type = s->backing_type;
                rep.egl_err = EGL_SUCCESS;

                /* If window resized for NEXT frame, reallocate right AFTER presenting current frame
                 * OR if req.width/height differs and guest wants immediate resize, handle via RESIZE_SURFACE! */
                if (req.width > 0 && req.height > 0 && (req.width != s->width || req.height != s->height)) {
                    /* Present completed on old size; next frame can resize cleanly */
                }
                if (fence_fd >= 0) {
                    /* Fast path: hand GPU sync_file FD to global host fence-watcher -> signals
                     * persistent slot ready_efd with ZERO per-frame SCM_RIGHTS / recvmsg traps! */
                    if ((req.flags & 4U) && s->slots[presented_slot].ready_efd >= 0 &&
                        egl_fw_enqueue(fence_fd, s->slots[presented_slot].ready_efd) == 0) {
                        rep.has_fence_fd = 2; /* Persistent EFD_SEMAPHORE signaled asynchronously */
                        fence_fd = -1;        /* Owned & closed by fence-watcher */
                    } else {
                        rep.has_fence_fd = 1;
                        send_fds[nsend++] = fence_fd;
                    }
                }
            }
        }
        pthread_mutex_unlock(&g_reg_mtx);

        ugpu_host_reply(r, 0, &rep, sizeof(rep), nsend > 0 ? send_fds : NULL, nsend);
        if (fence_fd >= 0) close(fence_fd);
        return;
    }

    case UGPU_OP_EGL_RESIZE_SURFACE: {
        ugpu_egl_create_surf_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.egl_err = EGL_BAD_SURFACE;
        if (plen < sizeof(ugpu_egl_resize_surf_req_t)) {
            ugpu_host_reply(r, -EINVAL, &rep, sizeof(rep), NULL, 0);
            return;
        }
        ugpu_egl_resize_surf_req_t req;
        memcpy(&req, payload, sizeof(req));

        int send_fds[UGPU_SWAP_SLOTS * 2];
        for (int i = 0; i < UGPU_SWAP_SLOTS * 2; i++) send_fds[i] = -1;
        int nsend = 0;

        pthread_mutex_lock(&g_reg_mtx);
        ugpu_host_surf_t *s = find_surf_locked(req.surf_id);
        if (s) {
            if (th->cur_ctx_id && s->owner_ctx_id == th->cur_ctx_id) {
                ugpu_host_destroy_surf_gl(s);
            }
            free_surface_slots(s);
            if (alloc_surface_slots(s, req.width, req.height) == 0) {
                if (th->cur_ctx_id && (th->cur_draw_surf_id == s->id || th->cur_read_surf_id == s->id)) {
                    ugpu_host_ensure_surf_gl(th, s);
                    void (*pBindFBO)(GLenum, GLuint) = ugpu_host_gl_sym("glBindFramebuffer");
                    if (pBindFBO) {
                        if (th->gl_major >= 3) {
                            if (th->cur_draw_surf_id == s->id && th->guest_draw_fbo == 0)
                                pBindFBO(GL_DRAW_FRAMEBUFFER, s->render_fbo);
                            if (th->cur_read_surf_id == s->id && th->guest_read_fbo == 0)
                                pBindFBO(GL_READ_FRAMEBUFFER, s->render_fbo);
                        } else if (th->cur_draw_surf_id == s->id && th->guest_draw_fbo == 0) {
                            pBindFBO(GL_FRAMEBUFFER, s->render_fbo);
                        }
                    }
                }
                int dup_ok = 1;
                for (uint32_t i = 0; i < s->num_slots; i++) {
                    send_fds[i] = dup(s->slots[i].backing_fd);
                    send_fds[s->num_slots + i] = dup(s->slots[i].ready_efd);
                    if (send_fds[i] < 0 || send_fds[s->num_slots + i] < 0) dup_ok = 0;
                }
                if (dup_ok) {
                    rep.surf_id = s->id;
                    rep.width = s->width;
                    rep.height = s->height;
                    rep.stride = s->slots[0].stride;
                    rep.buf_size = s->slots[0].buf_size;
                    rep.format = s->format;
                    rep.backing_type = s->backing_type;
                    rep.num_slots = s->num_slots;
                    rep.egl_err = EGL_SUCCESS;
                    nsend = (int)(s->num_slots * 2U);
                } else {
                    for (uint32_t i = 0; i < s->num_slots * 2U; i++) {
                        if (send_fds[i] >= 0) { close(send_fds[i]); send_fds[i] = -1; }
                    }
                }
            }
        }
        pthread_mutex_unlock(&g_reg_mtx);

        ugpu_host_reply(r, 0, &rep, sizeof(rep), nsend > 0 ? send_fds : NULL, nsend);
        for (int i = 0; i < nsend; i++) {
            if (send_fds[i] >= 0) close(send_fds[i]);
        }
        return;
    }

    case UGPU_OP_EGL_WAIT_GL: {
        void (*pFinish)(void) = ugpu_host_gl_sym("glFinish");
        if (th->cur_ctx_id && pFinish) pFinish();
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return;
    }

    case UGPU_OP_EGL_RELEASE_THREAD: {
        g_api.eglMakeCurrent(g_api.dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        g_api.eglReleaseThread();
        th->cur_ctx_id = 0;
        th->cur_draw_surf_id = 0;
        th->cur_read_surf_id = 0;
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return;
    }

    case UGPU_OP_EGL_CREATE_SYNC: {
        uint32_t out[2] = { 0, EGL_BAD_PARAMETER };
        uint32_t stype = EGL_SYNC_FENCE_KHR;
        if (plen >= 4) memcpy(&stype, payload, 4);
        if (g_api.eglCreateSyncKHR && th->cur_ctx_id) {
            EGLSyncKHR sync = g_api.eglCreateSyncKHR(g_api.dpy, stype, NULL);
            if (sync) {
                pthread_mutex_lock(&g_reg_mtx);
                for (int i = 1; i < UGPU_MAX_SYNC; i++) {
                    if (!g_egl_syncs[i]) {
                        g_egl_syncs[i] = sync;
                        g_egl_sync_pids[i] = th->peer_pid;
                        out[0] = (uint32_t)i;
                        out[1] = EGL_SUCCESS;
                        break;
                    }
                }
                pthread_mutex_unlock(&g_reg_mtx);
                if (out[0] == 0) g_api.eglDestroySyncKHR(g_api.dpy, sync);
            }
        }
        ugpu_host_reply(r, 0, out, sizeof(out), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_DESTROY_SYNC: {
        uint32_t sid = 0;
        if (plen >= 4) memcpy(&sid, payload, 4);
        if (sid > 0 && sid < UGPU_MAX_SYNC && g_api.eglDestroySyncKHR) {
            pthread_mutex_lock(&g_reg_mtx);
            EGLSyncKHR sync = g_egl_syncs[sid];
            g_egl_syncs[sid] = NULL;
            g_egl_sync_pids[sid] = 0;
            pthread_mutex_unlock(&g_reg_mtx);
            if (sync) g_api.eglDestroySyncKHR(g_api.dpy, sync);
        }
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return;
    }

    case UGPU_OP_EGL_CLIENT_WAIT_SYNC: {
        struct { uint32_t sid; uint32_t flags; uint64_t timeout; } req = {0};
        if (plen >= sizeof(req)) memcpy(&req, payload, sizeof(req));
        uint32_t res = EGL_CONDITION_SATISFIED_KHR;
        if (req.sid > 0 && req.sid < UGPU_MAX_SYNC && g_api.eglClientWaitSyncKHR) {
            pthread_mutex_lock(&g_reg_mtx);
            EGLSyncKHR sync = g_egl_syncs[req.sid];
            pthread_mutex_unlock(&g_reg_mtx);
            if (sync) res = (uint32_t)g_api.eglClientWaitSyncKHR(g_api.dpy, sync, (EGLint)req.flags, (EGLTimeKHR)req.timeout);
        }
        ugpu_host_reply(r, 0, &res, sizeof(res), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_WAIT_SYNC: {
        uint32_t sid = 0, flags = 0;
        if (plen >= 8) { memcpy(&sid, payload, 4); memcpy(&flags, payload + 4, 4); }
        uint32_t res = EGL_TRUE;
        if (sid > 0 && sid < UGPU_MAX_SYNC && g_api.eglWaitSyncKHR) {
            pthread_mutex_lock(&g_reg_mtx);
            EGLSyncKHR sync = g_egl_syncs[sid];
            pthread_mutex_unlock(&g_reg_mtx);
            if (sync) res = (uint32_t)g_api.eglWaitSyncKHR(g_api.dpy, sync, (EGLint)flags);
        }
        ugpu_host_reply(r, 0, &res, sizeof(res), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_GET_SYNC_ATTRIB: {
        uint32_t sid = 0;
        int32_t attr = 0;
        if (plen >= 8) { memcpy(&sid, payload, 4); memcpy(&attr, payload + 4, 4); }
        struct { uint32_t ok; int32_t val; uint32_t egl_err; } rep = { EGL_FALSE, 0, EGL_BAD_PARAMETER };
        if (sid > 0 && sid < UGPU_MAX_SYNC) {
            pthread_mutex_lock(&g_reg_mtx);
            EGLSyncKHR sync = g_egl_syncs[sid];
            pthread_mutex_unlock(&g_reg_mtx);
            if (sync) {
                if (g_api.eglGetSyncAttribKHR) {
                    EGLint v = 0;
                    if (g_api.eglGetSyncAttribKHR(g_api.dpy, sync, attr, &v)) {
                        rep.ok = EGL_TRUE;
                        rep.val = v;
                        rep.egl_err = EGL_SUCCESS;
                    } else {
                        rep.egl_err = g_api.eglGetError ? (uint32_t)g_api.eglGetError() : EGL_BAD_ATTRIBUTE;
                    }
                } else {
                    rep.ok = EGL_TRUE;
                    rep.egl_err = EGL_SUCCESS;
                    if (attr == EGL_SYNC_STATUS_KHR) {
                        EGLint w = g_api.eglClientWaitSyncKHR
                            ? g_api.eglClientWaitSyncKHR(g_api.dpy, sync, 0, 0)
                            : EGL_CONDITION_SATISFIED_KHR;
                        rep.val = (w == EGL_CONDITION_SATISFIED_KHR) ? EGL_SIGNALED_KHR : EGL_UNSIGNALED_KHR;
                    } else if (attr == EGL_SYNC_CONDITION_KHR) {
                        rep.val = EGL_SYNC_PRIOR_COMMANDS_COMPLETE_KHR;
                    } else {
                        rep.val = EGL_SYNC_FENCE_KHR;
                    }
                }
            }
        }
        ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_CREATE_IMAGE: {
        struct { uint32_t ctx_id; uint32_t target; uint32_t buffer; int32_t level; } req = {0};
        if (plen >= sizeof(req)) memcpy(&req, payload, sizeof(req));
        uint32_t out[2] = { 0, EGL_BAD_ALLOC };
        if (g_api.eglCreateImageKHR) {
            pthread_mutex_lock(&g_reg_mtx);
            ugpu_host_ctx_t *c = find_ctx_locked(req.ctx_id);
            EGLContext ectx = c ? c->egl_ctx : EGL_NO_CONTEXT;
            EGLint attrs[] = { EGL_GL_TEXTURE_LEVEL_KHR, req.level, EGL_NONE };
            EGLImageKHR img = g_api.eglCreateImageKHR(
                g_api.dpy, ectx, req.target, (EGLClientBuffer)(uintptr_t)req.buffer,
                req.level >= 0 ? attrs : NULL);
            if (img) {
                for (int i = 1; i < UGPU_MAX_IMG; i++) {
                    if (!g_egl_imgs[i] && !g_egl_dmabufs[i].active) {
                        g_egl_imgs[i] = img;
                        g_egl_img_pids[i] = th->peer_pid;
                        out[0] = (uint32_t)i;
                        out[1] = EGL_SUCCESS;
                        break;
                    }
                }
                if (out[0] == 0) g_api.eglDestroyImageKHR(g_api.dpy, img);
            }
            pthread_mutex_unlock(&g_reg_mtx);
        }
        ugpu_host_reply(r, 0, out, sizeof(out), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_CREATE_IMAGE_DMABUF: {
        ugpu_egl_dmabuf_req_t req;
        memset(&req, 0, sizeof(req));
        if (plen >= sizeof(req)) memcpy(&req, payload, sizeof(req));
        uint8_t tag = 0;
        int rfds[4] = { -1, -1, -1, -1 };
        int rnfds = 0;
        (void)ugpu_recv_fds(r->sock_fd, &tag, 1, rfds, 4, &rnfds);

        uint32_t out[2] = { 0, EGL_BAD_ALLOC };
        if (rnfds < 1 || rfds[0] < 0 || req.width == 0 || req.height == 0 ||
            req.width > 8192 || req.height > 8192 || req.pitch[0] == 0) {
            out[1] = EGL_BAD_PARAMETER;
            for (int k = 0; k < rnfds; k++) if (rfds[k] >= 0) close(rfds[k]);
            ugpu_host_reply(r, 0, out, sizeof(out), NULL, 0);
            return;
        }
        size_t sz0 = ugpu_fd_size(rfds[0]);
        void *m0 = (sz0 > 0) ? mmap(NULL, sz0, PROT_READ, MAP_SHARED, rfds[0], 0) : MAP_FAILED;
        if (m0 == MAP_FAILED) {
            for (int k = 0; k < rnfds; k++) if (rfds[k] >= 0) close(rfds[k]);
            ugpu_host_reply(r, 0, out, sizeof(out), NULL, 0);
            return;
        }
        int fd1 = -1;
        size_t sz1 = 0;
        void *m1 = NULL;
        if (req.num_planes >= 2) {
            if (req.same_fd || rnfds < 2 || rfds[1] < 0) {
                fd1 = rfds[0];
                sz1 = sz0;
                m1 = m0;
            } else {
                fd1 = rfds[1];
                sz1 = ugpu_fd_size(fd1);
                m1 = (sz1 > 0) ? mmap(NULL, sz1, PROT_READ, MAP_SHARED, fd1, 0) : MAP_FAILED;
                if (m1 == MAP_FAILED) {
                    munmap(m0, sz0);
                    for (int k = 0; k < rnfds; k++) if (rfds[k] >= 0) close(rfds[k]);
                    ugpu_host_reply(r, 0, out, sizeof(out), NULL, 0);
                    return;
                }
            }
        }
        for (int k = (req.num_planes >= 2 && !req.same_fd && rnfds >= 2) ? 2 : 1; k < rnfds; k++) {
            if (rfds[k] >= 0) close(rfds[k]);
        }

        pthread_mutex_lock(&g_reg_mtx);
        for (int i = 1; i < UGPU_MAX_IMG; i++) {
            if (!g_egl_imgs[i] && !g_egl_dmabufs[i].active) {
                ugpu_host_dmabuf_img_t *db = &g_egl_dmabufs[i];
                memset(db, 0, sizeof(*db));
                db->active = 1;
                db->width = req.width;
                db->height = req.height;
                db->fourcc = req.fourcc;
                db->num_planes = req.num_planes;
                db->offset[0] = req.offset[0];
                db->offset[1] = req.offset[1];
                db->pitch[0] = req.pitch[0];
                db->pitch[1] = req.pitch[1];
                db->color_space = req.color_space;
                db->sample_range = req.sample_range;
                db->fd[0] = rfds[0];
                db->fd[1] = fd1;
                db->map[0] = (uint8_t *)m0;
                db->map[1] = (uint8_t *)m1;
                db->map_sz[0] = sz0;
                db->map_sz[1] = sz1;
                g_egl_img_pids[i] = th->peer_pid;
                out[0] = (uint32_t)i;
                out[1] = EGL_SUCCESS;
                break;
            }
        }
        pthread_mutex_unlock(&g_reg_mtx);
        if (out[0] == 0) {
            if (m1 && m1 != m0 && sz1 > 0) munmap(m1, sz1);
            munmap(m0, sz0);
            if (fd1 >= 0 && fd1 != rfds[0]) close(fd1);
            close(rfds[0]);
        }
        ugpu_host_reply(r, 0, out, sizeof(out), NULL, 0);
        return;
    }

    case UGPU_OP_EGL_DESTROY_IMAGE: {
        uint32_t iid = 0;
        if (plen >= 4) memcpy(&iid, payload, 4);
        if (iid > 0 && iid < UGPU_MAX_IMG) {
            pthread_mutex_lock(&g_reg_mtx);
            EGLImageKHR img = g_egl_imgs[iid];
            g_egl_imgs[iid] = NULL;
            free_dmabuf_img_locked(&g_egl_dmabufs[iid]);
            g_egl_img_pids[iid] = 0;
            pthread_mutex_unlock(&g_reg_mtx);
            if (img && g_api.eglDestroyImageKHR) g_api.eglDestroyImageKHR(g_api.dpy, img);
        }
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return;
    }

    default:
        ugpu_host_reply(r, -ENOSYS, NULL, 0, NULL, 0);
        return;
    }
}

static void *mc_only_thread_main(void *arg) {
    int client_fd = (int)(intptr_t)arg;
    uint32_t tid = atomic_fetch_add(&g_next_tid, 1U);
    atomic_fetch_add(&g_active_threads, 1U);

    ugpu_ring_t ring;
    if (ugpu_ring_create_host(&ring, client_fd, 0U, tid) != 0) {
        close(client_fd);
        atomic_fetch_sub(&g_active_threads, 1U);
        return NULL;
    }

    for (;;) {
        const uproot_gpu_pkt_t *pkt = NULL;
        const uint8_t *payload = NULL;
        uint32_t next_head = 0;
        int rc = ugpu_host_next_pkt(&ring, &pkt, &payload, &next_head);
        if (rc <= 0) break;

        uint32_t op = pkt->opcode_flags & UGPU_OP_MASK;
        uint32_t plen = pkt->payload_len;

        if (op == UGPU_OP_NOP) {
            ugpu_host_consume(&ring, next_head, 0);
        } else if (op == UGPU_OP_PING) {
            ugpu_host_consume(&ring, next_head, 1);
            uint32_t pong = UPROOT_GPU_MAGIC;
            ugpu_host_reply(&ring, 0, &pong, sizeof(pong), NULL, 0);
        } else if (op == UGPU_OP_QUIT) {
            ugpu_host_consume(&ring, next_head, 1);
            ugpu_host_reply(&ring, 0, NULL, 0, NULL, 0);
            break;
        } else if (op >= UGPU_OP_MC_BASE && op <= UGPU_OP_MC_MAX) {
            ugpu_host_mc_handle(&ring, (uint64_t)tid, op, payload, plen);
            ugpu_host_consume(&ring, next_head, 1);
        } else {
            ugpu_host_consume(&ring, next_head, 1);
            ugpu_host_reply(&ring, -ENOSYS, NULL, 0, NULL, 0);
        }
    }

    ugpu_ring_close(&ring);
    ugpu_host_mc_gc_conn((uint64_t)tid);
    atomic_fetch_sub(&g_active_threads, 1U);
    return NULL;
}

static void *render_thread_main(void *arg) {
    int client_fd = (int)(intptr_t)arg;
    if (g_vdrm_mode) {
        atomic_fetch_add(&g_active_threads, 1U);
        ugpu_vdrm_client_main(client_fd);
        atomic_fetch_sub(&g_active_threads, 1U);
        return NULL;
    }
    uint32_t tid = atomic_fetch_add(&g_next_tid, 1U);
    atomic_fetch_add(&g_active_threads, 1U);

    ugpu_host_thread_t *th = (ugpu_host_thread_t *)calloc(1, sizeof(*th));
    if (!th) {
        close(client_fd);
        atomic_fetch_sub(&g_active_threads, 1U);
        return NULL;
    }
    th->thread_id = tid;
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 && cred.pid > 0) {
        th->peer_pid = (int32_t)cred.pid;
    }

    int th_slot = -1;
    pthread_mutex_lock(&g_reg_mtx);
    for (int i = 0; i < UGPU_MAX_THREADS; i++) {
        if (g_thread_pids[i] == 0) {
            g_thread_pids[i] = th->peer_pid > 0 ? th->peer_pid : -(int32_t)tid;
            th_slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_reg_mtx);

    if (ugpu_ring_create_host(&th->ring, client_fd, g_api.caps, tid) != 0) {
        if (th_slot >= 0) {
            pthread_mutex_lock(&g_reg_mtx);
            g_thread_pids[th_slot] = 0;
            pthread_mutex_unlock(&g_reg_mtx);
        }
        free(th);
        close(client_fd);
        atomic_fetch_sub(&g_active_threads, 1U);
        return NULL;
    }

    if (g_api.eglBindAPI) g_api.eglBindAPI(EGL_OPENGL_ES_API);

    for (;;) {
        const uproot_gpu_pkt_t *pkt = NULL;
        const uint8_t *payload = NULL;
        uint32_t next_head = 0;
        int rc = ugpu_host_next_pkt(&th->ring, &pkt, &payload, &next_head);
        if (rc <= 0) break;

        uint32_t op = pkt->opcode_flags & UGPU_OP_MASK;
        uint32_t flags = pkt->opcode_flags & ~UGPU_OP_MASK;
        uint32_t plen = pkt->payload_len;

        if (op == UGPU_OP_NOP) {
            ugpu_host_consume(&th->ring, next_head, 0);
        } else if (op == UGPU_OP_PING) {
            ugpu_host_consume(&th->ring, next_head, 1);
            uint32_t pong = UPROOT_GPU_MAGIC;
            ugpu_host_reply(&th->ring, 0, &pong, sizeof(pong), NULL, 0);
        } else if (op == UGPU_OP_GET_CAPS) {
            ugpu_host_consume(&th->ring, next_head, 1);
            ugpu_host_reply(&th->ring, 0, &g_api.caps_reply, sizeof(g_api.caps_reply), NULL, 0);
        } else if (op == UGPU_OP_QUIT) {
            ugpu_host_consume(&th->ring, next_head, 1);
            ugpu_host_reply(&th->ring, 0, NULL, 0, NULL, 0);
            break;
        } else if (op >= 0x0100U && op < 0x0200U) {
            /* Copy payload before consuming if needed? No: consume AFTER handling! */
            handle_egl_op(th, op, payload, plen);
            ugpu_host_consume(&th->ring, next_head, 1);
        } else if (op >= 0x4000U && op < 0x4100U) {
            ugpu_host_vk_dispatch(th, op, flags, payload, plen);
            int pub = ((flags & UGPU_FLAG_SYNC) != 0U ||
                       op == UGPU_OP_VK_QUEUE_SUBMIT ||
                       op == UGPU_OP_VK_PRESENT_SWAPCHAIN ||
                       op == UGPU_OP_VK_RESET_FENCES ||
                       op == UGPU_OP_VK_ACQUIRE_SIGNAL) ? 1 : 0;
            ugpu_host_consume(&th->ring, next_head, pub);
        } else if (op >= UGPU_OP_MC_BASE && op <= UGPU_OP_MC_MAX) {
            ugpu_host_mc_handle(&th->ring, (uint64_t)tid, op, payload, plen);
            ugpu_host_consume(&th->ring, next_head, 1);
        } else {
            ugpu_host_gles_dispatch(th, op, flags, payload, plen);
            ugpu_host_consume(&th->ring, next_head, (flags & UGPU_FLAG_SYNC) ? 1 : 0);
        }
    }

    g_api.eglMakeCurrent(g_api.dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    if (g_api.eglReleaseThread) g_api.eglReleaseThread();
    ugpu_ring_close(&th->ring);
    ugpu_host_mc_gc_conn((uint64_t)tid);

    int32_t dead_pid = th->peer_pid;
    pthread_mutex_lock(&g_reg_mtx);
    if (th_slot >= 0) g_thread_pids[th_slot] = 0;
    reap_dead_pid_locked(dead_pid);
    pthread_mutex_unlock(&g_reg_mtx);

    free(th);
    atomic_fetch_sub(&g_active_threads, 1U);
    return NULL;
}

int main(int argc, char **argv) {
    const char *sock_path = getenv("UPROOT_GPUD_SOCKET");
    const char *fm_env = getenv("UPROOT_GPU_FORCE_MEMFD");
    int force_memfd = (fm_env && fm_env[0] == '1') ? 1 : 0;
    const char *dbg_env = getenv("UPROOT_GPU_DEBUG");
    int verbose = (dbg_env && dbg_env[0] == '1') ? 1 : 0;
    int ready_fd = -1;
    int idle_exit_s = 0;
    pid_t watch_pid = 0;
    int check_vk_zink = 0;
    int probe_soc = 0;
    int probe_codecs = 0;
    int probe_json = 0;
    ugpu_bypass_mode_t bypass_mode = UGPU_BYPASS_OFF;
    ugpu_guest_libc_t guest_libc = UGPU_LIBC_GLIBC;
    const char *rootfs_dir = getenv("UPROOT_GPUD_ROOTFS");
    const char *upper_dir = getenv("UPROOT_GPUD_UPPER");
    const char *bin_dir = getenv("UPROOT_GPUD_BINDIR");
    uint32_t vdrm_caps_req = 0;

    {
        const char *bm_env = getenv("UPROOT_GPUD_BYPASS");
        if (bm_env && bm_env[0]) {
            if (strcmp(bm_env, "auto") == 0) bypass_mode = UGPU_BYPASS_AUTO;
            else if (strcmp(bm_env, "turnip") == 0) bypass_mode = UGPU_BYPASS_TURNIP;
            else if (strcmp(bm_env, "panvk") == 0) bypass_mode = UGPU_BYPASS_PANVK;
        }
        const char *lc_env = getenv("UPROOT_GPUD_LIBC");
        if (lc_env && strcmp(lc_env, "musl") == 0) guest_libc = UGPU_LIBC_MUSL;
    }

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--socket=", 9) == 0) sock_path = argv[i] + 9;
        else if (strcmp(argv[i], "--force-memfd") == 0) force_memfd = 1;
        else if (strcmp(argv[i], "--check-vk-zink") == 0) check_vk_zink = 1;
        else if (strcmp(argv[i], "--enable-vdrm") == 0) vdrm_caps_req = UGPU_VDRM_CAP_ALL;
        else if (strncmp(argv[i], "--enable-vdrm=", 14) == 0) {
            const char *vm = argv[i] + 14;
            if (strcmp(vm, "virgl") == 0) vdrm_caps_req = UGPU_VDRM_CAP_VIRGL;
            else if (strcmp(vm, "venus") == 0) vdrm_caps_req = UGPU_VDRM_CAP_VENUS;
            else vdrm_caps_req = UGPU_VDRM_CAP_ALL;
        }
        else if (strcmp(argv[i], "--probe-soc") == 0) probe_soc = 1;
        else if (strcmp(argv[i], "--probe-codecs") == 0) probe_codecs = 1;
        else if (strcmp(argv[i], "--json") == 0) probe_json = 1;
        else if (strncmp(argv[i], "--check-bypass=", 15) == 0) {
            const char *bm = argv[i] + 15;
            if (strcmp(bm, "auto") == 0) bypass_mode = UGPU_BYPASS_AUTO;
            else if (strcmp(bm, "turnip") == 0) bypass_mode = UGPU_BYPASS_TURNIP;
            else if (strcmp(bm, "panvk") == 0) bypass_mode = UGPU_BYPASS_PANVK;
            else bypass_mode = UGPU_BYPASS_OFF;
        }
        else if (strncmp(argv[i], "--rootfs=", 9) == 0) rootfs_dir = argv[i] + 9;
        else if (strncmp(argv[i], "--upper=", 8) == 0) upper_dir = argv[i] + 8;
        else if (strncmp(argv[i], "--bin-dir=", 10) == 0) bin_dir = argv[i] + 10;
        else if (strncmp(argv[i], "--guest-libc=", 13) == 0) {
            guest_libc = (strcmp(argv[i] + 13, "musl") == 0) ? UGPU_LIBC_MUSL : UGPU_LIBC_GLIBC;
        }
        else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) verbose = 1;
        else if (strncmp(argv[i], "--ready-fd=", 11) == 0) ready_fd = atoi(argv[i] + 11);
        else if (strncmp(argv[i], "--idle-exit=", 12) == 0) idle_exit_s = atoi(argv[i] + 12);
        else if (strncmp(argv[i], "--watch-pid=", 12) == 0) watch_pid = (pid_t)atoi(argv[i] + 12);
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: uproot-gpud --socket=<path> [--force-memfd] [--check-vk-zink] [--check-bypass=off|auto|turnip|panvk] [--rootfs=<dir>] [--upper=<dir>] [--guest-libc=glibc|musl] [--idle-exit=<sec>] [--watch-pid=<pid>] [--ready-fd=<fd>] [-v]\n");
            printf("       uproot-gpud --probe-soc [--rootfs=<dir>] [--upper=<dir>] [--guest-libc=glibc|musl] [--json]\n");
            printf("       uproot-gpud --probe-codecs [--json]\n");
            return 0;
        }
    }

    if (probe_codecs) {
        return ugpu_mc_print_probe(probe_json);
    }

    if (probe_soc) {
        return ugpu_run_probe_soc_cli(rootfs_dir, upper_dir, bin_dir, guest_libc, probe_json);
    }

    if (!sock_path || !sock_path[0]) {
        fprintf(stderr, "uproot-gpud: missing --socket=<path>\n");
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    /* Ensure child helpers (e.g. virgl_render_server) never inherit ready_fd! */
    if (ready_fd >= 0) {
        (void)fcntl(ready_fd, F_SETFD, FD_CLOEXEC);
    }

    uint32_t vdrm_active_caps = 0;
    if (vdrm_caps_req != 0U) {
        g_vdrm_mode = 1;
        if (ugpu_vdrm_host_init(vdrm_caps_req, verbose, &vdrm_active_caps) != 0) {
            return 1;
        }
    } else {
        if (host_init_ndk(force_memfd, verbose) != 0) {
            return 1;
        }
        egl_fw_init();
    }

    int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv < 0) {
        perror("uproot-gpud: socket");
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "uproot-gpud: socket path too long\n");
        close(srv);
        return 1;
    }
    strcpy(addr.sun_path, sock_path);
    unlink(sock_path);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("uproot-gpud: bind");
        close(srv);
        return 1;
    }
    chmod(sock_path, 0666);
    if (listen(srv, 64) != 0) {
        perror("uproot-gpud: listen");
        unlink(sock_path);
        close(srv);
        return 1;
    }

    /* In VDRM mode (--gpu=drm), open companion <sock>.mc BEFORE signaling ready_fd
     * so immediate AMediaCodec / VA-API clients never race bind/listen! */
    int srv_mc = -1;
    char mc_sock_path[120];
    mc_sock_path[0] = '\0';
    if (g_vdrm_mode && strlen(sock_path) + 4 < sizeof(mc_sock_path)) {
        snprintf(mc_sock_path, sizeof(mc_sock_path), "%s.mc", sock_path);
        unlink(mc_sock_path);
        int sm = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sm >= 0) {
            struct sockaddr_un ma;
            memset(&ma, 0, sizeof(ma));
            ma.sun_family = AF_UNIX;
            snprintf(ma.sun_path, sizeof(ma.sun_path), "%s", mc_sock_path);
            if (bind(sm, (struct sockaddr *)&ma, sizeof(ma)) == 0 && listen(sm, 16) == 0) {
                chmod(mc_sock_path, 0666);
                srv_mc = sm;
            } else {
                close(sm);
                mc_sock_path[0] = '\0';
            }
        }
    }

    if (ready_fd >= 0) {
        if (g_vdrm_mode) {
            char reply[64];
            int rlen = snprintf(reply, sizeof(reply), "OKD%x\n", vdrm_active_caps);
            if (rlen > 0) (void)write(ready_fd, reply, (size_t)rlen);
            close(ready_fd);
        } else {
            ugpu_bypass_result_t bres;
            memset(&bres, 0, sizeof(bres));
            int bypass_ok = 0;
            if (bypass_mode != UGPU_BYPASS_OFF) {
                bypass_ok = ugpu_resolve_soc_bypass(
                    bypass_mode, rootfs_dir, upper_dir, bin_dir, guest_libc, verbose, &bres);
            }
            /* When native bypass (Turnip/PanVK) is verified active, Vulkan 1.3+ with
             * timeline semaphores is handled directly by the bypass ICD, so we don't
             * even need to dlopen host libvulkan.so for --check-vk-zink! */
            int zink_ok = 0;
            if (check_vk_zink) {
                zink_ok = bypass_ok ? 1 : ugpu_host_vk_zink_ready();
            }
            char reply[640];
            int rlen = 0;
            if (bypass_ok && bres.kind == UGPU_BYPASS_RES_JSON) {
                rlen = snprintf(reply, sizeof(reply), "%s\nVK_JSON=%s\n",
                                zink_ok ? "OKZ" : "OK", bres.path);
            } else if (bypass_ok && bres.kind == UGPU_BYPASS_RES_SO) {
                rlen = snprintf(reply, sizeof(reply), "%s\nVK_SO=%s\n",
                                zink_ok ? "OKZ" : "OK", bres.path);
            } else {
                rlen = snprintf(reply, sizeof(reply), "%s\n", zink_ok ? "OKZ" : "OK");
            }
            if (rlen > 0) {
                if ((size_t)rlen >= sizeof(reply)) rlen = (int)sizeof(reply) - 1;
                (void)write(ready_fd, reply, (size_t)rlen);
            }
            close(ready_fd);
        }
    }

    uint64_t last_active_ns = ugpu_now_ns();
    int had_client = 0;

    while (!g_stop) {
        struct pollfd pfds[2] = { { srv, POLLIN, 0 }, { srv_mc, POLLIN, 0 } };
        nfds_t npfds = (srv_mc >= 0) ? 2 : 1;
        int pr = poll(pfds, npfds, 250);
        if (pr > 0 && (pfds[0].revents & POLLIN)) {
            int cfd = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                had_client = 1;
                last_active_ns = ugpu_now_ns();
                pthread_t pth;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                if (pthread_create(&pth, &attr, render_thread_main, (void *)(intptr_t)cfd) != 0) {
                    close(cfd);
                }
                pthread_attr_destroy(&attr);
            }
        }
        if (pr > 0 && srv_mc >= 0 && (pfds[1].revents & POLLIN)) {
            int cfd = accept4(srv_mc, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                had_client = 1;
                last_active_ns = ugpu_now_ns();
                pthread_t pth;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                if (pthread_create(&pth, &attr, mc_only_thread_main, (void *)(intptr_t)cfd) != 0) {
                    close(cfd);
                }
                pthread_attr_destroy(&attr);
            }
        }
        if (watch_pid > 0 && kill(watch_pid, 0) != 0 && errno == ESRCH) {
            break;
        }
        if (idle_exit_s > 0 && had_client && atomic_load(&g_active_threads) == 0U) {
            if (ugpu_now_ns() - last_active_ns >= (uint64_t)idle_exit_s * 1000000000ULL) {
                break;
            }
        } else if (atomic_load(&g_active_threads) > 0U) {
            last_active_ns = ugpu_now_ns();
        }
    }

    if (srv_mc >= 0) close(srv_mc);
    if (mc_sock_path[0]) unlink(mc_sock_path);
    close(srv);
    unlink(sock_path);
    /* Wait briefly for active render/MediaCodec worker threads to finish cleanup
     * (e.g. ugpu_host_mc_gc_conn) before teardown. */
    for (int w = 0; w < 60 && atomic_load(&g_active_threads) > 0U; w++) {
        usleep(5000);
    }
    if (g_vdrm_mode) {
        ugpu_vdrm_host_shutdown();
    } else {
        egl_fw_shutdown();
    }
    fflush(NULL);
    /* Use _exit(0) after explicit cleanup so Android Bionic __cxa_finalize never
     * destroys global libmediandk/Codec2/Binder C++ mutexes underneath background
     * vendor threads (prevents FORTIFY destroyed-mutex aborts on daemon exit). */
    _exit(0);
}
