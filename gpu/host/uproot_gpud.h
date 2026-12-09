/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#ifndef UPROOT_GPUD_H
#define UPROOT_GPUD_H

#include <pthread.h>
#include <stdint.h>
/* Build-time API headers: Khronos EGL / OpenGL ES headers (Apache-2.0 / MIT);
 * actual host libraries (libEGL/libGLESv3/libandroid) are loaded via dlopen(). */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl32.h>
#include <GLES2/gl2ext.h>

#include "../common/uproot_gpu_proto.h"
#include "../common/uproot_gpu_ring.h"
#include "../common/gles_opcodes_gen.h"

#define UGPU_MAX_CTX    512
#define UGPU_MAX_SURF   512
#define UGPU_MAX_SYNC   2048
#define UGPU_MAX_IMG    2048
#define UGPU_MAX_THREADS 512
#define UGPU_SWAP_SLOTS 3

typedef struct {
    uint32_t width, height, layers, format;
    uint64_t usage;
    uint32_t stride, rfu0;
    uint64_t rfu1;
} ugpu_ahb_desc_t;

typedef struct {
    void        *libegl;
    void        *libgles;
    void        *libandroid;

    /* Core EGL procs */
    EGLDisplay (*eglGetDisplay)(EGLNativeDisplayType);
    EGLBoolean (*eglInitialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean (*eglTerminate)(EGLDisplay);
    const char *(*eglQueryString)(EGLDisplay, EGLint);
    EGLBoolean (*eglBindAPI)(EGLenum);
    EGLBoolean (*eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLBoolean (*eglGetConfigAttrib)(EGLDisplay, EGLConfig, EGLint, EGLint *);
    EGLContext (*eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLBoolean (*eglDestroyContext)(EGLDisplay, EGLContext);
    EGLSurface (*eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
    EGLBoolean (*eglDestroySurface)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLBoolean (*eglReleaseThread)(void);
    EGLint     (*eglGetError)(void);
    void      *(*eglGetProcAddress)(const char *);

    /* EGL extension procs */
    EGLClientBuffer (*eglGetNativeClientBufferANDROID)(const void *);
    EGLImageKHR (*eglCreateImageKHR)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    EGLBoolean  (*eglDestroyImageKHR)(EGLDisplay, EGLImageKHR);
    EGLSyncKHR  (*eglCreateSyncKHR)(EGLDisplay, EGLenum, const EGLint *);
    EGLBoolean  (*eglDestroySyncKHR)(EGLDisplay, EGLSyncKHR);
    EGLint      (*eglClientWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLTimeKHR);
    EGLint      (*eglWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint);
    EGLBoolean  (*eglGetSyncAttribKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLint *);
    EGLint      (*eglDupNativeFenceFDANDROID)(EGLDisplay, EGLSyncKHR);

    /* GLES extension procs */
    void (*glEGLImageTargetTexture2DOES)(GLenum, GLeglImageOES);
    void (*glEGLImageTargetRenderbufferStorageOES)(GLenum, GLeglImageOES);

    /* AHardwareBuffer procs */
    int  (*AHardwareBuffer_allocate)(const ugpu_ahb_desc_t *, void **);
    void (*AHardwareBuffer_describe)(const void *, ugpu_ahb_desc_t *);
    int  (*AHardwareBuffer_sendHandleToUnixSocket)(const void *, int);
    void (*AHardwareBuffer_release)(void *);

    EGLDisplay        dpy;
    EGLConfig         cfg_es2;
    EGLConfig         cfg_es3;
    uint32_t          caps;
    int               force_memfd;
    int               verbose;
    int               blit_present_state; /* 0=untested, 1=glBlitFramebuffer OK, -1=shader fallback */
    ugpu_caps_reply_t caps_reply;
} ugpu_host_api_t;

typedef struct {
    void        *ahb;
    EGLImageKHR  egl_img;
    int          backing_fd;   /* dmabuf_fd or memfd */
    int          ready_efd;    /* Persistent EFD_SEMAPHORE shared with guest WSI (0 per-frame SCM_RIGHTS!) */
    void        *memfd_map;    /* only mapped in MEMFD fallback mode */
    uint32_t     stride;       /* pixels per row */
    uint32_t     buf_size;     /* bytes */
    GLuint       present_tex;
    GLuint       present_fbo;
} ugpu_swap_slot_t;

typedef struct {
    int              used;
    uint32_t         id;
    int32_t          owner_pid;
    uint32_t         width;
    uint32_t         height;
    uint32_t         depth_bits;
    uint32_t         stencil_bits;
    uint32_t         surf_type;
    uint32_t         format;       /* UGPU_FMT_BGRA8888 or UGPU_FMT_RGBA8888 */
    uint32_t         backing_type; /* UGPU_BACKING_AHB_DMABUF or UGPU_BACKING_MEMFD */
    uint32_t         num_slots;
    uint32_t         cur_slot;

    /* GL objects owned by owner_ctx_id (recreated if bound to another context) */
    uint32_t         owner_ctx_id;
    GLuint           render_fbo;
    GLuint           render_color_tex;
    GLuint           render_ds_rb;
    int              gl_ready;

    ugpu_swap_slot_t slots[UGPU_SWAP_SLOTS];
    uint8_t         *memfd_read_tmp;
    size_t           memfd_read_tmp_cap;
} ugpu_host_surf_t;

typedef struct {
    int        used;
    uint32_t   id;
    int32_t    owner_pid;
    EGLContext egl_ctx;
    EGLSurface dummy_pbuf;
    int        client_major;
    int        client_minor;
    int        ver_probed;        /* 1 once actual promoted GLES major version has been probed */
    int        ever_made_current;
    int        discard_ext_state; /* 0=untested, 1=GL_EXT_discard_framebuffer OK, -1=unavailable */
    GLuint     saved_draw_fbo;
    GLuint     saved_read_fbo;

    /* Lazy-initialized per-context helper objects for Y-flip/swizzle present & client arrays */
    GLuint     present_prog;
    GLint      u_tex_loc;
    GLint      u_flip_y_loc;
    GLint      u_swizzle_loc;
    GLuint     present_vao;
    GLuint     present_vbo;

    GLuint     scratch_vbo;
    size_t     scratch_vbo_cap;
    GLuint     scratch_ibo;
    size_t     scratch_ibo_cap;
} ugpu_host_ctx_t;

typedef struct {
    ugpu_ring_t ring;
    uint32_t    thread_id;
    int32_t     peer_pid;
    uint32_t    cur_ctx_id;
    uint32_t    cur_draw_surf_id;
    uint32_t    cur_read_surf_id;
    GLuint      guest_draw_fbo;
    GLuint      guest_read_fbo;
    GLuint      guest_vao;
    int         gl_major;
} ugpu_host_thread_t;

extern ugpu_host_api_t g_api;
extern pthread_mutex_t g_reg_mtx;
extern ugpu_host_ctx_t g_ctxs[UGPU_MAX_CTX];
extern ugpu_host_surf_t g_surfs[UGPU_MAX_SURF];
extern GLsync g_gl_syncs[UGPU_MAX_SYNC];
extern int32_t g_gl_sync_pids[UGPU_MAX_SYNC];

void *ugpu_host_gl_sym(const char *name);
void  ugpu_host_gles_init_procs(void);
int   ugpu_host_gles_dispatch(ugpu_host_thread_t *th, uint32_t op, uint32_t flags,
                              const uint8_t *payload, uint32_t plen);
GLuint ugpu_host_resolve_fbo(ugpu_host_thread_t *th, GLenum target, GLuint guest_fbo);
int    ugpu_host_ensure_surf_gl(ugpu_host_thread_t *th, ugpu_host_surf_t *s);
void   ugpu_host_destroy_surf_gl(ugpu_host_surf_t *s);
int    ugpu_host_present_surf(ugpu_host_thread_t *th, ugpu_host_surf_t *s,
                              int flip_y, int want_fence, int *out_fence_fd);
typedef struct {
    int         active;
    uint32_t    width;
    uint32_t    height;
    uint32_t    fourcc;
    uint32_t    num_planes;
    uint32_t    offset[2];
    uint32_t    pitch[2];
    uint32_t    color_space;
    uint32_t    sample_range;
    int         fd[2];
    uint8_t    *map[2];
    size_t      map_sz[2];
    GLuint      ext_tex;
    EGLImageKHR ext_egl_img;
} ugpu_host_dmabuf_img_t;

extern ugpu_host_dmabuf_img_t g_egl_dmabufs[UGPU_MAX_IMG];

EGLImageKHR ugpu_host_lookup_egl_image(uint32_t id);

/* Phase 6 Tahap 3A/3B — Core Vulkan 1.1 + Zink host executor (lazy dlopen, isolated 0x4000..0x40FF) */
int  ugpu_host_vk_dispatch(ugpu_host_thread_t *th, uint32_t op, uint32_t flags,
                           const uint8_t *payload, uint32_t plen);
void ugpu_host_vk_gc_pid(int32_t pid);
int  ugpu_host_vk_zink_ready(void);

#endif /* UPROOT_GPUD_H */
