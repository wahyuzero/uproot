/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Non-mock host daemon boundary tests for gpu/host/vdrm_host.c:
 *   1. Concurrent lazy init race on ugpu_vdrm_client_main() / ugpu_vdrm_host_init()
 *   2. BO size 64-bit mul overflow, page-align wrap-to-0, MAX_BO_SIZE cap, 32-bit truncation
 *   3. EXECBUFFER & RESOURCE_CREATE_BLOB 32-bit size_t overflow / alignment validation
 *   4. SYNCOBJ_EVENTFD non-eventfd rejection & non-blocking signal outside g_vdrm_state_mtx
 */
#define _GNU_SOURCE
#include "../host/vdrm_host.h"
#include "../common/vdrm_proto.h"
#include "../common/uproot_gpu_ring.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    _Atomic uint32_t init_calls;
    _Atomic uint32_t in_init;
    _Atomic uint32_t init_overlap;
    _Atomic uint32_t res_create_calls;
    _Atomic uint32_t res_create_blob_calls;
    _Atomic uint32_t submit_cmd_calls;
    _Atomic uint32_t init_delay_us;
} test_virgl_stats_t;

static const char *g_virgl_shim_src =
    "#define _GNU_SOURCE\n"
    "#include <stdatomic.h>\n"
    "#include <stdint.h>\n"
    "#include <string.h>\n"
    "#include <sys/uio.h>\n"
    "#include <unistd.h>\n"
    "typedef struct {\n"
    "  int version;\n"
    "  void (*write_fence)(void *cookie, uint32_t fence);\n"
    "  void *(*create_gl_context)(void *cookie, int scanout_idx, void *param);\n"
    "  void (*destroy_gl_context)(void *cookie, void *ctx);\n"
    "  int (*make_current)(void *cookie, int scanout_idx, void *ctx);\n"
    "  int (*get_drm_fd)(void *cookie);\n"
    "  void (*write_context_fence)(void *cookie, uint32_t ctx_id, uint32_t ring_idx, uint64_t fence_id);\n"
    "  int (*get_server_fd)(void *cookie, uint32_t version);\n"
    "  void *(*get_egl_display)(void *cookie);\n"
    "} vr_cb_t;\n"
    "typedef struct {\n"
    "  _Atomic uint32_t init_calls, in_init, init_overlap;\n"
    "  _Atomic uint32_t res_create_calls, res_create_blob_calls, submit_cmd_calls;\n"
    "  _Atomic uint32_t init_delay_us;\n"
    "} stats_t;\n"
    "static stats_t g_st;\n"
    "static vr_cb_t g_cb;\n"
    "static void *g_cookie = NULL;\n"
    "stats_t *test_virgl_get_stats(void) { return &g_st; }\n"
    "int virgl_renderer_init(void *cookie, int flags, vr_cb_t *cb) {\n"
    "  (void)flags;\n"
    "  uint32_t prev = atomic_fetch_add(&g_st.in_init, 1U);\n"
    "  if (prev > 0U) atomic_fetch_add(&g_st.init_overlap, 1U);\n"
    "  atomic_fetch_add(&g_st.init_calls, 1U);\n"
    "  uint32_t d = atomic_load(&g_st.init_delay_us);\n"
    "  if (d > 0U) usleep(d);\n"
    "  if (cb) g_cb = *cb;\n"
    "  g_cookie = cookie;\n"
    "  atomic_fetch_sub(&g_st.in_init, 1U);\n"
    "  return 0;\n"
    "}\n"
    "void virgl_renderer_cleanup(void *cookie) { (void)cookie; }\n"
    "void virgl_renderer_poll(void) {}\n"
    "void virgl_renderer_get_cap_set(uint32_t set, uint32_t *mv, uint32_t *ms) {\n"
    "  if (set == 1U || set == 2U || set == 4U) { *mv = 1U; *ms = 64U; }\n"
    "  else { *mv = 0U; *ms = 0U; }\n"
    "}\n"
    "void virgl_renderer_fill_caps(uint32_t set, uint32_t ver, void *caps) {\n"
    "  (void)set; (void)ver;\n"
    "  if (caps) memset(caps, 0x56, 64);\n"
    "}\n"
    "int virgl_renderer_context_create(uint32_t h, uint32_t nlen, const char *name) { (void)h;(void)nlen;(void)name; return 0; }\n"
    "int virgl_renderer_context_create_with_flags(uint32_t h, uint32_t fl, uint32_t nlen, const char *name) { (void)h;(void)fl;(void)nlen;(void)name; return 0; }\n"
    "void virgl_renderer_context_destroy(uint32_t h) { (void)h; }\n"
    "void virgl_renderer_ctx_attach_resource(int c, int r) { (void)c;(void)r; }\n"
    "void virgl_renderer_ctx_detach_resource(int c, int r) { (void)c;(void)r; }\n"
    "int virgl_renderer_resource_create(void *args, struct iovec *iov, uint32_t n) {\n"
    "  (void)args; (void)iov; (void)n;\n"
    "  atomic_fetch_add(&g_st.res_create_calls, 1U);\n"
    "  return 0;\n"
    "}\n"
    "int virgl_renderer_resource_attach_iov(int r, struct iovec *iov, int n) { (void)r;(void)iov;(void)n; return 0; }\n"
    "void virgl_renderer_resource_detach_iov(int r, struct iovec **iov, int *n) { (void)r;(void)iov;(void)n; }\n"
    "int virgl_renderer_resource_create_blob(const void *args) {\n"
    "  (void)args;\n"
    "  atomic_fetch_add(&g_st.res_create_blob_calls, 1U);\n"
    "  return 0;\n"
    "}\n"
    "void virgl_renderer_resource_unref(uint32_t r) { (void)r; }\n"
    "int virgl_renderer_submit_cmd(void *buf, int ctx, int ndw) {\n"
    "  (void)buf; (void)ctx; (void)ndw;\n"
    "  atomic_fetch_add(&g_st.submit_cmd_calls, 1U);\n"
    "  return 0;\n"
    "}\n"
    "int virgl_renderer_create_fence(int fid, uint32_t ctx_type) {\n"
    "  (void)ctx_type;\n"
    "  if (g_cb.write_fence) g_cb.write_fence(g_cookie, (uint32_t)fid);\n"
    "  return 0;\n"
    "}\n"
    "int virgl_renderer_context_create_fence(uint32_t ctx, uint32_t fl, uint32_t ring, uint64_t fid) {\n"
    "  (void)fl;\n"
    "  if (g_cb.write_context_fence) g_cb.write_context_fence(g_cookie, ctx, ring, fid);\n"
    "  return 0;\n"
    "}\n";

static char g_tmpdir[256];
static char g_so_path[320];
static char g_c_path[320];

static void cleanup_tmpdir(void) {
    if (g_so_path[0]) unlink(g_so_path);
    if (g_c_path[0]) unlink(g_c_path);
    if (g_tmpdir[0]) rmdir(g_tmpdir);
}

static int build_virgl_test_lib(void) {
    const char *base = getenv("TMPDIR");
    if (!base || !base[0]) base = getenv("PREFIX");
    if (base && base[0] && strstr(base, "/tmp") == NULL && base == getenv("PREFIX")) {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "%s/tmp/uproot_vdrm_test_XXXXXX", base);
    } else if (base && base[0]) {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "%s/uproot_vdrm_test_XXXXXX", base);
    } else {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "/tmp/uproot_vdrm_test_XXXXXX");
    }
    if (!mkdtemp(g_tmpdir)) {
        perror("mkdtemp");
        return -1;
    }
    snprintf(g_c_path, sizeof(g_c_path), "%s/virgl_abi.c", g_tmpdir);
    snprintf(g_so_path, sizeof(g_so_path), "%s/libtest_virgl.so", g_tmpdir);
    FILE *fp = fopen(g_c_path, "wb");
    if (!fp) return -1;
    size_t slen = strlen(g_virgl_shim_src);
    if (fwrite(g_virgl_shim_src, 1, slen, fp) != slen) { fclose(fp); return -1; }
    fclose(fp);

    const char *cc = getenv("HOST_CC");
    if (!cc || !cc[0]) cc = "clang";
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execlp(cc, cc, "-std=c11", "-O1", "-shared", "-fPIC", g_c_path, "-o", g_so_path, (char *)NULL);
        execlp("gcc", "gcc", "-std=c11", "-O1", "-shared", "-fPIC", g_c_path, "-o", g_so_path, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: failed to compile %s\n", g_so_path);
        return -1;
    }
    setenv("UPROOT_VIRGL_LIB", g_so_path, 1);
    return 0;
}

static int send_all_fd(int fd, const void *buf, size_t len, int attach_fd) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    int first = 1;
    while (sent < len) {
        struct iovec iov = { (void *)(uintptr_t)(p + sent), len - sent };
        char cbuf[CMSG_SPACE(sizeof(int))];
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        if (first && attach_fd >= 0) {
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &attach_fd, sizeof(int));
        }
        ssize_t n = sendmsg(fd, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        first = 0;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_exact_to(int fd, void *buf, size_t len, int timeout_ms) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        struct pollfd pf = { fd, POLLIN, 0 };
        int pr = poll(&pf, 1, timeout_ms);
        if (pr == 0) return -ETIMEDOUT;
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EPIPE;
        got += (size_t)n;
    }
    return 0;
}

static int vdrm_rpc_call(int fd, uint32_t op, uint32_t arg0,
                         const void *req_data, uint32_t req_len, int attach_fd,
                         vdrm_rep_hdr_t *out_hdr, void *rep_buf, size_t rep_cap,
                         int timeout_ms) {
    vdrm_req_hdr_t hdr = { op, attach_fd >= 0 ? VDRM_MSG_HAS_FD : 0U, req_len, arg0 };
    if (send_all_fd(fd, &hdr, sizeof(hdr), attach_fd) != 0) return -EIO;
    if (req_len > 0 && req_data) {
        if (send_all_fd(fd, req_data, req_len, -1) != 0) return -EIO;
    }
    int r = recv_exact_to(fd, out_hdr, sizeof(*out_hdr), timeout_ms);
    if (r != 0) return r;
    if (out_hdr->payload_len > 0) {
        if (out_hdr->payload_len > rep_cap || !rep_buf) return -EMSGSIZE;
        r = recv_exact_to(fd, rep_buf, out_hdr->payload_len, timeout_ms);
        if (r != 0) return r;
    }
    return 0;
}

static void *vdrm_server_thr(void *arg) {
    int sfd = (int)(intptr_t)arg;
    ugpu_vdrm_client_main(sfd);
    return NULL;
}

typedef struct {
    pthread_mutex_t *mtx;
    pthread_cond_t  *cv;
    int             *go;
    int              sfd;
    int              cfd;
    int              ok;
} lazy_arg_t;

static void *lazy_server_thr(void *arg) {
    lazy_arg_t *a = (lazy_arg_t *)arg;
    pthread_mutex_lock(a->mtx);
    while (!*a->go) pthread_cond_wait(a->cv, a->mtx);
    pthread_mutex_unlock(a->mtx);
    ugpu_vdrm_client_main(a->sfd);
    return NULL;
}

static int open_vdrm_session(pthread_t *out_thr) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;
    if (pthread_create(out_thr, NULL, vdrm_server_thr, (void *)(intptr_t)sp[0]) != 0) {
        close(sp[0]); close(sp[1]);
        return -1;
    }
    vdrm_hello_req_t h = { UGPU_VDRM_MAGIC, UGPU_VDRM_PROTO_VER, (int32_t)getpid(), 0U };
    if (send_all_fd(sp[1], &h, sizeof(h), -1) != 0) {
        close(sp[1]);
        pthread_join(*out_thr, NULL);
        return -1;
    }
    vdrm_rep_hdr_t rh;
    vdrm_hello_rep_t hr;
    if (recv_exact_to(sp[1], &rh, sizeof(rh), 2000) != 0 || rh.err != 0 ||
        rh.payload_len != sizeof(hr) ||
        recv_exact_to(sp[1], &hr, sizeof(hr), 2000) != 0) {
        close(sp[1]);
        pthread_join(*out_thr, NULL);
        return -1;
    }
    return sp[1];
}

static int test_lazy_init_race(test_virgl_stats_t *st) {
    enum { N = 16 };
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t  cv = PTHREAD_COND_INITIALIZER;
    int go = 0;
    lazy_arg_t args[N];
    pthread_t thrs[N];

    atomic_store(&st->init_calls, 0U);
    atomic_store(&st->init_overlap, 0U);
    atomic_store(&st->init_delay_us, 15000U);

    for (int i = 0; i < N; i++) {
        int sp[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;
        args[i] = (lazy_arg_t){ &mtx, &cv, &go, sp[0], sp[1], 0 };
        vdrm_hello_req_t h = { UGPU_VDRM_MAGIC, UGPU_VDRM_PROTO_VER, (int32_t)getpid(), 0U };
        if (send_all_fd(sp[1], &h, sizeof(h), -1) != 0) return -1;
        if (pthread_create(&thrs[i], NULL, lazy_server_thr, &args[i]) != 0) return -1;
    }

    usleep(5000);
    pthread_mutex_lock(&mtx);
    go = 1;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mtx);

    int ok_cnt = 0;
    for (int i = 0; i < N; i++) {
        vdrm_rep_hdr_t rh;
        vdrm_hello_rep_t hr;
        if (recv_exact_to(args[i].cfd, &rh, sizeof(rh), 3000) == 0 &&
            rh.err == 0 && rh.payload_len == sizeof(hr) &&
            recv_exact_to(args[i].cfd, &hr, sizeof(hr), 3000) == 0 &&
            hr.capset_mask != 0U) {
            ok_cnt++;
        }
        close(args[i].cfd);
    }
    for (int i = 0; i < N; i++) pthread_join(thrs[i], NULL);
    atomic_store(&st->init_delay_us, 0U);

    uint32_t ic = atomic_load(&st->init_calls);
    uint32_t ov = atomic_load(&st->init_overlap);
    printf("  [T1 lazy_init_race] clients_ok=%d/%d init_calls=%u overlap=%u\n", ok_cnt, N, ic, ov);
    if (ok_cnt != N || ic != 1U || ov != 0U) {
        fprintf(stderr, "FAIL[T1]: expected clients_ok=%d init_calls=1 overlap=0\n", N);
        return -1;
    }
    return 0;
}

static int test_bo_size_bounds(test_virgl_stats_t *st) {
    pthread_t thr;
    int cfd = open_vdrm_session(&thr);
    if (cfd < 0) return -1;

    atomic_store(&st->res_create_calls, 0U);
    atomic_store(&st->res_create_blob_calls, 0U);
    atomic_store(&st->submit_cmd_calls, 0U);

    vdrm_rep_hdr_t rh;
    uint8_t rbuf[256];

    /* 1. 64-bit mul wrap-to-0: 0x80000000 * 0x80000000 * 4 == 0 mod 2^64 */
    vdrm_res_create_t rc1;
    memset(&rc1, 0, sizeof(rc1));
    rc1.target = 2U; rc1.width = 0x80000000U; rc1.height = 0x80000000U; rc1.depth = 4U; rc1.array_size = 1U;
    if (vdrm_rpc_call(cfd, VDRM_OP_RESOURCE_CREATE, 0U, &rc1, sizeof(rc1), -1, &rh, rbuf, sizeof(rbuf), 2000) != 0 ||
        rh.err != -EINVAL) {
        fprintf(stderr, "FAIL[T2a]: 64-bit mul wrap-to-0 not rejected (err=%d)\n", rh.err);
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    /* 2. Over MAX_BO_SIZE cap: 16384 * 16384 * 4 = 1 GiB > 512 MiB */
    vdrm_res_create_t rc2;
    memset(&rc2, 0, sizeof(rc2));
    rc2.target = 2U; rc2.width = 16384U; rc2.height = 16384U; rc2.depth = 1U; rc2.array_size = 1U;
    if (vdrm_rpc_call(cfd, VDRM_OP_RESOURCE_CREATE, 0U, &rc2, sizeof(rc2), -1, &rh, rbuf, sizeof(rbuf), 2000) != 0 ||
        rh.err != -EINVAL) {
        fprintf(stderr, "FAIL[T2b]: 1 GiB RESOURCE_CREATE not rejected (err=%d)\n", rh.err);
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    /* 3. RESOURCE_CREATE_BLOB invalid sizes: 0, page-align wrap-to-0, 32-bit truncation 0x100001000, >512 MiB */
    const uint64_t bad_sizes[4] = {
        0ULL,
        0xFFFFFFFFFFFFF001ULL,
        0x100001000ULL,
        (512ULL * 1024ULL * 1024ULL) + 4096ULL
    };
    for (int i = 0; i < 4; i++) {
        uint8_t pkt[sizeof(vdrm_res_create_blob_req_t) + 16];
        memset(pkt, 0, sizeof(pkt));
        vdrm_res_create_blob_req_t br;
        memset(&br, 0, sizeof(br));
        br.blob_mem = 1U; /* VR_BLOB_MEM_GUEST */
        br.size = bad_sizes[i];
        br.cmd_size = 16U;
        memcpy(pkt, &br, sizeof(br));
        if (vdrm_rpc_call(cfd, VDRM_OP_RESOURCE_CREATE_BLOB, 0U, pkt, (uint32_t)sizeof(pkt), -1,
                          &rh, rbuf, sizeof(rbuf), 2000) != 0 || rh.err != -EINVAL) {
            fprintf(stderr, "FAIL[T2c-%d]: bad blob size 0x%llx not rejected (err=%d)\n",
                    i, (unsigned long long)bad_sizes[i], rh.err);
            close(cfd); pthread_join(thr, NULL); return -1;
        }
    }

    if (atomic_load(&st->res_create_calls) != 0U ||
        atomic_load(&st->res_create_blob_calls) != 0U ||
        atomic_load(&st->submit_cmd_calls) != 0U) {
        fprintf(stderr, "FAIL[T2d]: virglrenderer invoked on invalid BO requests (rc=%u blob=%u cmd=%u)\n",
                atomic_load(&st->res_create_calls), atomic_load(&st->res_create_blob_calls),
                atomic_load(&st->submit_cmd_calls));
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    /* 4. Positive control: valid 64x64 resource + valid 64 KiB blob */
    vdrm_res_create_t rc_ok;
    memset(&rc_ok, 0, sizeof(rc_ok));
    rc_ok.target = 2U; rc_ok.width = 64U; rc_ok.height = 64U; rc_ok.depth = 1U; rc_ok.array_size = 1U;
    vdrm_res_create_rep_t rc_rep;
    if (vdrm_rpc_call(cfd, VDRM_OP_RESOURCE_CREATE, 0U, &rc_ok, sizeof(rc_ok), -1,
                      &rh, &rc_rep, sizeof(rc_rep), 2000) != 0 || rh.err != 0 || rc_rep.rc.size != 16384U) {
        fprintf(stderr, "FAIL[T2e]: valid RESOURCE_CREATE failed (err=%d sz=%u)\n", rh.err, rc_rep.rc.size);
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    vdrm_res_create_blob_req_t br_ok;
    memset(&br_ok, 0, sizeof(br_ok));
    br_ok.blob_mem = 1U; br_ok.size = 65536ULL;
    vdrm_res_create_blob_rep_t br_rep;
    if (vdrm_rpc_call(cfd, VDRM_OP_RESOURCE_CREATE_BLOB, 0U, &br_ok, sizeof(br_ok), -1,
                      &rh, &br_rep, sizeof(br_rep), 2000) != 0 || rh.err != 0 || br_rep.size != 65536ULL) {
        fprintf(stderr, "FAIL[T2f]: valid RESOURCE_CREATE_BLOB failed (err=%d sz=%llu)\n",
                rh.err, (unsigned long long)br_rep.size);
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    close(cfd);
    pthread_join(thr, NULL);
    printf("  [T2 bo_size_bounds] PASS (invalid=6/6 -EINVAL, valid=2/2 OK)\n");
    return 0;
}

static int test_execbuf_overflow(test_virgl_stats_t *st) {
    pthread_t thr;
    int cfd = open_vdrm_session(&thr);
    if (cfd < 0) return -1;

    atomic_store(&st->submit_cmd_calls, 0U);
    vdrm_rep_hdr_t rh;
    uint8_t rbuf[128];

    const vdrm_execbuf_req_t bad_ebs[5] = {
        { 0U, 0U, 0U, 0x40000000U, 0U, 0U },
        { 0U, 0U, 0U, 0U, 0x10000000U, 0U },
        { 0U, 0U, 0U, 0U, 0U, 0x10000000U },
        { 0U, 0xFFFFFFE8U, 0U, 0U, 0U, 0U },
        { 0U, 16U, 0U, 0xFFFFFFFFU, 0U, 0U }
    };
    for (int i = 0; i < 5; i++) {
        if (vdrm_rpc_call(cfd, VDRM_OP_EXECBUFFER, 0U, &bad_ebs[i], sizeof(bad_ebs[i]), -1,
                          &rh, rbuf, sizeof(rbuf), 2000) != 0 || rh.err != -EINVAL) {
            fprintf(stderr, "FAIL[T3a-%d]: bad EXECBUFFER not rejected (err=%d)\n", i, rh.err);
            close(cfd); pthread_join(thr, NULL); return -1;
        }
    }

    /* Bad blob cmd_size: 32-bit wrap (0xFFFFFFE0), > VDRM_MAX_PAYLOAD, unaligned (3) */
    const uint32_t bad_cmd_sz[3] = { 0xFFFFFFE0U, VDRM_MAX_PAYLOAD + 4U, 3U };
    for (int i = 0; i < 3; i++) {
        uint8_t pkt[sizeof(vdrm_res_create_blob_req_t) + 16];
        memset(pkt, 0, sizeof(pkt));
        vdrm_res_create_blob_req_t br;
        memset(&br, 0, sizeof(br));
        br.blob_mem = 1U; br.size = 4096ULL; br.cmd_size = bad_cmd_sz[i];
        memcpy(pkt, &br, sizeof(br));
        if (vdrm_rpc_call(cfd, VDRM_OP_RESOURCE_CREATE_BLOB, 0U, pkt, (uint32_t)sizeof(pkt), -1,
                          &rh, rbuf, sizeof(rbuf), 2000) != 0 || rh.err != -EINVAL) {
            fprintf(stderr, "FAIL[T3b-%d]: bad blob cmd_size=0x%x not rejected (err=%d)\n",
                    i, bad_cmd_sz[i], rh.err);
            close(cfd); pthread_join(thr, NULL); return -1;
        }
    }

    if (atomic_load(&st->submit_cmd_calls) != 0U) {
        fprintf(stderr, "FAIL[T3c]: submit_cmd called on invalid payload\n");
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    /* Positive control: valid EXECBUFFER with odd num_bo_handles=1 + 1 out_syncobj + 16B cmd */
    uint32_t sh = 0;
    if (vdrm_rpc_call(cfd, VDRM_OP_SYNCOBJ_CREATE, 0U, NULL, 0U, -1, &rh, &sh, sizeof(sh), 2000) != 0 ||
        rh.err != 0 || sh == 0U) {
        fprintf(stderr, "FAIL[T3d]: syncobj create failed\n");
        close(cfd); pthread_join(thr, NULL); return -1;
    }
    uint8_t epkt[sizeof(vdrm_execbuf_req_t) + sizeof(uint32_t) + sizeof(vdrm_execbuf_syncobj_t) + 16];
    memset(epkt, 0, sizeof(epkt));
    vdrm_execbuf_req_t eb = { 0U, 16U, 0U, 1U, 0U, 1U };
    uint32_t bo_h = 1U;
    vdrm_execbuf_syncobj_t os = { sh, 0U, 1ULL };
    size_t off = 0;
    memcpy(epkt + off, &eb, sizeof(eb)); off += sizeof(eb);
    memcpy(epkt + off, &bo_h, sizeof(bo_h)); off += sizeof(bo_h);
    memcpy(epkt + off, &os, sizeof(os)); off += sizeof(os);
    if (vdrm_rpc_call(cfd, VDRM_OP_EXECBUFFER, 0U, epkt, (uint32_t)sizeof(epkt), -1,
                      &rh, rbuf, sizeof(rbuf), 2000) != 0 || rh.err != 0 ||
        atomic_load(&st->submit_cmd_calls) != 1U) {
        fprintf(stderr, "FAIL[T3e]: valid EXECBUFFER failed (err=%d submits=%u)\n",
                rh.err, atomic_load(&st->submit_cmd_calls));
        close(cfd); pthread_join(thr, NULL); return -1;
    }

    close(cfd);
    pthread_join(thr, NULL);
    printf("  [T3 execbuf_overflow] PASS (invalid=8/8 -EINVAL, valid=1/1 OK)\n");
    return 0;
}

static int test_syncobj_eventfd_deadlock(void) {
    pthread_t thr1, thr2;
    int cfd1 = open_vdrm_session(&thr1);
    int cfd2 = open_vdrm_session(&thr2);
    if (cfd1 < 0 || cfd2 < 0) return -1;

    vdrm_rep_hdr_t rh;
    uint32_t h_unsig = 0, h_sig = 0;
    if (vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_CREATE, 0U, NULL, 0U, -1, &rh, &h_unsig, sizeof(h_unsig), 1500) != 0 ||
        rh.err != 0 ||
        vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_CREATE, 1U, NULL, 0U, -1, &rh, &h_sig, sizeof(h_sig), 1500) != 0 ||
        rh.err != 0) {
        fprintf(stderr, "FAIL[T4]: syncobj create failed\n");
        _exit(1);
    }

    /* 1. Fill a pipe completely, then clear O_NONBLOCK so any blocking write hangs forever */
    int pfd[2];
    if (pipe(pfd) != 0) _exit(1);
    int fl = fcntl(pfd[1], F_GETFL, 0);
    fcntl(pfd[1], F_SETFL, fl | O_NONBLOCK);
    uint8_t zeros[4096];
    memset(zeros, 0, sizeof(zeros));
    while (write(pfd[1], zeros, sizeof(zeros)) > 0) {}
    fcntl(pfd[1], F_SETFL, fl & ~O_NONBLOCK);

    /* 1a. Full pipe on already-signaled syncobj -> must reject -EINVAL without hanging */
    vdrm_syncobj_eventfd_req_t er = { h_sig, 0U, 1ULL };
    int rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), pfd[1], &rh, NULL, 0, 1000);
    if (rc != 0 || rh.err != -EINVAL) {
        fprintf(stderr, "FAIL[T4a]: full pipe on signaled syncobj rc=%d err=%d (deadlock or accepted!)\n", rc, rh.err);
        _exit(1);
    }

    /* 1b. Full pipe on unsignaled syncobj -> must reject -EINVAL */
    er.handle = h_unsig;
    rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), pfd[1], &rh, NULL, 0, 1000);
    if (rc != 0 || rh.err != -EINVAL) {
        fprintf(stderr, "FAIL[T4b]: full pipe on unsignaled syncobj rc=%d err=%d\n", rc, rh.err);
        _exit(1);
    }
    close(pfd[0]); close(pfd[1]);

    /* 1c. Regular file FD and socket FD -> must reject -EINVAL */
    int reg_fd = open(g_c_path, O_RDONLY | O_CLOEXEC);
    if (reg_fd >= 0) {
        rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), reg_fd, &rh, NULL, 0, 1000);
        close(reg_fd);
        if (rc != 0 || rh.err != -EINVAL) {
            fprintf(stderr, "FAIL[T4c]: regular file FD not rejected (rc=%d err=%d)\n", rc, rh.err);
            _exit(1);
        }
    }
    int usp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, usp) == 0) {
        rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), usp[0], &rh, NULL, 0, 1000);
        close(usp[0]); close(usp[1]);
        if (rc != 0 || rh.err != -EINVAL) {
            fprintf(stderr, "FAIL[T4d]: socket FD not rejected (rc=%d err=%d)\n", rc, rh.err);
            _exit(1);
        }
    }

    /* 2. Saturated real blocking eventfd (counter = UINT64_MAX - 1): blocking write(&one, 8) hangs forever! */
    int sat_efd = eventfd(0, EFD_CLOEXEC);
    if (sat_efd < 0) _exit(1);
    uint64_t maxv = UINT64_MAX - 1ULL;
    if (write(sat_efd, &maxv, sizeof(maxv)) != (ssize_t)sizeof(maxv)) _exit(1);

    /* 2a. Register saturated eventfd on already-signaled syncobj -> must NOT hang */
    er.handle = h_sig; er.point = 1ULL;
    rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), sat_efd, &rh, NULL, 0, 1000);
    if (rc != 0 || rh.err != 0) {
        fprintf(stderr, "FAIL[T4e]: saturated eventfd on signaled syncobj rc=%d err=%d\n", rc, rh.err);
        _exit(1);
    }

    /* 2b. Register saturated eventfd on unsignaled syncobj, then signal via VDRM_OP_SYNCOBJ_SIGNAL */
    er.handle = h_unsig; er.point = 1ULL;
    rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), sat_efd, &rh, NULL, 0, 1000);
    if (rc != 0 || rh.err != 0) {
        fprintf(stderr, "FAIL[T4f]: saturated eventfd register failed rc=%d err=%d\n", rc, rh.err);
        _exit(1);
    }
    rc = vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_SIGNAL, 0U, &h_unsig, sizeof(h_unsig), -1, &rh, NULL, 0, 1000);
    if (rc != 0 || rh.err != 0) {
        fprintf(stderr, "FAIL[T4g]: SYNCOBJ_SIGNAL with saturated eventfd hung/failed rc=%d err=%d\n", rc, rh.err);
        _exit(1);
    }

    /* 2c. Verify second independent client is completely unblocked */
    uint32_t h2 = 0;
    rc = vdrm_rpc_call(cfd2, VDRM_OP_SYNCOBJ_CREATE, 0U, NULL, 0U, -1, &rh, &h2, sizeof(h2), 1000);
    if (rc != 0 || rh.err != 0 || h2 == 0U) {
        fprintf(stderr, "FAIL[T4h]: second client blocked after eventfd signal (rc=%d err=%d)\n", rc, rh.err);
        _exit(1);
    }
    close(sat_efd);

    /* 3. Positive control: normal eventfd signaled via SYNCOBJ_SIGNAL, TIMELINE_SIGNAL, and EXECBUFFER fence */
    uint32_t h_pos = 0;
    if (vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_CREATE, 0U, NULL, 0U, -1, &rh, &h_pos, sizeof(h_pos), 1000) != 0 ||
        rh.err != 0) _exit(1);
    int good_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (good_efd < 0) _exit(1);
    er.handle = h_pos; er.point = 1ULL;
    if (vdrm_rpc_call(cfd1, VDRM_OP_SYNCOBJ_EVENTFD, 0U, &er, sizeof(er), good_efd, &rh, NULL, 0, 1000) != 0 ||
        rh.err != 0) _exit(1);
    uint8_t epkt[sizeof(vdrm_execbuf_req_t) + sizeof(vdrm_execbuf_syncobj_t) + 8];
    memset(epkt, 0, sizeof(epkt));
    vdrm_execbuf_req_t eb = { 0U, 8U, 0U, 0U, 0U, 1U };
    vdrm_execbuf_syncobj_t os = { h_pos, 0U, 1ULL };
    memcpy(epkt, &eb, sizeof(eb));
    memcpy(epkt + sizeof(eb), &os, sizeof(os));
    if (vdrm_rpc_call(cfd1, VDRM_OP_EXECBUFFER, 0U, epkt, (uint32_t)sizeof(epkt), -1, &rh, NULL, 0, 1500) != 0 ||
        rh.err != 0) {
        fprintf(stderr, "FAIL[T4i]: EXECBUFFER positive fence signal failed\n");
        _exit(1);
    }
    uint64_t val = 0;
    if (read(good_efd, &val, sizeof(val)) != (ssize_t)sizeof(val) || val != 1ULL) {
        fprintf(stderr, "FAIL[T4j]: positive eventfd did not receive signal (val=%llu)\n",
                (unsigned long long)val);
        _exit(1);
    }
    close(good_efd);

    close(cfd1); close(cfd2);
    pthread_join(thr1, NULL);
    pthread_join(thr2, NULL);
    printf("  [T4 syncobj_eventfd_deadlock] PASS (non-eventfd=4/4 -EINVAL, saturated=2/2 non-block, pos=1/1 OK)\n");
    return 0;
}

int main(int argc, char **argv) {
    const char *only = (argc >= 2) ? argv[1] : NULL;
    atexit(cleanup_tmpdir);
    if (build_virgl_test_lib() != 0) return 1;

    void *lh = dlopen(g_so_path, RTLD_NOW | RTLD_GLOBAL);
    if (!lh) {
        fprintf(stderr, "FAIL: dlopen %s: %s\n", g_so_path, dlerror());
        return 1;
    }
    test_virgl_stats_t *(*get_stats)(void) = NULL;
    *(void **)(&get_stats) = dlsym(lh, "test_virgl_get_stats");
    if (!get_stats) {
        fprintf(stderr, "FAIL: missing test_virgl_get_stats\n");
        return 1;
    }
    test_virgl_stats_t *st = get_stats();

    int ran = 0;
    if (!only || strcmp(only, "lazy_init") == 0) {
        ran++;
        if (test_lazy_init_race(st) != 0) _exit(1);
    }
    if (!only || strcmp(only, "bo_size") == 0) {
        ran++;
        if (test_bo_size_bounds(st) != 0) _exit(1);
    }
    if (!only || strcmp(only, "execbuf") == 0) {
        ran++;
        if (test_execbuf_overflow(st) != 0) _exit(1);
    }
    if (!only || strcmp(only, "eventfd") == 0) {
        ran++;
        if (test_syncobj_eventfd_deadlock() != 0) _exit(1);
    }
    if (ran == 0) {
        fprintf(stderr, "FAIL: unknown filter '%s'\n", only);
        return 2;
    }
    ugpu_vdrm_host_shutdown();
    dlclose(lh);
    printf("GPU_HOST_DAEMON_BOUNDARIES_PASS (tests=%d)\n", ran);
    return 0;
}
