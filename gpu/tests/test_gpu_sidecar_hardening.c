/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Non-mock GPU sidecar hardening unit tests covering:
 *   T1. Ring H2C private sequence counter & FD-before-seq publication ordering
 *   T2. Ring c2h_begin 32-bit alignment wrap, handshake off+cap wrap, seal check
 *   T3. SoC bypass ELF64/ELF32 integer-wrap & unterminated strtab bounds safety
 *   T4. SoC bypass rootfs path-traversal & symlink escape containment
 */
#define _GNU_SOURCE

#include "../common/uproot_gpu_ring.h"
#include "../host/soc_bypass.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* Stub only referenced by ugpu_run_probe_soc_cli() inside soc_bypass.c */
int ugpu_host_vk_zink_ready(void) { return 0; }

/* Include real production soc_bypass.c to test internal ELF64/ELF32 and path helpers directly */
#undef _GNU_SOURCE
#include "../host/soc_bypass.c"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC       0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif

static char g_tmpdir[256];

static void make_tmpdir(void) {
    const char *base = getenv("TMPDIR");
    if (!base || !base[0]) base = getenv("PREFIX");
    if (base && base[0] && base == getenv("PREFIX")) {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "%s/tmp/uproot_sidecar_test_XXXXXX", base);
    } else if (base && base[0]) {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "%s/uproot_sidecar_test_XXXXXX", base);
    } else {
        snprintf(g_tmpdir, sizeof(g_tmpdir), "/tmp/uproot_sidecar_test_XXXXXX");
    }
    if (!mkdtemp(g_tmpdir)) {
        perror("mkdtemp");
        exit(1);
    }
}

static void rm_tree_best_effort(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[PATH_MAX];
                int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) rm_tree_best_effort(child);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static void cleanup_tmpdir(void) {
    if (g_tmpdir[0]) rm_tree_best_effort(g_tmpdir);
}

/* ---- T1: Private host h2c_seq + FD-before-seq ordering + invalid nfds ---- */

typedef struct {
    int sock_fd;
    int fd_rounds;
    int fail;
} t1_host_arg_t;

static void *t1_host_thr(void *arg) {
    t1_host_arg_t *a = (t1_host_arg_t *)arg;
    ugpu_ring_t r;
    if (ugpu_ring_create_host(&r, a->sock_fd, 0U, 1U) != 0) {
        a->fail = 1;
        return NULL;
    }

    /* Validate invalid nfds rejected before advancing seq */
    if (ugpu_host_reply(&r, 0, NULL, 0, NULL, -1) == 0 ||
        ugpu_host_reply(&r, 0, NULL, 0, NULL, 17) == 0 ||
        ugpu_host_reply(&r, 0, NULL, 0, NULL, 1) == 0) {
        fprintf(stderr, "FAIL[T1]: ugpu_host_reply accepted invalid nfds\n");
        a->fail = 2;
        ugpu_ring_close(&r);
        return NULL;
    }

    int done_fd_rounds = 0;
    for (;;) {
        uproot_gpu_pkt_t hdr;
        const uint8_t *payload = NULL;
        uint32_t next_head = 0;
        int rc = ugpu_host_next_pkt_snap(&r, &hdr, &payload, &next_head);
        if (rc <= 0) break;
        uint32_t op = hdr.opcode_flags & UGPU_OP_MASK;
        ugpu_host_consume(&r, next_head, 1);

        if (op == UGPU_OP_PING) {
            uint32_t v = 0x11223344U;
            if (ugpu_host_reply(&r, 0, &v, sizeof(v), NULL, 0) != 0) {
                a->fail = 3;
                break;
            }
        } else if (op == UGPU_OP_GET_CAPS) {
            /* Reply with 1 FD; guest will test non-blocking immediate recv upon seq wake */
            int pfd[2];
            if (pipe(pfd) != 0) { a->fail = 4; break; }
            uint32_t tag_val = (uint32_t)(0xA000U + done_fd_rounds);
            int rep_rc = ugpu_host_reply(&r, 0, &tag_val, sizeof(tag_val), &pfd[0], 1);
            close(pfd[0]);
            close(pfd[1]);
            if (rep_rc != 0) { a->fail = 5; break; }
            done_fd_rounds++;
        } else if (op == UGPU_OP_QUIT) {
            (void)ugpu_host_reply(&r, 0, NULL, 0, NULL, 0);
            break;
        }
    }
    ugpu_ring_close(&r);
    return NULL;
}

static int test_ring_h2c_seq_and_fd_order(void) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;

    t1_host_arg_t ha = { sp[0], 40, 0 };
    pthread_t thr;
    if (pthread_create(&thr, NULL, t1_host_thr, &ha) != 0) {
        close(sp[0]); close(sp[1]);
        return -1;
    }

    ugpu_ring_t g;
    ugpu_handshake_t hs;
    if (ugpu_ring_connect_guest(&g, sp[1], &hs) != 0) {
        fprintf(stderr, "FAIL[T1]: ugpu_ring_connect_guest failed\n");
        close(sp[1]);
        pthread_join(thr, NULL);
        return -1;
    }

    /* 1. Verify ring memfd is shrink-sealed on Linux >= 3.17 */
    int seals = fcntl(g.ring_fd, F_GET_SEALS);
    if (seals >= 0) {
        if (!(seals & F_SEAL_SHRINK)) {
            fprintf(stderr, "FAIL[T1a]: ring_fd missing F_SEAL_SHRINK (seals=0x%x)\n", seals);
            ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
        }
        if (ftruncate(g.ring_fd, 0) == 0 || errno != EPERM) {
            fprintf(stderr, "FAIL[T1b]: ftruncate(ring_fd, 0) was not blocked by F_SEAL_SHRINK\n");
            ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
        }
    }

    /* 2. Normal PING #1 -> h2c_seq must become 1 */
    const void *rep = NULL;
    uint32_t rlen = 0;
    if (ugpu_guest_call_sync(&g, UGPU_OP_PING, 0U, NULL, 0U, NULL, 0,
                             &rep, &rlen, NULL, 0, NULL) != 0 ||
        atomic_load_explicit(&g.hdr->h2c_seq, memory_order_acquire) != 1U) {
        fprintf(stderr, "FAIL[T1c]: initial PING failed or seq != 1\n");
        ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
    }

    /* 3. Guest corrupts SHM h2c_seq to 0x12340000; host MUST advance its private seq -> 2! */
    atomic_store_explicit(&g.hdr->h2c_seq, 0x12340000U, memory_order_release);
    uint32_t nt = 0;
    void *dst = ugpu_c2h_begin(&g, UGPU_OP_PING, 0U, UGPU_FLAG_SYNC, &nt);
    if (!dst) {
        fprintf(stderr, "FAIL[T1d]: c2h_begin failed\n");
        ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
    }
    ugpu_c2h_commit(&g, nt, 1);

    uint64_t t0 = ugpu_now_ns();
    uint32_t obs = 0x12340000U;
    while ((obs = atomic_load_explicit(&g.hdr->h2c_seq, memory_order_acquire)) == 0x12340000U) {
        if (ugpu_now_ns() - t0 > 2000000000ULL) break;
        usleep(50);
    }
    if (obs != 2U) {
        fprintf(stderr, "FAIL[T1e]: host read untrusted SHM h2c_seq! observed=0x%x expected=2\n", obs);
        ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
    }
    g.last_seq = 2U;

    /* 4. FD-before-seq ordering stress: non-blocking MSG_DONTWAIT immediately upon h2c_seq wake */
    for (int i = 0; i < ha.fd_rounds; i++) {
        uint32_t exp_seq = g.last_seq + 1U;
        uint32_t tail = 0;
        if (!ugpu_c2h_begin(&g, UGPU_OP_GET_CAPS, 0U, UGPU_FLAG_SYNC, &tail)) {
            fprintf(stderr, "FAIL[T1f]: c2h_begin round %d\n", i);
            ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
        }
        ugpu_c2h_commit(&g, tail, 1);
        uint64_t wt0 = ugpu_now_ns();
        while (atomic_load_explicit(&g.hdr->h2c_seq, memory_order_acquire) != exp_seq) {
            if (ugpu_now_ns() - wt0 > 2000000000ULL) {
                fprintf(stderr, "FAIL[T1g]: timeout waiting seq %u\n", exp_seq);
                ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
            }
        }
        g.last_seq = exp_seq;

        /* Immediately issue non-blocking recvmsg: FD MUST already be queued in kernel! */
        uint8_t tag = 0;
        struct iovec iov = { &tag, 1 };
        char cbuf[CMSG_SPACE(sizeof(int) * 4)];
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        ssize_t rn = recvmsg(g.sock_fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (rn != 1 || tag != 0xA5U) {
            fprintf(stderr, "FAIL[T1h]: FD race at round %d! recvmsg(MSG_DONTWAIT) rn=%zd errno=%d tag=0x%x\n",
                    i, rn, errno, tag);
            ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
        }
        int got_fd = -1;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                memcpy(&got_fd, CMSG_DATA(cm), sizeof(int));
            }
        }
        if (got_fd < 0) {
            fprintf(stderr, "FAIL[T1i]: missing SCM_RIGHTS FD at round %d\n", i);
            ugpu_ring_close(&g); pthread_join(thr, NULL); return -1;
        }
        close(got_fd);
    }

    (void)ugpu_guest_call_sync(&g, UGPU_OP_QUIT, 0U, NULL, 0U, NULL, 0,
                               &rep, &rlen, NULL, 0, NULL);
    ugpu_ring_close(&g);
    pthread_join(thr, NULL);
    if (ha.fail != 0) {
        fprintf(stderr, "FAIL[T1j]: host thread reported fail=%d\n", ha.fail);
        return -1;
    }
    printf("  [T1 ring_h2c_seq_and_fd_order] PASS (private_seq=2, fd_order=%d/%d 0-race, seal=OK)\n",
           ha.fd_rounds, ha.fd_rounds);
    return 0;
}

/* ---- T2: Ring c2h_begin wrap & ugpu_ring_connect_guest overflow/seal checks ---- */

static int send_crafted_handshake_ex(uint32_t c2h_off, uint32_t c2h_cap,
                                     uint32_t h2c_off, uint32_t h2c_cap,
                                     uint32_t bulk_off, uint32_t bulk_cap,
                                     uint32_t init_head, uint32_t init_tail,
                                     int seal_ring) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;

    int mfd = -1;
    if (seal_ring) {
        mfd = ugpu_create_memfd("crafted_ring", UGPU_RING_TOTAL_SIZE);
    } else {
        mfd = (int)syscall(__NR_memfd_create, "unsealed_ring", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (mfd >= 0 && ftruncate(mfd, UGPU_RING_TOTAL_SIZE) != 0) { close(mfd); mfd = -1; }
    }
    int kefd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int defd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (mfd < 0 || kefd < 0 || defd < 0) {
        if (mfd >= 0) close(mfd);
        if (kefd >= 0) close(kefd);
        if (defd >= 0) close(defd);
        close(sp[0]); close(sp[1]);
        return -1;
    }

    uproot_gpu_ring_hdr_t *hdr = mmap(NULL, UGPU_RING_TOTAL_SIZE, PROT_READ | PROT_WRITE,
                                      MAP_SHARED, mfd, 0);
    if (hdr == MAP_FAILED) {
        close(mfd); close(kefd); close(defd); close(sp[0]); close(sp[1]);
        return -1;
    }
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = UPROOT_GPU_MAGIC;
    hdr->version = UPROOT_GPU_PROTO_VER;
    hdr->total_size = UGPU_RING_TOTAL_SIZE;
    hdr->c2h_off = c2h_off;
    hdr->c2h_cap = c2h_cap;
    hdr->h2c_off = h2c_off;
    hdr->h2c_cap = h2c_cap;
    hdr->bulk_off = bulk_off;
    hdr->bulk_cap = bulk_cap;
    atomic_store_explicit(&hdr->c2h_head, init_head, memory_order_release);
    atomic_store_explicit(&hdr->c2h_tail, init_tail, memory_order_release);
    munmap(hdr, UGPU_RING_TOTAL_SIZE);

    ugpu_handshake_t hs;
    memset(&hs, 0, sizeof(hs));
    hs.magic = UPROOT_GPU_MAGIC;
    hs.version = UPROOT_GPU_PROTO_VER;
    hs.total_size = UGPU_RING_TOTAL_SIZE;
    int fds[3] = { mfd, kefd, defd };
    (void)ugpu_send_fds(sp[0], &hs, sizeof(hs), fds, 3);
    close(mfd); close(kefd); close(defd); close(sp[0]);

    ugpu_ring_t g;
    ugpu_handshake_t out_hs;
    int rc = ugpu_ring_connect_guest(&g, sp[1], &out_hs);
    if (rc == 0) ugpu_ring_close(&g);
    return rc;
}

static int send_crafted_handshake(uint32_t c2h_off, uint32_t c2h_cap,
                                  uint32_t h2c_off, uint32_t h2c_cap,
                                  uint32_t bulk_off, uint32_t bulk_cap,
                                  int seal_ring) {
    return send_crafted_handshake_ex(c2h_off, c2h_cap, h2c_off, h2c_cap,
                                     bulk_off, bulk_cap, 0U, 0U, seal_ring);
}

static int test_ring_wrap_and_handshake(void) {
    /* 1. ugpu_c2h_begin 32-bit UGPU_ALIGN8 wraparound + defensive alignment guard */
    ugpu_ring_t fake;
    uproot_gpu_ring_hdr_t hdr;
    struct {
        uint8_t c2h[4096];
        uint8_t guard[64];
    } arena;
    memset(&fake, 0, sizeof(fake));
    memset(&hdr, 0, sizeof(hdr));
    memset(arena.c2h, 0, sizeof(arena.c2h));
    memset(arena.guard, 0xAA, sizeof(arena.guard));
    fake.sock_fd = -1;
    fake.ring_fd = -1;
    fake.kick_efd = -1;
    fake.done_efd = -1;
    fake.hdr = &hdr;
    fake.c2h_buf = arena.c2h;
    fake.c2h_cap = sizeof(arena.c2h);

    const uint32_t wrap_lens[4] = { 0xFFFFFFF9U, 0xFFFFFFFCU, 0xFFFFFFFEU, 0xFFFFFFFFU };
    for (int i = 0; i < 4; i++) {
        uint32_t nt = 0;
        void *p = ugpu_c2h_begin(&fake, UGPU_OP_NOP, wrap_lens[i], 0U, &nt);
        if (p != NULL) {
            fprintf(stderr, "FAIL[T2a]: ugpu_c2h_begin accepted wrap payload_len=0x%x!\n", wrap_lens[i]);
            return -1;
        }
    }

    /* Defensive alignment guard in ugpu_c2h_begin: misaligned local_tail near end must not OOB-write */
    const uint32_t bad_tails[3] = { 4092U, 4093U, 4095U };
    for (int i = 0; i < 3; i++) {
        uint32_t nt = 0;
        fake.peer_dead = 0;
        fake.local_tail = bad_tails[i];
        atomic_store_explicit(&hdr.c2h_head, bad_tails[i], memory_order_release);
        void *p = ugpu_c2h_begin(&fake, UGPU_OP_PING, 16U, 0U, &nt);
        if (p != NULL) {
            fprintf(stderr, "FAIL[T2a2]: ugpu_c2h_begin accepted misaligned local_tail=%u!\n", bad_tails[i]);
            return -1;
        }
        for (size_t g = 0; g < sizeof(arena.guard); g++) {
            if (arena.guard[g] != 0xAAU) {
                fprintf(stderr, "FAIL[T2a3]: ugpu_c2h_begin OOB-wrote guard[%zu]=0x%02x for tail=%u!\n",
                        g, arena.guard[g], bad_tails[i]);
                return -1;
            }
        }
    }

    /* 2. Handshake c2h_off + c2h_cap 32-bit wrap */
    if (send_crafted_handshake(0xFFFFFF00U, 0x200U, UGPU_H2C_OFF, UGPU_H2C_CAP,
                               UGPU_BULK_OFF, UGPU_BULK_CAP, 1) == 0) {
        fprintf(stderr, "FAIL[T2b]: ugpu_ring_connect_guest accepted wrapped c2h_off+c2h_cap!\n");
        return -1;
    }
    /* 3. Handshake h2c_off + h2c_cap 32-bit wrap */
    if (send_crafted_handshake(UGPU_C2H_OFF, UGPU_C2H_CAP, 0xFFFFFF00U, 0x200U,
                               UGPU_BULK_OFF, UGPU_BULK_CAP, 1) == 0) {
        fprintf(stderr, "FAIL[T2c]: ugpu_ring_connect_guest accepted wrapped h2c_off+h2c_cap!\n");
        return -1;
    }
    /* 4. Handshake non-power-of-two c2h_cap */
    if (send_crafted_handshake(UGPU_C2H_OFF, 4096U + 64U, UGPU_H2C_OFF, UGPU_H2C_CAP,
                               UGPU_BULK_OFF, UGPU_BULK_CAP, 1) == 0) {
        fprintf(stderr, "FAIL[T2d]: ugpu_ring_connect_guest accepted non-pow2 c2h_cap!\n");
        return -1;
    }
    /* 5. Handshake c2h_off overlapping ring header (< UGPU_RING_HDR_SIZE) */
    if (send_crafted_handshake(0U, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                               UGPU_BULK_OFF, UGPU_BULK_CAP, 1) == 0) {
        fprintf(stderr, "FAIL[T2e]: ugpu_ring_connect_guest accepted c2h_off=0 overlapping header!\n");
        return -1;
    }
    /* 6. Unsealed memfd handshake rejected when F_GET_SEALS supported */
    int probe_mfd = (int)syscall(__NR_memfd_create, "seal_probe", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (probe_mfd >= 0) {
        int s = fcntl(probe_mfd, F_GET_SEALS);
        close(probe_mfd);
        if (s >= 0) {
            if (send_crafted_handshake(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                                       UGPU_BULK_OFF, UGPU_BULK_CAP, 0) == 0) {
                fprintf(stderr, "FAIL[T2f]: ugpu_ring_connect_guest accepted unsealed ring memfd!\n");
                return -1;
            }
        }
    }
    /* 7. Misaligned initial c2h_tail / c2h_head and out-of-range unread span */
    if (send_crafted_handshake_ex(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                                  UGPU_BULK_OFF, UGPU_BULK_CAP,
                                  UGPU_C2H_CAP - 4U, UGPU_C2H_CAP - 4U, 1) == 0) {
        fprintf(stderr, "FAIL[T2g]: ugpu_ring_connect_guest accepted 4B-misaligned c2h_tail!\n");
        return -1;
    }
    if (send_crafted_handshake_ex(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                                  UGPU_BULK_OFF, UGPU_BULK_CAP,
                                  UGPU_C2H_CAP - 3U, UGPU_C2H_CAP - 3U, 1) == 0) {
        fprintf(stderr, "FAIL[T2h]: ugpu_ring_connect_guest accepted 3B-misaligned c2h_tail!\n");
        return -1;
    }
    if (send_crafted_handshake_ex(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                                  UGPU_BULK_OFF, UGPU_BULK_CAP,
                                  4U, 8U, 1) == 0) {
        fprintf(stderr, "FAIL[T2i]: ugpu_ring_connect_guest accepted misaligned c2h_head!\n");
        return -1;
    }
    if (send_crafted_handshake_ex(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                                  UGPU_BULK_OFF, UGPU_BULK_CAP,
                                  0U, UGPU_C2H_CAP + 8U, 1) == 0) {
        fprintf(stderr, "FAIL[T2j]: ugpu_ring_connect_guest accepted (tail-head) > c2h_cap!\n");
        return -1;
    }
    /* 8. Zero h2c_cap and overlapping arenas [c2h]/[h2c]/[bulk] */
    if (send_crafted_handshake(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, 0U,
                               UGPU_BULK_OFF, UGPU_BULK_CAP, 1) == 0) {
        fprintf(stderr, "FAIL[T2k]: ugpu_ring_connect_guest accepted h2c_cap=0!\n");
        return -1;
    }
    if (send_crafted_handshake(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_C2H_OFF, UGPU_H2C_CAP,
                               UGPU_BULK_OFF, UGPU_BULK_CAP, 1) == 0) {
        fprintf(stderr, "FAIL[T2l]: ugpu_ring_connect_guest accepted overlapping c2h/h2c!\n");
        return -1;
    }
    if (send_crafted_handshake(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                               UGPU_C2H_OFF + 4096U, 4096U, 1) == 0) {
        fprintf(stderr, "FAIL[T2m]: ugpu_ring_connect_guest accepted overlapping c2h/bulk!\n");
        return -1;
    }
    if (send_crafted_handshake(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                               UGPU_H2C_OFF + 4096U, 4096U, 1) == 0) {
        fprintf(stderr, "FAIL[T2n]: ugpu_ring_connect_guest accepted overlapping h2c/bulk!\n");
        return -1;
    }
    /* 9. Positive control: valid aligned non-overlapping ring handshake MUST succeed */
    if (send_crafted_handshake_ex(UGPU_C2H_OFF, UGPU_C2H_CAP, UGPU_H2C_OFF, UGPU_H2C_CAP,
                                  UGPU_BULK_OFF, UGPU_BULK_CAP, 64U, 128U, 1) != 0) {
        fprintf(stderr, "FAIL[T2o]: ugpu_ring_connect_guest rejected valid aligned handshake!\n");
        return -1;
    }

    printf("  [T2 ring_wrap_and_handshake] PASS (c2h_wrap=4/4, c2h_align=3/3, hdr/align/overlap/seal=13/13 rejected, valid=OK)\n");
    return 0;
}

/* ---- T3: soc_bypass ELF64 & ELF32 integer-wrap & unterminated strtab ---- */

static int run_in_fork_expect_zero(int (*fn)(void)) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int rc = fn();
        _exit(rc == 0 ? 0 : 1);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (!WIFEXITED(st)) {
        fprintf(stderr, "  child crashed with signal %d!\n", WTERMSIG(st));
        return -1;
    }
    return WEXITSTATUS(st) == 0 ? 0 : -1;
}

static int child_elf64_sh_wrap(void) {
    uint8_t buf[4096];
    memset(buf, 0, sizeof(buf));
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    eh->e_ident[EI_MAG0] = ELFMAG0; eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2; eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_type = ET_DYN;
    eh->e_machine = expected_elf_machine();
    eh->e_shoff = 128;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = 3;
    eh->e_shstrndx = 1;

    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + 128);
    /* Section 1: wrapped sh_offset + sh_size == 15 <= 4096 */
    sh[1].sh_type = SHT_STRTAB;
    sh[1].sh_offset = UINT64_MAX - 16ULL;
    sh[1].sh_size = 32ULL;
    /* Section 2: SHT_DYNAMIC linked to wrapped strtab */
    sh[2].sh_type = SHT_DYNAMIC;
    sh[2].sh_link = 1;
    sh[2].sh_offset = 512;
    sh[2].sh_size = sizeof(Elf64_Dyn) * 2;
    Elf64_Dyn *dyn = (Elf64_Dyn *)(buf + 512);
    dyn[0].d_tag = DT_NEEDED;
    dyn[0].d_un.d_val = 0;
    dyn[1].d_tag = DT_NULL;

    char reason[128] = {0};
    int ok = verify_elf64_icd(buf, sizeof(buf), UGPU_LIBC_GLIBC, "/dev/mali0", reason, sizeof(reason));
    return ok == 0 ? 0 : -1;
}

static int child_elf64_unterminated_strtab(void) {
    /* Place an exact 4096-byte mmap followed by a PROT_NONE guard page! */
    long pg = sysconf(_SC_PAGESIZE);
    if (pg < 4096) pg = 4096;
    uint8_t *area = mmap(NULL, (size_t)pg * 2U, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return -1;
    if (mprotect(area + pg, (size_t)pg, PROT_NONE) != 0) {
        munmap(area, (size_t)pg * 2U);
        return -1;
    }
    memset(area, 0, (size_t)pg);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)area;
    eh->e_ident[EI_MAG0] = ELFMAG0; eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2; eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_type = ET_DYN;
    eh->e_machine = expected_elf_machine();
    eh->e_shoff = 128;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = 3;
    eh->e_shstrndx = 1;

    /* Unterminated strtab fills the final 64 bytes right up to PROT_NONE guard page */
    size_t st_off = (size_t)pg - 64U;
    memset(area + st_off, 'A', 64U);

    Elf64_Shdr *sh = (Elf64_Shdr *)(area + 128);
    sh[1].sh_type = SHT_STRTAB;
    sh[1].sh_offset = st_off;
    sh[1].sh_size = 64U;
    sh[2].sh_type = SHT_DYNSYM;
    sh[2].sh_link = 1;
    sh[2].sh_offset = 512;
    sh[2].sh_size = sizeof(Elf64_Sym);
    Elf64_Sym *sym = (Elf64_Sym *)(area + 512);
    sym[0].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    sym[0].st_shndx = 1;
    sym[0].st_name = 0;

    char reason[128] = {0};
    int ok = verify_elf64_icd(area, (size_t)pg, UGPU_LIBC_GLIBC, "/dev/mali0", reason, sizeof(reason));
    munmap(area, (size_t)pg * 2U);
    return ok == 0 ? 0 : -1;
}

static int child_elf64_pt_dyn_unterminated_and_wrap(void) {
    long pg = sysconf(_SC_PAGESIZE);
    if (pg < 4096) pg = 4096;
    uint8_t *area = mmap(NULL, (size_t)pg * 2U, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return -1;
    if (mprotect(area + pg, (size_t)pg, PROT_NONE) != 0) {
        munmap(area, (size_t)pg * 2U);
        return -1;
    }
    memset(area, 0, (size_t)pg);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)area;
    eh->e_ident[EI_MAG0] = ELFMAG0; eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2; eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_type = ET_DYN;
    eh->e_machine = expected_elf_machine();
    eh->e_phoff = 128;
    eh->e_phentsize = sizeof(Elf64_Phdr);
    eh->e_phnum = 2;

    size_t st_off = (size_t)pg - 64U;
    memset(area + st_off, 'B', 64U);

    Elf64_Phdr *ph = (Elf64_Phdr *)(area + 128);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R;
    ph[0].p_offset = 0;
    ph[0].p_vaddr = 0;
    ph[0].p_filesz = (uint64_t)pg;
    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_offset = 512;
    ph[1].p_filesz = sizeof(Elf64_Dyn) * 4;

    Elf64_Dyn *dyn = (Elf64_Dyn *)(area + 512);
    dyn[0].d_tag = DT_STRTAB; dyn[0].d_un.d_ptr = st_off;
    dyn[1].d_tag = DT_STRSZ;  dyn[1].d_un.d_val = 64;
    dyn[2].d_tag = DT_NEEDED; dyn[2].d_un.d_val = 0;
    dyn[3].d_tag = DT_NULL;

    char reason[128] = {0};
    int ok = verify_elf64_icd(area, (size_t)pg, UGPU_LIBC_GLIBC, "/dev/mali0", reason, sizeof(reason));
    munmap(area, (size_t)pg * 2U);
    return ok == 0 ? 0 : -1;
}

static int child_elf32_unterminated_strtab(void) {
    long pg = sysconf(_SC_PAGESIZE);
    if (pg < 4096) pg = 4096;
    uint8_t *area = mmap(NULL, (size_t)pg * 2U, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return -1;
    if (mprotect(area + pg, (size_t)pg, PROT_NONE) != 0) {
        munmap(area, (size_t)pg * 2U);
        return -1;
    }
    memset(area, 0, (size_t)pg);
    Elf32_Ehdr *eh = (Elf32_Ehdr *)area;
    eh->e_ident[EI_MAG0] = ELFMAG0; eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2; eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS32;
    eh->e_type = ET_DYN;
    eh->e_machine = expected_elf_machine();
    eh->e_shoff = 128;
    eh->e_shentsize = sizeof(Elf32_Shdr);
    eh->e_shnum = 3;
    eh->e_shstrndx = 1;

    size_t st_off = (size_t)pg - 64U;
    memset(area + st_off, 'C', 64U);

    Elf32_Shdr *sh = (Elf32_Shdr *)(area + 128);
    sh[1].sh_type = SHT_STRTAB;
    sh[1].sh_offset = (Elf32_Off)st_off;
    sh[1].sh_size = 64U;
    sh[2].sh_type = SHT_DYNSYM;
    sh[2].sh_link = 1;
    sh[2].sh_offset = 512;
    sh[2].sh_size = sizeof(Elf32_Sym);
    Elf32_Sym *sym = (Elf32_Sym *)(area + 512);
    sym[0].st_info = ELF32_ST_INFO(STB_GLOBAL, STT_FUNC);
    sym[0].st_shndx = 1;
    sym[0].st_name = 0;

    char reason[128] = {0};
    int ok = verify_elf32_icd(area, (size_t)pg, UGPU_LIBC_GLIBC, "/dev/mali0", reason, sizeof(reason));
    munmap(area, (size_t)pg * 2U);
    return ok == 0 ? 0 : -1;
}

/* Build a minimal valid ELF64 ICD file that passes ugpu_verify_bypass_icd() */
static int write_valid_elf64_icd(const char *path, const char *marker) {
    uint8_t buf[4096];
    memset(buf, 0, sizeof(buf));
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    eh->e_ident[EI_MAG0] = ELFMAG0; eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2; eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_ident[EI_DATA] = ELFDATA2LSB;
    eh->e_ident[EI_VERSION] = EV_CURRENT;
    eh->e_type = ET_DYN;
    eh->e_machine = expected_elf_machine();
    eh->e_version = EV_CURRENT;
    eh->e_shoff = 128;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = 6;
    eh->e_shstrndx = 1;

    /* shstr at 1024 */
    size_t shstr_off = 1024;
    memcpy(buf + shstr_off + 1, ".shstrtab", 10);
    memcpy(buf + shstr_off + 16, ".rodata", 8);

    /* dynstr at 1280 */
    size_t dynstr_off = 1280;
    memcpy(buf + dynstr_off + 1, "libc.so.6", 10);
    memcpy(buf + dynstr_off + 16, "vk_icdGetInstanceProcAddr", 26);

    /* dynamic at 1536 */
    size_t dyn_off = 1536;
    Elf64_Dyn *dyn = (Elf64_Dyn *)(buf + dyn_off);
    dyn[0].d_tag = DT_NEEDED; dyn[0].d_un.d_val = 1;
    dyn[1].d_tag = DT_NULL;

    /* dynsym at 1792 */
    size_t sym_off = 1792;
    Elf64_Sym *sym = (Elf64_Sym *)(buf + sym_off);
    sym[1].st_name = 16;
    sym[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    sym[1].st_shndx = 5;

    /* rodata at 2048 */
    size_t ro_off = 2048;
    size_t mlen = strlen(marker) + 1U;
    memcpy(buf + ro_off, marker, mlen);

    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + 128);
    sh[1].sh_name = 1;  sh[1].sh_type = SHT_STRTAB;  sh[1].sh_offset = shstr_off;  sh[1].sh_size = 64;
    sh[2].sh_name = 0;  sh[2].sh_type = SHT_STRTAB;  sh[2].sh_offset = dynstr_off; sh[2].sh_size = 64;
    sh[3].sh_name = 0;  sh[3].sh_type = SHT_DYNAMIC; sh[3].sh_offset = dyn_off;    sh[3].sh_size = sizeof(Elf64_Dyn) * 2; sh[3].sh_link = 2;
    sh[4].sh_name = 0;  sh[4].sh_type = SHT_DYNSYM;  sh[4].sh_offset = sym_off;    sh[4].sh_size = sizeof(Elf64_Sym) * 2; sh[4].sh_link = 2;
    sh[5].sh_name = 16; sh[5].sh_type = SHT_PROGBITS; sh[5].sh_offset = ro_off;    sh[5].sh_size = 64;

    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    if (fwrite(buf, 1, sizeof(buf), fp) != sizeof(buf)) { fclose(fp); return -1; }
    fclose(fp);
    return 0;
}

static int test_soc_bypass_elf_bounds(void) {
    if (run_in_fork_expect_zero(child_elf64_sh_wrap) != 0) {
        fprintf(stderr, "FAIL[T3a]: ELF64 sh_offset+sh_size integer wrap crashed or succeeded!\n");
        return -1;
    }
    if (run_in_fork_expect_zero(child_elf64_unterminated_strtab) != 0) {
        fprintf(stderr, "FAIL[T3b]: ELF64 unterminated strtab crashed (OOB read past page)!\n");
        return -1;
    }
    if (run_in_fork_expect_zero(child_elf64_pt_dyn_unterminated_and_wrap) != 0) {
        fprintf(stderr, "FAIL[T3c]: ELF64 PT_DYNAMIC unterminated strtab crashed!\n");
        return -1;
    }
    if (run_in_fork_expect_zero(child_elf32_unterminated_strtab) != 0) {
        fprintf(stderr, "FAIL[T3d]: ELF32 unterminated strtab crashed!\n");
        return -1;
    }
    /* Positive control: valid ELF64 ICD must pass */
    char valid_so[PATH_MAX];
    snprintf(valid_so, sizeof(valid_so), "%s/valid_panvk.so", g_tmpdir);
    if (write_valid_elf64_icd(valid_so, "/dev/mali0") != 0) return -1;
    char reason[160] = {0};
    if (!ugpu_verify_bypass_icd(valid_so, UGPU_LIBC_GLIBC, "/dev/mali0", reason, sizeof(reason))) {
        fprintf(stderr, "FAIL[T3e]: valid ELF64 ICD rejected unexpectedly: %s\n", reason);
        return -1;
    }
    printf("  [T3 soc_bypass_elf_bounds] PASS (wrap/unterm=4/4 safe, valid_elf64=OK)\n");
    return 0;
}

static int mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_text_file(const char *path, const char *txt) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    size_t len = strlen(txt);
    if (fwrite(txt, 1, len, fp) != len) { fclose(fp); return -1; }
    fclose(fp);
    return 0;
}

static int test_soc_bypass_path_containment(void) {
    char rootfs[PATH_MAX], outside_so[PATH_MAX], icd_dir[PATH_MAX], lib_dir[PATH_MAX];
    char json_path[PATH_MAX], real_so[PATH_MAX], sym_escape[PATH_MAX], sym_local[PATH_MAX];
    char out_host[PATH_MAX];

    snprintf(rootfs, sizeof(rootfs), "%s/rootfs", g_tmpdir);
    snprintf(outside_so, sizeof(outside_so), "%s/evil_outside.so", g_tmpdir);
    snprintf(icd_dir, sizeof(icd_dir), "%s/usr/share/vulkan/icd.d", rootfs);
    snprintf(lib_dir, sizeof(lib_dir), "%s/usr/lib", rootfs);
    if (mkdir_p(icd_dir) != 0 || mkdir_p(lib_dir) != 0) return -1;
    if (write_valid_elf64_icd(outside_so, "/dev/mali0") != 0) return -1;

    /* Case 1: Absolute traversal "/../evil_outside.so" */
    if (resolve_guest_file(rootfs, NULL, "/../evil_outside.so", out_host, sizeof(out_host)) != 0) {
        fprintf(stderr, "FAIL[T4a]: resolve_guest_file allowed '..' escape -> %s!\n", out_host);
        return -1;
    }

    /* Case 2: Relative traversal "../../evil_outside.so" via resolve_guest_icd_lib */
    if (resolve_guest_icd_lib(rootfs, NULL, "../../evil_outside.so", out_host, sizeof(out_host)) != 0) {
        fprintf(stderr, "FAIL[T4b]: resolve_guest_icd_lib allowed relative '..' escape -> %s!\n", out_host);
        return -1;
    }

    /* Case 3: Symlink inside rootfs pointing outside rootfs */
    snprintf(sym_escape, sizeof(sym_escape), "%s/libvulkan_panvk_escape.so", lib_dir);
    if (symlink(outside_so, sym_escape) != 0) return -1;
    if (resolve_guest_file(rootfs, NULL, "/usr/lib/libvulkan_panvk_escape.so", out_host, sizeof(out_host)) != 0) {
        fprintf(stderr, "FAIL[T4c]: resolve_guest_file followed symlink outside rootfs -> %s!\n", out_host);
        return -1;
    }

    /* Case 4: Full scan_guest_icd_dir with traversal library_path in JSON */
    snprintf(json_path, sizeof(json_path), "%s/panvk_icd.json", icd_dir);
    if (write_text_file(json_path,
                        "{\"ICD\":{\"library_path\":\"/usr/lib/../../../evil_outside.so\"}}\n") != 0)
        return -1;
    ugpu_bypass_result_t res;
    memset(&res, 0, sizeof(res));
    if (scan_guest_icd_dir(rootfs, NULL, rootfs, "/usr/share/vulkan/icd.d",
                           0, UGPU_LIBC_GLIBC, "/dev/mali0", 0, &res) != 0) {
        fprintf(stderr, "FAIL[T4d]: scan_guest_icd_dir accepted JSON traversal -> %s!\n", res.reason);
        return -1;
    }

    /* Case 5: Full scan_guest_icd_dir with symlink-escape library_path in JSON */
    if (write_text_file(json_path,
                        "{\"ICD\":{\"library_path\":\"/usr/lib/libvulkan_panvk_escape.so\"}}\n") != 0)
        return -1;
    memset(&res, 0, sizeof(res));
    if (scan_guest_icd_dir(rootfs, NULL, rootfs, "/usr/share/vulkan/icd.d",
                           0, UGPU_LIBC_GLIBC, "/dev/mali0", 0, &res) != 0) {
        fprintf(stderr, "FAIL[T4e]: scan_guest_icd_dir accepted symlink-escape .so -> %s!\n", res.reason);
        return -1;
    }

    /* Case 6 (Positive control): Valid in-rootfs relative symlink + regular .so MUST succeed */
    snprintf(real_so, sizeof(real_so), "%s/libvulkan_panvk.so.1", lib_dir);
    snprintf(sym_local, sizeof(sym_local), "%s/libvulkan_panvk.so", lib_dir);
    if (write_valid_elf64_icd(real_so, "/dev/mali0") != 0) return -1;
    if (symlink("libvulkan_panvk.so.1", sym_local) != 0) return -1;
    if (write_text_file(json_path,
                        "{\"ICD\":{\"library_path\":\"libvulkan_panvk.so\"}}\n") != 0)
        return -1;
    memset(&res, 0, sizeof(res));
    if (scan_guest_icd_dir(rootfs, NULL, rootfs, "/usr/share/vulkan/icd.d",
                           0, UGPU_LIBC_GLIBC, "/dev/mali0", 0, &res) == 0) {
        fprintf(stderr, "FAIL[T4f]: valid in-rootfs relative symlink ICD rejected: %s\n", res.reason);
        return -1;
    }

    printf("  [T4 soc_bypass_path_containment] PASS (escapes=5/5 blocked, valid_in_rootfs_symlink=OK)\n");
    return 0;
}

int main(void) {
    make_tmpdir();
    atexit(cleanup_tmpdir);
    printf("=== GPU Sidecar Hardening Unit Tests ===\n");
    if (test_ring_h2c_seq_and_fd_order() != 0) return 1;
    if (test_ring_wrap_and_handshake() != 0) return 1;
    if (test_soc_bypass_elf_bounds() != 0) return 1;
    if (test_soc_bypass_path_containment() != 0) return 1;
    printf("ALL GPU SIDECAR HARDENING TESTS PASSED!\n");
    return 0;
}
