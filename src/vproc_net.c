/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * vproc_net.c - Filtered /proc/net/unix virtualization
 *
 * Streams host /proc/net/unix line-by-line, stripping our container's
 * abstract socket prefix (@td<8hex>:), translating guest rootfs socket
 * paths via vfs_host_to_virtual(), and hiding host/internal sockets.
 * Falls back to the standard Linux header when host /proc/net/unix is
 * unreadable (e.g. Android 14 SELinux -EACCES/-EPERM).
 * ========================================================================= */

#include "vproc_internal.h"

static const char k_proc_net_unix_hdr[] =
    "Num       RefCount Protocol Flags    Type St Inode Path\n";

/* Mirror vnet_abstract_prefix() ("td<8hex>:") without cross-TU coupling. */
static void vproc_net_abstract_prefix(char out[12]) {
    static const char hex[] = "0123456789abcdef";
    uint32_t h = 0x811c9dc5U;
    const uint8_t *p;
    for (p = (const uint8_t *)g_state.cfg.rootfs; *p != 0U; p++) {
        h ^= (uint32_t)(*p);
        h *= 0x01000193U;
    }
    for (p = (const uint8_t *)g_state.cfg.sock_dir; *p != 0U; p++) {
        h ^= (uint32_t)(*p);
        h *= 0x01000193U;
    }
    uint32_t vip = g_state.cfg.virt_ip_be;
    for (int i = 0; i < 4; i++) {
        h ^= (vip >> (i * 8)) & 0xffU;
        h *= 0x01000193U;
    }
    out[0] = 't';
    out[1] = 'd';
    for (int i = 7; i >= 0; i--) {
        out[2 + i] = hex[h & 0xfU];
        h >>= 4;
    }
    out[10] = ':';
    out[11] = '\0';
}

static void vproc_net_unix_emit_line(
    vproc_outbuf_t *ob,
    char           *line,
    size_t          llen,
    char           *vbuf,
    size_t          vbuf_cap,
    const char      abs_pfx[12]
) {
    size_t clen = llen;
    int has_nl = 0;
    if (clen > 0U && line[clen - 1U] == '\n') {
        clen--;
        has_nl = 1;
    }
    if (clen >= 3U && u_memcmp(line, "Num", 3U) == 0) {
        vproc_outbuf_write_internal(ob, line, llen);
        return;
    }

    /* Columns 1..7: Num RefCount Protocol Flags Type St Inode */
    size_t i = 0U;
    for (int col = 0; col < 7; col++) {
        while (i < clen && (line[i] == ' ' || line[i] == '\t')) {
            i++;
        }
        if (i >= clen) {
            break;
        }
        while (i < clen && line[i] != ' ' && line[i] != '\t') {
            i++;
        }
    }
    while (i < clen && (line[i] == ' ' || line[i] == '\t')) {
        i++;
    }

    /* Unnamed AF_UNIX sockets (socketpair / unbound clients) have no path column. */
    if (i >= clen) {
        vproc_outbuf_write_internal(ob, line, llen);
        return;
    }

    char end_saved = line[clen];
    line[clen] = '\0';
    const char *path = line + i;
    size_t plen = clen - i;

    if (path[0] == '@') {
        /* Only expose abstract sockets belonging to this container's namespace. */
        if (plen > 12U && u_memcmp(path + 1, abs_pfx, 11U) == 0) {
            vproc_outbuf_write_internal(ob, line, i);
            vproc_outbuf_write_internal(ob, "@", 1U);
            vproc_outbuf_write_internal(ob, path + 12, plen - 12U);
            if (has_nl) {
                vproc_outbuf_write_internal(ob, "\n", 1U);
            }
        }
        line[clen] = end_saved;
        return;
    }

    if (path[0] == '/') {
        if (!vfs_is_internal_runtime_host_path(path) &&
            !vproc_str_contains_internal(path, "/.tdmemfd_vp_") &&
            !vproc_str_contains_internal(path, "/.uproot_") &&
            !vproc_str_contains_internal(path, "/.vown.bin")) {
            size_t half = (g_state.virt_chroot_active && g_state.virt_chroot_len > 1U &&
                           vbuf_cap >= 32U) ? (vbuf_cap / 2U) : vbuf_cap;
            if (vfs_host_to_virtual(path, vbuf, half) == 0) {
                const char *emit_vp = vbuf;
                if (half < vbuf_cap) {
                    char *cbuf = vbuf + half;
                    if (vfs_vpath_confine_chroot_abs(vbuf, cbuf, vbuf_cap - half) == 0) {
                        emit_vp = cbuf;
                    } else {
                        emit_vp = NULL;
                    }
                }
                if (emit_vp != NULL) {
                    vproc_outbuf_write_internal(ob, line, i);
                    vproc_outbuf_write_internal(ob, emit_vp, u_strlen(emit_vp));
                    if (has_nl) {
                        vproc_outbuf_write_internal(ob, "\n", 1U);
                    }
                }
            }
        }
        line[clen] = end_saved;
        return;
    }

    line[clen] = end_saved;
}

__attribute__((noinline)) long vproc_synth_proc_net_unix(int flags) {
    long hfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)"/proc/net/unix",
                           U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
    if (hfd < 0) {
        return vproc_create_memfd_with_content_internal(
            "unix", k_proc_net_unix_hdr, sizeof(k_proc_net_unix_hdr) - 1U, flags
        );
    }

    long out_fd = vproc_create_empty_memfd_internal("unix", flags | U_O_CLOEXEC);
    if (out_fd < 0) {
        raw_syscall(U_NR_close, hfd, 0, 0, 0, 0, 0);
        return out_fd;
    }

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        raw_syscall(U_NR_close, hfd, 0, 0, 0, 0, 0);
        raw_syscall(U_NR_close, out_fd, 0, 0, 0, 0, 0);
        return -U_ENOMEM;
    }

    vproc_outbuf_t ob;
    ob.fd  = out_fd;
    ob.buf = sc->misc;
    ob.cap = sizeof(sc->misc);
    ob.len = 0U;
    ob.err = 0L;

    char abs_pfx[12];
    vproc_net_abstract_prefix(abs_pfx);

    char  *in_buf   = sc->path_a;
    char  *vbuf     = sc->path_b;
    size_t vbuf_cap = sizeof(sc->path_b);
    size_t in_len   = 0U;
    int    eof      = 0;
    int    saw_any  = 0;

    /* VERIFY-ON-DEVICE(desktop-linux,android-12): Android 14 SELinux denies
     * host /proc/net/unix with -EACCES, so the live socket-table streaming
     * loop below is exercised on desktop Linux / Android <= 12; line filtering
     * is directly unit-tested via vproc_net_unix_emit_line() in
     * tests/test_fallback_units.c. */
    while (!eof && ob.err == 0L) {
        if (in_len < sizeof(sc->path_a) - 1U) {
            long nr = raw_syscall(U_NR_read, hfd,
                                  (long)(uintptr_t)(in_buf + in_len),
                                  (long)(sizeof(sc->path_a) - 1U - in_len), 0, 0, 0);
            if (nr == -U_EINTR) {
                continue;
            }
            if (nr <= 0) {
                eof = 1;
            } else {
                in_len += (size_t)nr;
            }
        }
        size_t consumed = 0U;
        while (consumed < in_len && ob.err == 0L) {
            size_t nl = consumed;
            while (nl < in_len && in_buf[nl] != '\n') {
                nl++;
            }
            if (nl == in_len && !eof && in_len < sizeof(sc->path_a) - 1U) {
                break;
            }
            size_t llen = (nl < in_len) ? (nl - consumed + 1U) : (in_len - consumed);
            saw_any = 1;
            vproc_net_unix_emit_line(&ob, in_buf + consumed, llen, vbuf, vbuf_cap, abs_pfx);
            consumed += llen;
        }
        if (consumed > 0U && consumed < in_len) {
            u_memmove(in_buf, in_buf + consumed, in_len - consumed);
            in_len -= consumed;
        } else if (consumed >= in_len) {
            in_len = 0U;
        }
    }

    if (!saw_any && ob.err == 0L) {
        vproc_outbuf_write_internal(&ob, k_proc_net_unix_hdr, sizeof(k_proc_net_unix_hdr) - 1U);
    }
    vproc_outbuf_flush_internal(&ob);
    raw_syscall(U_NR_close, hfd, 0, 0, 0, 0, 0);
    long err = ob.err;
    ulexec_release_scratch(sc);

    if (err < 0L) {
        raw_syscall(U_NR_close, out_fd, 0, 0, 0, 0, 0);
        return err;
    }
    (void)vproc_fd_lseek_raw_internal((int)out_fd, 0, U_SEEK_SET);
    return vproc_reopen_memfd_with_flags_internal(out_fd, flags);
}

/* Verify that the parent /proc/<pid>[/task/<tid>] directory of host_net_unix_path
 * ("/proc/<pid>[/task/<tid>]/net/unix") actually exists on host, so dead PIDs/TIDs
 * return -ENOENT instead of a fabricated header. */
long vproc_net_unix_verify_proc_dir_internal(const char *host_net_unix_path) {
    if (!host_net_unix_path) {
        return -U_ENOENT;
    }
    size_t len = u_strlen(host_net_unix_path);
    if (len <= 9U || len >= 64U ||
        u_memcmp(host_net_unix_path + len - 9U, "/net/unix", 9U) != 0) {
        return -U_ENOENT;
    }
    char dir[64];
    u_memcpy(dir, host_net_unix_path, len - 9U);
    dir[len - 9U] = '\0';
    vproc_stat_t st;
    long sr = raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)dir,
                          (long)(uintptr_t)&st, 0, 0, 0);
    return (sr < 0) ? sr : 0L;
}

long vproc_net_unix_open_other_internal(const char *host_net_unix_path, int flags) {
    long vr = vproc_net_unix_verify_proc_dir_internal(host_net_unix_path);
    if (vr < 0) {
        return vr;
    }
    if (flags & U_O_DIRECTORY) {
        return -U_ENOTDIR;
    }
    if (!(flags & U_O_PATH)) {
        if ((flags & U_O_ACCMODE) != U_O_RDONLY || (flags & U_O_TRUNC)) {
            return -U_EACCES;
        }
        if ((flags & (U_O_CREAT | U_O_EXCL)) == (U_O_CREAT | U_O_EXCL)) {
            return -U_EEXIST;
        }
    }
    return vproc_synth_proc_net_unix(flags);
}
