/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/*
 * vfs_internal.h - Private VFS internal declarations shared between
 * vfs.c and vfs_inotify.c (NOT part of the public ulexec.h interface).
 */

#ifndef UPROOT_VFS_INTERNAL_H
#define UPROOT_VFS_INTERNAL_H

#include "ulexec.h"

/* File type masks from linux/stat.h */
#define VFS_S_IFMT            00170000U
#define VFS_S_IFDIR           00040000U
#define VFS_S_IFREG           00100000U
#define VFS_S_IFLNK           00120000U
#define VFS_S_IFSOCK          00140000U

#define VFS_UPHL_PATH_CAP     1024U

/* Route rootfs/upper_dir host-path stat syscalls relative to protected O_PATH dirfds. */
static inline long vfs_rel_newfstatat(const char *host_path, void *st, int flags) {
    int         dfd = U_AT_FDCWD;
    const char *rel = host_path;
    vfs_cache_host_rel(host_path, &dfd, &rel);
    return raw_syscall(U_NR_newfstatat, (long)dfd, (long)(uintptr_t)rel,
                       (long)(uintptr_t)st, (long)flags, 0, 0);
}

/* Format overlay whiteout name: .wh.<comp> (<=251B) or .wh..wh.l.<32hex> (252..255B). */
static inline int ovl_fmt_wh_name(const char *comp, size_t comp_len, char *out, size_t out_cap) {
    if (comp_len == 0U || comp_len > 255U) return -U_ENAMETOOLONG;
    if (comp_len <= 251U) {
        if (4U + comp_len + 1U > out_cap) return -U_ENAMETOOLONG;
        u_memcpy(out, ".wh.", 4U);
        u_memcpy(out + 4U, comp, comp_len);
        out[4U + comp_len] = '\0';
        return (int)(4U + comp_len);
    }
    if (43U > out_cap) return -U_ENAMETOOLONG;
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x9e3779b97f4a7c15ULL ^ (uint64_t)comp_len;
    for (size_t i = 0U; i < comp_len; i++) {
        uint64_t b = (uint8_t)comp[i];
        h1 = (h1 ^ b) * 1099511628211ULL;
        h2 = (((h2 << 7) | (h2 >> 57)) ^ b) * 0xbf58476d1ce4e5b9ULL;
    }
    static const char hex[] = "0123456789abcdef";
    u_memcpy(out, ".wh..wh.l.", 10U);
    for (int i = 0; i < 16; i++) {
        out[10 + i] = hex[(h1 >> (60 - i * 4)) & 0xFU];
        out[26 + i] = hex[(h2 >> (60 - i * 4)) & 0xFU];
    }
    out[42U] = '\0';
    return 42;
}

/* Internal helpers defined in vfs.c */
int         vfs_is_uphl_data_name(const char *name);
int         vfs_is_uphl_reserved_comp(const char *comp, size_t clen);
const char *vfs_path_basename(const char *path);
int         vfs_is_uphl_symlink_host(const char *host_path, char *out_backing, size_t out_sz);
int         ovl_is_reserved_comp(const char *comp, size_t clen);

/* Internal inotify hooks defined in vfs_inotify.c */
extern volatile uint32_t g_ino_fd_count;
__attribute__((noinline)) uint32_t vfs_ino_uphl_conv_begin(
    const char *old_dir, const char *old_base);
__attribute__((noinline)) void vfs_ino_uphl_conv_abort(uint32_t batch_id);
__attribute__((noinline)) void vfs_ino_uphl_conv_cancel_create(uint32_t batch_id);
__attribute__((noinline)) void vfs_ino_uphl_conv_rollback(
    uint32_t batch_id, const char *old_dir, const char *old_base,
    int had_unlink, int had_move_back);
__attribute__((noinline)) void vfs_inotify_on_ovl_copyup(
    const char *vpath, const char *upper_path);
__attribute__((noinline)) uint32_t vfs_ino_ovl_copyup_suppress_begin(
    const char *upper_path, int is_rename);

#endif /* UPROOT_VFS_INTERNAL_H */
