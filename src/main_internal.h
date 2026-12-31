/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * main_internal.h - Private cross-TU declarations for src/main*.c
 *
 * Keeps src/ulexec.h lean while separating _TDOCKER_* environment parsing
 * and isolated runtime directory setup into src/main_env.c.
 * ========================================================================= */

#ifndef ULEXEC_MAIN_INTERNAL_H
#define ULEXEC_MAIN_INTERNAL_H

#include "ulexec.h"

typedef struct {
    int         raw_cfg_fd;
    int         exec_fd;
    int         bpf_active;
    int         has_bpf_env;
    int         is_chain;
    int         no_reaper;
    int         no_recvmsg;
    int         no_fast_svc;
    int         vshm_att;
    int         has_fd_high_env;
    int         fd_high_env;
    const char *host_exe_env;
    const char *cg_fds_env;
    const char *execfn_env;
    const char *ovllow_env;
    const char *vns_env;
    const char *chroot_env;
    int         ibpf_fd;
    uint32_t    vmnt_ns_id;
    const char *limits_env;
    const char *gpu_env;
    const char *caps_env;
} ulexec_env_scan_t;

/* Provided by src/main.c */
int  uproot_write_all(long fd, const void *buf, size_t len);
int  uproot_realpath(const char *path, char *out, size_t out_sz);
void uproot_join2(const char *a, const char *b, char *out, size_t sz);
void uproot_copy_slice(char *dst, size_t cap, const char *src, size_t len);

/* Provided by src/main_env.c */
int  uproot_add_port_map(uint16_t guest_port, uint16_t host_port);
void uproot_parse_limits_env(const char *s);
void uproot_parse_gpu_env(const char *s);
void uproot_parse_uts_env(const char *val);
void uproot_parse_port_map_env(const char *val);
void uproot_parse_nofile_env(const char *val);
void uproot_parse_vns_env(const char *val);
void uproot_parse_caps_env(const char *val);
void uproot_parse_chroot_env(const char *val);
void uproot_parse_ovl_lowers_env(const char *val);
void uproot_init_fd_band(int is_chain, int has_fd_high_env, int fd_high_env, int raw_cfg_fd);
void uproot_scan_env(char **envp, int explicit_standalone, ulexec_env_scan_t *out);
int  uproot_is_explicit_standalone_argv(int argc, char **argv);
int  uproot_is_internal_env(const char *entry);
void uproot_setup_runtime_dirs(
    char **envp,
    int    ephemeral,
    char  *out_cleanup_dir,
    size_t cleanup_sz,
    char  *out_devshm,
    size_t devshm_sz,
    char  *out_vown_fallback,
    size_t vown_sz
);
void uproot_cleanup_runtime_dirs(char *cleanup_dir);
void uproot_close_runtime_dirfds_in_child(void);
long uproot_open_runtime_file_excl(const char *leaf, int extra_flags, int mode);
long uproot_open_runtime_file_ro(const char *leaf);
void uproot_unlink_runtime_file(const char *leaf);

#endif /* ULEXEC_MAIN_INTERNAL_H */
