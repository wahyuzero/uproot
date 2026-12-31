/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * main_env.c - Environment parsing, FD-band probing & runtime dir setup
 * ========================================================================= */

#include "main_internal.h"

#ifndef U_S_IFMT
#define U_S_IFMT 0170000U
#endif
#ifndef U_S_IFDIR
#define U_S_IFDIR 0040000U
#endif
#define U_MAIN_CLOCK_MONOTONIC 1L

/* Supervisor-held verified dirfds for TOCTOU-free runtime dir creation & cleanup. */
static int      g_rt_parent_dfd = -1;
static int      g_rt_dir_dfd    = -1;
static uint64_t g_rt_dir_dev    = 0ULL;
static uint64_t g_rt_dir_ino    = 0ULL;
static char     g_rt_dir_leaf[32];

void uproot_parse_limits_env(const char *s) {
    if (!s || s[0] == '\0') {
        return;
    }
    const char *p = s;
    int neg = 0;
    if (*p == '-') {
        neg = 1;
        p++;
    }
    int32_t oom = 0;
    while (*p >= '0' && *p <= '9') {
        if (oom < 10000) oom = oom * 10 + (int32_t)(*p - '0');
        p++;
    }
    if (neg) oom = -oom;
    g_state.lmkd_min_oom_adj = oom;
    if (*p == ',') p++;

    uint64_t vals[6] = { 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    for (int fi = 0; fi < 6 && *p != '\0'; fi++) {
        uint64_t v = 0ULL;
        while (*p >= '0' && *p <= '9') {
            uint64_t d = (uint64_t)(*p - '0');
            if (v <= (UINT64_MAX - d) / 10ULL) {
                v = v * 10ULL + d;
            }
            p++;
        }
        vals[fi] = v;
        while (*p != '\0' && *p != ',') p++;
        if (*p == ',') p++;
    }
    g_state.lmkd_fake_ram  = vals[0];
    g_state.lmkd_hard_ram  = vals[1];
    g_state.lmkd_fake_cpus = (uint32_t)vals[2];
    g_state.lmkd_cpu_mask  = vals[3];
    g_state.lmkd_max_procs = (uint32_t)vals[4];
    g_state.lmkd_bg_prio   = (vals[5] != 0ULL) ? 1U : 0U;

    if (g_state.lmkd_fake_ram > 0ULL && g_state.mem_limit == 0ULL) {
        g_state.mem_limit = g_state.lmkd_fake_ram;
    }
    if (g_state.lmkd_fake_cpus > 0U && g_state.nano_cpus == 0ULL) {
        g_state.nano_cpus = (uint64_t)g_state.lmkd_fake_cpus * 1000000000ULL;
    }
    if (g_state.lmkd_max_procs > 0U && g_state.pids_limit == 0ULL) {
        g_state.pids_limit = (uint64_t)g_state.lmkd_max_procs;
    }
}

/* Phase 6.5: Parse propagated _TDOCKER_GPU=<hex_flags>,<egl_lib>,<sock>,<vk_icd>. */
void uproot_parse_gpu_env(const char *s) {
    if (!s || s[0] == '\0') {
        return;
    }
    uint32_t flags = 0U;
    size_t ndig = 0U;
    const char *p = s;
    while (*p != '\0' && *p != ',' && ndig < 2U) {
        uint32_t nib;
        if (*p >= '0' && *p <= '9') nib = (uint32_t)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') nib = (uint32_t)(10 + (*p - 'a'));
        else if (*p >= 'A' && *p <= 'F') nib = (uint32_t)(10 + (*p - 'A'));
        else return;
        flags = (flags << 4) | nib;
        p++;
        ndig++;
    }
    if (ndig == 0U || flags == 0U || *p != ',') {
        return;
    }
    p++;
    char *dsts[4] = { g_state.gpu_egl_lib, g_state.gpu_sock, g_state.gpu_vk_icd, g_state.gpu_dir };
    size_t szs[4] = {
        sizeof(g_state.gpu_egl_lib),
        sizeof(g_state.gpu_sock),
        sizeof(g_state.gpu_vk_icd),
        sizeof(g_state.gpu_dir)
    };
    for (int f = 0; f < 4; f++) {
        const char *seg = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        size_t len = (size_t)(p - seg);
        if (len > 0U && len < szs[f]) {
            u_memcpy(dsts[f], seg, len);
            dsts[f][len] = '\0';
        } else {
            dsts[f][0] = '\0';
        }
        if (*p == ',') {
            p++;
        }
    }
    if ((flags & ULEXEC_GPU_F_KGSL) != 0U ||
        ((flags & ULEXEC_GPU_F_VDRM) != 0U && g_state.gpu_sock[0] == '/') ||
        (g_state.gpu_egl_lib[0] == '/' && g_state.gpu_sock[0] == '/')) {
        g_state.gpu_enabled = (uint8_t)flags;
    }
}

void uproot_parse_uts_env(const char *val) {
    char *targets[4] = {
        g_state.virt_uts_sysname,
        g_state.virt_uts_version,
        g_state.virt_uts_machine,
        g_state.virt_uts_domainname
    };
    const char *p = val;
    for (int f = 0; f < 4; f++) {
        const char *seg = p;
        while (*p != '\0' && *p != '\\') {
            p++;
        }
        uproot_copy_slice(targets[f], ULEXEC_MAX_UTS, seg, (size_t)(p - seg));
        if (*p == '\\') {
            p++;
        } else {
            for (int r = f + 1; r < 4; r++) {
                targets[r][0] = '\0';
            }
            break;
        }
    }
}

int uproot_add_port_map(uint16_t guest_port, uint16_t host_port) {
    if (guest_port == 0U || host_port == 0U) {
        return -1;
    }
    for (uint32_t i = 0U; i < g_state.port_map_count && i < ULEXEC_MAX_PORT_MAPS; i++) {
        if (g_state.port_maps[i].guest_port == guest_port) {
            g_state.port_maps[i].host_port = host_port;
            return 0;
        }
    }
    if (g_state.port_map_count >= ULEXEC_MAX_PORT_MAPS) {
        return -1;
    }
    g_state.port_maps[g_state.port_map_count].guest_port = guest_port;
    g_state.port_maps[g_state.port_map_count].host_port  = host_port;
    g_state.port_map_count++;
    return 0;
}

void uproot_parse_port_map_env(const char *val) {
    if (!val || val[0] == '\0') {
        return;
    }
    g_state.port_map_count = 0U;
    const char *p = val;
    while (*p != '\0' && g_state.port_map_count < ULEXEC_MAX_PORT_MAPS) {
        uint32_t gp = 0U, hp = 0U;
        if (*p < '0' || *p > '9') {
            break;
        }
        while (*p >= '0' && *p <= '9') {
            gp = gp * 10U + (uint32_t)(*p - '0');
            if (gp > 65535U) gp = 65536U;
            p++;
        }
        if (*p != ':') {
            break;
        }
        p++;
        if (*p < '0' || *p > '9') {
            break;
        }
        while (*p >= '0' && *p <= '9') {
            hp = hp * 10U + (uint32_t)(*p - '0');
            if (hp > 65535U) hp = 65536U;
            p++;
        }
        if (gp >= 1U && gp <= 65535U && hp >= 1U && hp <= 65535U) {
            (void)uproot_add_port_map((uint16_t)gp, (uint16_t)hp);
        }
        if (*p == ',') {
            p++;
        } else {
            break;
        }
    }
}

void uproot_parse_nofile_env(const char *val) {
    if (!val || val[0] == '\0') {
        return;
    }
    const char *colon = NULL;
    for (const char *p = val; *p != '\0'; p++) {
        if (*p == ':') {
            colon = p;
            break;
        }
    }
    if (!colon || colon == val || colon[1] == '\0') {
        return;
    }
    char cur_s[32];
    size_t clen = (size_t)(colon - val);
    if (clen >= sizeof(cur_s)) {
        return;
    }
    u_memcpy(cur_s, val, clen);
    cur_s[clen] = '\0';
    uint64_t cur = 0ULL;
    uint64_t max = 0ULL;
    if (u_strcmp(cur_s, "inf") == 0) {
        cur = U_RLIM64_INFINITY;
    } else if (u_parse_u64(cur_s, &cur) != 0) {
        return;
    }
    if (u_strcmp(colon + 1, "inf") == 0) {
        max = U_RLIM64_INFINITY;
    } else if (u_parse_u64(colon + 1, &max) != 0) {
        return;
    }
    if (cur > max) {
        cur = max;
    }
    g_state.virt_nofile_cur    = cur;
    g_state.virt_nofile_max    = max;
    g_state.virt_nofile_active = 1U;
}

void uproot_parse_vns_env(const char *val) {
    if (!val || val[0] == '\0') {
        return;
    }
    uint64_t vals[29];
    u_memset(vals, 0, sizeof(vals));
    const char *s = val;
    int got = 0;
    for (int i = 0; i < 29 && *s != '\0'; i++) {
        uint64_t v = 0ULL;
        int any = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10ULL + (uint64_t)(*s - '0');
            any = 1;
            s++;
        }
        if (!any) {
            break;
        }
        vals[i] = v;
        got++;
        if (*s == ',') {
            s++;
        } else {
            break;
        }
    }
    if (got < 10) {
        return;
    }
    g_state.virt_ns_mask = (uint32_t)vals[0];
    g_state.virt_ns_seq  = (uint32_t)vals[1];
    for (int i = 0; i < 8; i++) {
        g_state.virt_ns_gen[i] = (uint32_t)vals[2 + i];
    }
    if (got >= 17) {
        g_state.virt_uid_map_set    = (uint8_t)(vals[10] ? 1U : 0U);
        g_state.virt_gid_map_set    = (uint8_t)(vals[11] ? 1U : 0U);
        g_state.virt_setgroups_deny = (uint8_t)(vals[12] ? 1U : 0U);
        g_state.virt_pid_ns_pending = (uint8_t)(vals[13] ? 1U : 0U);
        g_state.virt_pid_ns_parent  = (int32_t)(uint32_t)vals[14];
        g_state.virt_cap_bnd_custom = (uint8_t)(vals[15] ? 1U : 0U);
        g_state.virt_cap_bnd        = vals[16];
    }
    if (got >= 23) {
        g_state.virt_uid_map_in  = (uint32_t)vals[17];
        g_state.virt_uid_map_out = (uint32_t)vals[18];
        g_state.virt_uid_map_len = (uint32_t)vals[19];
        g_state.virt_gid_map_in  = (uint32_t)vals[20];
        g_state.virt_gid_map_out = (uint32_t)vals[21];
        g_state.virt_gid_map_len = (uint32_t)vals[22];
    }
    if (got >= 25) {
        g_state.init_virt_uid    = (uint32_t)vals[23];
        g_state.dev_full_oob_bpf = (uint8_t)(vals[24] ? 1U : 0U);
    }
    if (got >= 26) {
        g_state.ovl_dir_oob_lseek_bpf = (uint8_t)(vals[25] ? 1U : 0U);
    }
    if (got >= 29) {
        g_state.outer_vcred_active = (uint8_t)(vals[26] ? 1U : 0U);
        g_state.outer_vuid         = (uint32_t)vals[27];
        g_state.outer_vgid         = (uint32_t)vals[28];
    }
}

void uproot_parse_caps_env(const char *val) {
    if (!val || val[0] == '\0') {
        return;
    }
    const char *s = val;
    uint64_t inh = 0ULL, amb = 0ULL;
    while (*s >= '0' && *s <= '9') {
        inh = inh * 10ULL + (uint64_t)(*s - '0');
        s++;
    }
    if (*s == ',') {
        s++;
        while (*s >= '0' && *s <= '9') {
            amb = amb * 10ULL + (uint64_t)(*s - '0');
            s++;
        }
    }
    g_state.virt_cap_inh = inh;
    g_state.virt_cap_amb = amb;
    if (inh != 0ULL || amb != 0ULL) {
        uint64_t def_caps = g_state.virt_cap_bnd_custom
                            ? g_state.virt_cap_bnd : sigsys_default_cap_mask();
        int has_virt = ((g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT) ||
                        (g_state.virt_ns_mask & U_CLONE_NEWUSER)) ? 1 : 0;
        g_state.virt_cap_prm     = (has_virt && (g_state.virt_uid == 0U || g_state.virt_euid == 0U))
                                   ? def_caps : amb;
        g_state.virt_cap_eff     = (has_virt && g_state.virt_euid == 0U)
                                   ? g_state.virt_cap_prm : amb;
        g_state.virt_caps_custom = 1U;
    }
}

void uproot_parse_chroot_env(const char *val) {
    if (!val || val[0] < '0' || val[0] > '3' || val[1] != '/') {
        return;
    }
    unsigned int bits = (unsigned int)(val[0] - '0');
    const char *vp = val + 1;
    size_t vlen = u_strlen(vp);
    while (vlen > 1U && vp[vlen - 1U] == '/') {
        vlen--;
    }
    if (vlen > 1U && vlen < sizeof(g_state.virt_chroot_vpath)) {
        u_memcpy(g_state.virt_chroot_vpath, vp, vlen);
        g_state.virt_chroot_vpath[vlen] = '\0';
        g_state.virt_chroot_len         = vlen;
        g_state.virt_chroot_active      = 1U;
        g_state.virt_chroot_is_fdinfo   = (bits & 1U) ? 1U : 0U;
        g_state.virt_chroot_from_pivot  = (bits & 2U) ? 1U : 0U;
    }
}

void uproot_parse_ovl_lowers_env(const char *val) {
    if (!val || val[0] == '\0') {
        return;
    }
    /* cfg.rootfs is L0; _TDOCKER_OVL_LOWERS carries L1:L2:...:L{N-1}. */
    u_strcpy_safe(g_state.ovl_lowers[0], sizeof(g_state.ovl_lowers[0]), g_state.cfg.rootfs);
    g_state.ovl_lower_lens[0] = u_strlen(g_state.ovl_lowers[0]);
    uint32_t cnt = 1U;
    const char *p = val;
    while (*p != '\0' && cnt < ULEXEC_MAX_OVL_LOWERS) {
        const char *s = p;
        while (*p != '\0' && *p != ':') {
            p++;
        }
        size_t len = (size_t)(p - s);
        if (len > 0U && s[0] == '/' && len < ULEXEC_MAX_PATH) {
            u_memcpy(g_state.ovl_lowers[cnt], s, len);
            g_state.ovl_lowers[cnt][len] = '\0';
            while (len > 1U && g_state.ovl_lowers[cnt][len - 1U] == '/') {
                g_state.ovl_lowers[cnt][--len] = '\0';
            }
            g_state.ovl_lower_lens[cnt] = len;
            cnt++;
        }
        if (*p == ':') {
            p++;
        }
    }
    g_state.ovl_lower_count = cnt;
}

void uproot_init_fd_band(int is_chain, int has_fd_high_env, int fd_high_env, int raw_cfg_fd) {
    uint64_t rlim[2] = { 1024ULL, 1024ULL };
    long gr = raw_syscall(U_NR_prlimit64, 0, U_RLIMIT_NOFILE, 0,
                          (long)(uintptr_t)rlim, 0, 0);

    if (is_chain) {
        if (has_fd_high_env) {
            g_state.fd_band_high = fd_high_env ? 1U : 0U;
        } else if (raw_cfg_fd == 4095) {
            g_state.fd_band_high = 1U;
        } else {
            g_state.fd_band_high = 0U;
        }
        if (gr == 0) {
            uint64_t floor = ULEXEC_FD_BAND_FLOOR;
            if (rlim[0] < floor && rlim[1] >= floor) {
                uint64_t want[2] = { floor, rlim[1] };
                if (raw_syscall(U_NR_prlimit64, 0, U_RLIMIT_NOFILE,
                                (long)(uintptr_t)want, 0, 0, 0) == 0) {
                    rlim[0] = floor;
                }
            }
            if (!g_state.virt_nofile_active) {
                g_state.virt_nofile_cur = rlim[0];
                g_state.virt_nofile_max = rlim[1];
            } else if (g_state.virt_nofile_cur >= rlim[0] &&
                       g_state.virt_nofile_max >= rlim[1]) {
                g_state.virt_nofile_active = 0U;
            }
        }
        return;
    }

    if (gr != 0) {
        /* Conservative fallback if prlimit64 unexpectedly failed. */
        g_state.fd_band_high       = 0U;
        g_state.virt_nofile_active = 0U;
        g_state.virt_nofile_cur    = 1024ULL;
        g_state.virt_nofile_max    = 1024ULL;
        return;
    }

    uint64_t orig_cur = rlim[0];
    uint64_t orig_max = rlim[1];
    if (orig_max >= ULEXEC_FD_BAND_FLOOR_HIGH) {
        if (rlim[0] < ULEXEC_FD_BAND_FLOOR_HIGH) {
            uint64_t want[2] = { ULEXEC_FD_BAND_FLOOR_HIGH, orig_max };
            if (raw_syscall(U_NR_prlimit64, 0, U_RLIMIT_NOFILE,
                            (long)(uintptr_t)want, 0, 0, 0) == 0) {
                rlim[0] = ULEXEC_FD_BAND_FLOOR_HIGH;
            }
        }
        if (rlim[0] >= ULEXEC_FD_BAND_FLOOR_HIGH) {
            g_state.fd_band_high = 1U;
            if (orig_cur < 1024ULL) {
                /* Preserve explicit small soft limit set by caller (e.g. ulimit -Sn 64). */
                g_state.virt_nofile_cur    = orig_cur;
                g_state.virt_nofile_max    = orig_max;
                g_state.virt_nofile_active = 1U;
            } else {
                g_state.virt_nofile_cur    = rlim[0];
                g_state.virt_nofile_max    = rlim[1];
                g_state.virt_nofile_active = 0U;
            }
            return;
        }
    }

    /* Host hard RLIMIT_NOFILE < 4096 (e.g. constrained container hard=1024):
     * dynamically fall back to classic [632..999] band. */
    g_state.fd_band_high = 0U;
    if (rlim[0] < ULEXEC_FD_BAND_FLOOR_LOW && orig_max >= ULEXEC_FD_BAND_FLOOR_LOW) {
        uint64_t want[2] = { ULEXEC_FD_BAND_FLOOR_LOW, orig_max };
        if (raw_syscall(U_NR_prlimit64, 0, U_RLIMIT_NOFILE,
                        (long)(uintptr_t)want, 0, 0, 0) == 0) {
            rlim[0] = ULEXEC_FD_BAND_FLOOR_LOW;
            g_state.virt_nofile_cur    = orig_cur;
            g_state.virt_nofile_max    = orig_max;
            g_state.virt_nofile_active = 1U;
            return;
        }
    }
    g_state.virt_nofile_cur    = rlim[0];
    g_state.virt_nofile_max    = rlim[1];
    g_state.virt_nofile_active = 0U;
}

int uproot_is_explicit_standalone_argv(int argc, char **argv) {
    if (argc < 2 || !argv || !argv[1] || argv[1][0] != '-') {
        return 0;
    }
    if (u_strcmp(argv[1], "--guest-exec") == 0) {
        return 0;
    }
    for (int i = 1; i < argc && argv[i] != NULL; i++) {
        const char *a = argv[i];
        if (u_strcmp(a, "--") == 0) {
            break;
        }
        if (u_strcmp(a, "-h") == 0 || u_strcmp(a, "--help") == 0 ||
            u_strcmp(a, "--usage") == 0 ||
            u_strcmp(a, "-V") == 0 || u_strcmp(a, "--version") == 0 ||
            u_strcmp(a, "--about") == 0 ||
            u_strcmp(a, "-r") == 0 || u_strcmp(a, "--rootfs") == 0 ||
            u_strncmp(a, "--rootfs=", 9U) == 0 ||
            u_strcmp(a, "--lower") == 0 || u_strncmp(a, "--lower=", 8U) == 0 ||
            u_strcmp(a, "--upper") == 0 || u_strncmp(a, "--upper=", 8U) == 0 ||
            u_strcmp(a, "--ephemeral") == 0) {
            return 1;
        }
        if (a[0] == '-' && a[1] != '-' && a[1] != '\0') {
            for (const char *s = a + 1; *s != '\0'; s++) {
                if (*s == 'h' || *s == 'V' || *s == 'r') {
                    return 1;
                }
                if (*s == 'w' || *s == 'b' || *s == 'm' || *s == 'k' ||
                    *s == 'i' || *s == 'e' || *s == 'p' || *s == 'v') {
                    break;
                }
            }
        }
    }
    return 0;
}

void uproot_scan_env(char **envp, int explicit_standalone, ulexec_env_scan_t *out) {
    u_memset(out, 0, sizeof(*out));
    out->raw_cfg_fd = -1;
    out->exec_fd    = -1;
    out->ibpf_fd    = -1;

    size_t cfg_plen   = u_strlen(ULEXEC_ENV_CFG_FD);
    size_t chain_plen = u_strlen(ULEXEC_ENV_CHAIN);
    int    saw_chain  = 0;

    /* Pass 1: Always inspect ONLY _TDOCKER_CFG_FD, _TDOCKER_CHAIN, and explicit user debug toggles.
     * In standalone CLI mode (raw_cfg_fd < 0, or explicit standalone CLI flags without _TDOCKER_CHAIN),
     * ALL ambient _TDOCKER_* internal variables are ignored so host environment never hijacks CLI. */
    for (char **p = envp; *p != NULL; p++) {
        if (u_strncmp(*p, ULEXEC_ENV_CFG_FD, cfg_plen) == 0) {
            int parsed = -1;
            if (u_parse_int(*p + cfg_plen, &parsed) == 0 && parsed >= 0) {
                out->raw_cfg_fd = parsed;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_CHAIN, chain_plen) == 0 &&
                   (*p)[chain_plen] == '1') {
            saw_chain = 1;
        } else if (u_strcmp(*p, "TDOCKER_NO_RECVMSG_TRAP=1") == 0 ||
                   u_strcmp(*p, "UPROOT_NO_RECVMSG_TRAP=1") == 0) {
            out->no_recvmsg = 1;
        } else if (u_strcmp(*p, "UPROOT_NO_FAST_SVC=1") == 0 ||
                   u_strcmp(*p, "TDOCKER_NO_FAST_SVC=1") == 0) {
            out->no_fast_svc = 1;
        }
    }

    if (explicit_standalone && !saw_chain) {
        out->raw_cfg_fd = -1;
        return;
    }

    if (out->raw_cfg_fd < 0) {
        return;
    }

    /* Pass 2: Container / chained re-exec mode (raw_cfg_fd >= 0). */
    size_t bpf_plen     = u_strlen(ULEXEC_ENV_BPF_ACTIVE);
    size_t cred_plen    = u_strlen(ULEXEC_ENV_CRED);
    size_t groups_plen  = u_strlen(ULEXEC_ENV_GROUPS);
    size_t pid_plen     = u_strlen(ULEXEC_ENV_INIT_PID);
    size_t sup_plen     = u_strlen(ULEXEC_ENV_SUP_PID);
    size_t noreap_plen  = u_strlen(ULEXEC_ENV_NO_REAPER);
    size_t memlim_plen  = u_strlen(ULEXEC_ENV_MEM_LIMIT);
    size_t ncpu_plen    = u_strlen(ULEXEC_ENV_NANO_CPUS);
    size_t pidlim_plen  = u_strlen(ULEXEC_ENV_PIDS_LIMIT);
    size_t hostexe_plen = u_strlen(ULEXEC_ENV_HOST_EXE);
    size_t vshmatt_plen = u_strlen(ULEXEC_ENV_VSHM_ATT);
    size_t hostnm_plen  = u_strlen(ULEXEC_ENV_HOSTNAME);
    size_t execfd_plen  = u_strlen(ULEXEC_ENV_EXEC_FD);
    size_t cgfds_plen   = u_strlen(ULEXEC_ENV_CG_FDS);
    size_t execfn_plen  = u_strlen(ULEXEC_ENV_EXECFN);
    size_t nnp_plen     = u_strlen(ULEXEC_ENV_NNP);
    size_t secure_plen  = u_strlen(ULEXEC_ENV_SECURE);
    size_t uts_plen     = u_strlen(ULEXEC_ENV_UTS);
    size_t pmap_plen    = u_strlen(ULEXEC_ENV_PORT_MAP);
    size_t fdhigh_plen  = u_strlen(ULEXEC_ENV_FD_HIGH);
    size_t nofile_plen  = u_strlen(ULEXEC_ENV_NOFILE);
    size_t ovllow_plen  = u_strlen(ULEXEC_ENV_OVL_LOWERS);
    size_t vns_plen     = u_strlen(ULEXEC_ENV_VNS);
    size_t chroot_plen  = u_strlen(ULEXEC_ENV_CHROOT);
    size_t ibpf_plen    = u_strlen(ULEXEC_ENV_INNER_BPF);
    size_t vmnt_plen    = u_strlen(ULEXEC_ENV_VMNT);
    size_t limits_plen  = u_strlen(ULEXEC_ENV_LIMITS);
    size_t gpu_plen     = u_strlen(ULEXEC_ENV_GPU);
    size_t caps_plen    = u_strlen(ULEXEC_ENV_CAPS);
    size_t ogroups_plen = u_strlen(ULEXEC_ENV_OUTER_GROUPS);

    for (char **p = envp; *p != NULL; p++) {
        if (u_strncmp(*p, "_TDOCKER_", 9U) != 0) {
            continue;
        }
        if (u_strncmp(*p, ULEXEC_ENV_BPF_ACTIVE, bpf_plen) == 0) {
            out->has_bpf_env = 1;
            if ((*p)[bpf_plen] == '1') {
                out->bpf_active = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_CHAIN, chain_plen) == 0) {
            if ((*p)[chain_plen] == '1') {
                out->is_chain = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_NO_REAPER, noreap_plen) == 0) {
            if ((*p)[noreap_plen] == '1') {
                out->no_reaper = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_INIT_PID, pid_plen) == 0) {
            int parsed_pid = 0;
            if (u_parse_int(*p + pid_plen, &parsed_pid) == 0 && parsed_pid > 0) {
                g_state.init_pid = (int32_t)parsed_pid;
                g_init_pid       = parsed_pid;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_SUP_PID, sup_plen) == 0) {
            int parsed_sup = 0;
            if (u_parse_int(*p + sup_plen, &parsed_sup) == 0 && parsed_sup > 1) {
                g_state.supervisor_pid = (int32_t)parsed_sup;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_MEM_LIMIT, memlim_plen) == 0) {
            uint64_t parsed_u64 = 0ULL;
            if (u_parse_u64(*p + memlim_plen, &parsed_u64) == 0) {
                g_state.mem_limit = parsed_u64;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_NANO_CPUS, ncpu_plen) == 0) {
            uint64_t parsed_u64 = 0ULL;
            if (u_parse_u64(*p + ncpu_plen, &parsed_u64) == 0) {
                g_state.nano_cpus = parsed_u64;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_PIDS_LIMIT, pidlim_plen) == 0) {
            uint64_t parsed_u64 = 0ULL;
            if (u_parse_u64(*p + pidlim_plen, &parsed_u64) == 0) {
                g_state.pids_limit = parsed_u64;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_HOST_EXE, hostexe_plen) == 0) {
            out->host_exe_env = *p + hostexe_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_VSHM_ATT, vshmatt_plen) == 0) {
            if ((*p)[vshmatt_plen] == '1') {
                out->vshm_att = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_HOSTNAME, hostnm_plen) == 0) {
            u_strcpy_safe(g_state.virt_hostname, sizeof(g_state.virt_hostname),
                          *p + hostnm_plen);
        } else if (u_strncmp(*p, ULEXEC_ENV_EXEC_FD, execfd_plen) == 0) {
            int parsed_efd = -1;
            if (u_parse_int(*p + execfd_plen, &parsed_efd) == 0 && parsed_efd >= 0) {
                out->exec_fd = parsed_efd;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_CG_FDS, cgfds_plen) == 0) {
            out->cg_fds_env = *p + cgfds_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_EXECFN, execfn_plen) == 0) {
            out->execfn_env = *p + execfn_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_NNP, nnp_plen) == 0) {
            if ((*p)[nnp_plen] == '1') {
                g_state.virt_no_new_privs = 1U;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_SECURE, secure_plen) == 0) {
            if ((*p)[secure_plen] == '1') {
                g_state.virt_secure = 1U;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_UTS, uts_plen) == 0) {
            uproot_parse_uts_env(*p + uts_plen);
        } else if (u_strncmp(*p, ULEXEC_ENV_PORT_MAP, pmap_plen) == 0) {
            uproot_parse_port_map_env(*p + pmap_plen);
        } else if (u_strncmp(*p, ULEXEC_ENV_FD_HIGH, fdhigh_plen) == 0) {
            out->has_fd_high_env = 1;
            out->fd_high_env = ((*p)[fdhigh_plen] == '1') ? 1 : 0;
        } else if (u_strncmp(*p, ULEXEC_ENV_NOFILE, nofile_plen) == 0) {
            uproot_parse_nofile_env(*p + nofile_plen);
        } else if (u_strncmp(*p, ULEXEC_ENV_OVL_LOWERS, ovllow_plen) == 0) {
            out->ovllow_env = *p + ovllow_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_VNS, vns_plen) == 0) {
            out->vns_env = *p + vns_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_CHROOT, chroot_plen) == 0) {
            out->chroot_env = *p + chroot_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_INNER_BPF, ibpf_plen) == 0) {
            int parsed_ibpf = -1;
            if (u_parse_int(*p + ibpf_plen, &parsed_ibpf) == 0 && parsed_ibpf >= 0) {
                out->ibpf_fd = parsed_ibpf;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_VMNT, vmnt_plen) == 0) {
            uint64_t parsed_vns = 0ULL;
            if (u_parse_u64(*p + vmnt_plen, &parsed_vns) == 0) {
                out->vmnt_ns_id = (uint32_t)parsed_vns;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_LIMITS, limits_plen) == 0) {
            out->limits_env = *p + limits_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_GPU, gpu_plen) == 0) {
            out->gpu_env = *p + gpu_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_CAPS, caps_plen) == 0) {
            out->caps_env = *p + caps_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_CRED, cred_plen) == 0) {
            const char *s = *p + cred_plen;
            uint32_t vals[6] = {0, 0, 0, 0, 0, 0};
            for (int i = 0; i < 6 && *s != '\0'; i++) {
                uint64_t v = 0;
                while (*s >= '0' && *s <= '9') {
                    v = v * 10ULL + (uint64_t)(*s - '0');
                    if (v > 0xffffffffULL) {
                        v = 0xffffffffULL;
                    }
                    s++;
                }
                vals[i] = (uint32_t)v;
                while (*s != '\0' && *s != ',') {
                    s++;
                }
                if (*s == ',') s++;
            }
            g_state.virt_uid  = vals[0];
            g_state.virt_euid = vals[1];
            g_state.virt_suid = vals[2];
            g_state.virt_gid  = vals[3];
            g_state.virt_egid = vals[4];
            g_state.virt_sgid = vals[5];
        } else if (u_strncmp(*p, ULEXEC_ENV_GROUPS, groups_plen) == 0 ||
                   u_strncmp(*p, ULEXEC_ENV_OUTER_GROUPS, ogroups_plen) == 0) {
            int is_outer = (u_strncmp(*p, ULEXEC_ENV_OUTER_GROUPS, ogroups_plen) == 0) ? 1 : 0;
            const char *s = *p + (is_outer ? ogroups_plen : groups_plen);
            uint32_t *dst = is_outer ? g_state.outer_groups : g_state.virt_groups;
            uint32_t ng = 0U;
            while (*s != '\0' && ng < ULEXEC_MAX_VIRT_GROUPS) {
                while (*s == ',' || *s == ' ' || *s == '\t') {
                    s++;
                }
                if (*s == '\0') {
                    break;
                }
                if (*s < '0' || *s > '9') {
                    while (*s != '\0' && *s != ',') {
                        s++;
                    }
                    continue;
                }
                uint64_t v = 0ULL;
                while (*s >= '0' && *s <= '9') {
                    v = v * 10ULL + (uint64_t)(*s - '0');
                    if (v > 0xffffffffULL) {
                        v = 0xffffffffULL;
                    }
                    s++;
                }
                dst[ng++] = (uint32_t)v;
                while (*s != '\0' && *s != ',') {
                    s++;
                }
                if (*s == ',') {
                    s++;
                }
            }
            if (is_outer) {
                g_state.outer_ngroups    = ng;
                g_state.outer_groups_set = 1U;
            } else {
                g_state.virt_ngroups    = ng;
                g_state.virt_groups_set = 1U;
            }
        }
    }
    g_state.virt_fsuid = g_state.virt_euid;
    g_state.virt_fsgid = g_state.virt_egid;
}

int uproot_is_internal_env(const char *entry) {
    if (!entry || u_strncmp(entry, "_TDOCKER_", 9U) != 0) {
        return 0;
    }
    static const char *const k_vars[] = {
        ULEXEC_ENV_CFG_FD,
        ULEXEC_ENV_BPF_ACTIVE,
        ULEXEC_ENV_CRED,
        ULEXEC_ENV_GROUPS,
        ULEXEC_ENV_OUTER_GROUPS,
        ULEXEC_ENV_INIT_PID,
        ULEXEC_ENV_SUP_PID,
        ULEXEC_ENV_CHAIN,
        ULEXEC_ENV_NO_REAPER,
        ULEXEC_ENV_MEM_LIMIT,
        ULEXEC_ENV_NANO_CPUS,
        ULEXEC_ENV_PIDS_LIMIT,
        ULEXEC_ENV_HOST_EXE,
        ULEXEC_ENV_VSHM_ATT,
        ULEXEC_ENV_HOSTNAME,
        ULEXEC_ENV_EXEC_FD,
        ULEXEC_ENV_CG_FDS,
        ULEXEC_ENV_EXECFN,
        ULEXEC_ENV_NNP,
        ULEXEC_ENV_SECURE,
        ULEXEC_ENV_UTS,
        ULEXEC_ENV_PORT_MAP,
        ULEXEC_ENV_FD_HIGH,
        ULEXEC_ENV_NOFILE,
        ULEXEC_ENV_OVL_LOWERS,
        ULEXEC_ENV_VNS,
        ULEXEC_ENV_CHROOT,
        ULEXEC_ENV_INNER_BPF,
        ULEXEC_ENV_VMNT,
        ULEXEC_ENV_LIMITS,
        ULEXEC_ENV_GPU,
        ULEXEC_ENV_CAPS
    };
    for (size_t i = 0U; i < sizeof(k_vars) / sizeof(k_vars[0]); i++) {
        size_t plen = u_strlen(k_vars[i]);
        if (u_strncmp(entry, k_vars[i], plen) == 0) {
            return 1;
        }
    }
    return 0;
}

static uint64_t uproot_fill_random_u64(uint32_t salt) {
    uint64_t val = 0ULL;
    if (raw_syscall(U_NR_getrandom, (long)(uintptr_t)&val, (long)sizeof(val),
                    0, 0, 0, 0) == (long)sizeof(val)) {
        return val;
    }
    /* VERIFY-ON-DEVICE(android-old-kernel): /dev/urandom & SplitMix64 fallback when getrandom(2) returns -ENOSYS (< 3.17). */
    long ufd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)"/dev/urandom",
                           U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
    if (ufd >= 0) {
        long nr = raw_syscall(U_NR_read, ufd, (long)(uintptr_t)&val, (long)sizeof(val), 0, 0, 0);
        raw_syscall(U_NR_close, ufd, 0, 0, 0, 0, 0);
        if (nr == (long)sizeof(val)) {
            return val;
        }
    }
    u_timespec_t ts = { 0, 0 };
    (void)raw_syscall(U_NR_clock_gettime, U_MAIN_CLOCK_MONOTONIC, (long)(uintptr_t)&ts, 0, 0, 0, 0);
    uint64_t pid = (uint64_t)raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
    uint64_t z = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
                 (pid * 0x9e3779b97f4a7c15ULL) ^ (uint64_t)(uintptr_t)&ts ^
                 ((uint64_t)salt * 0xbf58476d1ce4e5b9ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void uproot_mkdir_verified_at(int dirfd, const char *name, uint32_t mode,
                                     uint32_t fallback_mode, uint32_t my_euid,
                                     const char *err_msg) {
    if (raw_syscall(U_NR_mkdirat, (long)dirfd, (long)(uintptr_t)name,
                    (long)(mode & 0777U), 0, 0, 0) < 0) {
        u_die(err_msg, 1);
    }
    long sfd = raw_syscall(U_NR_openat, (long)dirfd, (long)(uintptr_t)name,
                           U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
    if (sfd < 0) {
        u_die(err_msg, 1);
    }
    struct u_stat st;
    if (raw_syscall(U_NR_fstat, sfd, (long)(uintptr_t)&st, 0, 0, 0, 0) < 0 ||
        (st.st_mode & U_S_IFMT) != U_S_IFDIR || st.st_uid != my_euid) {
        raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
        u_die(err_msg, 1);
    }
    if (raw_syscall(U_NR_fchmod, sfd, (long)mode, 0, 0, 0, 0) < 0 && fallback_mode != 0U) {
        (void)raw_syscall(U_NR_fchmod, sfd, (long)fallback_mode, 0, 0, 0, 0);
    }
    raw_syscall(U_NR_close, sfd, 0, 0, 0, 0, 0);
}

void uproot_setup_runtime_dirs(
    char **envp,
    int    ephemeral,
    char  *out_cleanup_dir,
    size_t cleanup_sz,
    char  *out_devshm,
    size_t devshm_sz,
    char  *out_vown_fallback,
    size_t vown_sz
) {
    /* Prepare isolated runtime dirs under UPROOT_TMP_DIR -> PROOT_TMP_DIR -> TMPDIR ->
     * $PREFIX/tmp -> /tmp, with devshm strictly outside shm_dir. */
    const char *env_uproot_tmp = NULL;
    const char *env_proot_tmp  = NULL;
    const char *env_tmpdir     = NULL;
    for (char **p = envp; *p != NULL; p++) {
        if (u_strncmp(*p, "UPROOT_TMP_DIR=", 15) == 0 && (*p)[15] == '/') {
            env_uproot_tmp = *p + 15;
        } else if (u_strncmp(*p, "PROOT_TMP_DIR=", 14) == 0 && (*p)[14] == '/') {
            env_proot_tmp = *p + 14;
        } else if (u_strncmp(*p, "TMPDIR=", 7) == 0 && (*p)[7] == '/') {
            env_tmpdir = *p + 7;
        }
    }
    const char *tmp_base = env_uproot_tmp ? env_uproot_tmp
                         : (env_proot_tmp ? env_proot_tmp : env_tmpdir);
    char tmp_probe[256];
    if (tmp_base == NULL || uproot_realpath(tmp_base, tmp_probe, sizeof(tmp_probe)) < 0) {
        if (uproot_realpath("/data/data/com.termux/files/usr/tmp", tmp_probe, sizeof(tmp_probe)) == 0) {
            tmp_base = tmp_probe;
        } else {
            tmp_base = "/tmp";
        }
    } else {
        tmp_base = tmp_probe;
    }

    long parent_dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)tmp_base,
                                  U_O_RDONLY | U_O_DIRECTORY | U_O_CLOEXEC, 0, 0, 0);
    if (parent_dfd < 0) {
        u_die("uproot: temporary directory unavailable\n", 1);
    }

    uint32_t my_euid = (uint32_t)raw_syscall(U_NR_geteuid, 0, 0, 0, 0, 0, 0);
    static const char k_hex[] = "0123456789abcdef";
    char leaf[32];
    long rt_dfd = -1;
    struct u_stat rt_st;
    u_memset(&rt_st, 0, sizeof(rt_st));

    for (uint32_t attempt = 0U; attempt < 32U; attempt++) {
        uint64_t rnd = uproot_fill_random_u64(attempt);
        leaf[0] = 'u';
        leaf[1] = 'p';
        leaf[2] = '_';
        for (int i = 0; i < 16; i++) {
            leaf[3 + i] = k_hex[(rnd >> ((15 - i) * 4)) & 0xfU];
        }
        leaf[19] = '\0';

        long mr = raw_syscall(U_NR_mkdirat, parent_dfd, (long)(uintptr_t)leaf, 0700, 0, 0, 0);
        if (mr == -U_EEXIST) {
            continue;
        }
        if (mr < 0) {
            raw_syscall(U_NR_close, parent_dfd, 0, 0, 0, 0, 0);
            u_die("uproot: failed to create runtime directory\n", 1);
        }
        rt_dfd = raw_syscall(U_NR_openat, parent_dfd, (long)(uintptr_t)leaf,
                             U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
        if (rt_dfd < 0 ||
            raw_syscall(U_NR_fstat, rt_dfd, (long)(uintptr_t)&rt_st, 0, 0, 0, 0) < 0 ||
            (rt_st.st_mode & U_S_IFMT) != U_S_IFDIR || rt_st.st_uid != my_euid) {
            if (rt_dfd >= 0) {
                raw_syscall(U_NR_close, rt_dfd, 0, 0, 0, 0, 0);
                rt_dfd = -1;
            }
            continue;
        }
        (void)raw_syscall(U_NR_fchmod, rt_dfd, 0700, 0, 0, 0, 0);
        break;
    }

    if (rt_dfd < 0) {
        raw_syscall(U_NR_close, parent_dfd, 0, 0, 0, 0, 0);
        u_die("uproot: failed to verify runtime directory\n", 1);
    }

    g_rt_parent_dfd = (int)parent_dfd;
    g_rt_dir_dfd    = (int)rt_dfd;
    g_rt_dir_dev    = rt_st.st_dev;
    g_rt_dir_ino    = rt_st.st_ino;
    u_strcpy_safe(g_rt_dir_leaf, sizeof(g_rt_dir_leaf), leaf);

    uproot_join2(tmp_base, leaf, out_cleanup_dir, cleanup_sz);

    uproot_mkdir_verified_at((int)rt_dfd, "s", 0700U, 0U, my_euid,
                             "uproot: failed to create runtime socket dir\n");
    uproot_mkdir_verified_at((int)rt_dfd, "m", 0700U, 0U, my_euid,
                             "uproot: failed to create runtime shm dir\n");
    uproot_mkdir_verified_at((int)rt_dfd, "d", 01777U, 0777U, my_euid,
                             "uproot: failed to create runtime devshm dir\n");

    char dir_sock[256];
    char dir_shm[256];
    uproot_join2(out_cleanup_dir, "s", dir_sock, sizeof(dir_sock));
    uproot_join2(out_cleanup_dir, "m", dir_shm, sizeof(dir_shm));
    uproot_join2(out_cleanup_dir, "d", out_devshm, devshm_sz);

    u_strcpy_safe(g_state.cfg.sock_dir, sizeof(g_state.cfg.sock_dir), dir_sock);
    u_strcpy_safe(g_state.cfg.shm_dir, sizeof(g_state.cfg.shm_dir), dir_shm);
    uproot_join2(dir_shm, ".vown.bin", out_vown_fallback, vown_sz);

    if (ephemeral) {
        uproot_mkdir_verified_at((int)rt_dfd, "u", 0700U, 0U, my_euid,
                                 "uproot: failed to create ephemeral upperdir\n");
        char dir_ephem[512];
        uproot_join2(out_cleanup_dir, "u", dir_ephem, sizeof(dir_ephem));
        if (uproot_realpath(dir_ephem, g_state.cfg.upper_dir,
                            sizeof(g_state.cfg.upper_dir)) < 0) {
            u_strcpy_safe(g_state.cfg.upper_dir, sizeof(g_state.cfg.upper_dir), dir_ephem);
        }
        g_state.cfg.flags |= ULEXEC_FLAG_OVERLAYFS;
        g_state.upper_dir_len = u_strlen(g_state.cfg.upper_dir);
    }
}

long uproot_open_runtime_file_excl(const char *leaf, int extra_flags, int mode) {
    if (g_rt_dir_dfd < 0 || !leaf || leaf[0] == '\0') {
        return -U_EBADF;
    }
    return raw_syscall(U_NR_openat, (long)g_rt_dir_dfd, (long)(uintptr_t)leaf,
                       (long)(extra_flags | U_O_CREAT | U_O_EXCL | U_O_NOFOLLOW | U_O_CLOEXEC),
                       (long)mode, 0, 0);
}

long uproot_open_runtime_file_ro(const char *leaf) {
    if (g_rt_dir_dfd < 0 || !leaf || leaf[0] == '\0') {
        return -U_EBADF;
    }
    return raw_syscall(U_NR_openat, (long)g_rt_dir_dfd, (long)(uintptr_t)leaf,
                       U_O_RDONLY | U_O_NOFOLLOW | U_O_CLOEXEC, 0, 0, 0);
}

void uproot_unlink_runtime_file(const char *leaf) {
    if (g_rt_dir_dfd >= 0 && leaf && leaf[0] != '\0') {
        (void)raw_syscall(U_NR_unlinkat, (long)g_rt_dir_dfd, (long)(uintptr_t)leaf, 0, 0, 0, 0);
    }
}

void uproot_close_runtime_dirfds_in_child(void) {
    if (g_rt_dir_dfd >= 0) {
        raw_syscall(U_NR_close, (long)g_rt_dir_dfd, 0, 0, 0, 0, 0);
        g_rt_dir_dfd = -1;
    }
    if (g_rt_parent_dfd >= 0) {
        raw_syscall(U_NR_close, (long)g_rt_parent_dfd, 0, 0, 0, 0, 0);
        g_rt_parent_dfd = -1;
    }
}

void uproot_cleanup_runtime_dirs(char *cleanup_dir) {
    if (g_rt_dir_dfd >= 0) {
        uproot_rm_tree_dfd_contents(g_rt_dir_dfd, 0);
        if (g_rt_parent_dfd >= 0 && g_rt_dir_leaf[0] != '\0') {
            struct u_stat st;
            if (raw_syscall(U_NR_newfstatat, (long)g_rt_parent_dfd,
                            (long)(uintptr_t)g_rt_dir_leaf, (long)(uintptr_t)&st,
                            (long)U_AT_SYMLINK_NOFOLLOW, 0, 0) == 0 &&
                st.st_dev == g_rt_dir_dev && st.st_ino == g_rt_dir_ino) {
                (void)raw_syscall(U_NR_unlinkat, (long)g_rt_parent_dfd,
                                  (long)(uintptr_t)g_rt_dir_leaf,
                                  (long)U_AT_REMOVEDIR, 0, 0, 0);
            }
        }
        raw_syscall(U_NR_close, (long)g_rt_dir_dfd, 0, 0, 0, 0, 0);
        g_rt_dir_dfd = -1;
        if (g_rt_parent_dfd >= 0) {
            raw_syscall(U_NR_close, (long)g_rt_parent_dfd, 0, 0, 0, 0, 0);
            g_rt_parent_dfd = -1;
        }
        g_rt_dir_leaf[0] = '\0';
    } else if (cleanup_dir && cleanup_dir[0] != '\0') {
        uproot_rm_tree_path(cleanup_dir);
    }
    if (cleanup_dir) {
        cleanup_dir[0] = '\0';
    }
}
