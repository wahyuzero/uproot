/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * vmount_pivot.c - pivot_root() mount-tree rebasing, overlay bind inheritance,
 *                  and MNT_DETACH subtree unmounting.
 */

#include "vmount_internal.h"

static uint8_t vm_classify_vproc_mount(const char *dst, size_t dlen,
                                       const char *src, size_t slen) {
    if (dlen == 5U && slen == 5U &&
        u_memcmp(dst, "/proc", 5U) == 0 && u_memcmp(src, "/proc", 5U) == 0) {
        return VMNT_TYPE_PROC;
    }
    if (dlen == 4U && slen == 4U &&
        u_memcmp(dst, "/sys", 4U) == 0 && u_memcmp(src, "/sys", 4U) == 0) {
        return VMNT_TYPE_SYSFS;
    }
    if (dlen == 4U && slen == 4U &&
        u_memcmp(dst, "/dev", 4U) == 0 && u_memcmp(src, "/dev", 4U) == 0) {
        return VMNT_TYPE_DEVTMPFS;
    }
    if (dlen == 8U && slen == 8U &&
        u_memcmp(dst, "/dev/pts", 8U) == 0 && u_memcmp(src, "/dev/pts", 8U) == 0) {
        return VMNT_TYPE_DEVPTS;
    }
    return VMNT_TYPE_BIND;
}

static __attribute__((noinline)) int vm_fill_overlay_from_layers(
    vmnt_entry_t      *ne,
    vmnt_ovl_spec_t   *spec,
    const char        *upper,
    size_t             ulen,
    const char *const *lowers,
    uint32_t           nlow,
    const char        *sub,
    size_t             sub_len
) {
    while (sub_len > 0U && sub[0] == '/') { sub++; sub_len--; }
    while (sub_len > 0U && sub[sub_len - 1U] == '/') sub_len--;
    u_memset(spec, 0, sizeof(*spec));
    ne->ovl_spec_id = 0U;

    int has_upper = (upper && upper[0] == '/' && ulen > 0U) ? 1 : 0;
    int blocked = 0;
    if (has_upper) {
        size_t uhlen = 0U;
        if (vm_join_path(upper, ulen, sub, sub_len,
                         ne->host_src, VMNT_PATH_MAX, &uhlen) != 0) {
            return -U_ENAMETOOLONG;
        }
        ne->host_src_len = (uint16_t)uhlen;
        blocked = ovl_eng_path_blocked(upper, ulen, sub, sub_len, NULL);
    } else {
        ne->host_src[0] = '\0';
        ne->host_src_len = 0U;
    }

    if (!blocked && nlow > 0U) {
        ulexec_scratch_t *csc = ulexec_acquire_scratch();
        if (!csc) return -U_ENOMEM;
        char *cand = csc->path_a;
        for (uint32_t li = 0U; li < nlow && spec->n_lowers < VMNT_MAX_LOWERS; li++) {
            const char *lb = lowers[li];
            if (!lb || lb[0] != '/') continue;
            size_t llen = vm_trim_len(lb);
            size_t clen = 0U;
            if (vm_join_path(lb, llen, sub, sub_len, cand, VMNT_PATH_MAX, &clen) != 0) {
                continue;
            }
            int keep = (sub_len == 0U) ? 1 : 0;
            int non_dir = 0;
            if (!keep) {
                struct u_stat st;
                if (vm_stat_lstat(cand, &st)) {
                    if ((st.st_mode & U_S_IFMT) == U_S_IFDIR) keep = 1;
                    else non_dir = 1;
                }
            }
            if (non_dir) break;
            if (keep) {
                u_memcpy(spec->lowers[spec->n_lowers], cand, clen + 1U);
                spec->lower_lens[spec->n_lowers] = (uint16_t)clen;
                spec->n_lowers++;
            }
            if (ovl_eng_path_blocked(lb, llen, sub, sub_len, NULL)) {
                break;
            }
        }
        ulexec_release_scratch(csc);
    }

    if (spec->n_lowers == 0U && !has_upper) {
        return -U_ENOENT;
    }
    ne->type = VMNT_TYPE_OVERLAY;
    return 0;
}

static int vm_fill_base_overlay(vmnt_entry_t *ne, vmnt_ovl_spec_t *spec,
                                const char *sub, size_t sub_len) {
    const char *lowers[ULEXEC_MAX_OVL_LOWERS];
    uint32_t nlow = (g_state.ovl_lower_count > 1U) ? g_state.ovl_lower_count : 1U;
    if (nlow > ULEXEC_MAX_OVL_LOWERS) nlow = ULEXEC_MAX_OVL_LOWERS;
    lowers[0] = g_state.cfg.rootfs;
    for (uint32_t li = 1U; li < nlow; li++) {
        lowers[li] = g_state.ovl_lowers[li];
    }
    size_t ulen = vm_trim_len(g_state.cfg.upper_dir);
    return vm_fill_overlay_from_layers(ne, spec, g_state.cfg.upper_dir, ulen,
                                       lowers, nlow, sub, sub_len);
}

static int vm_fill_entry_from_parent(
    const vmnt_table_t *tbl,
    vmnt_entry_t       *ne,
    vmnt_ovl_spec_t    *spec,
    const vmnt_entry_t *pe,
    const char         *vpath,
    size_t              vlen
) {
    const char *sub = (vlen > (size_t)pe->dst_len) ? (vpath + pe->dst_len) : "";
    size_t sub_len  = (vlen > (size_t)pe->dst_len) ? (vlen - (size_t)pe->dst_len) : 0U;
    ne->flags |= (pe->flags & (uint32_t)(U_MS_RDONLY | U_MS_NOSUID | U_MS_NOEXEC | U_MS_LOCKED_RO));
    if (pe->type == VMNT_TYPE_OVERLAY) {
        const char *lowers[VMNT_MAX_LOWERS];
        uint32_t nlow = 0U;
        if (pe->ovl_spec_id >= 1U && pe->ovl_spec_id <= VMNT_MAX_OVL_SPECS) {
            const vmnt_ovl_spec_t *ps = &tbl->ovl_specs[pe->ovl_spec_id - 1U];
            nlow = ps->n_lowers;
            if (nlow > VMNT_MAX_LOWERS) nlow = VMNT_MAX_LOWERS;
            for (uint32_t li = 0U; li < nlow; li++) {
                lowers[li] = ps->lowers[li];
            }
        }
        return vm_fill_overlay_from_layers(ne, spec, pe->host_src, (size_t)pe->host_src_len,
                                           lowers, nlow, sub, sub_len);
    }
    size_t hlen = 0U;
    if (vm_join_path(pe->host_src, (size_t)pe->host_src_len, sub, sub_len,
                     ne->host_src, VMNT_PATH_MAX, &hlen) != 0) {
        return -U_ENAMETOOLONG;
    }
    ne->host_src_len = (uint16_t)hlen;
    if (sub_len == 0U &&
        (pe->type == VMNT_TYPE_PROC || pe->type == VMNT_TYPE_SYSFS ||
         pe->type == VMNT_TYPE_DEVPTS || pe->type == VMNT_TYPE_DEVTMPFS ||
         pe->type == VMNT_TYPE_TMPFS)) {
        ne->type = pe->type;
        ne->size_bytes = pe->size_bytes;
    } else {
        ne->type = VMNT_TYPE_BIND;
    }
    return 0;
}

static int vmnt_bind_refine_entry_locked(
    vmnt_table_t    *tbl,
    int              sidx,
    const char      *src_vpath,
    size_t           svlen,
    int              src_is_dir,
    vmnt_entry_t    *ne,
    vmnt_ovl_spec_t *spec
) {
    if (!src_is_dir || !src_vpath || svlen == 0U) {
        return 0;
    }
    if (sidx >= 0) {
        const vmnt_entry_t *src_e = &tbl->entries[sidx];
        if (src_e->type == VMNT_TYPE_OVERLAY) {
            if (vm_fill_entry_from_parent(tbl, ne, spec, src_e, src_vpath, svlen) == 0 &&
                spec->n_lowers > 0U) {
                int sid = vm_alloc_ovl_spec_locked(tbl, spec);
                if (sid < 0) return sid;
                ne->ovl_spec_id = (uint8_t)sid;
            }
        } else if (svlen == (size_t)src_e->dst_len &&
                   (src_e->type == VMNT_TYPE_PROC || src_e->type == VMNT_TYPE_SYSFS ||
                    src_e->type == VMNT_TYPE_DEVPTS || src_e->type == VMNT_TYPE_DEVTMPFS)) {
            ne->type = src_e->type;
        }
        return 0;
    }

    uint32_t mc = g_state.cfg.mount_count;
    if (mc > ULEXEC_MAX_MOUNTS) mc = ULEXEC_MAX_MOUNTS;
    int best_mi = -1;
    size_t best_mlen = 0U;
    for (uint32_t i = 0U; i < mc; i++) {
        const ulexec_mount_t *m = &g_state.cfg.mounts[i];
        if (m->src[0] != '/' || m->dst[0] != '/') continue;
        size_t mdlen = vm_trim_len(m->dst);
        if (mdlen > 0U && vm_prefix_match(src_vpath, svlen, m->dst, mdlen)) {
            if (best_mi < 0 || mdlen >= best_mlen) {
                best_mi = (int)i;
                best_mlen = mdlen;
            }
        }
    }
    if (best_mi >= 0) {
        if (svlen == best_mlen) {
            const ulexec_mount_t *m = &g_state.cfg.mounts[best_mi];
            ne->type = vm_classify_vproc_mount(m->dst, best_mlen, m->src, vm_trim_len(m->src));
        }
        return 0;
    }
    if (vfs_overlay_active()) {
        const char *sub = (svlen > 1U) ? src_vpath : "";
        size_t sub_len  = (svlen > 1U) ? svlen : 0U;
        if (vm_fill_base_overlay(ne, spec, sub, sub_len) == 0 && spec->n_lowers > 0U) {
            int sid = vm_alloc_ovl_spec_locked(tbl, spec);
            if (sid < 0) return sid;
            ne->ovl_spec_id = (uint8_t)sid;
        }
    }
    return 0;
}

long __attribute__((noinline)) vmnt_handle_mount_bind(
    const char       *source,
    unsigned long     flags,
    int               target_is_dir,
    size_t            dst_len,
    ulexec_scratch_t *sc,
    ulexec_scratch_t *sc2
) {
    if (!source) return -U_EINVAL;
    long sr = u_safe_copy_cstr(sc->path_a, sizeof(sc->path_a), (uintptr_t)source);
    if (sr < 0) return sr;
    long ret = vfs_resolve_at(U_AT_FDCWD, sc->path_a, VFS_FOLLOW_FINAL,
                              sc->path_c, sizeof(sc->path_c), sc->misc, sizeof(sc->misc));
    if (ret < 0) return ret;
    struct u_stat sst;
    long ssr = raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)sc->path_c,
                           (long)(uintptr_t)&sst, 0, 0, 0);
    if (ssr < 0 && (g_state.cfg.flags & ULEXEC_FLAG_VPROC) &&
        vproc_try_stat_internal(sc->misc, &sst) == 0) {
        ssr = 0;
    }
    if (ssr < 0) return ssr;
    int src_is_dir = ((sst.st_mode & U_S_IFMT) == U_S_IFDIR) ? 1 : 0;
    if (src_is_dir != target_is_dir) return -U_ENOTDIR;
    size_t hlen = vm_trim_len(sc->path_c);
    if (hlen >= VMNT_PATH_MAX) return -U_ENAMETOOLONG;
    sc->path_c[hlen] = '\0';

    int static_ro = (vfs_is_ro_vpath(sc->misc) || vfs_is_ro_host_path(sc->path_c)) ? 1 : 0;
    int lower_ro  = (vfs_overlay_active() && vfs_is_overlay_lower_host_path(sc->path_c)) ? 1 : 0;
    size_t svlen  = vm_trim_len(sc->misc);

    vmnt_ovl_snap_t *snap = (vmnt_ovl_snap_t *)(void *)sc2->path_a;
    vmnt_entry_t *ne = &snap->entry;
    u_memset(ne, 0, sizeof(*ne));
    ne->type         = VMNT_TYPE_BIND;
    ne->is_file      = src_is_dir ? 0U : 1U;
    ne->flags        = (uint32_t)(flags & U_MS_PERSIST_MASK);
    ne->dst_len      = (uint16_t)dst_len;
    ne->host_src_len = (uint16_t)hlen;
    u_memcpy(ne->dst, sc->path_b, dst_len + 1U);
    u_memcpy(ne->host_src, sc->path_c, hlen + 1U);
    u_strcpy_safe(ne->source_label, sizeof(ne->source_label), sc->path_a);

    vmnt_table_t *tbl = vmnt_tbl_get_ext();
    if (!tbl) return -U_ENOMEM;
    uint32_t inh_flags = 0U;
    uint64_t smask = 0ULL;
    u_shared_futex_lock(&tbl->lock, &smask);
    int sidx = vm_find_best_locked(tbl, sc->misc, svlen, 0U, NULL);
    if (sidx >= 0) {
        const vmnt_entry_t *src_e = &tbl->entries[sidx];
        inh_flags |= (src_e->flags & (uint32_t)(U_MS_RDONLY | U_MS_NOSUID | U_MS_NOEXEC | U_MS_LOCKED_RO));
        if (src_e->type == VMNT_TYPE_OVERLAY && src_e->host_src[0] == '\0') {
            inh_flags |= (uint32_t)(U_MS_RDONLY | U_MS_LOCKED_RO);
        }
    }
    int rerr = vmnt_bind_refine_entry_locked(tbl, sidx, sc->misc, svlen, src_is_dir, ne, &snap->spec);
    if (rerr < 0) {
        u_shared_futex_unlock(&tbl->lock, smask);
        return rerr;
    }
    if (static_ro ||
        (lower_ro && !(ne->type == VMNT_TYPE_OVERLAY && ne->host_src[0] == '/'))) {
        inh_flags |= (uint32_t)(U_MS_RDONLY | U_MS_LOCKED_RO);
    }
    ne->flags |= inh_flags;

    uint32_t pre_bind_max_id = tbl->next_id;
    int pr = vm_push_entry_locked(tbl, ne);
    if (pr < 0) {
        ret = pr;
    } else if (flags & U_MS_REC) {
        vmnt_entry_t *sub_e = (vmnt_entry_t *)(void *)sc2->path_c;
        uint32_t last_id = 0U;
        for (uint32_t step = 0U; step < VMNT_MAX_ENTRIES; step++) {
            int found_i = -1;
            for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
                const vmnt_entry_t *ce = &tbl->entries[i];
                if (!ce->active || ce->mnt_id <= last_id || ce->mnt_id > pre_bind_max_id) continue;
                if ((size_t)ce->dst_len > svlen &&
                    vm_prefix_match(ce->dst, (size_t)ce->dst_len, sc->misc, svlen)) {
                    found_i = (int)i;
                    break;
                }
            }
            if (found_i < 0) break;
            *sub_e = tbl->entries[found_i];
            last_id = sub_e->mnt_id;
            if (vm_find_best_locked(tbl, sub_e->dst, (size_t)sub_e->dst_len, 0U, NULL) != found_i) {
                continue;
            }
            const char *rel = sub_e->dst + svlen;
            size_t rlen = (size_t)sub_e->dst_len - svlen;
            size_t nlen = 0U;
            if (vm_join_path(sc->path_b, dst_len, rel, rlen, sc->path_a, VMNT_PATH_MAX, &nlen) == 0) {
                u_memcpy(sub_e->dst, sc->path_a, nlen + 1U);
                sub_e->dst_len = (uint16_t)nlen;
                sub_e->flags  |= inh_flags;
                if (vm_push_entry_locked(tbl, sub_e) < 0) break;
            }
        }
    }
    u_shared_futex_unlock(&tbl->lock, smask);
    if (ret == 0) vfs_cache_invalidate_paths(1, 1);
    return ret;
}

static int vm_has_exact_dst_locked(const vmnt_table_t *tbl, uint32_t limit,
                                   const char *dst, size_t dlen) {
    for (uint32_t i = 0U; i < limit && i < VMNT_MAX_ENTRIES; i++) {
        const vmnt_entry_t *e = &tbl->entries[i];
        if (e->active && (size_t)e->dst_len == dlen &&
            u_memcmp(e->dst, dst, dlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static uint32_t vmnt_pivot_collect_static_locked(
    const vmnt_table_t *tbl,
    const char         *old_root,
    size_t              old_rlen,
    const char         *nr,
    size_t              nr_vlen,
    const char         *po,
    size_t              po_vlen,
    uint32_t            snap_orig,
    uint8_t             out_idx[ULEXEC_MAX_MOUNTS],
    char               *tmp_dst
) {
    uint32_t mc = g_state.cfg.mount_count;
    if (mc > ULEXEC_MAX_MOUNTS) mc = ULEXEC_MAX_MOUNTS;
    uint32_t n = 0U;
    for (uint32_t mi = 0U; mi < mc; mi++) {
        const ulexec_mount_t *m = &g_state.cfg.mounts[mi];
        if (m->src[0] != '/' || m->dst[0] != '/') continue;
        size_t mdlen = vm_trim_len(m->dst);
        if (mdlen <= old_rlen) continue;
        if (!vm_prefix_match(m->dst, mdlen, old_root, old_rlen)) continue;
        if (vm_prefix_match(m->dst, mdlen, nr, nr_vlen)) continue;
        if (vm_has_exact_dst_locked(tbl, snap_orig, m->dst, mdlen)) continue;

        /* Deduplicate identical m->dst keeping last CLI entry (matches vfs.c). */
        int dup_later = 0;
        for (uint32_t mj = mi + 1U; mj < mc; mj++) {
            const ulexec_mount_t *m2 = &g_state.cfg.mounts[mj];
            if (m2->src[0] != '/' || m2->dst[0] != '/') continue;
            size_t m2len = vm_trim_len(m2->dst);
            if (m2len == mdlen && u_memcmp(m2->dst, m->dst, mdlen) == 0) {
                dup_later = 1;
                break;
            }
        }
        if (dup_later) continue;

        const char *rel = (old_rlen == 1U) ? m->dst : (m->dst + old_rlen);
        size_t rel_len  = (old_rlen == 1U) ? mdlen : (mdlen - old_rlen);
        size_t hlen     = vm_trim_len(m->src);
        if (hlen == 0U || hlen >= VMNT_PATH_MAX) continue;
        size_t ndlen = 0U;
        if (vm_join_path(po, po_vlen, rel, rel_len, tmp_dst, VMNT_PATH_MAX, &ndlen) != 0) {
            continue;
        }
        if (vm_has_exact_dst_locked(tbl, snap_orig, tmp_dst, ndlen)) continue;
        out_idx[n++] = (uint8_t)mi;
    }

    /* Stable sort by ascending dst length so parent static mounts precede children. */
    for (uint32_t i = 1U; i < n; i++) {
        uint8_t key = out_idx[i];
        size_t klen = vm_trim_len(g_state.cfg.mounts[key].dst);
        uint32_t j = i;
        while (j > 0U) {
            size_t plen = vm_trim_len(g_state.cfg.mounts[out_idx[j - 1U]].dst);
            if (plen <= klen) break;
            out_idx[j] = out_idx[j - 1U];
            j--;
        }
        out_idx[j] = key;
    }
    return n;
}

static int vmnt_pivot_push_static_locked(
    vmnt_table_t  *tbl,
    const char    *old_root,
    size_t         old_rlen,
    const char    *po,
    size_t         po_vlen,
    const uint8_t *idxs,
    uint32_t       n_idxs,
    vmnt_entry_t  *me
) {
    (void)old_root;
    for (uint32_t k = 0U; k < n_idxs; k++) {
        const ulexec_mount_t *m = &g_state.cfg.mounts[idxs[k]];
        size_t mdlen    = vm_trim_len(m->dst);
        const char *rel = (old_rlen == 1U) ? m->dst : (m->dst + old_rlen);
        size_t rel_len  = (old_rlen == 1U) ? mdlen : (mdlen - old_rlen);
        size_t hlen     = vm_trim_len(m->src);

        u_memset(me, 0, sizeof(*me));
        size_t ndlen = 0U;
        if (vm_join_path(po, po_vlen, rel, rel_len, me->dst, VMNT_PATH_MAX, &ndlen) != 0) {
            continue;
        }
        me->type         = vm_classify_vproc_mount(m->dst, mdlen, m->src, hlen);
        me->dst_len      = (uint16_t)ndlen;
        me->host_src_len = (uint16_t)hlen;
        u_memcpy(me->host_src, m->src, hlen);
        me->host_src[hlen] = '\0';
        u_strcpy_safe(me->source_label, sizeof(me->source_label), m->dst);
        if (me->type == VMNT_TYPE_BIND) {
            struct u_stat mst;
            if (raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)me->host_src,
                            (long)(uintptr_t)&mst, 0, 0, 0) == 0 &&
                (mst.st_mode & U_S_IFMT) != U_S_IFDIR) {
                me->is_file = 1U;
            }
            if (m->flags & ULEXEC_MOUNT_RO) {
                me->flags |= (uint32_t)(U_MS_RDONLY | U_MS_LOCKED_RO);
            }
            if (m->flags & ULEXEC_MOUNT_NOSUID) {
                me->flags |= (uint32_t)U_MS_NOSUID;
            }
        }
        int pr = vm_push_entry_locked(tbl, me);
        if (pr < 0) return pr;
    }
    return 0;
}

static int vmnt_pivot_prepare_oldroot(
    const vmnt_table_t *tbl,
    int                 pidx,
    const char         *old_root,
    size_t              old_rlen,
    const char         *po,
    size_t              po_vlen,
    vmnt_ovl_snap_t    *snap
) {
    vmnt_entry_t *tmp_e = &snap->entry;
    u_memset(tmp_e, 0, sizeof(*tmp_e));
    snap->spec.n_lowers = 0U;
    tmp_e->dst_len = (uint16_t)po_vlen;
    u_memcpy(tmp_e->dst, po, po_vlen + 1U);
    u_strcpy_safe(tmp_e->source_label, sizeof(tmp_e->source_label), "oldroot");

    if (pidx >= 0) {
        return (vm_fill_entry_from_parent(tbl, tmp_e, &snap->spec,
                                          &tbl->entries[pidx], old_root, old_rlen) == 0) ? 1 : 0;
    }
    const char *sub = (old_rlen > 1U) ? old_root : "";
    size_t sub_len  = (old_rlen > 1U) ? old_rlen : 0U;
    if (vfs_overlay_active()) {
        return (vm_fill_base_overlay(tmp_e, &snap->spec, sub, sub_len) == 0) ? 1 : 0;
    }
    size_t rlen = vm_trim_len(g_state.cfg.rootfs);
    size_t ohlen = 0U;
    if (rlen > 0U && vm_join_path(g_state.cfg.rootfs, rlen, sub, sub_len,
                                  tmp_e->host_src, VMNT_PATH_MAX, &ohlen) == 0) {
        tmp_e->type = VMNT_TYPE_BIND;
        tmp_e->host_src_len = (uint16_t)ohlen;
        return 1;
    }
    return 0;
}

static int vmnt_pivot_rebase_locked(
    vmnt_table_t    *tbl,
    const char      *old_root,
    size_t           old_rlen,
    const char      *nr,
    size_t           nr_vlen,
    const char      *po,
    size_t           po_vlen,
    vmnt_ovl_snap_t *snap,
    char            *path_buf
) {
    vmnt_entry_t *tmp_e = &snap->entry;
    uint32_t orig_max_id = tbl->next_id;
    uint32_t active_cnt = 0U;
    uint32_t snap_orig = 0U;
    int exact_old = 0;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        if (!tbl->entries[i].active) continue;
        active_cnt++;
        snap_orig = i + 1U;
        if ((size_t)tbl->entries[i].dst_len == old_rlen &&
            u_memcmp(tbl->entries[i].dst, old_root, old_rlen) == 0) {
            exact_old = 1;
        }
    }

    int pidx = vm_find_best_locked(tbl, old_root, old_rlen, 0U, NULL);
    int oldroot_ok = (!exact_old && po_vlen < VMNT_PATH_MAX)
                     ? vmnt_pivot_prepare_oldroot(tbl, pidx, old_root, old_rlen, po, po_vlen, snap)
                     : 0;
    uint8_t static_idx[ULEXEC_MAX_MOUNTS];
    uint32_t n_static = (!exact_old && pidx < 0)
                        ? vmnt_pivot_collect_static_locked(tbl, old_root, old_rlen, nr, nr_vlen,
                                                           po, po_vlen, snap_orig, static_idx, path_buf)
                        : 0U;

    /* Preflight exact net slot growth so table-full fails atomically with -ENOSPC. */
    uint32_t net_add = (oldroot_ok ? 1U : 0U) + n_static;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        const vmnt_entry_t *e = &tbl->entries[i];
        if (!e->active || e->mnt_id > orig_max_id) continue;
        if (!vm_prefix_match(e->dst, (size_t)e->dst_len, old_root, old_rlen)) continue;
        if (vm_prefix_match(e->dst, (size_t)e->dst_len, nr, nr_vlen)) continue;
        const char *rel = (old_rlen == 1U) ? ((e->dst_len > 1U) ? e->dst : "")
                                           : (((size_t)e->dst_len > old_rlen) ? (e->dst + old_rlen) : "");
        size_t rel_len  = (old_rlen == 1U) ? ((e->dst_len > 1U) ? (size_t)e->dst_len : 0U)
                                           : (((size_t)e->dst_len > old_rlen) ? ((size_t)e->dst_len - old_rlen) : 0U);
        size_t ndlen = 0U;
        if (vm_join_path(po, po_vlen, rel, rel_len, path_buf, VMNT_PATH_MAX, &ndlen) != 0) continue;
        if ((size_t)e->dst_len < nr_vlen && vm_prefix_match(nr, nr_vlen, e->dst, (size_t)e->dst_len)) {
            net_add++;
        }
    }
    if (active_cnt + net_add > VMNT_MAX_ENTRIES) {
        return -U_ENOSPC;
    }

    if (oldroot_ok) {
        if (tmp_e->type == VMNT_TYPE_OVERLAY && snap->spec.n_lowers > 0U) {
            int sid = vm_alloc_ovl_spec_locked(tbl, &snap->spec);
            if (sid < 0) return sid;
            tmp_e->ovl_spec_id = (uint8_t)sid;
        }
        if (vm_push_entry_locked(tbl, tmp_e) < 0) {
            return -U_ENOSPC;
        }
    }
    if (n_static > 0U) {
        int sr = vmnt_pivot_push_static_locked(tbl, old_root, old_rlen, po, po_vlen,
                                               static_idx, n_static, tmp_e);
        if (sr < 0) return sr;
    }

    uint32_t last_id = 0U;
    for (uint32_t step = 0U; step < VMNT_MAX_ENTRIES; step++) {
        int found_i = -1;
        for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
            const vmnt_entry_t *e = &tbl->entries[i];
            if (!e->active || e->mnt_id <= last_id || e->mnt_id > orig_max_id) continue;
            if (!vm_prefix_match(e->dst, (size_t)e->dst_len, old_root, old_rlen)) continue;
            if (vm_prefix_match(e->dst, (size_t)e->dst_len, nr, nr_vlen)) continue;
            found_i = (int)i;
            break;
        }
        if (found_i < 0) break;
        vmnt_entry_t *e = &tbl->entries[found_i];
        last_id = e->mnt_id;

        const char *rel = "";
        size_t rel_len  = 0U;
        if (old_rlen == 1U) {
            if (e->dst_len > 1U) { rel = e->dst; rel_len = (size_t)e->dst_len; }
        } else if ((size_t)e->dst_len > old_rlen) {
            rel = e->dst + old_rlen;
            rel_len = (size_t)e->dst_len - old_rlen;
        }
        size_t ndlen = 0U;
        if (vm_join_path(po, po_vlen, rel, rel_len, path_buf, VMNT_PATH_MAX, &ndlen) != 0) {
            continue;
        }
        int is_nr_anc = ((size_t)e->dst_len < nr_vlen &&
                         vm_prefix_match(nr, nr_vlen, e->dst, (size_t)e->dst_len)) ? 1 : 0;
        *tmp_e = *e;
        u_memcpy(tmp_e->dst, path_buf, ndlen + 1U);
        tmp_e->dst_len = (uint16_t)ndlen;
        if (!is_nr_anc) {
            e->active = 0U;
        }
        (void)vm_push_entry_locked(tbl, tmp_e);
    }
    vm_recount_locked(tbl);
    return 0;
}

int vmnt_umount2_detach_locked(vmnt_table_t *tbl, const char *dpath, size_t dlen) {
    /* Idiom 2: pivot_root(".", ".") followed directly by umount2(".", MNT_DETACH). */
    if (tbl->pivot_active && tbl->pivot_old_stacked &&
        dlen == (size_t)tbl->pivot_len &&
        u_memcmp(dpath, tbl->pivot_vpath, dlen) == 0) {
        const char *oldp = tbl->pivot_old_vpath;
        size_t oldl      = (size_t)tbl->pivot_old_len;
        tbl->pivot_old_stacked = 0U;
        if (oldl > 0U) {
            for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
                vmnt_entry_t *e = &tbl->entries[i];
                if (!e->active) continue;
                if (!vm_prefix_match(e->dst, (size_t)e->dst_len, oldp, oldl)) continue;
                if (vm_prefix_match(e->dst, (size_t)e->dst_len,
                                    tbl->pivot_vpath, (size_t)tbl->pivot_len)) continue;
                e->active = 0U;
            }
            vm_recount_locked(tbl);
        }
        return 1;
    }

    /* Idiom 1: fchdir(oldrootfd); umount2(".", MNT_DETACH) where dpath is a strict
     * ancestor of pivot_vpath (e.g. bwrap detaching /tmp while keeping /tmp/newroot). */
    if (tbl->pivot_active && dlen < (size_t)tbl->pivot_len &&
        vm_prefix_match(tbl->pivot_vpath, (size_t)tbl->pivot_len, dpath, dlen)) {
        int was_stacked = (tbl->pivot_old_stacked != 0U) ? 1 : 0;
        tbl->pivot_old_stacked = 0U;
        int removed = 0;
        for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
            vmnt_entry_t *e = &tbl->entries[i];
            if (!e->active) continue;
            if (!vm_prefix_match(e->dst, (size_t)e->dst_len, dpath, dlen)) continue;
            if (vm_prefix_match(e->dst, (size_t)e->dst_len,
                                tbl->pivot_vpath, (size_t)tbl->pivot_len)) continue;
            e->active = 0U;
            removed++;
        }
        if (removed > 0) {
            vm_recount_locked(tbl);
            return 1;
        }
        return (was_stacked && dlen == 1U && dpath[0] == '/') ? 1 : 0;
    }

    /* Standard MNT_DETACH: unmount top mount at dpath plus all submounts under dpath. */
    int top_idx = -1;
    for (int i = (int)VMNT_MAX_ENTRIES - 1; i >= 0; i--) {
        if (tbl->entries[i].active &&
            (size_t)tbl->entries[i].dst_len == dlen &&
            u_memcmp(tbl->entries[i].dst, dpath, dlen) == 0) {
            top_idx = i;
            break;
        }
    }
    if (top_idx < 0) return 0;
    tbl->entries[top_idx].active = 0U;
    for (uint32_t i = 0U; i < VMNT_MAX_ENTRIES; i++) {
        vmnt_entry_t *e = &tbl->entries[i];
        if (!e->active) continue;
        if ((size_t)e->dst_len > dlen &&
            vm_prefix_match(e->dst, (size_t)e->dst_len, dpath, dlen)) {
            e->active = 0U;
        }
    }
    vm_recount_locked(tbl);
    return 1;
}

int vmnt_try_fchdir(int fd, int is_vfork, long *out_ret) {
    if (!vmnt_is_tracked_dir_fd(fd)) {
        return 0;
    }
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) {
        *out_ret = -U_ENOMEM;
        return 1;
    }
    long r = -U_ENOTDIR;
    if (vmnt_lookup_tracked_dir_vpath(fd, sc->path_c, sizeof(sc->path_c)) == 0 &&
        vfs_resolve_at(U_AT_FDCWD, sc->path_c, VFS_FOLLOW_FINAL | VFS_RESOLVE_NO_CHROOT,
                       sc->path_a, sizeof(sc->path_a),
                       sc->path_b, sizeof(sc->path_b)) == 0) {
        r = raw_syscall(U_NR_chdir, (long)(uintptr_t)sc->path_a, 0, 0, 0, 0, 0);
        if (r == 0 && !is_vfork) {
            vfs_cache_set_cwd_vpath(sc->path_b);
        }
    }
    ulexec_release_scratch(sc);
    *out_ret = r;
    return 1;
}

long __attribute__((noinline)) vmnt_handle_pivot_root(
    const char *new_root,
    const char *put_old,
    int         has_cap_sys_admin
) {
    if (!has_cap_sys_admin) return -U_EPERM;
    if (!new_root || !put_old) return -U_EFAULT;
    if (!vmnt_tbl_get_ext()) {
        vmnt_init(vmnt_get_ns_id());
        if (!vmnt_tbl_get_ext()) return -U_ENOMEM;
    }

    vmnt_sync_pivot_root();

    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -U_ENOMEM;
    ulexec_scratch_t *sc2 = ulexec_acquire_scratch();
    if (!sc2) { ulexec_release_scratch(sc); return -U_ENOMEM; }
    long ret = 0;

    typedef struct {
        vmnt_ovl_snap_t snap;
        char            old_root[VMNT_PATH_MAX];
        char            path_buf[VMNT_PATH_MAX];
    } vmnt_pivot_work_t;
    _Static_assert(sizeof(vmnt_pivot_work_t) <= 16384U,
                   "vmnt_pivot_work_t must fit inside ulexec_scratch_t");
    _Static_assert(offsetof(vmnt_pivot_work_t, old_root) >= 4096U,
                   "sc2->path_a must not overlap work->old_root");
    vmnt_pivot_work_t *work = (vmnt_pivot_work_t *)(void *)sc2->path_a;
    char *old_root = work->old_root;
    size_t old_rlen = 1U;
    if (g_state.virt_chroot_active && g_state.virt_chroot_len > 1U &&
        g_state.virt_chroot_len < VMNT_PATH_MAX) {
        u_memcpy(old_root, g_state.virt_chroot_vpath, g_state.virt_chroot_len + 1U);
        old_rlen = g_state.virt_chroot_len;
    } else {
        old_root[0] = '/';
        old_root[1] = '\0';
    }

    long nrlen = u_safe_copy_cstr(sc->path_c, sizeof(sc->path_c), (uintptr_t)new_root);
    if (nrlen < 0) { ret = nrlen; goto out; }
    long polen = u_safe_copy_cstr(sc2->path_a, sizeof(sc2->path_a), (uintptr_t)put_old);
    if (polen < 0) { ret = polen; goto out; }

    /* Resolve new_root -> path_a (host), path_b (vpath). */
    ret = vfs_resolve_at(U_AT_FDCWD, sc->path_c, VFS_FOLLOW_FINAL,
                         sc->path_a, sizeof(sc->path_a),
                         sc->path_b, sizeof(sc->path_b));
    if (ret < 0) goto out;
    struct u_stat st;
    if (raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a,
                    (long)(uintptr_t)&st, 0, 0, 0) < 0) { ret = -U_ENOENT; goto out; }
    if ((st.st_mode & U_S_IFMT) != U_S_IFDIR) { ret = -U_ENOTDIR; goto out; }
    size_t nr_vlen = vm_trim_len(sc->path_b);
    sc->path_b[nr_vlen] = '\0';

    /* Resolve put_old -> path_c (host), misc (vpath). */
    ret = vfs_resolve_at(U_AT_FDCWD, sc2->path_a, VFS_FOLLOW_FINAL,
                         sc->path_c, sizeof(sc->path_c),
                         sc->misc, sizeof(sc->misc));
    if (ret < 0) goto out;
    if (raw_syscall(U_NR_newfstatat, U_AT_FDCWD, (long)(uintptr_t)sc->path_c,
                    (long)(uintptr_t)&st, 0, 0, 0) < 0) { ret = -U_ENOENT; goto out; }
    if ((st.st_mode & U_S_IFMT) != U_S_IFDIR) { ret = -U_ENOTDIR; goto out; }
    size_t po_vlen = vm_trim_len(sc->misc);
    sc->misc[po_vlen] = '\0';

    if (!vm_prefix_match(sc->misc, po_vlen, sc->path_b, nr_vlen)) { ret = -U_EINVAL; goto out; }
    if (nr_vlen >= VMNT_PATH_MAX || nr_vlen >= sizeof(g_state.virt_chroot_vpath) ||
        po_vlen >= VMNT_PATH_MAX) {
        ret = -U_ENAMETOOLONG;
        goto out;
    }

    int same = (po_vlen == nr_vlen && u_memcmp(sc->misc, sc->path_b, nr_vlen) == 0);
    uint8_t is_fdinfo = (uint8_t)(vfs_is_fdinfo_vpath(sc->path_b, nr_vlen, NULL) ? 1U : 0U);
    uint64_t pmask = 0ULL;
    int rrc = 0;
    vmnt_table_t *ptbl = vmnt_tbl_get_ext();
    if (ptbl) {
        u_shared_futex_lock(&ptbl->lock, &pmask);
        if (!same) {
            rrc = vmnt_pivot_rebase_locked(ptbl, old_root, old_rlen,
                                           sc->path_b, nr_vlen,
                                           sc->misc, po_vlen,
                                           &work->snap, work->path_buf);
            if (rrc == 0) {
                ptbl->pivot_old_stacked = 0U;
                ptbl->pivot_old_len = 0U;
                ptbl->pivot_old_vpath[0] = '\0';
            }
        } else if (!(old_rlen == nr_vlen && u_memcmp(old_root, sc->path_b, nr_vlen) == 0)) {
            ptbl->pivot_old_stacked = 1U;
            ptbl->pivot_old_len = (uint16_t)old_rlen;
            u_memcpy(ptbl->pivot_old_vpath, old_root, old_rlen + 1U);
        }
        if (rrc == 0) {
            if (nr_vlen <= 1U && sc->path_b[0] == '/') {
                ptbl->pivot_active = 0U; ptbl->pivot_is_fdinfo = 0U;
                ptbl->pivot_len = 0U; ptbl->pivot_vpath[0] = '\0';
                ptbl->pivot_old_stacked = 0U; ptbl->pivot_old_len = 0U;
                ptbl->pivot_old_vpath[0] = '\0';
            } else {
                u_memcpy(ptbl->pivot_vpath, sc->path_b, nr_vlen + 1U);
                ptbl->pivot_len = (uint16_t)nr_vlen;
                ptbl->pivot_active = 1U; ptbl->pivot_is_fdinfo = is_fdinfo;
            }
            u_atomic_store32_rel(&ptbl->pivot_gen, ptbl->pivot_gen + 1U);
        }
        u_shared_futex_unlock(&ptbl->lock, pmask);
    }
    if (rrc < 0) { ret = rrc; goto out; }

    g_state.virt_chroot_from_pivot = 1U;
    vmnt_sync_pivot_root();
    elf_interp_cache_invalidate();
    raw_syscall(U_NR_chdir, (long)(uintptr_t)sc->path_a, 0, 0, 0, 0, 0);
    ret = 0;
out:
    ulexec_release_scratch(sc2);
    ulexec_release_scratch(sc);
    return ret;
}
