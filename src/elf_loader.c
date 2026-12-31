/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

/* =========================================================================
 * elf_loader.c - Freestanding Multi-Arch ELF Userspace Loader & Stack Builder
 *
 * Features:
 *   - Supports static and dynamic (PT_INTERP) ET_EXEC and ET_DYN ELFs
 *   - Runtime page size (g_state.page_size, supports 4 KB and 16 KB hosts)
 *   - Contiguous VA reservation for ET_DYN so PT_LOAD relative offsets hold
 *   - Copy-load fallback when (p_vaddr % ps != p_offset % ps) or segments
 *     share a host page (e.g., 4 KB container ELF on 16 KB Android kernel)
 *   - 16 KB page W^X hardening: on 16 KB host kernels, ET_DYN 4 KB-aligned
 *     ELFs use a 4 KB sub-page load_bias phase shift to separate RX and RW
 *     onto distinct 16 KB hardware pages (achieving pure zero-RWX and
 *     preventing PT_GNU_RELRO mprotect(PROT_READ) from stripping PROT_EXEC),
 *     while fixed-VA ET_EXEC or multi-transition ELFs with unavoidable
 *     same-hardware-page RX+RW overlap fall back cleanly to merged page
 *     permissions only when hardware MMU granularity requires it.
 *   - AArch64 zero-RWX load-time svc #0 fast-path patching (skipped for Go)
 *   - 16-byte aligned guest stack with full auxv[]
 * ========================================================================= */

#include "ulexec.h"

#define U_EINTR 4

/* Self-contained freestanding ELF64 / ELF32 & auxv ABI definitions. */
#define EI_CLASS        4
#define EI_DATA         5
#define EI_VERSION      6
#define ELFCLASS32      1
#define ELFCLASS64      2
#define ELFDATA2LSB     1
#define EV_CURRENT      1

#define ET_EXEC         2
#define ET_DYN          3

#define EM_ARM          40
#define EM_X86_64       62
#define EM_AARCH64      183

#define PT_LOAD         1
#define PT_INTERP       3
#define PT_NOTE         4U
#define PT_PHDR         6

#define SHT_PROGBITS    1U
#define SHF_EXECINSTR   0x4U

#define PF_X            0x1U
#define PF_W            0x2U
#define PF_R            0x4U

#define AT_NULL         0
#define AT_PHDR         3
#define AT_PHENT        4
#define AT_PHNUM        5
#define AT_PAGESZ       6
#define AT_BASE         7
#define AT_FLAGS        8
#define AT_ENTRY        9
#define AT_UID          11
#define AT_EUID         12
#define AT_GID          13
#define AT_EGID         14
#define AT_PLATFORM     15UL
#define AT_HWCAP        16
#define AT_CLKTCK       17
#define AT_SECURE       23
#define AT_RANDOM       25
#define AT_HWCAP2       26
#define AT_EXECFN       31
#define AT_SYSINFO_EHDR 33
#define AT_MINSIGSTKSZ  51

typedef struct {
    unsigned char e_ident[16];
    uint16_t      e_type;
    uint16_t      e_machine;
    uint32_t      e_version;
    uint64_t      e_entry;
    uint64_t      e_phoff;
    uint64_t      e_shoff;
    uint32_t      e_flags;
    uint16_t      e_ehsize;
    uint16_t      e_phentsize;
    uint16_t      e_phnum;
    uint16_t      e_shentsize;
    uint16_t      e_shnum;
    uint16_t      e_shstrndx;
} u_elf64_ehdr_t;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} u_elf64_phdr_t;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} u_elf64_shdr_t;

_Static_assert(sizeof(u_elf64_shdr_t) == 64, "u_elf64_shdr_t must be 64 bytes");

typedef struct {
    unsigned char e_ident[16];
    uint16_t      e_type;
    uint16_t      e_machine;
    uint32_t      e_version;
    uint32_t      e_entry;
    uint32_t      e_phoff;
    uint32_t      e_shoff;
    uint32_t      e_flags;
    uint16_t      e_ehsize;
    uint16_t      e_phentsize;
    uint16_t      e_phnum;
    uint16_t      e_shentsize;
    uint16_t      e_shnum;
    uint16_t      e_shstrndx;
} u_elf32_ehdr_t;

typedef struct {
    uint32_t p_type;
    uint32_t p_offset;
    uint32_t p_vaddr;
    uint32_t p_paddr;
    uint32_t p_filesz;
    uint32_t p_memsz;
    uint32_t p_flags;
    uint32_t p_align;
} u_elf32_phdr_t;

#if defined(__aarch64__)
#define U_ELF_CLASS          ELFCLASS64
#define U_ELF_MACHINE        EM_AARCH64
typedef u_elf64_ehdr_t       u_elf_ehdr_t;
typedef u_elf64_phdr_t       u_elf_phdr_t;
#define ULEXEC_SELF_VA_START 0x6e00000000ULL
#define ULEXEC_SELF_VA_END   0x7000000000ULL
#elif defined(__x86_64__)
#define U_ELF_CLASS          ELFCLASS64
#define U_ELF_MACHINE        EM_X86_64
typedef u_elf64_ehdr_t       u_elf_ehdr_t;
typedef u_elf64_phdr_t       u_elf_phdr_t;
#define ULEXEC_SELF_VA_START 0x6e00000000ULL
#define ULEXEC_SELF_VA_END   0x7000000000ULL
#elif defined(__arm__)
#define U_ELF_CLASS          ELFCLASS32
#define U_ELF_MACHINE        EM_ARM
typedef u_elf32_ehdr_t       u_elf_ehdr_t;
typedef u_elf32_phdr_t       u_elf_phdr_t;
#define ULEXEC_SELF_VA_START 0x6e000000ULL
#define ULEXEC_SELF_VA_END   0x70000000ULL
#endif

#define MAX_PHDRS            128U
#define MAX_LOAD_SEGS        64U
#define GUEST_STACK_SIZE     (8UL * 1024UL * 1024UL)

typedef struct {
    uint64_t  entry;
    uint64_t  load_bias;
    uint64_t  phdr_addr;
    uint64_t  phent;
    uint64_t  phnum;
    uintptr_t map_start;
    uintptr_t map_end;
    int       has_interp;
    uint32_t  et_exec_n;
    uintptr_t et_exec_veneer;
    size_t    et_exec_veneer_sz;
    uintptr_t et_exec_s[MAX_LOAD_SEGS], et_exec_e[MAX_LOAD_SEGS];
    char      interp_vpath[ULEXEC_MAX_PATH];
} elf_image_t;

typedef struct {
    uint64_t page_start;
    uint64_t page_end;
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    int      prot;
} load_seg_t;

/* Read-only PT_INTERP (ld.so) metadata cache in .bss:
 * Inherited COW by forked children and retained across In-Place uexecve().
 * Validated on every hit against fstat() (dev, ino, size, mtime). */
#define ELF_INTERP_CACHE_MAX_SEGS 16U
typedef struct {
    uint32_t   valid;
    size_t     ps;
    uint64_t   st_dev;
    uint64_t   st_ino;
    int64_t    st_size;
    int64_t    st_mtime_sec;
    uint64_t   st_mtime_nsec;
    uint64_t   e_entry;
    uint64_t   min_vaddr;
    uint64_t   max_vaddr;
    uint64_t   best_delta;
    size_t     n_segs;
    int        need_copyload;
    load_seg_t segs[ELF_INTERP_CACHE_MAX_SEGS];
#if defined(__aarch64__)
    int        svc_cache_state; /* 1=cached sites in svc_cache_buf, 2=0 sites */
    uint8_t    svc_cache_buf[4096] __attribute__((aligned(8)));
#endif
    uint64_t   vmnt_gen;
    uint32_t   vfs_pgen, vfs_ogen;
    uint8_t    chroot_active, ovl_active;
    size_t     chroot_len;
    char       chroot_vpath[ULEXEC_MAX_PATH];
    char       vpath[256];
    char       host_path[ULEXEC_MAX_PATH];
} elf_interp_cache_t;

static elf_interp_cache_t g_interp_cache;
static volatile uint32_t  g_interp_cache_lock = 0U;

void elf_interp_cache_invalidate(void) {
    uint64_t sm = 0ULL;
    u_pid_spin_lock_sig(&g_interp_cache_lock, &sm);
    g_interp_cache.valid = 0U;
    u_pid_spin_unlock_sig(&g_interp_cache_lock, sm);
}

/* =========================================================================
 * Raw Syscall & Alignment Helpers
 * ========================================================================= */

static inline int is_sys_err(long ret) {
    return (uintptr_t)ret >= (uintptr_t)(-4095L);
}

static inline size_t get_page_size(void) {
    return g_state.page_size ? g_state.page_size : 4096UL;
}

static inline uint64_t page_down(uint64_t v, size_t ps) {
    return v & ~((uint64_t)ps - 1ULL);
}

static inline int page_up_checked(uint64_t v, size_t ps, uint64_t *out) {
    uint64_t mask = (uint64_t)ps - 1ULL;
    if (v > UINT64_MAX - mask) {
        return -U_ENOEXEC;
    }
    *out = (v + mask) & ~mask;
    return 0;
}

static inline int pf_to_prot(uint32_t p_flags) {
    int prot = 0;
    if (p_flags & PF_R) {
        prot |= U_PROT_READ;
    }
    if (p_flags & PF_W) {
        prot |= U_PROT_WRITE;
    }
    if (p_flags & PF_X) {
        prot |= U_PROT_EXEC;
    }
    return prot;
}

static int sys_pread_full(int fd, void *buf, size_t len, uint64_t off) {
    unsigned char *p = (unsigned char *)buf;
    size_t         done = 0;

    while (done < len) {
        long r = u_sys_pread64(fd, p + done, len - done, off + done);
        if (r > 0) {
            done += (size_t)r;
        } else if (r == -U_EINTR) {
            continue;
        } else if (r == 0) {
            return -U_ENOEXEC;
        } else {
            return (int)r;
        }
    }
    return 0;
}

static void arch_sync_icache(uint64_t start, uint64_t end) {
    u_sync_icache((uintptr_t)start, (uintptr_t)end);
}

static void sort_u64(uint64_t *arr, size_t n) {
    for (size_t i = 1; i < n; i++) {
        uint64_t key = arr[i];
        size_t   j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = key;
    }
}

static void sort_load_segs(load_seg_t *segs, size_t n) {
    for (size_t i = 1; i < n; i++) {
        load_seg_t key = segs[i];
        size_t     j = i;
        while (j > 0 &&
               (segs[j - 1].page_start > key.page_start ||
                (segs[j - 1].page_start == key.page_start &&
                 segs[j - 1].vaddr > key.vaddr))) {
            segs[j] = segs[j - 1];
            j--;
        }
        segs[j] = key;
    }
}

static uint64_t count_rx_rw_collisions(const load_seg_t *segs, size_t n_segs,
                                       uint64_t min_vaddr, uint64_t delta, size_t ps) {
    unsigned int ps_shift = 0;
    while (ps_shift < 63U && (1ULL << ps_shift) < (uint64_t)ps) {
        ps_shift++;
    }

    uint64_t collisions = 0;
    for (size_t i = 0; i < n_segs; i++) {
        if (!(segs[i].prot & U_PROT_EXEC)) {
            continue;
        }
        uint64_t xi_v = (segs[i].vaddr - min_vaddr) + delta;
        uint64_t xi_a = page_down(xi_v, ps);
        uint64_t xi_b = 0;
        if (page_up_checked(xi_v + segs[i].memsz, ps, &xi_b) < 0) {
            return UINT64_MAX;
        }
        for (size_t j = 0; j < n_segs; j++) {
            if (!(segs[j].prot & U_PROT_WRITE)) {
                continue;
            }
            uint64_t wj_v = (segs[j].vaddr - min_vaddr) + delta;
            uint64_t wj_a = page_down(wj_v, ps);
            uint64_t wj_b = 0;
            if (page_up_checked(wj_v + segs[j].memsz, ps, &wj_b) < 0) {
                return UINT64_MAX;
            }
            uint64_t ov_a = (xi_a > wj_a) ? xi_a : wj_a;
            uint64_t ov_b = (xi_b < wj_b) ? xi_b : wj_b;
            if (ov_a < ov_b) {
                collisions += (ov_b - ov_a) >> ps_shift;
            }
        }
    }
    return collisions;
}

#if defined(__aarch64__)
static int note_buf_has_go(const unsigned char *buf, size_t len) {
    size_t pos = 0;
    while (pos <= len && len - pos >= 12U) {
        uint32_t namesz = 0;
        uint32_t descsz = 0;
        u_memcpy(&namesz, buf + pos, 4U);
        u_memcpy(&descsz, buf + pos + 4U, 4U);

        size_t name_off = pos + 12U;
        if ((uint64_t)namesz > (uint64_t)(len - name_off)) {
            break;
        }
        if ((namesz == 4U && u_memcmp(buf + name_off, "Go\0\0", 4U) == 0) ||
            (namesz == 3U && u_memcmp(buf + name_off, "Go\0", 3U) == 0)) {
            return 1;
        }

        uint64_t name_aligned = ((uint64_t)namesz + 3ULL) & ~3ULL;
        uint64_t desc_aligned = ((uint64_t)descsz + 3ULL) & ~3ULL;
        if (name_aligned > (uint64_t)(len - name_off)) {
            break;
        }
        uint64_t desc_off = (uint64_t)name_off + name_aligned;
        if (desc_aligned > (uint64_t)len - desc_off) {
            break;
        }
        pos = (size_t)(desc_off + desc_aligned);
    }
    return 0;
}

static int pt_note_is_go(int fd, uint64_t note_off, uint64_t note_sz,
                         unsigned char *scratch_buf, size_t scratch_sz,
                         size_t hdr_n, int *hdr_valid) {
    if (*hdr_valid && note_off <= (uint64_t)hdr_n &&
        note_sz <= (uint64_t)hdr_n - note_off) {
        return note_buf_has_go(scratch_buf + (size_t)note_off, (size_t)note_sz);
    }
    if (note_sz <= (uint64_t)scratch_sz) {
        *hdr_valid = 0;
        if (sys_pread_full(fd, scratch_buf, (size_t)note_sz, note_off) < 0) {
            return 0;
        }
        return note_buf_has_go(scratch_buf, (size_t)note_sz);
    }

    /* Large PT_NOTE (>4 KB): walk note headers via bounded pread64. */
    uint64_t cap = (note_sz > 65536ULL) ? 65536ULL : note_sz;
    uint64_t pos = 0;
    for (unsigned int iter = 0; iter < 256U && pos <= cap && cap - pos >= 12ULL; iter++) {
        uint32_t nhdr[3];
        if (sys_pread_full(fd, nhdr, sizeof(nhdr), note_off + pos) < 0) {
            break;
        }
        uint32_t namesz = nhdr[0];
        uint32_t descsz = nhdr[1];
        uint64_t name_off = pos + 12ULL;
        if ((uint64_t)namesz > cap - name_off) {
            break;
        }
        if (namesz == 4U || namesz == 3U) {
            char name[4];
            if (sys_pread_full(fd, name, (size_t)namesz, note_off + name_off) < 0) {
                break;
            }
            if ((namesz == 4U && u_memcmp(name, "Go\0\0", 4U) == 0) ||
                (namesz == 3U && u_memcmp(name, "Go\0", 3U) == 0)) {
                return 1;
            }
        }
        uint64_t name_aligned = ((uint64_t)namesz + 3ULL) & ~3ULL;
        uint64_t desc_aligned = ((uint64_t)descsz + 3ULL) & ~3ULL;
        if (name_aligned > cap - name_off) {
            break;
        }
        uint64_t desc_off = name_off + name_aligned;
        if (desc_aligned > cap - desc_off) {
            break;
        }
        pos = desc_off + desc_aligned;
    }
    return 0;
}

static int str_eq_bounded(const char *s, size_t avail, const char *lit, size_t lit_len) {
    if (avail <= lit_len) {
        return 0;
    }
    return (u_memcmp(s, lit, lit_len) == 0 && s[lit_len] == '\0');
}

static int shdr_name_is_go(int fd, const u_elf64_shdr_t *shstr,
                           const char *cached, size_t cached_len, uint32_t name_off) {
    if ((uint64_t)name_off >= shstr->sh_size) {
        return 0;
    }

    const char *s = NULL;
    size_t      avail = 0;
    char        tmp[24];

    if ((size_t)name_off < cached_len &&
        (cached_len == (size_t)shstr->sh_size || cached_len - (size_t)name_off >= 20U)) {
        s = cached + (size_t)name_off;
        avail = cached_len - (size_t)name_off;
    } else {
        uint64_t rem = shstr->sh_size - (uint64_t)name_off;
        size_t   rlen = (rem < sizeof(tmp)) ? (size_t)rem : sizeof(tmp);
        if (sys_pread_full(fd, tmp, rlen, shstr->sh_offset + (uint64_t)name_off) < 0) {
            return 0;
        }
        s = tmp;
        avail = rlen;
    }

    if (str_eq_bounded(s, avail, ".gopclntab", 10U) ||
        str_eq_bounded(s, avail, ".note.go.buildid", 16U) ||
        str_eq_bounded(s, avail, ".go.buildinfo", 13U)) {
        return 1;
    }
    return 0;
}
#endif

/* =========================================================================
 * ELF Segment Mapping (Fast File-Backed Path & Copy-Load Fallback)
 * ========================================================================= */

#if defined(__aarch64__)
static int map_segments_direct(int fd, const load_seg_t *segs, size_t n_segs,
                               size_t ps, svc_patch_ctx_t *pctx, uint64_t load_bias,
                               int cache_hit, void *cache_buf, uint64_t *mapped_mask) {
    uint8_t deferred_mprot[MAX_LOAD_SEGS];
    uint8_t deferred_tail_zero[MAX_LOAD_SEGS];
    size_t  n_deferred = 0;
    u_memset(deferred_mprot, 0, sizeof(deferred_mprot));
    u_memset(deferred_tail_zero, 0, sizeof(deferred_tail_zero));
#else
static int map_segments_direct(int fd, const load_seg_t *segs, size_t n_segs,
                               size_t ps, uint64_t *mapped_mask) {
#endif
    for (size_t i = 0; i < n_segs; i++) {
        const load_seg_t *s = &segs[i];

        /* Strict W^X enforcement. */
        if ((s->prot & (U_PROT_WRITE | U_PROT_EXEC)) == (U_PROT_WRITE | U_PROT_EXEC)) {
            return -U_ENOEXEC;
        }

        uint64_t map_start = s->page_start;
        uint64_t map_off = page_down(s->offset, ps);
        uint64_t file_end = s->vaddr + s->filesz;
        uint64_t map_file_end = map_start;

        if (s->filesz > 0) {
            int rc = page_up_checked(file_end, ps, &map_file_end);
            if (rc < 0) {
                return rc;
            }

            int need_tail_zero = (s->memsz > s->filesz) && (file_end < map_file_end);
            int init_prot = s->prot;
            int need_mprotect = 0;
#if defined(__aarch64__)
            int want_patch_seg = (pctx != NULL && (s->prot & U_PROT_EXEC)) ? 1 : 0;
#endif

            if ((need_tail_zero && !(s->prot & U_PROT_WRITE))
#if defined(__aarch64__)
                || want_patch_seg
#endif
            ) {
                /* Never map PROT_WRITE | PROT_EXEC simultaneously. */
                init_prot = U_PROT_READ | U_PROT_WRITE;
                need_mprotect = 1;
            }

            long r = u_sys_mmap(
                (long)(uintptr_t)map_start, (size_t)(map_file_end - map_start),
                init_prot, U_MAP_PRIVATE | U_MAP_FIXED, fd, map_off
            );
            if (is_sys_err(r)) {
                return (int)r;
            }
            if (mapped_mask && i < 64U) *mapped_mask |= (1ULL << i);

            if (need_tail_zero) {
                u_memset((void *)(uintptr_t)file_end, 0, (size_t)(map_file_end - file_end));
            }
#if defined(__aarch64__)
            if (want_patch_seg) {
                if (cache_hit) {
                    if (svc_patch_apply_cached(pctx, cache_buf, (uintptr_t)s->vaddr,
                                               (size_t)s->filesz, s->vaddr - load_bias) < 0) {
                        if (pctx->patched_count > 0U) svc_patch_revert_sites(pctx);
                        pctx->patched_count = 0U;
                        pctx = NULL;
                    }
                } else {
                    (void)svc_patch_elf_range_record(pctx, (uintptr_t)s->vaddr,
                                                     (size_t)s->filesz, s->vaddr - load_bias,
                                                     cache_buf);
                }
                if (pctx != NULL) {
                    deferred_mprot[i] = 1U;
                    deferred_tail_zero[i] = need_tail_zero ? 1U : 0U;
                    n_deferred++;
                    need_mprotect = 0;
                }
            }
#endif
            if (need_mprotect) {
                if ((s->prot & U_PROT_EXEC) && !(s->prot & U_PROT_READ)) {
                    arch_sync_icache(map_start, map_file_end);
                }
                long mr = raw_syscall(
                    U_NR_mprotect, (long)(uintptr_t)map_start, (long)(map_file_end - map_start),
                    s->prot, 0, 0, 0
                );
                if (is_sys_err(mr)) {
                    return (int)mr;
                }
                if ((s->prot & U_PROT_EXEC) && (s->prot & U_PROT_READ)) {
                    arch_sync_icache(map_start, map_file_end);
                }
            }
        }

        if (s->page_end > map_file_end) {
            long r = u_sys_mmap(
                (long)(uintptr_t)map_file_end, (size_t)(s->page_end - map_file_end),
                s->prot, U_MAP_PRIVATE | U_MAP_ANONYMOUS | U_MAP_FIXED, -1, 0
            );
            if (is_sys_err(r)) {
                return (int)r;
            }
            if (mapped_mask && i < 64U) *mapped_mask |= (1ULL << i);
        }
    }

#if defined(__aarch64__)
    if (n_deferred > 0) {
        int fin_rc = (pctx != NULL) ? svc_patch_ctx_finalize(pctx) : -1;
        int need_full_flush = (pctx == NULL || fin_rc < 0) ? 1 : 0;
        if (pctx != NULL && fin_rc < 0) {
            pctx->patched_count = 0;
        }

        int any_deferred_nonread = 0;
        for (size_t i = 0; i < n_segs; i++) {
            if (deferred_mprot[i] && !(segs[i].prot & U_PROT_READ)) {
                any_deferred_nonread = 1;
                break;
            }
        }
        /* For rare execute-only (--x) segments, flush patched sites while still RW
         * so dc cvau / ic ivau never fault on missing PROT_READ. */
        if (!need_full_flush && pctx != NULL && pctx->patched_count > 0U && any_deferred_nonread) {
            svc_sync_patched_sites(pctx);
        }

        for (size_t i = 0; i < n_segs; i++) {
            if (!deferred_mprot[i]) {
                continue;
            }
            const load_seg_t *s = &segs[i];
            uint64_t map_start = s->page_start;
            uint64_t file_end = s->vaddr + s->filesz;
            uint64_t map_file_end = 0;
            int rc = page_up_checked(file_end, ps, &map_file_end);
            if (rc < 0) {
                return rc;
            }
            if (!(s->prot & U_PROT_READ)) {
                if (need_full_flush) {
                    arch_sync_icache(map_start, map_file_end);
                } else if (deferred_tail_zero[i]) {
                    arch_sync_icache(page_down(file_end, ps), map_file_end);
                }
            }
            long mr = raw_syscall(
                U_NR_mprotect, (long)(uintptr_t)map_start, (long)(map_file_end - map_start),
                s->prot, 0, 0, 0
            );
            if (is_sys_err(mr)) {
                return (int)mr;
            }
            if (s->prot & U_PROT_READ) {
                if (need_full_flush) {
                    arch_sync_icache(map_start, map_file_end);
                } else if (deferred_tail_zero[i]) {
                    arch_sync_icache(page_down(file_end, ps), map_file_end);
                }
            }
        }

        /* Flush only the modified 4-byte svc #0 -> b veneer instructions instead
         * of invalidating icache across the entire mapped text segment. */
        if (!need_full_flush && pctx != NULL && pctx->patched_count > 0U && !any_deferred_nonread) {
            svc_sync_patched_sites(pctx);
        }
    }
#endif
    return 0;
}

static int segs_have_va_wx_overlap(const load_seg_t *segs, size_t n_segs,
                                   uint64_t a, uint64_t b) {
    for (size_t i = 0; i < n_segs; i++) {
        if (!(segs[i].page_start <= a && segs[i].page_end >= b)) {
            continue;
        }
        if ((segs[i].prot & (U_PROT_WRITE | U_PROT_EXEC)) == (U_PROT_WRITE | U_PROT_EXEC)) {
            return 1;
        }
        if (!(segs[i].prot & U_PROT_WRITE)) {
            continue;
        }
        uint64_t w_start = segs[i].vaddr;
        uint64_t w_end   = segs[i].vaddr + segs[i].memsz;
        for (size_t j = 0; j < n_segs; j++) {
            if (i == j || !(segs[j].prot & U_PROT_EXEC)) {
                continue;
            }
            if (!(segs[j].page_start <= a && segs[j].page_end >= b)) {
                continue;
            }
            uint64_t x_start = segs[j].vaddr;
            uint64_t x_end   = segs[j].vaddr + segs[j].memsz;
            if (w_start < x_end && x_start < w_end) {
                return 1;
            }
        }
    }
    return 0;
}

static int compute_subpage_prot(const load_seg_t *segs, size_t n_segs,
                                uint64_t p, int *out_prot) {
    int sp = U_PROT_NONE;
    for (size_t i = 0; i < n_segs; i++) {
        uint64_t s4_a = page_down(segs[i].vaddr, 4096U);
        uint64_t s4_b = 0;
        if (page_up_checked(segs[i].vaddr + segs[i].memsz, 4096U, &s4_b) < 0) {
            return -U_ENOEXEC;
        }
        if (s4_a <= p && s4_b >= p + 4096ULL) {
            sp |= segs[i].prot;
        }
    }
    *out_prot = sp;
    return 0;
}

#if defined(__aarch64__)
static int map_segments_copyload(int fd, const load_seg_t *segs, size_t n_segs,
                                 size_t ps, svc_patch_ctx_t *pctx, uint64_t load_bias,
                                 int cache_hit, void *cache_buf, uint64_t *mapped_mask) {
#else
static int map_segments_copyload(int fd, const load_seg_t *segs, size_t n_segs,
                                 size_t ps, uint64_t *mapped_mask) {
#endif
    /* Strict W^X check on individual PT_LOAD segments. */
    for (size_t i = 0; i < n_segs; i++) {
        if ((segs[i].prot & (U_PROT_WRITE | U_PROT_EXEC)) == (U_PROT_WRITE | U_PROT_EXEC)) {
            return -U_ENOEXEC;
        }
    }

    /* Phase 1: Map union of all segment page ranges as anonymous RW once,
     * never overwriting already-allocated shared pages. */
    uint64_t high_water = 0;
    for (size_t i = 0; i < n_segs; i++) {
        uint64_t a = segs[i].page_start;
        uint64_t b = segs[i].page_end;
        if (high_water > a) {
            a = high_water;
        }
        if (a < b) {
            long r = u_sys_mmap(
                (long)(uintptr_t)a, (size_t)(b - a),
                U_PROT_READ | U_PROT_WRITE,
                U_MAP_PRIVATE | U_MAP_ANONYMOUS | U_MAP_FIXED, -1, 0
            );
            if (is_sys_err(r)) {
                return (int)r;
            }
            if (mapped_mask && i < 64U) *mapped_mask |= (1ULL << i);
            high_water = b;
        }
    }

    /* Phase 2: Copy file bytes via pread64; BSS stays zeroed from anonymous mmap. */
    for (size_t i = 0; i < n_segs; i++) {
        const load_seg_t *s = &segs[i];
        if (s->filesz > 0) {
            int rc = sys_pread_full(fd, (void *)(uintptr_t)s->vaddr, (size_t)s->filesz, s->offset);
            if (rc < 0) {
                return rc;
            }
        }
        if (s->memsz > s->filesz) {
            u_memset((void *)(uintptr_t)(s->vaddr + s->filesz), 0, (size_t)(s->memsz - s->filesz));
        }
    }

#if defined(__aarch64__)
    /* Phase 2.5: Patch AArch64 svc #0 sites strictly while segments are still RW
     * (zero RWX), then finalize veneer to RX before Phase 3 transitions code to RX. */
    if (pctx != NULL) {
        for (size_t i = 0; i < n_segs; i++) {
            const load_seg_t *s = &segs[i];
            if ((s->prot & U_PROT_EXEC) && s->filesz > 0) {
                if (cache_hit) {
                    if (svc_patch_apply_cached(pctx, cache_buf, (uintptr_t)s->vaddr,
                                               (size_t)s->filesz, s->vaddr - load_bias) < 0) {
                        if (pctx->patched_count > 0U) svc_patch_revert_sites(pctx);
                        pctx->patched_count = 0U;
                        pctx = NULL;
                        break;
                    }
                } else {
                    (void)svc_patch_elf_range_record(pctx, (uintptr_t)s->vaddr,
                                                     (size_t)s->filesz, s->vaddr - load_bias,
                                                     cache_buf);
                }
            }
        }
        if (pctx != NULL && svc_patch_ctx_finalize(pctx) < 0) {
            pctx->patched_count = 0;
        }
    }
#endif

    /* Phase 3: Apply merged per-interval final protections. */
    _Static_assert(MAX_LOAD_SEGS * 2U * sizeof(uint64_t) <= 4096U, "bounds exceeds scratch path_a");
    ulexec_scratch_t *bsc = ulexec_acquire_scratch();
    if (!bsc) {
        return -U_ENOMEM;
    }
    uint64_t *bounds = (uint64_t *)(void *)bsc->path_a;
    int       rc_out = 0;
    size_t    nb = 0;
    for (size_t i = 0; i < n_segs; i++) {
        bounds[nb++] = segs[i].page_start;
        bounds[nb++] = segs[i].page_end;
    }
    sort_u64(bounds, nb);

    /* Deduplicate sorted boundaries in place. */
    size_t ub = 0;
    for (size_t i = 0; i < nb; i++) {
        if (ub == 0 || bounds[i] != bounds[ub - 1]) {
            bounds[ub++] = bounds[i];
        }
    }

    for (size_t k = 0; k + 1 < ub; k++) {
        uint64_t a = bounds[k];
        uint64_t b = bounds[k + 1];
        int      covered = 0;
        int      prot = 0;

        for (size_t i = 0; i < n_segs; i++) {
            if (segs[i].page_start <= a && segs[i].page_end >= b) {
                covered = 1;
                prot |= segs[i].prot;
            }
        }
        if (!covered) {
            continue;
        }

        if ((prot & (U_PROT_WRITE | U_PROT_EXEC)) == (U_PROT_WRITE | U_PROT_EXEC)) {
            /* Reject true VA overlap or W+X sharing on 4 KB kernels. */
            if (ps <= 4096U || segs_have_va_wx_overlap(segs, n_segs, a, b)) {
                rc_out = -U_ENOEXEC;
                goto out_bounds;
            }

            /* Reject if any 4 KB sub-page has both PF_W and PF_X (never fall
             * through to RWX on same-4 KB W+X conflict). */
            for (uint64_t p = a; p < b; p += 4096ULL) {
                int sp = 0;
                int prc = compute_subpage_prot(segs, n_segs, p, &sp);
                if (prc < 0) {
                    rc_out = prc;
                    goto out_bounds;
                }
                if ((sp & (U_PROT_WRITE | U_PROT_EXEC)) == (U_PROT_WRITE | U_PROT_EXEC)) {
                    rc_out = -U_ENOEXEC;
                    goto out_bounds;
                }
            }

            /* 4 KB-aligned RX and RW segments fell into the same >4 KB host page
             * without overlapping in any 4 KB sub-page. Probe unaligned a + 4096U
             * BEFORE a so real 16 KB kernels return -EINVAL cleanly without
             * mutating page a first; on 4 KB kernels simulating 16 KB, finish
             * applying strict-W^X 4 KB sub-page protections. */
            int sub_ok = 1;
            if (a + 4096ULL < b) {
                int sp_probe = 0;
                int prc = compute_subpage_prot(segs, n_segs, a + 4096ULL, &sp_probe);
                if (prc < 0) {
                    rc_out = prc;
                    goto out_bounds;
                }
                if ((sp_probe & U_PROT_EXEC) && !(sp_probe & U_PROT_READ)) {
                    arch_sync_icache(a + 4096ULL, a + 8192ULL);
                }
                long mr = raw_syscall(
                    U_NR_mprotect, (long)(uintptr_t)(a + 4096ULL), 4096L, sp_probe, 0, 0, 0
                );
                if (is_sys_err(mr)) {
                    if ((int)mr == -U_EINVAL) {
                        sub_ok = 0;
                    } else {
                        rc_out = (int)mr;
                        goto out_bounds;
                    }
                } else if ((sp_probe & U_PROT_EXEC) && (sp_probe & U_PROT_READ)) {
                    arch_sync_icache(a + 4096ULL, a + 8192ULL);
                }
            }
            if (sub_ok) {
                for (uint64_t p = a; p < b; p += 4096ULL) {
                    if (p == a + 4096ULL) {
                        continue;
                    }
                    int sp = 0;
                    int prc = compute_subpage_prot(segs, n_segs, p, &sp);
                    if (prc < 0) {
                        rc_out = prc;
                        goto out_bounds;
                    }
                    if ((sp & U_PROT_EXEC) && !(sp & U_PROT_READ)) {
                        arch_sync_icache(p, p + 4096ULL);
                    }
                    long mr = raw_syscall(
                        U_NR_mprotect, (long)(uintptr_t)p, 4096L, sp, 0, 0, 0
                    );
                    if (is_sys_err(mr)) {
                        if ((int)mr == -U_EINVAL) {
                            sub_ok = 0;
                            break;
                        }
                        rc_out = (int)mr;
                        goto out_bounds;
                    }
                    if ((sp & U_PROT_EXEC) && (sp & U_PROT_READ)) {
                        arch_sync_icache(p, p + 4096ULL);
                    }
                }
            }
            if (sub_ok) {
                continue;
            }
        }

        if ((prot & U_PROT_EXEC) && !(prot & U_PROT_READ)) {
            arch_sync_icache(a, b);
        }
        long mr = raw_syscall(U_NR_mprotect, (long)(uintptr_t)a, (long)(b - a), prot, 0, 0, 0);
        if (is_sys_err(mr)) {
            rc_out = (int)mr;
            goto out_bounds;
        }
        if ((prot & U_PROT_EXEC) && (prot & U_PROT_READ)) {
            arch_sync_icache(a, b);
        }
    }

out_bounds:
    ulexec_release_scratch(bsc);
    return rc_out;
}

/* =========================================================================
 * Single ELF Image Loader
 * ========================================================================= */

static int elf_load_one_fd(int fd, int close_fd, int allow_interp,
                           int allow_svc_patch, int *out_is_go,
                           const char *cache_vpath, const char *cache_host_path,
                           elf_image_t *img) {
    u_memset(img, 0, sizeof(*img));
    if (out_is_go != NULL) {
        *out_is_go = 0;
    }
#if !defined(__aarch64__)
    (void)allow_svc_patch;
#endif
    if (fd < 0) {
        return -U_EBADF;
    }

    size_t            ps = get_page_size();
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    ulexec_scratch_t *sc2 = sc ? ulexec_acquire_scratch() : NULL;
    int               rc = 0;
    if (!sc || !sc2) {
        rc = -U_ENOMEM;
        goto fail;
    }

    /* Coalesce Ehdr, Phdr[], and PT_INTERP reads into one 4 KB read into sc->misc. */
    size_t hdr_n = 0;
    for (;;) {
        long r = u_sys_pread64(fd, sc->misc, sizeof(sc->misc), 0);
        if (r >= 0) {
            hdr_n = (size_t)r;
            break;
        }
        if (r == -U_EINTR) {
            continue;
        }
        rc = (int)r;
        goto fail;
    }

    u_elf_ehdr_t ehdr;
    if (hdr_n >= sizeof(ehdr)) {
        u_memcpy(&ehdr, sc->misc, sizeof(ehdr));
    } else if (hdr_n == 0U) {
        rc = -U_ENOEXEC;
        goto fail;
    } else {
        u_memcpy(&ehdr, sc->misc, hdr_n);
        rc = sys_pread_full(fd, (unsigned char *)&ehdr + hdr_n,
                            sizeof(ehdr) - hdr_n, (uint64_t)hdr_n);
        if (rc < 0) {
            goto fail;
        }
    }

    /* Validate target-arch little-endian ELF header. */
    if (ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F' ||
        ehdr.e_ident[EI_CLASS] != U_ELF_CLASS ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_ident[EI_VERSION] != EV_CURRENT ||
        (ehdr.e_type != ET_EXEC && ehdr.e_type != ET_DYN) ||
        ehdr.e_machine != U_ELF_MACHINE ||
        ehdr.e_phentsize != sizeof(u_elf_phdr_t) ||
        ehdr.e_phnum == 0 || ehdr.e_phnum > MAX_PHDRS) {
        rc = -U_ENOEXEC;
        goto fail;
    }

    /* Use the scratch slot for phdrs + load_seg_t metadata to keep stack tiny. */
    _Static_assert(MAX_PHDRS * sizeof(u_elf_phdr_t) <= 8192U - 8U, "phdrs exceed scratch path_a+path_b");
    _Static_assert(MAX_LOAD_SEGS * sizeof(load_seg_t) <= 4096U - 8U, "segs exceed scratch path_c");

    size_t phdr_bytes = (size_t)ehdr.e_phnum * sizeof(u_elf_phdr_t);

    if ((uint64_t)ehdr.e_phoff > UINT64_MAX - (uint64_t)phdr_bytes) {
        rc = -U_ENOEXEC;
        goto fail;
    }

    u_elf_phdr_t *phdrs = (u_elf_phdr_t *)(((uintptr_t)sc->path_a + 7U) & ~(uintptr_t)7U);
    load_seg_t   *segs = (load_seg_t *)(((uintptr_t)sc->path_c + 7U) & ~(uintptr_t)7U);

    if ((uint64_t)ehdr.e_phoff + (uint64_t)phdr_bytes <= (uint64_t)hdr_n) {
        u_memcpy(phdrs, sc->misc + (size_t)ehdr.e_phoff, phdr_bytes);
    } else {
        rc = sys_pread_full(fd, phdrs, phdr_bytes, (uint64_t)ehdr.e_phoff);
        if (rc < 0) {
            goto fail;
        }
    }

    uint64_t min_vaddr = UINT64_MAX;
    uint64_t max_vaddr = 0;
    uint64_t max_p_align = 0;
    size_t   n_segs = 0;
    int      has_pt_phdr = 0;
    uint64_t pt_phdr_vaddr = 0;
    int      has_phdr_from_load = 0;
    uint64_t phdr_from_load_vaddr = 0;
    int      need_copyload = 0;

    for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
        const u_elf_phdr_t *p = &phdrs[i];

        if (p->p_type == PT_PHDR) {
            has_pt_phdr = 1;
            pt_phdr_vaddr = p->p_vaddr;
            continue;
        }

        if (p->p_type == PT_INTERP && allow_interp) {
            if (p->p_filesz == 0 || p->p_filesz >= ULEXEC_MAX_PATH) {
                rc = -U_ENOEXEC;
                goto fail;
            }
            if ((uint64_t)p->p_offset <= UINT64_MAX - (uint64_t)p->p_filesz &&
                (uint64_t)p->p_offset + (uint64_t)p->p_filesz <= (uint64_t)hdr_n) {
                u_memcpy(img->interp_vpath, sc->misc + (size_t)p->p_offset, (size_t)p->p_filesz);
            } else {
                rc = sys_pread_full(fd, img->interp_vpath, (size_t)p->p_filesz,
                                    (uint64_t)p->p_offset);
                if (rc < 0) {
                    goto fail;
                }
            }
            img->interp_vpath[p->p_filesz] = '\0';
            if (img->interp_vpath[p->p_filesz - 1U] != '\0' || img->interp_vpath[0] == '\0') {
                rc = -U_ENOEXEC;
                goto fail;
            }
            for (size_t k = 0U; k < (size_t)p->p_filesz - 1U && img->interp_vpath[k] != '\0'; k++) {
                uint8_t ch = (uint8_t)img->interp_vpath[k];
                if (ch < 0x20U || ch == 0x7fU) {
                    rc = -U_ENOEXEC;
                    goto fail;
                }
            }
            img->has_interp = 1;
            continue;
        }

        if (p->p_type != PT_LOAD || p->p_memsz == 0) {
            continue;
        }

        if (n_segs >= MAX_LOAD_SEGS || p->p_filesz > p->p_memsz) {
            rc = -U_ENOEXEC;
            goto fail;
        }
        uint64_t pv = (uint64_t)p->p_vaddr, pm = (uint64_t)p->p_memsz;
        uint64_t po = (uint64_t)p->p_offset, pf = (uint64_t)p->p_filesz;
        if (pv > UINT64_MAX - pm || po > UINT64_MAX - pf) {
            rc = -U_ENOEXEC;
            goto fail;
        }
        uint64_t seg_start = page_down(pv, ps);
        uint64_t seg_end = 0;
        rc = page_up_checked(pv + pm, ps, &seg_end);
        if (rc < 0) goto fail;
#if UINTPTR_MAX == 0xFFFFFFFFU
        if (pv + pm > (uint64_t)UINT32_MAX || seg_end > (uint64_t)UINT32_MAX ||
            po + pf > (uint64_t)UINT32_MAX) {
            rc = -U_ENOEXEC;
            goto fail;
        }
#endif
        if (seg_start < min_vaddr) min_vaddr = seg_start;
        if (seg_end > max_vaddr) max_vaddr = seg_end;
        if ((uint64_t)p->p_align > max_p_align) max_p_align = (uint64_t)p->p_align;
        if (!has_phdr_from_load && (uint64_t)ehdr.e_phoff >= po &&
            (uint64_t)ehdr.e_phoff + (uint64_t)phdr_bytes <= po + pf) {
            has_phdr_from_load = 1;
            phdr_from_load_vaddr = pv + ((uint64_t)ehdr.e_phoff - po);
        }

        if ((p->p_vaddr & ((uint64_t)ps - 1ULL)) != (p->p_offset & ((uint64_t)ps - 1ULL))) {
            need_copyload = 1;
        }

        segs[n_segs].page_start = seg_start;
        segs[n_segs].page_end = seg_end;
        segs[n_segs].vaddr = p->p_vaddr;
        segs[n_segs].offset = p->p_offset;
        segs[n_segs].filesz = p->p_filesz;
        segs[n_segs].memsz = p->p_memsz;
        segs[n_segs].prot = pf_to_prot(p->p_flags);
        n_segs++;
    }

    if (n_segs == 0 || min_vaddr >= max_vaddr) {
        rc = -U_ENOEXEC;
        goto fail;
    }

#if defined(__aarch64__)
    /* Detect Go binaries (via PT_NOTE or section names) and prepare AArch64
     * load-time svc #0 fast-path patching with persistent per-file offset cache.
     * Note: sc->path_c holds segs[] for the duration of elf_load_one(), so
     * sc->misc (4 KB, 8-byte aligned) is used for the patch cache once hdr_n /
     * .shstrtab reads finish. */
    _Static_assert(offsetof(ulexec_scratch_t, path_b) == offsetof(ulexec_scratch_t, path_a) + 4096U,
                   "scratch path_a and path_b must be contiguous");
    _Static_assert(128U * sizeof(u_elf64_shdr_t) <= 8192U,
                   "128 ELF64 shdrs must fit in scratch path_a+path_b");
    _Static_assert(sizeof(sc->misc) == 4096U,
                   "sc->misc must be 4096 bytes for svc patch cache");

    int has_exec_seg = 0;
    for (size_t i = 0; i < n_segs; i++) {
        if ((segs[i].prot & U_PROT_EXEC) && segs[i].filesz > 0) {
            has_exec_seg = 1;
            break;
        }
    }

    int               is_go = 0;
    int               is_dyn_main = (allow_interp && img->has_interp) ? 1 : 0;
    int               cache_state = 0; /* 0 = miss, 1 = hit (>=1 sites), 2 = hit (0 sites) */
    int               do_svc_patch = 0;
    _Static_assert(SVC_MAX_EXEC_RANGES * sizeof(svc_exec_range_t) <= 4096U, "exec_ranges exceeds path_c");
    svc_exec_range_t *exec_ranges = (svc_exec_range_t *)(void *)sc2->path_c;
    uint32_t          n_exec_ranges = 0;

    if (allow_svc_patch || out_is_go != NULL) {
        /* Cheap PT_NOTE Go check (zero extra syscalls when PT_NOTE fits in the
         * initial 4 KB sc->misc read) for main executables (both dynamic cgo
         * Go binaries and static Go binaries). */
        if (allow_interp) {
            int hdr_valid = 1;
            for (uint16_t i = 0; i < ehdr.e_phnum && !is_go; i++) {
                const u_elf_phdr_t *p = &phdrs[i];
                if (p->p_type != PT_NOTE || p->p_filesz < 12ULL) {
                    continue;
                }
                if (p->p_offset > UINT64_MAX - p->p_filesz) {
                    continue;
                }
                is_go = pt_note_is_go(fd, p->p_offset, p->p_filesz,
                                      (unsigned char *)sc->misc, sizeof(sc->misc),
                                      hdr_n, &hdr_valid);
            }
        }

        /* Skip scanning dynamically-linked main executables (they route
         * syscalls through PT_INTERP / libc.so and have 0 inline svc #0). */
        if (!is_go && !is_dyn_main) {
            /* Probe persistent per-file offset cache before parsing section
             * headers (phdrs and hdr_n are dead at this point). */
            if (allow_svc_patch && has_exec_seg) {
                cache_state = svc_patch_cache_load(fd, sc->misc);
            }

            if (cache_state == 1) {
                /* Cache hit (>=1 sites, already verified non-Go): skip shdrs. */
                do_svc_patch = 1;
            } else if (cache_state == 2) {
                /* Cache hit (0 sites, already verified non-Go): skip shdrs & patch. */
                do_svc_patch = 0;
            } else {
                /* Cache miss (or NO_FAST_SVC Go check on static exe): reuse
                 * sc->path_a+path_b (8 KB) for shdrs and sc->misc (4 KB) for
                 * .shstrtab. */
                if (ehdr.e_shoff != 0 && ehdr.e_shnum > 0 && ehdr.e_shnum <= 128U &&
                    ehdr.e_shentsize == sizeof(u_elf64_shdr_t) &&
                    ehdr.e_shstrndx < ehdr.e_shnum) {
                    size_t shdr_bytes = (size_t)ehdr.e_shnum * sizeof(u_elf64_shdr_t);
                    if (ehdr.e_shoff <= UINT64_MAX - (uint64_t)shdr_bytes) {
                        u_elf64_shdr_t *shdrs = (u_elf64_shdr_t *)(void *)sc->path_a;
                        if (sys_pread_full(fd, shdrs, shdr_bytes, ehdr.e_shoff) == 0) {
                            const u_elf64_shdr_t *shstr = &shdrs[ehdr.e_shstrndx];
                            size_t shstr_cached = 0;
                            if (shstr->sh_size > 0 &&
                                shstr->sh_offset <= UINT64_MAX - shstr->sh_size) {
                                size_t to_read = (shstr->sh_size > sizeof(sc->misc))
                                               ? sizeof(sc->misc)
                                               : (size_t)shstr->sh_size;
                                if (sys_pread_full(fd, sc->misc, to_read, shstr->sh_offset) == 0) {
                                    shstr_cached = to_read;
                                }
                            }

                            if (shstr_cached > 0) {
                                for (uint16_t i = 0; i < ehdr.e_shnum; i++) {
                                    const u_elf64_shdr_t *sh = &shdrs[i];
                                    if (shdr_name_is_go(fd, shstr, sc->misc, shstr_cached, sh->sh_name)) {
                                        is_go = 1;
                                        n_exec_ranges = 0;
                                        break;
                                    }
                                    if (allow_svc_patch &&
                                        sh->sh_type == SHT_PROGBITS &&
                                        (sh->sh_flags & SHF_EXECINSTR) &&
                                        sh->sh_size >= 8ULL &&
                                        sh->sh_addr <= UINT64_MAX - sh->sh_size) {
                                        if (n_exec_ranges < SVC_MAX_EXEC_RANGES) {
                                            exec_ranges[n_exec_ranges].vaddr_start = sh->sh_addr;
                                            exec_ranges[n_exec_ranges].vaddr_end   = sh->sh_addr + sh->sh_size;
                                            n_exec_ranges++;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (allow_svc_patch && !is_go && n_exec_ranges > 0U && has_exec_seg) {
                    do_svc_patch = 1;
                    svc_patch_cache_init_record(sc->misc);
                }
            }
        }
    }
#endif

    /* Sort segments by page_start and check for page overlaps across segments. */
    sort_load_segs(segs, n_segs);
    for (size_t i = 1; i < n_segs; i++) {
        if (segs[i].page_start < segs[i - 1].page_end) {
            need_copyload = 1;
            break;
        }
    }

    uint64_t total_span = max_vaddr - min_vaddr;

    /* On >4 KB host kernels (e.g. 16 KB Android 15+), phase-shift ET_DYN
     * 4 KB-aligned ELFs by a 4 KB-aligned sub-page delta to separate RX and RW
     * onto distinct host pages (pure zero-RWX and PT_GNU_RELRO safety). */
    uint64_t best_delta = 0;
    if (ehdr.e_type == ET_DYN && ps > 4096U && (ps & (ps - 1U)) == 0 &&
        max_p_align < (uint64_t)ps) {
        uint64_t best_col = count_rx_rw_collisions(segs, n_segs, min_vaddr, 0, ps);
        if (best_col > 0) {
            size_t step = (max_p_align >= 4096U) ? (size_t)max_p_align : 4096U;
            if ((step & (step - 1U)) != 0 || step >= ps) {
                step = 4096U;
            }
            for (uint64_t d = (uint64_t)step; d < (uint64_t)ps; d += (uint64_t)step) {
                uint64_t col = count_rx_rw_collisions(segs, n_segs, min_vaddr, d, ps);
                if (col < best_col) {
                    best_col = col;
                    best_delta = d;
                    if (best_col == 0) {
                        break;
                    }
                }
            }
        }
    }

    /* Phase-shifted ET_DYN segments are not host-page congruent with p_offset;
     * force copy-load whenever delta != 0. */
    if (best_delta != 0) {
        need_copyload = 1;
    }

    uint64_t load_bias = 0;
    uint64_t reserve_len = 0;
    uint64_t elf_base = 0;
    void    *reserved_base = NULL;
#if defined(__aarch64__)
    _Static_assert(sizeof(svc_patch_ctx_t) <= 4096U, "pctx exceeds scratch path_a");
    void            *veneer_base = NULL;
    svc_patch_ctx_t *pctx_buf = (svc_patch_ctx_t *)(void *)sc2->path_a;
    svc_patch_ctx_t *pctx_ptr = NULL;
#endif

    if (ehdr.e_type == ET_DYN) {
        reserve_len = total_span;
        if (best_delta != 0) {
            if (reserve_len > UINT64_MAX - (uint64_t)ps) {
                rc = -U_ENOMEM;
                goto fail;
            }
            reserve_len += (uint64_t)ps;
        }
#if defined(__aarch64__)
        int reserve_veneer = do_svc_patch;
        if (reserve_veneer) {
            if (reserve_len > UINT64_MAX - (uint64_t)ps) {
                rc = -U_ENOMEM;
                goto fail;
            }
            reserve_len += (uint64_t)ps;
        }
#endif
        if (reserve_len > (uint64_t)SIZE_MAX) {
            rc = -U_ENOMEM;
            goto fail;
        }

        long mmap_hint = 0;
#if defined(__aarch64__) || defined(__x86_64__)
        /* Match Linux binfmt_elf.c ELF_ET_DYN_BASE (~2/3 of 39-bit TASK_SIZE) for main
         * PIE executables instead of letting top-down mmap(0) land near 0x7f_xxxx_xxxx,
         * where <4 GB headroom below stack starves V8/Electron/Chromium CodeRange
         * near-code reservations. Non-MAP_FIXED hint lets smaller-VA kernels fall back. */
        if (allow_interp) {
            uint64_t jitter = (((uint64_t)(uintptr_t)&ehdr >> 12) & 0x3FFFULL) * (uint64_t)ps;
            mmap_hint = (long)(0x5555000000ULL + jitter);
        }
#endif
        long res = u_sys_mmap(
            mmap_hint, (size_t)reserve_len, U_PROT_NONE,
            U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0
        );
        if (is_sys_err(res)) {
            rc = (int)res;
            goto fail;
        }
        reserved_base = (void *)(uintptr_t)res;
        elf_base = (uint64_t)(uintptr_t)reserved_base;

#if defined(__aarch64__)
        if (reserve_veneer) {
            veneer_base = reserved_base;
            elf_base += (uint64_t)ps;
            long vr = u_sys_mmap(
                (long)(uintptr_t)veneer_base, ps,
                U_PROT_READ | U_PROT_WRITE,
                U_MAP_PRIVATE | U_MAP_ANONYMOUS | U_MAP_FIXED, -1, 0
            );
            if (!is_sys_err(vr)) {
                svc_patch_ctx_init(pctx_buf, veneer_base, ps);
                if (n_exec_ranges > 0U) {
                    u_memcpy(pctx_buf->ranges, exec_ranges,
                             (size_t)n_exec_ranges * sizeof(svc_exec_range_t));
                    pctx_buf->n_ranges = n_exec_ranges;
                }
                pctx_ptr = pctx_buf;
            }
        }
#endif
        load_bias = (elf_base + best_delta) - min_vaddr;
    } else {
        /* ET_EXEC: ensure guest does not overlap uProot high VA. */
        if (max_vaddr > ULEXEC_SELF_VA_START && min_vaddr < ULEXEC_SELF_VA_END) {
            rc = -U_ENOMEM;
            goto fail;
        }
        for (size_t i = 0; i < n_segs; i++) {
            if (segs[i].page_end > (uint64_t)UINTPTR_MAX ||
                sigsys_range_overlaps_internal((uintptr_t)segs[i].page_start,
                                               (size_t)(segs[i].page_end - segs[i].page_start))) {
                rc = -U_ENOMEM;
                goto fail;
            }
        }
        load_bias = 0;
#if defined(__aarch64__)
        if (do_svc_patch) {
            /* Pass the full [min_vaddr, max_vaddr) ET_EXEC span so the veneer
             * page is placed outside all PT_LOAD segments (never clobbered by
             * subsequent MAP_FIXED .rodata/.data/.bss mappings). */
            veneer_base = svc_alloc_nearby_veneer((uintptr_t)min_vaddr, (uintptr_t)max_vaddr, ps);
            if (veneer_base != NULL) {
                uint64_t va = (uint64_t)(uintptr_t)veneer_base;
                uint64_t vb = va + (uint64_t)ps;
                int      overlap = 0;
                for (size_t i = 0; i < n_segs; i++) {
                    if (va < segs[i].page_end && segs[i].page_start < vb) {
                        overlap = 1;
                        break;
                    }
                }
                if (overlap) {
                    raw_syscall(U_NR_munmap, (long)(uintptr_t)veneer_base, (long)ps, 0, 0, 0, 0);
                    veneer_base = NULL;
                }
            }
            if (veneer_base != NULL) {
                svc_patch_ctx_init(pctx_buf, veneer_base, ps);
                if (n_exec_ranges > 0U) {
                    u_memcpy(pctx_buf->ranges, exec_ranges,
                             (size_t)n_exec_ranges * sizeof(svc_exec_range_t));
                    pctx_buf->n_ranges = n_exec_ranges;
                }
                pctx_ptr = pctx_buf;
            }
        }
#endif
    }

    /* Save un-biased segment layout if we may populate g_interp_cache after mapping. */
    _Static_assert(ELF_INTERP_CACHE_MAX_SEGS * sizeof(load_seg_t) <= 4096U, "unbias_segs exceeds path_b");
    load_seg_t *unbias_segs = (load_seg_t *)(void *)sc2->path_b;
    int want_cache_interp = (!allow_interp && cache_vpath != NULL && cache_host_path != NULL &&
                             ehdr.e_type == ET_DYN && n_segs <= ELF_INTERP_CACHE_MAX_SEGS &&
                             u_strlen(cache_vpath) < sizeof(g_interp_cache.vpath) &&
                             u_strlen(cache_host_path) < sizeof(g_interp_cache.host_path));
    if (want_cache_interp) {
        u_memcpy(unbias_segs, segs, n_segs * sizeof(load_seg_t));
    }

    /* Apply load_bias and recompute host-page-aligned bounds for all segments. */
    for (size_t i = 0; i < n_segs; i++) {
        segs[i].vaddr += load_bias;
        segs[i].page_start = page_down(segs[i].vaddr, ps);
        rc = page_up_checked(segs[i].vaddr + segs[i].memsz, ps, &segs[i].page_end);
        if (rc < 0) {
            goto fail_unmap;
        }
        if (ehdr.e_type == ET_DYN) {
            uint64_t res_end = (uint64_t)(uintptr_t)reserved_base + reserve_len;
            if (segs[i].page_start < elf_base || segs[i].page_end > res_end) {
                rc = -U_ENOEXEC;
                goto fail_unmap;
            }
        }
#if UINTPTR_MAX == 0xFFFFFFFFU
        if (segs[i].page_end > (uint64_t)UINT32_MAX) { rc = -U_ENOEXEC; goto fail_unmap; }
#endif
    }
    if (best_delta != 0) {
        sort_load_segs(segs, n_segs);
    }

    uint64_t mapped_mask = 0ULL;
    if (need_copyload) {
#if defined(__aarch64__)
        rc = map_segments_copyload(fd, segs, n_segs, ps, pctx_ptr, load_bias,
                                   cache_state == 1, sc->misc, &mapped_mask);
#else
        rc = map_segments_copyload(fd, segs, n_segs, ps, &mapped_mask);
#endif
    } else {
#if defined(__aarch64__)
        rc = map_segments_direct(fd, segs, n_segs, ps, pctx_ptr, load_bias,
                                 cache_state == 1, sc->misc, &mapped_mask);
#else
        rc = map_segments_direct(fd, segs, n_segs, ps, &mapped_mask);
#endif
    }

    if (!need_copyload && (rc == -U_EACCES || rc == -U_EPERM)) {
        /* VERIFY-ON-DEVICE(android-12-sdcardfs & android-15-16k):
         * noexec mount (Android 14 FUSE /sdcard, Android 12 sdcardfs, or 16 KB
         * noexec volume) denied file-backed PROT_EXEC or VM_MAYEXEC mprotect;
         * fall back to strict W^X anonymous RW -> pread64 -> mprotect(RX).
         * Test ET_EXEC, ET_DYN PIE, and PT_INTERP on /sdcard & 16 KB pages,
         * verifying 0 RWE in /proc/self/maps and fast-svc veneer integrity. */
#if defined(__aarch64__)
        if (pctx_ptr != NULL) {
            if (pctx_buf->veneer_base != NULL) {
                void *vb = pctx_buf->veneer_base;
                long  vr = u_sys_mmap(
                    (long)(uintptr_t)vb, ps,
                    U_PROT_READ | U_PROT_WRITE,
                    U_MAP_PRIVATE | U_MAP_ANONYMOUS | U_MAP_FIXED, -1, 0
                );
                if (!is_sys_err(vr)) {
                    svc_patch_ctx_init(pctx_buf, vb, ps);
                    if (n_exec_ranges > 0U) {
                        u_memcpy(pctx_buf->ranges, exec_ranges,
                                 (size_t)n_exec_ranges * sizeof(svc_exec_range_t));
                        pctx_buf->n_ranges = n_exec_ranges;
                    }
                } else {
                    if (reserved_base == NULL) {
                        raw_syscall(U_NR_munmap, (long)(uintptr_t)vb, (long)ps, 0, 0, 0, 0);
                        veneer_base = NULL;
                    }
                    pctx_buf->veneer_base = NULL;
                    pctx_ptr = NULL;
                }
            } else {
                veneer_base = NULL;
                pctx_ptr = NULL;
            }
            if (cache_state == 0 && pctx_ptr != NULL) {
                svc_patch_cache_init_record(sc->misc);
            }
        }
        rc = map_segments_copyload(fd, segs, n_segs, ps, pctx_ptr, load_bias,
                                   cache_state == 1, sc->misc, &mapped_mask);
#else
        rc = map_segments_copyload(fd, segs, n_segs, ps, &mapped_mask);
#endif
    }

    if (rc < 0) {
        goto fail_unmap;
    }

#if defined(__aarch64__)
    /* Persist scan result on cache miss (including count=0 for 0-svc static ELFs). */
    if (cache_state == 0 && pctx_ptr != NULL && !is_go) {
        svc_patch_cache_save(fd, sc->misc, 0ULL, 0ULL, 0ULL);
    }

    if (pctx_ptr != NULL && pctx_buf->patched_count > 0) {
        g_state.fast_svc_active = 1;
    } else if (pctx_ptr != NULL && pctx_buf->veneer_base != NULL) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)pctx_buf->veneer_base, (long)ps, 0, 0, 0, 0);
    } else if (pctx_ptr == NULL && veneer_base != NULL) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)veneer_base, (long)ps, 0, 0, 0, 0);
    }
    if (out_is_go != NULL) {
        *out_is_go = is_go;
    }
    if (want_cache_interp && is_go) {
        want_cache_interp = 0;
    }
#endif

    if (want_cache_interp && u_atomic_load32_acq(&g_state.vfork_active) == 0U &&
        u_atomic_load32_acq(&g_state.clone_vm_shared) == 0U
#if defined(__aarch64__)
        && (allow_svc_patch || (g_state.cfg.flags & ULEXEC_FLAG_NO_FAST_SVC))
#endif
    ) {
        struct u_stat ist;
        if (raw_syscall(U_NR_fstat, (long)fd, (long)(uintptr_t)&ist, 0, 0, 0, 0) == 0) {
            uint64_t vgen = vmnt_get_gen(), sm = 0ULL;
            uint32_t pgen = vfs_cache_prefix_gen(), ogen = vfs_cache_opq_gen();
            uint8_t ovl_a = (uint8_t)(vfs_overlay_active() ? 1U : 0U);
            u_pid_spin_lock_sig(&g_interp_cache_lock, &sm);
            g_interp_cache.valid = 0U; g_interp_cache.ps = ps;
            g_interp_cache.st_dev = (uint64_t)ist.st_dev; g_interp_cache.st_ino = (uint64_t)ist.st_ino;
            g_interp_cache.st_size = (int64_t)ist.st_size; g_interp_cache.st_mtime_sec = (int64_t)ist.st_mtime;
            g_interp_cache.st_mtime_nsec = (uint64_t)ist.st_mtime_nsec; g_interp_cache.e_entry = ehdr.e_entry;
            g_interp_cache.min_vaddr = min_vaddr; g_interp_cache.max_vaddr = max_vaddr;
            g_interp_cache.best_delta = best_delta; g_interp_cache.n_segs = n_segs;
            g_interp_cache.need_copyload = need_copyload;
            u_memcpy(g_interp_cache.segs, unbias_segs, n_segs * sizeof(load_seg_t));
#if defined(__aarch64__)
            if (pctx_ptr != NULL && pctx_buf->patched_count > 0) {
                g_interp_cache.svc_cache_state = 1;
                u_memcpy(g_interp_cache.svc_cache_buf, sc->misc, sizeof(g_interp_cache.svc_cache_buf));
            } else {
                g_interp_cache.svc_cache_state = (allow_svc_patch ? 2 : 0);
            }
#endif
            g_interp_cache.vmnt_gen = vgen; g_interp_cache.vfs_pgen = pgen; g_interp_cache.vfs_ogen = ogen;
            g_interp_cache.ovl_active = ovl_a; g_interp_cache.chroot_active = (uint8_t)g_state.virt_chroot_active;
            g_interp_cache.chroot_len = g_state.virt_chroot_len;
            if (g_state.virt_chroot_active && g_state.virt_chroot_len < sizeof(g_interp_cache.chroot_vpath))
                u_memcpy(g_interp_cache.chroot_vpath, g_state.virt_chroot_vpath, g_state.virt_chroot_len + 1U);
            else g_interp_cache.chroot_vpath[0] = '\0';
            u_strcpy_safe(g_interp_cache.vpath, sizeof(g_interp_cache.vpath), cache_vpath);
            u_strcpy_safe(g_interp_cache.host_path, sizeof(g_interp_cache.host_path), cache_host_path);
            g_interp_cache.valid = 1U;
            u_pid_spin_unlock_sig(&g_interp_cache_lock, sm);
        }
    }

    img->load_bias = load_bias;
    img->entry = load_bias + ehdr.e_entry;
    img->phent = ehdr.e_phentsize;
    img->phnum = ehdr.e_phnum;
    if (reserved_base != NULL) {
        img->map_start = (uintptr_t)reserved_base;
        img->map_end   = (uintptr_t)reserved_base + (size_t)reserve_len;
    } else {
        img->map_start = 0; img->map_end = 0;
        img->et_exec_n = (uint32_t)(n_segs < MAX_LOAD_SEGS ? n_segs : MAX_LOAD_SEGS);
        for (uint32_t i = 0; i < img->et_exec_n; i++) { img->et_exec_s[i] = (uintptr_t)segs[i].page_start; img->et_exec_e[i] = (uintptr_t)segs[i].page_end; }
#if defined(__aarch64__)
        if (pctx_ptr != NULL && pctx_buf->patched_count > 0 && pctx_buf->veneer_base != NULL) {
            img->et_exec_veneer = (uintptr_t)pctx_buf->veneer_base; img->et_exec_veneer_sz = ps;
        }
#endif
    }
    if (has_pt_phdr) {
        img->phdr_addr = load_bias + pt_phdr_vaddr;
    } else if (has_phdr_from_load) {
        img->phdr_addr = load_bias + phdr_from_load_vaddr;
    } else {
        img->phdr_addr = 0;
    }

    rc = 0;
    goto fail;

fail_unmap:
    if (reserved_base != NULL) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)reserved_base, (long)reserve_len, 0, 0, 0, 0);
    } else {
        for (size_t i = 0; i < n_segs && i < 64U; i++) {
            if (mapped_mask & (1ULL << i)) {
                raw_syscall(U_NR_munmap, (long)(uintptr_t)segs[i].page_start,
                            (long)(segs[i].page_end - segs[i].page_start), 0, 0, 0, 0);
            }
        }
#if defined(__aarch64__)
        if (pctx_ptr != NULL && pctx_buf->veneer_base != NULL) {
            raw_syscall(U_NR_munmap, (long)(uintptr_t)pctx_buf->veneer_base, (long)ps, 0, 0, 0, 0);
        } else if (pctx_ptr == NULL && veneer_base != NULL) {
            raw_syscall(U_NR_munmap, (long)(uintptr_t)veneer_base, (long)ps, 0, 0, 0, 0);
        }
#endif
    }

fail:
    if (sc2) {
        ulexec_release_scratch(sc2);
    }
    if (sc) {
        ulexec_release_scratch(sc);
    }
    if (close_fd) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    }
    return rc;
}

static int elf_load_interp_cached(const char *interp_vpath, int allow_svc_patch,
                                  elf_image_t *img) {
    size_t ps = get_page_size();
    vmnt_sync_pivot_root();
    uint64_t cur_vgen = vmnt_get_gen(), sm = 0ULL;
    uint32_t cur_pgen = vfs_cache_prefix_gen(), cur_ogen = vfs_cache_opq_gen();
    uint8_t cur_ovl = (uint8_t)(vfs_overlay_active() ? 1U : 0U);
    ulexec_scratch_t *sc = ulexec_acquire_scratch();
    if (!sc) return -1;
    uint64_t c_dev, c_ino, c_mtn, c_entry, c_min, c_max, c_delta;
    int64_t c_sz, c_mt; size_t n_segs; int c_copy, c_svc_st = 0, hit = 0;
    u_pid_spin_lock_sig(&g_interp_cache_lock, &sm);
    if (g_interp_cache.valid && g_interp_cache.ps == ps && g_interp_cache.vmnt_gen == cur_vgen &&
        g_interp_cache.vfs_pgen == cur_pgen && g_interp_cache.vfs_ogen == cur_ogen &&
        g_interp_cache.ovl_active == cur_ovl && g_interp_cache.chroot_active == (uint8_t)g_state.virt_chroot_active &&
        (!g_state.virt_chroot_active || (g_interp_cache.chroot_len == g_state.virt_chroot_len &&
          u_memcmp(g_interp_cache.chroot_vpath, g_state.virt_chroot_vpath, g_state.virt_chroot_len + 1U) == 0)) &&
        u_strcmp(g_interp_cache.vpath, interp_vpath) == 0
#if defined(__aarch64__)
        && (!allow_svc_patch || g_interp_cache.svc_cache_state != 0)
#endif
    ) {
        c_dev = g_interp_cache.st_dev; c_ino = g_interp_cache.st_ino; c_sz = g_interp_cache.st_size;
        c_mt = g_interp_cache.st_mtime_sec; c_mtn = g_interp_cache.st_mtime_nsec; c_entry = g_interp_cache.e_entry;
        c_min = g_interp_cache.min_vaddr; c_max = g_interp_cache.max_vaddr; c_delta = g_interp_cache.best_delta;
        n_segs = g_interp_cache.n_segs; c_copy = g_interp_cache.need_copyload;
        u_strcpy_safe(sc->path_a, sizeof(sc->path_a), g_interp_cache.host_path);
        u_memcpy(sc->path_b, g_interp_cache.segs, n_segs * sizeof(load_seg_t));
#if defined(__aarch64__)
        c_svc_st = g_interp_cache.svc_cache_state;
        if (allow_svc_patch && c_svc_st == 1) u_memcpy(sc->misc, g_interp_cache.svc_cache_buf, sizeof(g_interp_cache.svc_cache_buf));
#endif
        hit = 1;
    }
    u_pid_spin_unlock_sig(&g_interp_cache_lock, sm);
    if (!hit) { ulexec_release_scratch(sc); return -1; }
#if !defined(__aarch64__)
    (void)allow_svc_patch; (void)c_svc_st;
#endif
    long fd_ret = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)sc->path_a, U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
    if (is_sys_err(fd_ret)) { elf_interp_cache_invalidate(); ulexec_release_scratch(sc); return -1; }
    int fd = (int)fd_ret; struct u_stat ist;
    if (raw_syscall(U_NR_fstat, (long)fd, (long)(uintptr_t)&ist, 0, 0, 0, 0) != 0 ||
        (uint64_t)ist.st_dev != c_dev || (uint64_t)ist.st_ino != c_ino || (int64_t)ist.st_size != c_sz ||
        (int64_t)ist.st_mtime != c_mt || (uint64_t)ist.st_mtime_nsec != c_mtn) {
        raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0); elf_interp_cache_invalidate(); ulexec_release_scratch(sc); return -1;
    }
    u_memset(img, 0, sizeof(*img));
    load_seg_t *segs = (load_seg_t *)(void *)sc->path_b;
    uint64_t reserve_len = (c_max - c_min) + (c_delta != 0 ? (uint64_t)ps : 0ULL);
#if defined(__aarch64__)
    int do_patch = (allow_svc_patch && c_svc_st == 1);
    if (do_patch) reserve_len += (uint64_t)ps;
    void *veneer_base = NULL;
    svc_patch_ctx_t *pctx_buf = (svc_patch_ctx_t *)(void *)sc->path_c;
    svc_patch_ctx_t *pctx_ptr = NULL;
#endif
    long res = u_sys_mmap(0, (size_t)reserve_len, U_PROT_NONE,
                          U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
    if (is_sys_err(res)) { raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0); ulexec_release_scratch(sc); return (int)res; }
    void *reserved_base = (void *)(uintptr_t)res;
    uint64_t elf_base = (uint64_t)(uintptr_t)reserved_base;
#if defined(__aarch64__)
    if (do_patch) {
        veneer_base = reserved_base;
        elf_base += (uint64_t)ps;
        long vr = u_sys_mmap((long)(uintptr_t)veneer_base, ps, U_PROT_READ | U_PROT_WRITE,
                             U_MAP_PRIVATE | U_MAP_ANONYMOUS | U_MAP_FIXED, -1, 0);
        if (!is_sys_err(vr)) { svc_patch_ctx_init(pctx_buf, veneer_base, ps); pctx_ptr = pctx_buf; }
    }
#endif
    uint64_t load_bias = (elf_base + c_delta) - c_min;
    for (size_t i = 0; i < n_segs; i++) {
        segs[i].vaddr += load_bias;
        segs[i].page_start = page_down(segs[i].vaddr, ps);
        if (page_up_checked(segs[i].vaddr + segs[i].memsz, ps, &segs[i].page_end) < 0) {
            raw_syscall(U_NR_munmap, (long)(uintptr_t)reserved_base, (long)reserve_len, 0, 0, 0, 0);
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            ulexec_release_scratch(sc);
            return -U_ENOEXEC;
        }
    }
    if (c_delta != 0) sort_load_segs(segs, n_segs);
    int rc;
    if (c_copy) {
#if defined(__aarch64__)
        rc = map_segments_copyload(fd, segs, n_segs, ps, pctx_ptr, load_bias, do_patch ? 1 : 0, sc->misc, NULL);
#else
        rc = map_segments_copyload(fd, segs, n_segs, ps, NULL);
#endif
    } else {
#if defined(__aarch64__)
        rc = map_segments_direct(fd, segs, n_segs, ps, pctx_ptr, load_bias, do_patch ? 1 : 0, sc->misc, NULL);
#else
        rc = map_segments_direct(fd, segs, n_segs, ps, NULL);
#endif
    }
    if (!c_copy && (rc == -U_EACCES || rc == -U_EPERM)) {
#if defined(__aarch64__)
        if (pctx_ptr != NULL && pctx_buf->veneer_base != NULL) {
            long vr = u_sys_mmap((long)(uintptr_t)pctx_buf->veneer_base, ps, U_PROT_READ | U_PROT_WRITE,
                                 U_MAP_PRIVATE | U_MAP_ANONYMOUS | U_MAP_FIXED, -1, 0);
            if (!is_sys_err(vr)) svc_patch_ctx_init(pctx_buf, pctx_buf->veneer_base, ps);
            else pctx_ptr = NULL;
        }
        rc = map_segments_copyload(fd, segs, n_segs, ps, pctx_ptr, load_bias, do_patch ? 1 : 0, sc->misc, NULL);
#else
        rc = map_segments_copyload(fd, segs, n_segs, ps, NULL);
#endif
    }
#if defined(__aarch64__)
    uint32_t patched_cnt = (pctx_ptr != NULL) ? pctx_buf->patched_count : 0U;
#endif
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    ulexec_release_scratch(sc);
    if (rc < 0) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)reserved_base, (long)reserve_len, 0, 0, 0, 0);
        return rc;
    }
#if defined(__aarch64__)
    if (patched_cnt > 0U) g_state.fast_svc_active = 1;
    else if (veneer_base != NULL) raw_syscall(U_NR_munmap, (long)(uintptr_t)veneer_base, (long)ps, 0, 0, 0, 0);
#endif
    img->load_bias = load_bias;
    img->entry     = load_bias + c_entry;
    img->map_start = (uintptr_t)reserved_base;
    img->map_end   = (uintptr_t)reserved_base + (size_t)reserve_len;
    return 0;
}

static int elf_load_one(const char *host_path, const char *guest_vpath, int allow_interp,
                        int allow_svc_patch, int *out_is_go, elf_image_t *img) {
    long fd_ret = raw_syscall(
        U_NR_openat, U_AT_FDCWD, (long)host_path, U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0
    );
    if (is_sys_err(fd_ret)) {
        return (int)fd_ret;
    }
    vfs_uphl_note_open_vpath(host_path, (int)fd_ret, guest_vpath);
    return elf_load_one_fd((int)fd_ret, 1, allow_interp, allow_svc_patch, out_is_go,
                           allow_interp ? NULL : guest_vpath,
                           allow_interp ? NULL : host_path, img);
}

/* =========================================================================
 * Public API: elf_load_guest, elf_load_guest_fd & elf_build_guest_stack
 * ========================================================================= */

static int elf_load_guest_finish(int want_patch, int exe_is_go,
                                 const elf_image_t *exe_img, ulexec_elf_loaded_t *out) {
    if (exe_is_go) {
        g_state.is_go_guest = 1;
    }

    out->exe_entry     = exe_img->entry;
    out->phdr_addr     = exe_img->phdr_addr;
    out->phent         = exe_img->phent;
    out->phnum         = exe_img->phnum;
    out->exe_map_start = exe_img->map_start;
    out->exe_map_end   = exe_img->map_end;

    if (exe_img->has_interp) {
        _Static_assert(sizeof(elf_image_t) <= 8192U, "elf_image_t exceeds path_a+path_b");
        ulexec_scratch_t *isc = ulexec_acquire_scratch();
        if (isc == NULL) {
            return -U_ENOMEM;
        }
        elf_image_t *interp_img = (elf_image_t *)(void *)isc->path_a;
        int          interp_patch = exe_is_go ? 0 : want_patch;
        int          rc = elf_load_interp_cached(exe_img->interp_vpath, interp_patch, interp_img);
        if (rc < 0) {
            ulexec_scratch_t *sc = ulexec_acquire_scratch();
            if (sc == NULL) {
                ulexec_release_scratch(isc);
                return -U_ENOMEM;
            }
            rc = vfs_resolve_at(U_AT_FDCWD, exe_img->interp_vpath,
                                VFS_FOLLOW_FINAL | VFS_KEEP_UPHL_VPATH,
                                sc->path_a, sizeof(sc->path_a),
                                sc->path_b, sizeof(sc->path_b));
            if (rc < 0) {
                ulexec_release_scratch(sc);
                ulexec_release_scratch(isc);
                return rc;
            }
            rc = elf_load_one(sc->path_a, exe_img->interp_vpath, 0, interp_patch, NULL, interp_img);
            ulexec_release_scratch(sc);
            if (rc < 0) {
                if (exe_img->map_start < exe_img->map_end)
                    raw_syscall(U_NR_munmap, (long)exe_img->map_start, (long)(exe_img->map_end - exe_img->map_start), 0, 0, 0, 0);
                else {
                    for (uint32_t i = 0; i < exe_img->et_exec_n; i++)
                        raw_syscall(U_NR_munmap, (long)(uintptr_t)exe_img->et_exec_s[i], (long)(exe_img->et_exec_e[i] - exe_img->et_exec_s[i]), 0, 0, 0, 0);
                    if (exe_img->et_exec_veneer != 0U)
                        raw_syscall(U_NR_munmap, (long)exe_img->et_exec_veneer, (long)exe_img->et_exec_veneer_sz, 0, 0, 0, 0);
                }
                out->exe_map_start = 0; out->exe_map_end = 0;
                ulexec_release_scratch(isc);
                return rc;
            }
        }

        out->interp_base      = interp_img->load_bias;
        out->interp_map_start = interp_img->map_start;
        out->interp_map_end   = interp_img->map_end;
        out->entry            = interp_img->entry;
        ulexec_release_scratch(isc);
    } else {
        out->interp_base      = 0;
        out->interp_map_start = 0;
        out->interp_map_end   = 0;
        out->entry            = exe_img->entry;
    }

    return 0;
}

int elf_load_guest(const char *host_path, ulexec_elf_loaded_t *out) {
    if (host_path == NULL || out == NULL) {
        return -U_EINVAL;
    }
    u_memset(out, 0, sizeof(*out));

    ulexec_scratch_t *img_sc = ulexec_acquire_scratch();
    if (!img_sc) {
        return -U_ENOMEM;
    }
    elf_image_t *exe_img = (elf_image_t *)(void *)img_sc->path_a;
    int          want_patch = !(g_state.cfg.flags & ULEXEC_FLAG_NO_FAST_SVC);
    int          exe_is_go = 0;
    int          rc = elf_load_one(host_path, g_state.guest_exe_vpath,
                                   1, want_patch, &exe_is_go, exe_img);
    if (rc == 0) {
        rc = elf_load_guest_finish(want_patch, exe_is_go, exe_img, out);
    }
    ulexec_release_scratch(img_sc);
    return rc;
}

int elf_load_guest_fd(int exec_fd, ulexec_elf_loaded_t *out) {
    if (exec_fd < 0 || out == NULL) {
        return -U_EINVAL;
    }
    u_memset(out, 0, sizeof(*out));

    ulexec_scratch_t *img_sc = ulexec_acquire_scratch();
    if (!img_sc) {
        return -U_ENOMEM;
    }
    elf_image_t *exe_img = (elf_image_t *)(void *)img_sc->path_a;
    int          want_patch = !(g_state.cfg.flags & ULEXEC_FLAG_NO_FAST_SVC);
    int          exe_is_go = 0;
    int          rc = elf_load_one_fd(exec_fd, 0, 1, want_patch, &exe_is_go, NULL, NULL, exe_img);
    if (rc == 0) {
        rc = elf_load_guest_finish(want_patch, exe_is_go, exe_img, out);
    }
    ulexec_release_scratch(img_sc);
    return rc;
}

static void fill_random_16(uint8_t out[16], uint64_t seed_a, uint64_t seed_b) {
    size_t done = 0;
    while (done < 16) {
        long r = raw_syscall(U_NR_getrandom, (long)(out + done), (long)(16 - done), 0, 0, 0, 0);
        if (r > 0) {
            done += (size_t)r;
        } else if (r == -U_EINTR) {
            continue;
        } else {
            break;
        }
    }

    if (done < 16) {
        long ufd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)"/dev/urandom",
                               U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
        if (ufd >= 0) {
            while (done < 16) {
                long r = raw_syscall(U_NR_read, ufd, (long)(uintptr_t)(out + done),
                                     (long)(16U - done), 0, 0, 0);
                if (r > 0) {
                    done += (size_t)r;
                } else if (r == -U_EINTR) {
                    continue;
                } else {
                    break;
                }
            }
            raw_syscall(U_NR_close, ufd, 0, 0, 0, 0, 0);
        }
    }

    if (done < 16) {
        /* Deterministic non-zero fallback when both getrandom and /dev/urandom fail. */
        uint64_t pid = (uint64_t)raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
        uint64_t s = seed_a ^ (seed_b << 13) ^ (pid * 0x9e3779b97f4a7c15ULL) ^ 0x554c4558a5a55a5aULL;
        for (size_t i = done; i < 16; i++) {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            uint64_t v = s * 0x2545f4914f6cdd1dULL;
            out[i] = (uint8_t)((v >> 56) ^ (v & 0xffU));
            if (out[i] == 0) {
                out[i] = (uint8_t)(0x5aU ^ (uint8_t)i);
            }
        }
    }
}

int elf_build_guest_stack(
    ulexec_elf_loaded_t *loaded,
    int                  guest_argc,
    char *const         *guest_argv,
    char *const         *guest_envp,
    const char          *execfn,
    void               **out_sp
) {
    if (loaded == NULL || out_sp == NULL || guest_argc < 0) {
        return -U_EINVAL;
    }
    if (guest_argc > 0 && guest_argv == NULL) {
        return -U_EINVAL;
    }

    size_t ps = get_page_size();
    size_t envc = 0;
    if (guest_envp != NULL) {
        while (guest_envp[envc] != NULL) {
            envc++;
        }
    }

    const char *execfn_str = (execfn != NULL) ? execfn : "";
    size_t      execfn_len = u_strlen(execfn_str) + 1;

#if defined(__aarch64__)
    static const char k_platform_str[] = "aarch64";
#elif defined(__x86_64__)
    static const char k_platform_str[] = "x86_64";
#elif defined(__arm__)
    static const char k_platform_str[] = "v7l";
#else
    static const char k_platform_str[] = "linux";
#endif
    size_t platform_len = sizeof(k_platform_str);

    size_t str_bytes = 0;
    for (int i = 0; i < guest_argc; i++) {
        if (guest_argv[i] == NULL) {
            return -U_EINVAL;
        }
        str_bytes += u_strlen(guest_argv[i]) + 1;
    }
    for (size_t i = 0; i < envc; i++) {
        str_bytes += u_strlen(guest_envp[i]) + 1;
    }

    /* 17 base auxv entries (incl. AT_PLATFORM & AT_MINSIGSTKSZ) + optional AT_HWCAP/AT_HWCAP2/AT_SYSINFO_EHDR + AT_NULL. */
    int emit_hwcap = g_state.has_hwcap ? 1 : 0;
    int emit_hwcap2 = g_state.has_hwcap2 ? 1 : 0;
    int emit_vdso = (g_state.has_sysinfo_ehdr && g_state.host_sysinfo_ehdr != 0) ? 1 : 0;
    size_t n_auxv = 18U + (size_t)emit_hwcap + (size_t)emit_hwcap2 + (size_t)emit_vdso;
    size_t       n_words = 1U + (size_t)guest_argc + 1U + envc + 1U + (2U * n_auxv);
    size_t       table_bytes = n_words * sizeof(uintptr_t);

    /* Ensure payload + guard page + headroom fits comfortably in 8 MB stack. */
    size_t needed = ps + table_bytes + str_bytes + execfn_len + platform_len + 128U;
    if (needed >= GUEST_STACK_SIZE) {
        return -U_ENOMEM;
    }

    long map_ret = u_sys_mmap(
        0, GUEST_STACK_SIZE,
        U_PROT_READ | U_PROT_WRITE,
        U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0
    );
    if (is_sys_err(map_ret)) {
        return (int)map_ret;
    }

    uint8_t *stack_base = (uint8_t *)(uintptr_t)map_ret;
    uint8_t *stack_top = stack_base + GUEST_STACK_SIZE;
    loaded->stack_start = (uintptr_t)stack_base;
    loaded->stack_end   = (uintptr_t)stack_top;

    /* Install a 1-page guard at the bottom of the guest stack (best effort). */
    raw_syscall(U_NR_mprotect, (long)(uintptr_t)stack_base, (long)ps, U_PROT_NONE, 0, 0, 0);

    /* Lay out high-address data area from top downward:
     *   [16 zero bytes sentinel]
     *   [execfn string]
     *   [platform string]
     *   [16 random bytes (16-byte aligned)]
     *   [argv + envp strings]
     */
    uint8_t *cursor = stack_top - 16;

    cursor -= execfn_len;
    u_memcpy(cursor, execfn_str, execfn_len);
    uintptr_t execfn_addr = (uintptr_t)cursor;

    cursor -= platform_len;
    u_memcpy(cursor, k_platform_str, platform_len);
    uintptr_t platform_addr = (uintptr_t)cursor;

    cursor = (uint8_t *)(((uintptr_t)cursor - 16U) & ~(uintptr_t)15U);
    uint8_t randbuf[16];
    fill_random_16(randbuf, (uint64_t)(uintptr_t)stack_base, loaded->entry);
    u_memcpy(cursor, randbuf, 16);
    uintptr_t random_addr = (uintptr_t)cursor;

    uint8_t *str_area_start = cursor - str_bytes;

    /* Compute strictly 16-byte-aligned final SP below the string area. */
    uintptr_t sp = ((uintptr_t)str_area_start) & ~(uintptr_t)15U;
    sp -= (uintptr_t)table_bytes;
    sp &= ~(uintptr_t)15U;

    if (sp <= (uintptr_t)(stack_base + ps)) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)stack_base, (long)GUEST_STACK_SIZE, 0, 0, 0, 0);
        return -U_ENOMEM;
    }

    /* Populate argc, argv[], NULL, envp[], NULL while copying strings into str_area_start. */
    uintptr_t *tbl = (uintptr_t *)sp;
    uint8_t   *str_dst = str_area_start;

    *tbl++ = (uintptr_t)guest_argc;

    for (int i = 0; i < guest_argc; i++) {
        size_t len = u_strlen(guest_argv[i]) + 1;
        u_memcpy(str_dst, guest_argv[i], len);
        *tbl++ = (uintptr_t)str_dst;
        str_dst += len;
    }
    *tbl++ = 0;

    for (size_t i = 0; i < envc; i++) {
        size_t len = u_strlen(guest_envp[i]) + 1;
        u_memcpy(str_dst, guest_envp[i], len);
        *tbl++ = (uintptr_t)str_dst;
        str_dst += len;
    }
    *tbl++ = 0;

    /* Populate auxv[] (17 base pairs + optional pairs + AT_NULL, matching n_auxv). */
    uintptr_t uid, euid, gid, egid;
    if (g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT) {
        uid  = g_state.virt_uid;
        euid = g_state.virt_euid;
        gid  = g_state.virt_gid;
        egid = g_state.virt_egid;
    } else {
        uid = (uintptr_t)raw_syscall(U_NR_getuid, 0, 0, 0, 0, 0, 0);
        euid = (uintptr_t)raw_syscall(U_NR_geteuid, 0, 0, 0, 0, 0, 0);
        gid = (uintptr_t)raw_syscall(U_NR_getgid, 0, 0, 0, 0, 0, 0);
        egid = (uintptr_t)raw_syscall(U_NR_getegid, 0, 0, 0, 0, 0, 0);
    }
    uintptr_t minsigstksz = (g_state.has_minsigstksz && g_state.host_minsigstksz > 16384U)
                          ? g_state.host_minsigstksz
                          : 16384U;

    uintptr_t *auxv_start = tbl;
#define PUSH_AUXV(k, v) do { *tbl++ = (uintptr_t)(k); *tbl++ = (uintptr_t)(v); } while (0)
    PUSH_AUXV(AT_PHDR,        loaded->phdr_addr);
    PUSH_AUXV(AT_PHENT,       loaded->phent);
    PUSH_AUXV(AT_PHNUM,       loaded->phnum);
    PUSH_AUXV(AT_PAGESZ,      (uintptr_t)ps);
    PUSH_AUXV(AT_BASE,        loaded->interp_base);
    PUSH_AUXV(AT_FLAGS,       0);
    PUSH_AUXV(AT_ENTRY,       loaded->exe_entry);
    PUSH_AUXV(AT_UID,         uid);
    PUSH_AUXV(AT_EUID,        euid);
    PUSH_AUXV(AT_GID,         gid);
    PUSH_AUXV(AT_EGID,        egid);
    uintptr_t secure = (uid != euid || gid != egid || g_state.virt_secure) ? 1U : 0U;
    PUSH_AUXV(AT_PLATFORM,    platform_addr);
    PUSH_AUXV(AT_SECURE,      secure);
    PUSH_AUXV(AT_CLKTCK,      100);
    PUSH_AUXV(AT_RANDOM,      random_addr);
    PUSH_AUXV(AT_EXECFN,      execfn_addr);
    PUSH_AUXV(AT_MINSIGSTKSZ, minsigstksz);
    if (emit_hwcap) {
        PUSH_AUXV(AT_HWCAP, g_state.host_hwcap);
    }
    if (emit_hwcap2) {
        PUSH_AUXV(AT_HWCAP2, g_state.host_hwcap2);
    }
    if (emit_vdso) {
        PUSH_AUXV(AT_SYSINFO_EHDR, g_state.host_sysinfo_ehdr);
    }
    PUSH_AUXV(AT_NULL,   0);
#undef PUSH_AUXV

    vproc_set_guest_auxv(auxv_start, (size_t)((uintptr_t)tbl - (uintptr_t)auxv_start));

    *out_sp = (void *)sp;
    return 0;
}
