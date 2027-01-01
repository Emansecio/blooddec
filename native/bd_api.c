#define _POSIX_C_SOURCE 200809L

#include "bd_core.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

uint64_t bd_api_ctx_new(void) {
    bd_ctx *ctx = (bd_ctx *)calloc(1, sizeof(bd_ctx));
    if (!ctx) return 0;
    bd_arena_init(&ctx->arena, 32u * 1024u);
    return (uint64_t)(uintptr_t)ctx;
}

void bd_api_ctx_free(uint64_t h) {
    if (!h) return;
    bd_ctx *ctx = (bd_ctx *)(uintptr_t)h;
    bd_ctx_release_pools(ctx);
    bd_arena_free(&ctx->arena);
    free(ctx);
}

void bd_api_ctx_reset(uint64_t h) {
    if (!h) return;
    bd_ctx *ctx = (bd_ctx *)(uintptr_t)h;
    bd_arena_reset(&ctx->arena);
    bd_func_reset_keep_pools(ctx);
}

int32_t bd_api_run_single(
    uint64_t ctx_h,
    const uint8_t *bin_data, size_t bin_len,
    uint32_t arch, uint32_t cc,
    const bd_mem_seg *segs, size_t n_segs,
    const bd_sym_entry *syms, size_t n_syms,
    const bd_sym_entry *renames, size_t n_renames,
    const bd_comment_entry *comments, size_t n_comments,
    const bd_comment_entry *sigs, size_t n_sigs,
    uint64_t entry_vaddr, uint64_t max_end_vaddr,
    int32_t mode,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len,
    bd_stats_c *out_stats
) {
    (void)bin_data;
    (void)bin_len;
    if (!ctx_h || !segs || n_segs == 0) return BD_ERR_INVALID;

    bd_ctx *ctx = (bd_ctx *)(uintptr_t)ctx_h;
    bd_image img;
    memset(&img, 0, sizeof(img));
    img.arch = arch;
    img.cc = cc;
    img.segs = segs;
    img.n_segs = (uint32_t)n_segs;
    img.syms = syms;
    img.n_syms = (uint32_t)n_syms;
    img.rename_syms = renames;
    img.n_renames = (uint32_t)n_renames;
    img.comments = comments;
    img.n_comments = (uint32_t)n_comments;
    img.sig_overrides = sigs;
    img.n_sig_overrides = (uint32_t)n_sigs;

    int do_opt = (mode != 2 && mode != 3 && mode != 5 && mode != 9);
    int do_struct = (mode == 0 || mode == 1);

    uint64_t t0 = now_ns();
    bd_status st = bd_analyze_func(ctx, &img, entry_vaddr, max_end_vaddr, do_opt, do_struct);
    if (st != BD_OK) {
        if (out_len) *out_len = 0;
        if (out_stats) {
            memset(out_stats, 0, sizeof(*out_stats));
            out_stats->status = (uint8_t)st;
        }
        return (int32_t)st;
    }

    uint64_t t1 = now_ns();
    ctx->func.elapsed_ns = t1 - t0;

    bd_strbuf sb;
    bd_sb_init_fixed(&sb, (char *)out_buf, out_cap);
    switch (mode) {
    case 0: bd_emit_c(ctx, &img, &sb, 0, 0); break;
    case 1: bd_emit_c(ctx, &img, &sb, 0, 1); break;
    case 2: bd_emit_disasm(ctx, &img, &sb, 0, 0); break;
    case 3: bd_emit_disasm(ctx, &img, &sb, 0, 1); break;
    case 4:
    case 5: bd_emit_ir(ctx, &img, &sb, 0, 0); break;
    case 6: bd_emit_ir(ctx, &img, &sb, 0, 1); break;
    case 7: bd_emit_cfg(ctx, &img, &sb, 0, 0); break;
    case 8: bd_emit_cfg(ctx, &img, &sb, 0, 1); break;
    case 9: bd_emit_ir(ctx, &img, &sb, 0, 2); break;
    default: bd_emit_c(ctx, &img, &sb, 0, 0); break;
    }
    uint64_t t2 = now_ns();
    ctx->func.elapsed_ns = t2 - t0;
    ctx->total_funcs++;
    ctx->total_bytes += ctx->func.code_bytes;
    ctx->total_ns += ctx->func.elapsed_ns;

    if (out_len) *out_len = sb.len;
    if (out_stats) {
        out_stats->entry_vaddr = ctx->func.entry_vaddr;
        out_stats->end_vaddr = ctx->func.end_vaddr;
        out_stats->elapsed_ns = ctx->func.elapsed_ns;
        out_stats->n_insts = ctx->func.n_insts;
        out_stats->n_bbs = ctx->func.n_bbs;
        out_stats->ops_raw = ctx->func.ops_raw;
        out_stats->ops_live = ctx->func.ops_live;
        out_stats->n_params = ctx->func.n_params;
        out_stats->n_vars = ctx->func.n_vars;
        out_stats->n_callees = ctx->func.n_callees;
        out_stats->n_switches = ctx->func.n_switches;
        out_stats->opt_iters = ctx->func.opt_iters;
        out_stats->code_bytes = ctx->func.code_bytes;
        out_stats->has_ret = ctx->func.has_return_val;
        out_stats->is_noreturn = ctx->func.is_noreturn;
        out_stats->has_irreducible = ctx->func.has_irreducible;
        out_stats->status = sb.overflow ? BD_ERR_BUF_SMALL : BD_OK;
    }
    return sb.overflow ? BD_ERR_BUF_SMALL : BD_OK;
}

static int cmp_u64_api(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

uint64_t bd_api_discover_funcs(
    uint32_t arch,
    const uint8_t *code, size_t code_len,
    uint64_t base_vaddr,
    uint64_t *out_addrs, size_t out_cap
) {
    if (!code || code_len < 4 || !out_addrs || out_cap == 0) return 0;
    size_t n = 0;
    uint64_t end_vaddr = base_vaddr + code_len;

    if (arch == BD_ARCH_X86_64) {
        // Fast single-pass scan: endbr64, push rbp; mov rbp, rsp, and direct call rel32 targets
        for (size_t i = 0; i + 4 <= code_len && n < out_cap; i++) {
            uint8_t b0 = code[i];
            // f3 0f 1e fa (endbr64)
            if (b0 == 0xF3 && code[i+1] == 0x0F && code[i+2] == 0x1E && code[i+3] == 0xFA) {
                out_addrs[n++] = base_vaddr + i;
                i += 3;
                continue;
            }
            // 55 48 89 e5 (push rbp; mov rbp, rsp)
            if (b0 == 0x55 && code[i+1] == 0x48 && code[i+2] == 0x89 && code[i+3] == 0xE5) {
                int after_endbr = (i >= 4 && code[i-4] == 0xF3 && code[i-3] == 0x0F &&
                                   code[i-2] == 0x1E && (code[i-1] == 0xFA || code[i-1] == 0xFB));
                if (!after_endbr && (i == 0 || code[i-1] == 0xC3 || code[i-1] == 0xCC ||
                                     code[i-1] == 0x90 || code[i-1] == 0x00)) {
                    out_addrs[n++] = base_vaddr + i;
                }
                continue;
            }
            // e8 rel32 (call rel32) -> target candidate if inside .text
            if (b0 == 0xE8 && i + 5 <= code_len) {
                int32_t rel = 0;
                memcpy(&rel, code + i + 1, 4);
                uint64_t tgt = base_vaddr + i + 5 + (int64_t)rel;
                if (tgt >= base_vaddr && tgt < end_vaddr) {
                    out_addrs[n++] = tgt;
                }
            }
        }
    } else if (arch == BD_ARCH_AARCH64) {
        for (size_t i = 0; i + 4 <= code_len && n < out_cap; i += 4) {
            uint32_t w;
            memcpy(&w, code + i, 4);
            // STP x29, x30, [sp, -N]!
            if ((w & 0xFFC07FFFu) == 0xA9807BFDu) {
                out_addrs[n++] = base_vaddr + i;
            }
            // BL rel26
            if ((w & 0xFC000000u) == 0x94000000u) {
                int64_t off = (int64_t)((w & 0x03FFFFFFu) << 6) >> 4;
                uint64_t tgt = base_vaddr + i + off;
                if (tgt >= base_vaddr && tgt < end_vaddr && (tgt & 3u) == 0) {
                    out_addrs[n++] = tgt;
                }
            }
        }
    }

    if (n > 1) {
        qsort(out_addrs, n, sizeof(uint64_t), cmp_u64_api);
        size_t w = 1;
        for (size_t r = 1; r < n; r++) {
            if (out_addrs[r] != out_addrs[w - 1]) out_addrs[w++] = out_addrs[r];
        }
        n = w;
    }
    return (uint64_t)n;
}

uint64_t bd_api_scan_strings(
    const uint8_t *data, size_t data_len,
    uint64_t base_vaddr,
    uint32_t min_len,
    uint64_t *out_vaddrs, size_t vaddrs_cap,
    uint32_t *out_lens, size_t lens_cap
) {
    size_t out_cap = vaddrs_cap < lens_cap ? vaddrs_cap : lens_cap;
    if (!data || data_len == 0 || !out_vaddrs || !out_lens || out_cap == 0) return 0;
    if (min_len < 3) min_len = 3;
    size_t n = 0;
    size_t i = 0;
    while (i < data_len && n < out_cap) {
        uint8_t c = data[i];
        if ((c >= 0x20u && c <= 0x7Eu) || c == '\t' || c == '\n') {
            size_t start = i;
            while (i < data_len) {
                uint8_t d = data[i];
                if ((d >= 0x20u && d <= 0x7Eu) || d == '\t' || d == '\n') i++;
                else break;
            }
            size_t len = i - start;
            if (len >= min_len && (i == data_len || data[i] == 0)) {
                out_vaddrs[n] = base_vaddr + start;
                out_lens[n] = (uint32_t)len;
                n++;
            }
        }
        i++;
    }
    return (uint64_t)n;
}

// -----------------------------------------------------------------------------
// Lock-free work-stealing parallel batch decompiler
// -----------------------------------------------------------------------------

typedef struct lpt_item {
    uint64_t sz;
    uint32_t idx;
    uint32_t pad;
} lpt_item;

static int cmp_lpt_desc(const void *a, const void *b) {
    const lpt_item *x = (const lpt_item *)a, *y = (const lpt_item *)b;
    if (y->sz != x->sz) return (y->sz > x->sz) ? 1 : -1;
    return (x->idx > y->idx) - (x->idx < y->idx);
}

static int cmp_u32_asc(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

typedef struct batch_job {
    bd_image img;
    const uint64_t *entries;
    const uint64_t *ends;
    const uint32_t *order;
    size_t n_funcs;
    size_t big_n;
    uint32_t max_big;
    _Alignas(64) _Atomic size_t next_big;
    _Alignas(64) _Atomic uint32_t big_slots_taken;
    _Alignas(64) _Atomic size_t next_idx;
    _Alignas(64) const char *out_dir;
    size_t out_dir_len;
    bd_batch_stats_c stats;
} batch_job;

typedef struct worker_arg {
    batch_job *job;
    bd_batch_stats_c local;
} worker_arg;

static void batch_run_one(bd_ctx *ctx, bd_strbuf *sb, batch_job *job, size_t pos, bd_batch_stats_c *local) {
    size_t idx = job->order ? (size_t)job->order[pos] : pos;
    uint64_t entry = job->entries[idx];
    uint64_t max_end = job->ends ? job->ends[idx] : 0;

    bd_status st = bd_analyze_func_ex(ctx, &job->img, entry, max_end, 1, 1, 0);
    if (st != BD_OK) {
        local->funcs_err++;
        return;
    }
    bd_sb_reset(sb);
    const char *body_ptr = NULL;
    size_t body_len = 0;
    size_t total_len = bd_emit_c_split(ctx, &job->img, sb, 1, &body_ptr, &body_len);

    local->funcs_ok++;
    local->total_insts += ctx->func.n_insts;
    local->total_bbs += ctx->func.n_bbs;
    local->total_ops_raw += ctx->func.ops_raw;
    local->total_ops_live += ctx->func.ops_live;
    local->total_code_bytes += ctx->func.code_bytes;
    local->total_out_bytes += total_len;

    if (job->out_dir && job->out_dir_len > 0) {
        char path[1024];
        int pl = snprintf(path, sizeof(path), "%.*s/sub_%llx.c",
                          (int)job->out_dir_len, job->out_dir, (unsigned long long)entry);
        if (pl > 0 && (size_t)pl < sizeof(path)) {
            FILE *fp = fopen(path, "wb");
            if (fp) {
                if (sb->len > 0) fwrite(sb->data, 1, sb->len, fp);
                if (body_len > 0) fwrite(body_ptr, 1, body_len, fp);
                fwrite("}\n", 1, 2, fp);
                fclose(fp);
            }
        }
    }
    if (!ctx->skip_pool_trim && sb->cap > 32u * 1024u) {
        bd_sb_shrink_if_large(sb, 32u * 1024u, 8u * 1024u);
    }
}

static void *batch_worker(void *ptr) {
    worker_arg *wa = (worker_arg *)ptr;
    batch_job *job = wa->job;
    memset(&wa->local, 0, sizeof(wa->local));

    bd_ctx *ctx = (bd_ctx *)calloc(1, sizeof(bd_ctx));
    bd_arena_init(&ctx->arena, 32u * 1024u);
    bd_strbuf sb;
    bd_sb_init_heap(&sb, 4u * 1024u);

    // At most max_big workers drain the largest functions consecutively so
    // only 1-2 glibc thread arenas expand concurrently (cuts mprotect + 4T RSS).
    if (job->big_n > 0) {
        uint32_t slot = atomic_fetch_add_explicit(&job->big_slots_taken, 1, memory_order_relaxed);
        if (slot < job->max_big) {
            ctx->skip_pool_trim = 1;
            for (;;) {
                size_t pos = atomic_fetch_add_explicit(&job->next_big, 1, memory_order_relaxed);
                if (pos >= job->big_n) break;
                batch_run_one(ctx, &sb, job, pos, &wa->local);
            }
            ctx->skip_pool_trim = 0;
            bd_func_reset_keep_pools(ctx);
            if (sb.cap > 32u * 1024u) bd_sb_shrink_if_large(&sb, 32u * 1024u, 8u * 1024u);
        }
    }

    for (;;) {
        size_t pos = atomic_fetch_add_explicit(&job->next_idx, 1, memory_order_relaxed);
        if (pos >= job->n_funcs) break;
        batch_run_one(ctx, &sb, job, pos, &wa->local);
    }

    // Work-steal any unfinished monster functions if the normal queue drained first.
    if (job->big_n > 0) {
        for (;;) {
            size_t pos = atomic_fetch_add_explicit(&job->next_big, 1, memory_order_relaxed);
            if (pos >= job->big_n) break;
            batch_run_one(ctx, &sb, job, pos, &wa->local);
        }
    }

    bd_sb_free_heap(&sb);
    bd_ctx_release_pools(ctx);
    bd_arena_free(&ctx->arena);
    free(ctx);
    return NULL;
}

int32_t bd_api_batch_decompile(
    uint32_t arch, uint32_t cc, uint32_t threads,
    const bd_mem_seg *segs, size_t n_segs,
    const bd_sym_entry *syms, size_t n_syms,
    const uint64_t *entries, const uint64_t *ends, size_t n_funcs,
    const char *out_dir, size_t out_dir_len,
    bd_batch_stats_c *out_stats
) {
    if (!segs || n_segs == 0 || !entries || n_funcs == 0) return BD_ERR_INVALID;
    if (threads == 0) threads = 1;
    if (threads > 64) threads = 64;
    if (threads > n_funcs) threads = (uint32_t)n_funcs;

    batch_job job;
    memset(&job, 0, sizeof(job));
    job.img.arch = arch;
    job.img.cc = cc;
    job.img.segs = segs;
    job.img.n_segs = (uint32_t)n_segs;
    job.img.syms = syms;
    job.img.n_syms = (uint32_t)n_syms;
    job.entries = entries;
    job.ends = ends;
    job.n_funcs = n_funcs;
    atomic_init(&job.next_big, 0);
    atomic_init(&job.big_slots_taken, 0);
    atomic_init(&job.next_idx, 0);
    job.out_dir = out_dir;
    job.out_dir_len = out_dir_len;

    uint64_t t0 = now_ns();
    uint32_t *order_buf = NULL;
    // Hybrid Big-Slot LPT for large parallel batches (>500 funcs):
    // cap concurrent monster-sized functions (>= 8 KiB, up to 32) to 1-4 dedicated
    // workers that reuse warmed arenas, while remaining workers scan ascending
    // address order for L1i/L2 locality and minimal peak RSS.
    if (threads > 1 && n_funcs > 500 && ends != NULL && n_funcs <= (size_t)UINT32_MAX) {
        lpt_item *items = (lpt_item *)malloc(n_funcs * sizeof(lpt_item));
        order_buf = (uint32_t *)malloc(n_funcs * sizeof(uint32_t));
        if (items && order_buf) {
            for (size_t i = 0; i < n_funcs; i++) {
                uint64_t sz = (ends[i] > entries[i]) ? (ends[i] - entries[i]) : 0;
                items[i].sz = sz;
                items[i].idx = (uint32_t)i;
                items[i].pad = 0;
            }
            qsort(items, n_funcs, sizeof(lpt_item), cmp_lpt_desc);
            size_t big_n = 0;
            while (big_n < n_funcs && big_n < 32u && items[big_n].sz >= 8192u) big_n++;
            for (size_t i = 0; i < n_funcs; i++) order_buf[i] = items[i].idx;
            if (n_funcs > big_n) {
                qsort(order_buf + big_n, n_funcs - big_n, sizeof(uint32_t), cmp_u32_asc);
            }
            job.order = order_buf;
            job.big_n = big_n;
            job.max_big = (big_n > 0) ? (threads >= 8u ? 4u : (threads >= 4u ? 2u : 1u)) : 0u;
            atomic_init(&job.next_idx, big_n);
        }
        free(items);
    }

    if (threads == 1) {
        worker_arg wa = { &job, {0} };
        batch_worker(&wa);
        job.stats = wa.local;
    } else {
        pthread_t th[64];
        worker_arg args[64];
        for (uint32_t i = 0; i < threads; i++) {
            args[i].job = &job;
            pthread_create(&th[i], NULL, batch_worker, &args[i]);
        }
        for (uint32_t i = 0; i < threads; i++) {
            pthread_join(th[i], NULL);
            job.stats.funcs_ok += args[i].local.funcs_ok;
            job.stats.funcs_err += args[i].local.funcs_err;
            job.stats.total_insts += args[i].local.total_insts;
            job.stats.total_bbs += args[i].local.total_bbs;
            job.stats.total_ops_raw += args[i].local.total_ops_raw;
            job.stats.total_ops_live += args[i].local.total_ops_live;
            job.stats.total_code_bytes += args[i].local.total_code_bytes;
            job.stats.total_out_bytes += args[i].local.total_out_bytes;
        }
    }
    free(order_buf);
    job.stats.wall_ns = now_ns() - t0;
    if (out_stats) *out_stats = job.stats;
    return BD_OK;
}

static bd_mem_seg *resolve_segs(const uint8_t *bin_data, size_t bin_len,
                                const bd_seg_desc *desc, size_t n, size_t *out_n) {
    if (!desc || n == 0) { *out_n = 0; return NULL; }
    bd_mem_seg *segs = (bd_mem_seg *)malloc(n * sizeof(bd_mem_seg));
    if (!segs) { *out_n = 0; return NULL; }
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (desc[i].file_off <= bin_len && desc[i].size <= bin_len - desc[i].file_off) {
            segs[w].vaddr = desc[i].vaddr;
            segs[w].size = desc[i].size;
            segs[w].data = bin_data + desc[i].file_off;
            segs[w].flags = desc[i].flags;
            segs[w].pad = 0;
            w++;
        }
    }
    *out_n = w;
    return segs;
}

static int cmp_sym_entry(const void *a, const void *b) {
    uint64_t x = ((const bd_sym_entry *)a)->vaddr;
    uint64_t y = ((const bd_sym_entry *)b)->vaddr;
    return (x > y) - (x < y);
}

static int cmp_cmt_entry(const void *a, const void *b) {
    uint64_t x = ((const bd_comment_entry *)a)->vaddr;
    uint64_t y = ((const bd_comment_entry *)b)->vaddr;
    return (x > y) - (x < y);
}

static bd_sym_entry *resolve_syms(const uint8_t *blob, size_t blob_len,
                                  const bd_sym_desc *desc, size_t n, size_t *out_n) {
    if (!desc || n == 0) { *out_n = 0; return NULL; }
    bd_sym_entry *arr = (bd_sym_entry *)malloc(n * sizeof(bd_sym_entry));
    if (!arr) { *out_n = 0; return NULL; }
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (desc[i].name_off <= blob_len && desc[i].name_len <= blob_len - desc[i].name_off) {
            arr[w].vaddr = desc[i].vaddr;
            arr[w].size = desc[i].size;
            arr[w].name = (const char *)(blob + desc[i].name_off);
            arr[w].name_len = desc[i].name_len;
            arr[w].kind = desc[i].kind;
            arr[w].flags = desc[i].flags;
            arr[w].pad = 0;
            w++;
        }
    }
    if (w > 1) qsort(arr, w, sizeof(bd_sym_entry), cmp_sym_entry);
    *out_n = w;
    return arr;
}

static bd_comment_entry *resolve_cmts(const uint8_t *blob, size_t blob_len,
                                      const bd_comment_desc *desc, size_t n, size_t *out_n) {
    if (!desc || n == 0) { *out_n = 0; return NULL; }
    bd_comment_entry *arr = (bd_comment_entry *)malloc(n * sizeof(bd_comment_entry));
    if (!arr) { *out_n = 0; return NULL; }
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (desc[i].text_off <= blob_len && desc[i].text_len <= blob_len - desc[i].text_off) {
            arr[w].vaddr = desc[i].vaddr;
            arr[w].text = (const char *)(blob + desc[i].text_off);
            arr[w].text_len = desc[i].text_len;
            arr[w].pad = 0;
            w++;
        }
    }
    if (w > 1) qsort(arr, w, sizeof(bd_comment_entry), cmp_cmt_entry);
    *out_n = w;
    return arr;
}

static bd_struct_entry *resolve_structs(
    const uint8_t *blob, size_t blob_len,
    const bd_struct_desc *sd, size_t n_sd,
    const bd_struct_field_desc *fd, size_t n_fd,
    bd_struct_field_entry **out_fields_buf,
    size_t *out_n
) {
    *out_fields_buf = NULL;
    if (!sd || n_sd == 0) { *out_n = 0; return NULL; }
    bd_struct_field_entry *farr = NULL;
    if (fd && n_fd > 0) {
        farr = (bd_struct_field_entry *)calloc(n_fd, sizeof(bd_struct_field_entry));
        if (!farr) { *out_n = 0; return NULL; }
        for (size_t i = 0; i < n_fd; i++) {
            if (fd[i].name_off <= blob_len && fd[i].name_len <= blob_len - fd[i].name_off) {
                farr[i].name = (const char *)(blob + fd[i].name_off);
                farr[i].name_len = fd[i].name_len;
            }
            if (fd[i].type_off <= blob_len && fd[i].type_len <= blob_len - fd[i].type_off) {
                farr[i].type = (const char *)(blob + fd[i].type_off);
                farr[i].type_len = fd[i].type_len;
            }
            farr[i].offset = fd[i].offset;
            farr[i].size = fd[i].size;
        }
    }
    bd_struct_entry *sarr = (bd_struct_entry *)calloc(n_sd, sizeof(bd_struct_entry));
    if (!sarr) { free(farr); *out_n = 0; return NULL; }
    size_t w = 0;
    for (size_t i = 0; i < n_sd; i++) {
        if (sd[i].name_off <= blob_len && sd[i].name_len <= blob_len - sd[i].name_off) {
            sarr[w].name = (const char *)(blob + sd[i].name_off);
            sarr[w].name_len = sd[i].name_len;
            sarr[w].size = sd[i].size;
            if (farr && sd[i].field_start <= n_fd && sd[i].field_count <= n_fd - sd[i].field_start) {
                sarr[w].fields = farr + sd[i].field_start;
                sarr[w].n_fields = sd[i].field_count;
            }
            w++;
        }
    }
    *out_fields_buf = farr;
    *out_n = w;
    return sarr;
}

static int32_t run_desc_impl(
    uint64_t ctx_h,
    const uint8_t *bin_data, size_t bin_len,
    const uint8_t *str_blob, size_t str_len,
    uint32_t arch, uint32_t cc,
    const bd_seg_desc *segs, size_t n_segs,
    const bd_sym_desc *syms, size_t n_syms,
    const bd_sym_desc *renames, size_t n_renames,
    const bd_comment_desc *comments, size_t n_comments,
    const bd_comment_desc *sigs, size_t n_sigs,
    const bd_struct_desc *structs, size_t n_structs,
    const bd_struct_field_desc *fields, size_t n_fields,
    uint64_t entry_vaddr, uint64_t max_end_vaddr,
    int32_t mode,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len,
    bd_stats_c *out_stats
) {
    if (!ctx_h || !segs || n_segs == 0) return BD_ERR_INVALID;
    size_t rs = 0, rsym = 0, rren = 0, rcmt = 0, rsig = 0, rst = 0;
    bd_mem_seg *m_segs = resolve_segs(bin_data, bin_len, segs, n_segs, &rs);
    bd_sym_entry *m_syms = resolve_syms(str_blob, str_len, syms, n_syms, &rsym);
    bd_sym_entry *m_ren = resolve_syms(str_blob, str_len, renames, n_renames, &rren);
    bd_comment_entry *m_cmt = resolve_cmts(str_blob, str_len, comments, n_comments, &rcmt);
    bd_comment_entry *m_sig = resolve_cmts(str_blob, str_len, sigs, n_sigs, &rsig);
    bd_struct_field_entry *m_fields = NULL;
    bd_struct_entry *m_structs = resolve_structs(str_blob, str_len, structs, n_structs, fields, n_fields, &m_fields, &rst);

    bd_ctx *ctx = (bd_ctx *)(uintptr_t)ctx_h;
    bd_image img;
    memset(&img, 0, sizeof(img));
    img.arch = arch;
    img.cc = cc;
    img.segs = m_segs;
    img.n_segs = (uint32_t)rs;
    img.syms = m_syms;
    img.n_syms = (uint32_t)rsym;
    img.rename_syms = m_ren;
    img.n_renames = (uint32_t)rren;
    img.comments = m_cmt;
    img.n_comments = (uint32_t)rcmt;
    img.sig_overrides = m_sig;
    img.n_sig_overrides = (uint32_t)rsig;
    img.structs = m_structs;
    img.n_structs = (uint32_t)rst;

    int do_opt = (mode != 2 && mode != 3 && mode != 5 && mode != 9);
    int do_struct = (mode == 0 || mode == 1);
    uint64_t t0 = now_ns();
    bd_status st = bd_analyze_func(ctx, &img, entry_vaddr, max_end_vaddr, do_opt, do_struct);
    int32_t rc = BD_OK;
    if (st != BD_OK) {
        if (out_len) *out_len = 0;
        if (out_stats) { memset(out_stats, 0, sizeof(*out_stats)); out_stats->status = (uint8_t)st; }
        rc = (int32_t)st;
    } else {
        ctx->func.elapsed_ns = now_ns() - t0;
        bd_strbuf sb;
        bd_sb_init_fixed(&sb, (char *)out_buf, out_cap);
        switch (mode) {
        case 0: bd_emit_c(ctx, &img, &sb, 0, 0); break;
        case 1: bd_emit_c(ctx, &img, &sb, 0, 1); break;
        case 2: bd_emit_disasm(ctx, &img, &sb, 0, 0); break;
        case 3: bd_emit_disasm(ctx, &img, &sb, 0, 1); break;
        case 4:
        case 5: bd_emit_ir(ctx, &img, &sb, 0, 0); break;
        case 6: bd_emit_ir(ctx, &img, &sb, 0, 1); break;
        case 7: bd_emit_cfg(ctx, &img, &sb, 0, 0); break;
        case 8: bd_emit_cfg(ctx, &img, &sb, 0, 1); break;
        case 9: bd_emit_ir(ctx, &img, &sb, 0, 2); break;
        default: bd_emit_c(ctx, &img, &sb, 0, 0); break;
        }
        ctx->func.elapsed_ns = now_ns() - t0;
        ctx->total_funcs++;
        ctx->total_bytes += ctx->func.code_bytes;
        ctx->total_ns += ctx->func.elapsed_ns;
        if (out_len) *out_len = sb.len;
        rc = sb.overflow ? BD_ERR_BUF_SMALL : BD_OK;
        if (out_stats) {
            out_stats->entry_vaddr = ctx->func.entry_vaddr;
            out_stats->end_vaddr = ctx->func.end_vaddr;
            out_stats->elapsed_ns = ctx->func.elapsed_ns;
            out_stats->n_insts = ctx->func.n_insts;
            out_stats->n_bbs = ctx->func.n_bbs;
            out_stats->ops_raw = ctx->func.ops_raw;
            out_stats->ops_live = ctx->func.ops_live;
            out_stats->n_params = ctx->func.n_params;
            out_stats->n_vars = ctx->func.n_vars;
            out_stats->n_callees = ctx->func.n_callees;
            out_stats->n_switches = ctx->func.n_switches;
            out_stats->opt_iters = ctx->func.opt_iters;
            out_stats->code_bytes = ctx->func.code_bytes;
            out_stats->has_ret = ctx->func.has_return_val;
            out_stats->is_noreturn = ctx->func.is_noreturn;
            out_stats->has_irreducible = ctx->func.has_irreducible;
            out_stats->status = (uint8_t)rc;
        }
    }
    free(m_segs); free(m_syms); free(m_ren); free(m_cmt); free(m_sig); free(m_structs); free(m_fields);
    return rc;
}

int32_t bd_api_run_desc(
    uint64_t ctx_h,
    const uint8_t *bin_data, size_t bin_len,
    const uint8_t *str_blob, size_t str_len,
    uint32_t arch, uint32_t cc,
    const bd_seg_desc *segs, size_t n_segs,
    const bd_sym_desc *syms, size_t n_syms,
    const bd_sym_desc *renames, size_t n_renames,
    const bd_comment_desc *comments, size_t n_comments,
    const bd_comment_desc *sigs, size_t n_sigs,
    uint64_t entry_vaddr, uint64_t max_end_vaddr,
    int32_t mode,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len,
    bd_stats_c *out_stats
) {
    return run_desc_impl(ctx_h, bin_data, bin_len, str_blob, str_len, arch, cc,
                         segs, n_segs, syms, n_syms, renames, n_renames,
                         comments, n_comments, sigs, n_sigs, NULL, 0, NULL, 0,
                         entry_vaddr, max_end_vaddr, mode, out_buf, out_cap, out_len, out_stats);
}

int32_t bd_api_run_desc_ex(
    uint64_t ctx_h,
    const uint8_t *bin_data, size_t bin_len,
    const uint8_t *str_blob, size_t str_len,
    uint32_t arch, uint32_t cc,
    const bd_seg_desc *segs, size_t n_segs,
    const bd_sym_desc *syms, size_t n_syms,
    const bd_sym_desc *renames, size_t n_renames,
    const bd_comment_desc *comments, size_t n_comments,
    const bd_comment_desc *sigs, size_t n_sigs,
    const bd_struct_desc *structs, size_t n_structs,
    const bd_struct_field_desc *fields, size_t n_fields,
    uint64_t entry_vaddr, uint64_t max_end_vaddr,
    int32_t mode,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len,
    bd_stats_c *out_stats
) {
    return run_desc_impl(ctx_h, bin_data, bin_len, str_blob, str_len, arch, cc,
                         segs, n_segs, syms, n_syms, renames, n_renames,
                         comments, n_comments, sigs, n_sigs, structs, n_structs, fields, n_fields,
                         entry_vaddr, max_end_vaddr, mode, out_buf, out_cap, out_len, out_stats);
}

int32_t bd_api_batch_desc(
    const uint8_t *bin_data, size_t bin_len,
    const uint8_t *str_blob, size_t str_len,
    uint32_t arch, uint32_t cc, uint32_t threads,
    const bd_seg_desc *segs, size_t n_segs,
    const bd_sym_desc *syms, size_t n_syms,
    const uint64_t *entries, size_t n_entries,
    const uint64_t *ends, size_t n_ends,
    const uint8_t *out_dir, size_t out_dir_len,
    bd_batch_stats_c *out_stats
) {
    size_t n_funcs = n_entries;
    const uint64_t *safe_ends = (n_ends >= n_entries) ? ends : NULL;
    size_t rs = 0, rsym = 0;
    bd_mem_seg *m_segs = resolve_segs(bin_data, bin_len, segs, n_segs, &rs);
    bd_sym_entry *m_syms = resolve_syms(str_blob, str_len, syms, n_syms, &rsym);
    int32_t rc = bd_api_batch_decompile(arch, cc, threads, m_segs, rs, m_syms, rsym,
                                        entries, safe_ends, n_funcs,
                                        (const char *)out_dir, out_dir_len, out_stats);
    free(m_segs); free(m_syms);
    return rc;
}
