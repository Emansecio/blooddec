#include "bd_core.h"

#include <stdlib.h>
#include <string.h>

// -----------------------------------------------------------------------------
// Helpers: sorting & lookup of basic block addresses
// -----------------------------------------------------------------------------

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static inline uint32_t find_bb_by_addr(const uint64_t *bb_addrs, uint32_t n_bbs, uint64_t addr) {
    uint32_t lo = 0, hi = n_bbs;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uint64_t v = bb_addrs[mid];
        if (v < addr) lo = mid + 1;
        else if (v > addr) hi = mid;
        else return mid;
    }
    return BD_VAL_NONE;
}

static uint64_t mask_for_size(uint8_t sz) {
    if (sz == 1) return 0xFFull;
    if (sz == 2) return 0xFFFFull;
    if (sz == 4) return 0xFFFFFFFFull;
    return ~0ull;
}

static int64_t sign_extend(uint64_t v, uint8_t sz) {
    if (sz == 1) return (int64_t)(int8_t)(v & 0xFFu);
    if (sz == 2) return (int64_t)(int16_t)(v & 0xFFFFu);
    if (sz == 4) return (int64_t)(int32_t)(v & 0xFFFFFFFFu);
    return (int64_t)v;
}

// -----------------------------------------------------------------------------
// CFG Discovery (recursive worklist decode + basic block splitting + jump tables)
// -----------------------------------------------------------------------------

typedef struct addr_set {
    uint64_t **keys_p;
    uint8_t  **used_p;
    uint32_t  *cap_p;
    size_t len;
} addr_set;

static void aset_init(addr_set *s, uint64_t **keys_p, uint8_t **used_p, uint32_t *cap_p, size_t min_cap) {
    uint32_t p = 64;
    while (p < min_cap * 2u) p <<= 1;
    if (*cap_p < p) {
        free(*keys_p);
        free(*used_p);
        *keys_p = (uint64_t *)malloc((size_t)p * sizeof(uint64_t));
        *used_p = (uint8_t *)malloc((size_t)p);
        *cap_p = (*keys_p && *used_p) ? p : 0;
    }
    if (*used_p && *cap_p > 0) memset(*used_p, 0, *cap_p);
    s->keys_p = keys_p;
    s->used_p = used_p;
    s->cap_p = cap_p;
    s->len = 0;
}

static inline uint64_t hash64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}

static int aset_insert(addr_set *s, uint64_t k) {
    uint32_t cap = *s->cap_p;
    if (__builtin_expect(cap == 0, 0)) return 0;
    uint64_t *keys = *s->keys_p;
    uint8_t *used = *s->used_p;
    if (__builtin_expect(s->len * 2u >= cap, 0)) {
        uint32_t ncap = cap * 2u;
        uint64_t *nk = (uint64_t *)malloc((size_t)ncap * sizeof(uint64_t));
        uint8_t *nu = (uint8_t *)calloc((size_t)ncap, 1);
        if (nk && nu) {
            for (uint32_t i = 0; i < cap; i++) {
                if (!used[i]) continue;
                size_t h = (size_t)(hash64(keys[i]) & (ncap - 1u));
                while (nu[h]) h = (h + 1u) & (ncap - 1u);
                nk[h] = keys[i];
                nu[h] = 1;
            }
            free(keys);
            free(used);
            *s->keys_p = keys = nk;
            *s->used_p = used = nu;
            *s->cap_p = cap = ncap;
        } else {
            free(nk);
            free(nu);
            return 0;
        }
    }
    size_t mask = (size_t)(cap - 1u);
    size_t h = (size_t)(hash64(k) & mask);
    while (used[h]) {
        if (keys[h] == k) return 0;
        h = (h + 1u) & mask;
    }
    keys[h] = k;
    used[h] = 1;
    s->len++;
    return 1;
}

typedef struct cfg_bits {
    uint64_t *words;
    uint64_t base;
    uint64_t range;
    int use_bits;
    addr_set fallback;
} cfg_bits;

static void cfg_bits_ensure(bd_ctx *ctx, uint32_t nw) {
    if (ctx->cfg_bits_words_cap < nw) {
        uint32_t nc = ctx->cfg_bits_words_cap ? ctx->cfg_bits_words_cap : 64u;
        while (nc < nw) nc *= 2u;
        free(ctx->cfg_seen_bits);
        free(ctx->cfg_lead_bits);
        ctx->cfg_seen_bits = (uint64_t *)malloc((size_t)nc * sizeof(uint64_t));
        ctx->cfg_lead_bits = (uint64_t *)malloc((size_t)nc * sizeof(uint64_t));
        ctx->cfg_bits_words_cap = (ctx->cfg_seen_bits && ctx->cfg_lead_bits) ? nc : 0;
    }
}

static inline int cfg_bits_test(const cfg_bits *cb, uint64_t addr) {
    if (__builtin_expect(cb->use_bits, 1)) {
        uint64_t off = addr - cb->base;
        if (__builtin_expect(off >= cb->range, 0)) return 0;
        return (cb->words[off >> 6] & (1ull << (off & 63u))) != 0;
    }
    return 0;
}

static inline int cfg_bits_insert(cfg_bits *cb, uint64_t addr) {
    if (__builtin_expect(cb->use_bits, 1)) {
        uint64_t off = addr - cb->base;
        if (__builtin_expect(off < cb->range, 1)) {
            uint64_t *w = &cb->words[off >> 6];
            uint64_t mask = 1ull << (off & 63u);
            uint64_t old = *w;
            if (old & mask) return 0;
            *w = old | mask;
            return 1;
        }
        return 0;
    }
    return aset_insert(&cb->fallback, addr);
}

static inline int decode_one_fast(const bd_image *img, const uint8_t *seg_ptr,
                                  uint64_t seg_base, uint64_t seg_end,
                                  uint64_t vaddr, bd_inst *out) {
    const uint8_t *p;
    size_t avail;
    if (__builtin_expect(seg_ptr && vaddr >= seg_base && vaddr < seg_end, 1)) {
        p = seg_ptr + (vaddr - seg_base);
        avail = (size_t)(seg_end - vaddr);
    } else {
        avail = 0;
        p = bd_img_read_exec(img, vaddr, 1, &avail);
        if (!p || avail == 0) return 0;
    }
    if (__builtin_expect(img->arch == BD_ARCH_X86_64, 1)) return bd_x64_decode_one(p, avail, vaddr, out);
    if (img->arch == BD_ARCH_AARCH64) return bd_a64_decode_one(p, avail, vaddr, out);
    if (img->arch == BD_ARCH_RV64) return bd_rv64_decode_one(p, avail, vaddr, out);
    if (img->arch == BD_ARCH_X86_32) return bd_x32_decode_one(p, avail, vaddr, out);
    return bd_sleigh_decode_one(img->arch, p, avail, vaddr, out);
}

// Recover jump table targets from:
//   (a) PIC int32 relative: `lea base, [rip+tbl]` + `cmp idx, N; ja def` + `jmp [base + idx*4]`
//   (b) Non-PIC abs uint64: `cmp idx, N; ja def` + `jmp [idx*8 + tbl]`
static uint32_t try_recover_jumptable(bd_ctx *ctx, const bd_image *img,
                                      const bd_inst *insts, uint32_t n_insts, uint32_t jmp_idx,
                                      uint64_t min_addr, uint64_t max_addr,
                                      uint64_t *out_targets, uint32_t cap) {
    if (img->arch != BD_ARCH_X86_64) return 0;
    const bd_inst *ji = &insts[jmp_idx];
    uint64_t tbl_addr = 0;
    uint32_t max_cases = 0;
    int is_abs64 = 0;
    if (ji->op[0].kind == BD_OPND_MEM && ji->op[0].reg == BD_REG_NONE &&
        ji->op[0].index != BD_REG_NONE && ji->op[0].scale == 8 && ji->op[0].disp != 0) {
        tbl_addr = (uint64_t)ji->op[0].disp;
        is_abs64 = 1;
    }
    uint32_t back_lim = jmp_idx > 14 ? 14 : jmp_idx;
    for (uint32_t b = 1; b <= back_lim; b++) {
        const bd_inst *pi = &insts[jmp_idx - b];
        if (!tbl_addr && pi->mn == BD_MN_LEA && pi->op[1].kind == BD_OPND_RIP_MEM) {
            tbl_addr = (uint64_t)pi->op[1].disp;
        }
        if (!max_cases && pi->mn == BD_MN_CMP && pi->op[1].kind == BD_OPND_IMM && pi->op[1].disp >= 1 && pi->op[1].disp <= 256) {
            max_cases = (uint32_t)pi->op[1].disp + 1u;
        }
    }
    if (!tbl_addr || !max_cases) return 0;
    if (max_cases > cap) max_cases = cap;

    size_t entry_sz = is_abs64 ? 8u : 4u;
    size_t avail = 0;
    const uint8_t *tbl = bd_img_read(img, tbl_addr, max_cases * entry_sz, &avail);
    if (!tbl) return 0;

    uint32_t found = 0;
    for (uint32_t i = 0; i < max_cases; i++) {
        uint64_t tgt = 0;
        if (is_abs64) {
            memcpy(&tgt, tbl + i * 8u, 8);
        } else {
            int32_t rel = 0;
            memcpy(&rel, tbl + i * 4u, 4);
            tgt = tbl_addr + (int64_t)rel;
        }
        if (tgt >= min_addr && tgt < max_addr) {
            out_targets[found++] = tgt;
        } else {
            break;
        }
    }
    (void)ctx;
    (void)n_insts;
    return (found >= 2) ? found : 0;
}

static void sort_u64_inline(uint64_t *arr, uint32_t n) {
    if (n <= 1) return;
    if (n <= 24) {
        for (uint32_t i = 1; i < n; i++) {
            uint64_t x = arr[i];
            uint32_t j = i;
            while (j > 0 && arr[j - 1] > x) { arr[j] = arr[j - 1]; j--; }
            arr[j] = x;
        }
        return;
    }
    qsort(arr, n, sizeof(uint64_t), cmp_u64);
}

typedef struct inst_sort_key {
    uint64_t vaddr;
    uint32_t idx;
    uint32_t pad;
} inst_sort_key;

static void sort_inst_keys_range(inst_sort_key *arr, int lo, int hi) {
    while (lo < hi) {
        if (hi - lo <= 16) {
            for (int i = lo + 1; i <= hi; i++) {
                inst_sort_key key = arr[i];
                uint64_t kv = key.vaddr;
                int j = i - 1;
                while (j >= lo && arr[j].vaddr > kv) {
                    arr[j + 1] = arr[j];
                    j--;
                }
                arr[j + 1] = key;
            }
            return;
        }
        int mid = lo + ((hi - lo) >> 1);
        if (arr[mid].vaddr < arr[lo].vaddr) { inst_sort_key t = arr[lo]; arr[lo] = arr[mid]; arr[mid] = t; }
        if (arr[hi].vaddr < arr[lo].vaddr)  { inst_sort_key t = arr[lo]; arr[lo] = arr[hi];  arr[hi] = t; }
        if (arr[mid].vaddr < arr[hi].vaddr) { inst_sort_key t = arr[mid]; arr[mid] = arr[hi]; arr[hi] = t; }
        uint64_t pivot = arr[hi].vaddr;
        int i = lo, j = hi - 1;
        for (;;) {
            while (i <= j && arr[i].vaddr < pivot) i++;
            while (i <= j && arr[j].vaddr > pivot) j--;
            if (i >= j) break;
            inst_sort_key t = arr[i]; arr[i] = arr[j]; arr[j] = t;
            i++; j--;
        }
        { inst_sort_key t = arr[i]; arr[i] = arr[hi]; arr[hi] = t; }
        if (i - lo < hi - i) {
            sort_inst_keys_range(arr, lo, i - 1);
            lo = i + 1;
        } else {
            sort_inst_keys_range(arr, i + 1, hi);
            hi = i - 1;
        }
    }
}

static void sort_insts_by_addr(bd_ctx *ctx, bd_inst *arr, uint32_t n) {
    if (n <= 1) return;
    if (n <= 16) {
        for (uint32_t i = 1; i < n; i++) {
            bd_inst key = arr[i];
            uint64_t kv = key.vaddr;
            int j = (int)i - 1;
            while (j >= 0 && arr[j].vaddr > kv) { arr[j + 1] = arr[j]; j--; }
            arr[j + 1] = key;
        }
        return;
    }
    inst_sort_key stk[128];
    bd_arena_mark mk = bd_arena_save(&ctx->arena);
    int on_arena = (n > 128u);
    inst_sort_key *keys = on_arena
                        ? (inst_sort_key *)bd_arena_alloc(&ctx->arena, (size_t)n * sizeof(inst_sort_key), _Alignof(inst_sort_key))
                        : stk;
    if (!keys) return;
    for (uint32_t i = 0; i < n; i++) {
        keys[i].vaddr = arr[i].vaddr;
        keys[i].idx = i;
        keys[i].pad = 0;
    }
    sort_inst_keys_range(keys, 0, (int)n - 1);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t src = keys[i].idx;
        if (src == i) continue;
        bd_inst tmp = arr[i];
        uint32_t cur = i;
        while (src != i) {
            arr[cur] = arr[src];
            keys[cur].idx = cur;
            cur = src;
            src = keys[src].idx;
        }
        arr[cur] = tmp;
        keys[cur].idx = cur;
    }
    if (on_arena) bd_arena_restore(&ctx->arena, mk);
}

static inline void add_leader(bd_ctx *ctx, uint32_t *n, uint64_t addr) {
    if (__builtin_expect(*n >= ctx->leaders_cap, 0)) {
        uint32_t nc = ctx->leaders_cap ? ctx->leaders_cap * 2u : 64u;
        uint64_t *np = (uint64_t *)realloc(ctx->leaders, (size_t)nc * sizeof(uint64_t));
        if (!np) return;
        ctx->leaders = np;
        ctx->leaders_cap = nc;
    }
    ctx->leaders[(*n)++] = addr;
}

static inline void push_wl(bd_ctx *ctx, uint32_t *wl_n, uint64_t addr) {
    if (__builtin_expect(*wl_n >= ctx->wl_cap, 0)) {
        uint32_t nc = ctx->wl_cap ? ctx->wl_cap * 2u : 256u;
        uint64_t *np = (uint64_t *)realloc(ctx->wl, (size_t)nc * sizeof(uint64_t));
        if (!np) return;
        ctx->wl = np;
        ctx->wl_cap = nc;
    }
    uint64_t *h = ctx->wl;
    uint32_t i = (*wl_n)++;
    while (i > 0) {
        uint32_t p = (i - 1u) >> 1;
        if (h[p] <= addr) break;
        h[i] = h[p];
        i = p;
    }
    h[i] = addr;
}

static inline uint64_t pop_wl(uint64_t *h, uint32_t *wl_n) {
    uint64_t top = h[0];
    uint32_t n = --(*wl_n);
    if (n == 0) return top;
    uint64_t last = h[n];
    uint32_t i = 0;
    for (;;) {
        uint32_t l = (i << 1) + 1u;
        if (l >= n) break;
        uint32_t r = l + 1u;
        uint32_t m = (r < n && h[r] < h[l]) ? r : l;
        if (last <= h[m]) break;
        h[i] = h[m];
        i = m;
    }
    h[i] = last;
    return top;
}

bd_status bd_analyze_func(bd_ctx *ctx, const bd_image *img, uint64_t entry_vaddr,
                          uint64_t max_end_vaddr, int do_optimize, int do_structure) {
    return bd_analyze_func_ex(ctx, img, entry_vaddr, max_end_vaddr, do_optimize, do_structure, 1);
}

bd_status bd_analyze_func_ex(bd_ctx *ctx, const bd_image *img, uint64_t entry_vaddr,
                             uint64_t max_end_vaddr, int do_optimize, int do_structure, int keep_insts) {
    bd_arena_reset(&ctx->arena);
    bd_func_reset_keep_pools(ctx);
    bd_func *f = &ctx->func;
    f->entry_vaddr = entry_vaddr;
    f->end_vaddr = entry_vaddr;
    f->arch = img->arch;
    f->cc = img->cc;

    const bd_sym_entry *sym = bd_img_find_sym(img, entry_vaddr);
    if (sym && sym->name && sym->name_len) {
        f->name = sym->name;
        f->name_len = sym->name_len;
    }
    const bd_comment_entry *sigo = bd_img_find_sig(img, entry_vaddr);
    if (sigo && sigo->text && sigo->text_len) {
        f->sig_override = sigo->text;
        f->sig_override_len = sigo->text_len;
    }

    size_t seg_avail = 0;
    const uint8_t *seg_ptr = bd_img_read_exec(img, entry_vaddr, 1, &seg_avail);
    if (!seg_ptr) {
        return BD_ERR_NOT_FOUND;
    }
    uint64_t seg_base = entry_vaddr;
    uint64_t seg_end = entry_vaddr + seg_avail;

    // Hard safety cap so malformed/unbounded code never explodes memory
    uint64_t hard_limit = entry_vaddr + (seg_avail < 65536u ? seg_avail : 65536u);
    if (max_end_vaddr > entry_vaddr && max_end_vaddr < hard_limit) {
        hard_limit = max_end_vaddr;
    }
    uint64_t scan_lo = entry_vaddr;
    uint64_t scan_hi = hard_limit;
    if (sym && sym->size > 0 && entry_vaddr + sym->size <= seg_end) {
        scan_hi = entry_vaddr + sym->size;
    }

    // Phase 1: Min-heap worklist decode with dense L1 bitmaps (zero hashing!)
    uint64_t seen_stk[32], lead_stk[32];
    cfg_bits seen_inst, leader_set;
    uint64_t range = scan_hi > scan_lo ? (scan_hi - scan_lo) : 0;
    if (range > 0 && range <= 65536u) {
        uint32_t nw = (uint32_t)((range + 63u) >> 6);
        if (nw <= 32u) {
            memset(seen_stk, 0, (size_t)nw * sizeof(uint64_t));
            memset(lead_stk, 0, (size_t)nw * sizeof(uint64_t));
            seen_inst.words = seen_stk;
            leader_set.words = lead_stk;
            seen_inst.use_bits = leader_set.use_bits = 1;
        } else {
            cfg_bits_ensure(ctx, nw);
            if (ctx->cfg_bits_words_cap >= nw) {
                memset(ctx->cfg_seen_bits, 0, (size_t)nw * sizeof(uint64_t));
                memset(ctx->cfg_lead_bits, 0, (size_t)nw * sizeof(uint64_t));
                seen_inst.words = ctx->cfg_seen_bits;
                leader_set.words = ctx->cfg_lead_bits;
                seen_inst.use_bits = leader_set.use_bits = 1;
            } else {
                seen_inst.use_bits = leader_set.use_bits = 0;
                aset_init(&seen_inst.fallback, &ctx->aset_keys, &ctx->aset_used, &ctx->aset_cap, 128);
                aset_init(&leader_set.fallback, &ctx->lset_keys, &ctx->lset_used, &ctx->lset_cap, 64);
            }
        }
        seen_inst.base = leader_set.base = scan_lo;
        seen_inst.range = leader_set.range = range;
    } else {
        seen_inst.use_bits = leader_set.use_bits = 0;
        aset_init(&seen_inst.fallback, &ctx->aset_keys, &ctx->aset_used, &ctx->aset_cap, 128);
        aset_init(&leader_set.fallback, &ctx->lset_keys, &ctx->lset_used, &ctx->lset_cap, 64);
    }

    if (ctx->wl_cap < 256u) {
        uint64_t *np = (uint64_t *)realloc(ctx->wl, 256u * sizeof(uint64_t));
        if (np) { ctx->wl = np; ctx->wl_cap = 256u; }
    }
    uint32_t wl_n = 0;
    uint32_t n_leaders = 0;

    push_wl(ctx, &wl_n, entry_vaddr);
    cfg_bits_insert(&leader_set, entry_vaddr);
    add_leader(ctx, &n_leaders, entry_vaddr);

    uint32_t max_insts = 8192;
    if (f->insts_cap < 256u) {
        bd_inst *np = (bd_inst *)realloc(f->insts, 256u * sizeof(bd_inst));
        if (np) { f->insts = np; f->insts_cap = 256u; }
    }

    int insts_sorted = 1;
    uint64_t prev_inst_va = 0;
    int leaders_sorted = 1;
    uint64_t prev_lead_va = entry_vaddr;

    while (wl_n > 0 && f->n_insts < max_insts) {
        uint64_t pc = pop_wl(ctx->wl, &wl_n);
        while (pc >= scan_lo && pc < scan_hi && f->n_insts < max_insts) {
            if (!cfg_bits_insert(&seen_inst, pc)) break;
            if (__builtin_expect(f->n_insts >= f->insts_cap, 0)) {
                uint32_t nc = f->insts_cap * 2u;
                bd_inst *np = (bd_inst *)realloc(f->insts, (size_t)nc * sizeof(bd_inst));
                if (!np) break;
                f->insts = np;
                f->insts_cap = nc;
            }
            bd_inst *ins_p = &f->insts[f->n_insts];
            if (!decode_one_fast(img, seg_ptr, seg_base, seg_end, pc, ins_p) || ins_p->len == 0) break;

            if (f->n_insts > 0 && ins_p->vaddr < prev_inst_va) insts_sorted = 0;
            prev_inst_va = ins_p->vaddr;
            uint32_t cur_idx = f->n_insts++;
            uint64_t next_pc = pc + ins_p->len;
            if (next_pc > f->end_vaddr) f->end_vaddr = next_pc;

            uint16_t mn = ins_p->mn;
            if (mn == BD_MN_CALL && ins_p->op[0].kind == BD_OPND_REL) {
                bd_func_add_callee(ctx, (uint64_t)ins_p->op[0].disp);
            } else if (mn == BD_MN_RET || mn == BD_MN_INT3 || mn == BD_MN_HLT || mn == BD_MN_UD2) {
                break;
            } else if (mn == BD_MN_JMP) {
                if (ins_p->op[0].kind == BD_OPND_REL) {
                    uint64_t tgt = (uint64_t)ins_p->op[0].disp;
                    if (tgt >= scan_lo && tgt < scan_hi) {
                        if (cfg_bits_insert(&leader_set, tgt)) {
                            if (tgt < prev_lead_va) leaders_sorted = 0;
                            prev_lead_va = tgt;
                            add_leader(ctx, &n_leaders, tgt);
                        }
                        if (!cfg_bits_test(&seen_inst, tgt)) push_wl(ctx, &wl_n, tgt);
                    } else {
                        bd_func_add_callee(ctx, tgt);
                    }
                } else if (ins_p->flags & BD_INST_INDIRECT) {
                    uint64_t jt_tgts[256];
                    uint32_t njt = try_recover_jumptable(ctx, img, f->insts, f->n_insts, cur_idx, scan_lo, scan_hi, jt_tgts, 256);
                    for (uint32_t j = 0; j < njt; j++) {
                        if (cfg_bits_insert(&leader_set, jt_tgts[j])) {
                            if (jt_tgts[j] < prev_lead_va) leaders_sorted = 0;
                            prev_lead_va = jt_tgts[j];
                            add_leader(ctx, &n_leaders, jt_tgts[j]);
                        }
                        if (!cfg_bits_test(&seen_inst, jt_tgts[j])) push_wl(ctx, &wl_n, jt_tgts[j]);
                    }
                }
                break;
            } else if (mn == BD_MN_JCC || mn == BD_MN_CBZ || mn == BD_MN_CBNZ ||
                       mn == BD_MN_TBZ || mn == BD_MN_TBNZ) {
                uint8_t top = (mn == BD_MN_JCC) ? (ins_p->opnd_count == 3 ? 2 : 0)
                            : ((mn == BD_MN_CBZ || mn == BD_MN_CBNZ) ? 1 : 2);
                uint64_t tgt = (uint64_t)ins_p->op[top].disp;
                if (tgt >= scan_lo && tgt < scan_hi) {
                    if (cfg_bits_insert(&leader_set, tgt)) {
                        if (tgt < prev_lead_va) leaders_sorted = 0;
                        prev_lead_va = tgt;
                        add_leader(ctx, &n_leaders, tgt);
                    }
                    if (!cfg_bits_test(&seen_inst, tgt)) push_wl(ctx, &wl_n, tgt);
                }
                if (next_pc >= scan_lo && next_pc < scan_hi) {
                    if (cfg_bits_insert(&leader_set, next_pc)) {
                        if (next_pc < prev_lead_va) leaders_sorted = 0;
                        prev_lead_va = next_pc;
                        add_leader(ctx, &n_leaders, next_pc);
                    }
                }
            }
            pc = next_pc;
        }
    }

    if (f->n_insts == 0) return BD_ERR_DECODE;
    f->code_bytes = (uint32_t)(f->end_vaddr > f->entry_vaddr ? (f->end_vaddr - f->entry_vaddr) : 0);

    // Inline specialized sorts (zero qsort indirect comparator overhead)
    uint64_t *leaders = ctx->leaders;
    if (!insts_sorted && f->n_insts > 1) sort_insts_by_addr(ctx, f->insts, f->n_insts);
    if (!leaders_sorted && n_leaders > 1) sort_u64_inline(leaders, n_leaders);

    // Phase 2: Partition instructions into basic blocks (reusing ctx->bb_inst_start/count)
    uint32_t need_bb_arr = (n_leaders > 0 ? n_leaders : 16u) + 16u;
    if (ctx->bb_iarr_cap < need_bb_arr) {
        uint32_t ncap = ctx->bb_iarr_cap ? ctx->bb_iarr_cap : 64u;
        while (ncap < need_bb_arr) ncap *= 2u;
        uint32_t *ns = (uint32_t *)realloc(ctx->bb_inst_start, (size_t)ncap * sizeof(uint32_t));
        uint32_t *nc = (uint32_t *)realloc(ctx->bb_inst_count, (size_t)ncap * sizeof(uint32_t));
        if (ns && nc) {
            ctx->bb_inst_start = ns;
            ctx->bb_inst_count = nc;
            ctx->bb_iarr_cap = ncap;
        }
    }

    uint32_t li = 0;
    for (uint32_t i = 0; i < f->n_insts; ) {
        while (li + 1 < n_leaders && leaders[li + 1] <= f->insts[i].vaddr) li++;
        if (f->insts[i].vaddr < leaders[li]) { i++; continue; }
        uint32_t start = i;
        uint64_t next_lead = (li + 1 < n_leaders) ? leaders[li + 1] : UINT64_MAX;
        while (i < f->n_insts && f->insts[i].vaddr < next_lead) {
            i++;
            if (f->insts[i - 1].flags & BD_INST_TERM) break;
        }
        if (i == start) { i++; continue; }
        uint32_t bbid = bd_bb_new(ctx, f->insts[start].vaddr);
        if (__builtin_expect(bbid >= ctx->bb_iarr_cap, 0)) {
            uint32_t ncap = ctx->bb_iarr_cap * 2u;
            while (bbid >= ncap) ncap *= 2u;
            uint32_t *ns = (uint32_t *)realloc(ctx->bb_inst_start, (size_t)ncap * sizeof(uint32_t));
            uint32_t *nc = (uint32_t *)realloc(ctx->bb_inst_count, (size_t)ncap * sizeof(uint32_t));
            if (ns && nc) {
                ctx->bb_inst_start = ns;
                ctx->bb_inst_count = nc;
                ctx->bb_iarr_cap = ncap;
            }
        }
        f->bbs[bbid].end_vaddr = f->insts[i - 1].vaddr + f->insts[i - 1].len;
        ctx->bb_inst_start[bbid] = start;
        ctx->bb_inst_count[bbid] = i - start;
        if (f->insts[i - 1].mn == BD_MN_RET) f->bbs[bbid].flags |= BD_BB_IS_RET;
        if (f->insts[i - 1].mn == BD_MN_JMP && (f->insts[i - 1].flags & BD_INST_INDIRECT)) {
            f->bbs[bbid].flags |= BD_BB_INDIRECT;
        }
    }

    if (f->n_bbs == 0) return BD_ERR_DECODE;

    // Phase 3: Wire CFG edges (dense bb_addrs + O(1) fallthrough!) & pre-size bb->ops before lifting
    uint32_t nb = f->n_bbs;
    uint64_t bb_addrs_stk[128];
    int bb_addrs_heap = 0;
    uint64_t *bb_addrs;
    if (nb <= 128u) {
        bb_addrs = bb_addrs_stk;
    } else if (ctx->leaders && ctx->leaders_cap >= nb) {
        bb_addrs = ctx->leaders;
    } else {
        bb_addrs = (uint64_t *)malloc((size_t)nb * sizeof(uint64_t));
        bb_addrs_heap = (bb_addrs != NULL);
    }
    if (bb_addrs) {
        for (uint32_t b = 0; b < nb; b++) bb_addrs[b] = f->bbs[b].start_vaddr;
    }
    for (uint32_t b = 0; b < nb; b++) {
        uint32_t st = ctx->bb_inst_start[b];
        uint32_t cnt = ctx->bb_inst_count[b];
        if (cnt == 0) continue;
        const bd_inst *last = &f->insts[st + cnt - 1];
        uint64_t fall = last->vaddr + last->len;
        uint32_t cached_tb = BD_VAL_NONE;
        uint32_t cached_fb = BD_VAL_NONE;

        if (last->mn == BD_MN_RET || last->mn == BD_MN_INT3 || last->mn == BD_MN_HLT || last->mn == BD_MN_UD2) {
            // exit block
        } else if (last->mn == BD_MN_JMP) {
            if (last->op[0].kind == BD_OPND_REL) {
                cached_tb = bb_addrs ? find_bb_by_addr(bb_addrs, nb, (uint64_t)last->op[0].disp) : BD_VAL_NONE;
                if (cached_tb != BD_VAL_NONE) bd_bb_add_edge(ctx, b, cached_tb);
            } else if (last->flags & BD_INST_INDIRECT) {
                uint64_t jt_tgts[256];
                uint32_t njt = try_recover_jumptable(ctx, img, f->insts, f->n_insts, st + cnt - 1, scan_lo, scan_hi, jt_tgts, 256);
                if (njt >= 2) {
                    f->bbs[b].flags |= BD_BB_IS_SWITCH;
                    if (f->n_switches >= f->switches_cap) {
                        uint32_t nc = f->switches_cap ? f->switches_cap * 2u : 4u;
                        bd_switch_table *nt = (bd_switch_table *)realloc(f->switches, (size_t)nc * sizeof(bd_switch_table));
                        if (nt) { f->switches = nt; f->switches_cap = nc; }
                    }
                    uint32_t sw_id = f->n_switches++;
                    bd_switch_table *sw = &f->switches[sw_id];
                    sw->default_bb = BD_VAL_NONE;
                    sw->cases = (bd_switch_case *)bd_arena_alloc(&ctx->arena, njt * sizeof(bd_switch_case), _Alignof(bd_switch_case));
                    sw->n_cases = 0;
                    for (uint32_t j = 0; j < njt; j++) {
                        uint32_t tb = bb_addrs ? find_bb_by_addr(bb_addrs, nb, jt_tgts[j]) : BD_VAL_NONE;
                        if (tb != BD_VAL_NONE) {
                            sw->cases[sw->n_cases].value = (int64_t)j;
                            sw->cases[sw->n_cases].target_bb = tb;
                            sw->n_cases++;
                            bd_bb_add_edge(ctx, b, tb);
                        }
                    }
                }
            }
        } else if (last->mn == BD_MN_JCC || last->mn == BD_MN_CBZ || last->mn == BD_MN_CBNZ ||
                   last->mn == BD_MN_TBZ || last->mn == BD_MN_TBNZ) {
            uint8_t top = (last->mn == BD_MN_JCC) ? (last->opnd_count == 3 ? 2 : 0)
                        : ((last->mn == BD_MN_CBZ || last->mn == BD_MN_CBNZ) ? 1 : 2);
            uint64_t tgt = (uint64_t)last->op[top].disp;
            if (bb_addrs) {
                cached_tb = find_bb_by_addr(bb_addrs, nb, tgt);
                if (b + 1u < nb && bb_addrs[b + 1u] == fall) cached_fb = b + 1u;
                else cached_fb = find_bb_by_addr(bb_addrs, nb, fall);
            }
            if (cached_tb != BD_VAL_NONE) bd_bb_add_edge(ctx, b, cached_tb);
            if (cached_fb != BD_VAL_NONE) bd_bb_add_edge(ctx, b, cached_fb);
        } else {
            if (bb_addrs) {
                if (b + 1u < nb && bb_addrs[b + 1u] == fall) cached_fb = b + 1u;
                else cached_fb = find_bb_by_addr(bb_addrs, nb, fall);
            }
            if (cached_fb != BD_VAL_NONE) bd_bb_add_edge(ctx, b, cached_fb);
        }

        // Pre-allocate bb->ops once to avoid repeated arena doubling & leaking
        uint32_t est_ops = cnt + (cnt >> 1) + 4u;
        if (est_ops < 8u) est_ops = 8u;
        f->bbs[b].ops = (uint32_t *)bd_arena_alloc(&ctx->arena, (size_t)est_ops * sizeof(uint32_t), _Alignof(uint32_t));
        f->bbs[b].ops_cap = f->bbs[b].ops ? est_ops : 0;

        if (__builtin_expect(img->arch == BD_ARCH_X86_64, 1)) {
            bd_x64_lift_block(ctx, img, b, f->insts, st, cnt);
        } else if (img->arch == BD_ARCH_AARCH64) {
            bd_a64_lift_block(ctx, img, b, f->insts, st, cnt);
        } else if (img->arch == BD_ARCH_RV64) {
            bd_rv64_lift_block(ctx, img, b, f->insts, st, cnt);
        } else {
            bd_sleigh_lift_block(ctx, img, b, f->insts, st, cnt);
        }

        // Patch branch op immediates reusing cached_tb / cached_fb (zero extra bsearch!)
        if (f->bbs[b].op_count > 0) {
            bd_op *term = &f->ops[f->bbs[b].ops[f->bbs[b].op_count - 1]];
            if (term->kind == BD_IR_CBRANCH) {
                term->imm = ((uint64_t)(cached_tb == BD_VAL_NONE ? 0xFFFFFFFFu : cached_tb)) |
                            (((uint64_t)(cached_fb == BD_VAL_NONE ? 0xFFFFFFFFu : cached_fb)) << 32);
            } else if (term->kind == BD_IR_BR) {
                term->imm = (cached_tb == BD_VAL_NONE) ? 0xFFFFFFFFu : cached_tb;
            } else if (term->kind == BD_IR_SWITCH && (f->bbs[b].flags & BD_BB_IS_SWITCH)) {
                term->imm = f->n_switches - 1;
            }
        }
    }
    if (bb_addrs_heap) free(bb_addrs);

    f->ops_raw = f->n_ops;

    // Release truly oversized decode/lift buffers before SSA/emit allocate peak pools
    if (!keep_insts && f->insts_cap > 1024u) {
        free(f->insts);
        f->insts = NULL;
        f->insts_cap = 0;
    }
    if (ctx->bb_iarr_cap > 512u) {
        free(ctx->bb_inst_start); free(ctx->bb_inst_count);
        ctx->bb_inst_start = NULL; ctx->bb_inst_count = NULL; ctx->bb_iarr_cap = 0;
    }
    if (ctx->cfg_bits_words_cap > 256u) {
        free(ctx->cfg_seen_bits); free(ctx->cfg_lead_bits);
        ctx->cfg_seen_bits = NULL; ctx->cfg_lead_bits = NULL; ctx->cfg_bits_words_cap = 0;
    }
    if (ctx->wl_cap > 1024u) { free(ctx->wl); ctx->wl = NULL; ctx->wl_cap = 0; }
    if (ctx->leaders_cap > 512u) { free(ctx->leaders); ctx->leaders = NULL; ctx->leaders_cap = 0; }

    // Phase 4: Dominators + SSA cross-block register linking + iterative optimizer
    if (do_optimize) {
        bd_ssa_build_and_optimize(ctx, img);
    } else {
        uint32_t live = 0;
        for (uint32_t i = 0; i < f->n_ops; i++) if (!(f->ops[i].flags & BD_OP_DEAD)) live++;
        f->ops_live = live;
    }

    // Phase 5: Structural CFG recovery + type/variable assignment
    if (do_structure) {
        bd_structure_cfg(ctx);
        bd_assign_vars_and_types(ctx);
    }

    return BD_OK;
}

// -----------------------------------------------------------------------------
// Cooper-Harvey-Kennedy Dominators, RPO, Dominance Frontiers, & SSA Builder
// -----------------------------------------------------------------------------

static void dfs_postorder(bd_ctx *ctx, bd_func *f, uint32_t *post, uint32_t *n_post, uint8_t *vis) {
    uint32_t *stk_bb = ctx->dom_stk_bb;
    uint32_t *stk_si = ctx->dom_stk_si;
    uint32_t sp = 0;
    vis[0] = 1;
    stk_bb[sp] = 0;
    stk_si[sp] = 0;
    sp++;
    while (sp > 0) {
        uint32_t cur = stk_bb[sp - 1];
        uint32_t si = stk_si[sp - 1];
        if (si < f->bbs[cur].n_succs) {
            stk_si[sp - 1] = si + 1;
            uint32_t nxt = f->bbs[cur].succs[si];
            if (nxt < f->n_bbs && !vis[nxt]) {
                vis[nxt] = 1;
                stk_bb[sp] = nxt;
                stk_si[sp] = 0;
                sp++;
            }
        } else {
            post[(*n_post)++] = cur;
            sp--;
        }
    }
}

static inline int32_t intersect_dom(const bd_func *f, int32_t b1, int32_t b2) {
    while (b1 != b2) {
        while (f->bbs[b1].rpo > f->bbs[b2].rpo) {
            b1 = f->bbs[b1].idom;
            if (b1 < 0) return 0;
        }
        while (f->bbs[b2].rpo > f->bbs[b1].rpo) {
            b2 = f->bbs[b2].idom;
            if (b2 < 0) return 0;
        }
    }
    return b1;
}

static int compute_doms_and_rpo(bd_ctx *ctx) {
    bd_func *f = &ctx->func;
    uint32_t n = f->n_bbs;
    if (n == 0) return 0;

    uint32_t need = n + 4u;
    if (ctx->dom_cap < need) {
        uint32_t nc = ctx->dom_cap ? ctx->dom_cap : 64u;
        while (nc < need) nc *= 2u;
        free(ctx->dom_vis); free(ctx->dom_post); free(ctx->dom_stk_bb); free(ctx->dom_stk_si);
        ctx->dom_vis = (uint8_t *)malloc(nc);
        ctx->dom_post = (uint32_t *)malloc((size_t)nc * sizeof(uint32_t));
        ctx->dom_stk_bb = (uint32_t *)malloc((size_t)nc * sizeof(uint32_t));
        ctx->dom_stk_si = (uint32_t *)malloc((size_t)nc * sizeof(uint32_t));
        ctx->dom_cap = (ctx->dom_vis && ctx->dom_post && ctx->dom_stk_bb && ctx->dom_stk_si) ? nc : 0;
    }
    uint8_t *vis = ctx->dom_vis;
    uint32_t *post = ctx->dom_post;
    memset(vis, 0, n);
    uint32_t n_post = 0;
    dfs_postorder(ctx, f, post, &n_post, vis);

    f->rpo = (uint32_t *)bd_arena_alloc(&ctx->arena, n_post * sizeof(uint32_t), 4);
    f->n_rpo = n_post;
    for (uint32_t i = 0; i < n_post; i++) {
        uint32_t b = post[n_post - 1 - i];
        f->rpo[i] = b;
        f->bbs[b].rpo = (int32_t)i;
        f->bbs[b].idom = -1;
    }
    f->bbs[0].idom = 0;

    int changed = 1;
    while (changed) {
        changed = 0;
        for (uint32_t i = 1; i < f->n_rpo; i++) {
            uint32_t b = f->rpo[i];
            int32_t new_idom = -1;
            uint32_t np = f->bbs[b].n_preds;
            if (np == 1u) {
                uint32_t pr = f->bbs[b].preds[0];
                if (f->bbs[pr].idom != -1) new_idom = (int32_t)pr;
            } else {
                for (uint32_t p = 0; p < np; p++) {
                    uint32_t pr = f->bbs[b].preds[p];
                    if (f->bbs[pr].idom == -1) continue;
                    if (new_idom == -1) new_idom = (int32_t)pr;
                    else new_idom = intersect_dom(f, (int32_t)pr, new_idom);
                }
            }
            if (new_idom != -1 && new_idom != f->bbs[b].idom) {
                f->bbs[b].idom = new_idom;
                changed = 1;
            }
        }
    }

    for (uint32_t i = 1; i < f->n_rpo; i++) {
        uint32_t b = f->rpo[i];
        int32_t d = f->bbs[b].idom;
        if (d >= 0) {
            f->bbs[b].dom_depth = (uint16_t)(f->bbs[d].dom_depth + 1);
            f->bbs[d].n_dom_children++;
        }
    }
    for (uint32_t i = 0; i < n; i++) {
        if (f->bbs[i].n_dom_children > 0) {
            f->bbs[i].dom_children = (uint32_t *)bd_arena_alloc(&ctx->arena, f->bbs[i].n_dom_children * sizeof(uint32_t), 4);
            f->bbs[i].n_dom_children = 0;
        }
    }
    for (uint32_t i = 1; i < f->n_rpo; i++) {
        uint32_t b = f->rpo[i];
        int32_t d = f->bbs[b].idom;
        if (d >= 0) {
            f->bbs[d].dom_children[f->bbs[d].n_dom_children++] = b;
        }
    }

    // Mark loop headers via back-edges (dominators always have rpo[v] <= rpo[u])
    int has_loops = 0;
    for (uint32_t i = 0; i < f->n_rpo; i++) {
        uint32_t u = f->rpo[i];
        int32_t urpo = f->bbs[u].rpo;
        for (uint32_t s = 0; s < f->bbs[u].n_succs; s++) {
            uint32_t v = f->bbs[u].succs[s];
            int32_t vrpo = f->bbs[v].rpo;
            if (vrpo < 0 || vrpo > urpo) continue;
            int32_t cur = (int32_t)u;
            while (cur >= 0) {
                if ((uint32_t)cur == v) {
                    f->bbs[v].flags |= BD_BB_LOOP_HDR;
                    has_loops = 1;
                    break;
                }
                if (cur == f->bbs[cur].idom) break;
                cur = f->bbs[cur].idom;
            }
        }
    }
    return has_loops;
}

typedef struct val_alias {
    bd_ctx *ctx;
    uint32_t *parent;
    uint32_t cap;
    uint32_t inited;
    uint32_t dirty_lo;
    uint32_t dirty_hi;
    uint8_t dirty;
} val_alias;

static void alias_init(val_alias *al, bd_ctx *ctx, uint32_t n_vals) {
    uint32_t cap = n_vals + 64u;
    if (cap < 128u) cap = 128u;
    if (ctx->alias_cap < cap) {
        uint32_t nc = ctx->alias_cap ? ctx->alias_cap : 256u;
        while (nc < cap) nc *= 2u;
        uint32_t *np = (uint32_t *)realloc(ctx->alias_parent, (size_t)nc * sizeof(uint32_t));
        if (np) { ctx->alias_parent = np; ctx->alias_cap = nc; }
    }
    al->ctx = ctx;
    al->parent = ctx->alias_parent;
    al->cap = ctx->alias_cap;
    uint32_t init_n = n_vals < al->cap ? n_vals : al->cap;
    for (uint32_t i = 0; i < init_n; i++) al->parent[i] = i;
    al->inited = init_n;
    al->dirty_lo = UINT32_MAX;
    al->dirty_hi = 0;
    al->dirty = 0;
}

static void alias_grow(val_alias *al, uint32_t need) {
    if (need > al->cap) {
        uint32_t nc = al->cap ? al->cap * 2u : 256u;
        while (nc < need) nc *= 2u;
        uint32_t *np = (uint32_t *)realloc(al->ctx->alias_parent, (size_t)nc * sizeof(uint32_t));
        if (!np) return;
        al->ctx->alias_parent = al->parent = np;
        al->ctx->alias_cap = al->cap = nc;
    }
    for (uint32_t i = al->inited; i < need && i < al->cap; i++) al->parent[i] = i;
    if (need > al->inited) al->inited = need < al->cap ? need : al->cap;
}

static inline uint32_t alias_find(val_alias *al, uint32_t v) {
    if (v == BD_VAL_NONE || v >= al->inited) return v;
    if (__builtin_expect(al->parent[v] == v, 1)) return v;
    uint32_t r = v;
    while (al->parent[r] != r) r = al->parent[r];
    while (al->parent[v] != r) {
        uint32_t next = al->parent[v];
        al->parent[v] = r;
        v = next;
    }
    return r;
}

static inline void alias_set(val_alias *al, uint32_t old_id, uint32_t new_id) {
    if (old_id == new_id || old_id == BD_VAL_NONE || new_id == BD_VAL_NONE) return;
    uint32_t mx = (old_id > new_id ? old_id : new_id) + 1u;
    if (__builtin_expect(mx > al->inited, 0)) alias_grow(al, mx);
    uint32_t ro = alias_find(al, old_id);
    uint32_t rn = alias_find(al, new_id);
    if (ro == rn) return;
    al->parent[ro] = rn;
    al->dirty = 1;
    if (ro < al->dirty_lo) al->dirty_lo = ro;
    if (ro > al->dirty_hi) al->dirty_hi = ro;
}

static void alias_flush(bd_func *f, val_alias *al, int flush_bbs) {
    if (!al->dirty) return;
    uint32_t *par = al->parent;
    uint32_t dlo = al->dirty_lo;
    uint32_t span = al->dirty_hi - dlo;
    bd_op *ops = f->ops;
    uint32_t no = f->n_ops;
    uint32_t *ap = f->arg_pool;
    for (uint32_t i = 0; i < no; i++) {
        bd_op *op = &ops[i];
        if (op->flags & BD_OP_DEAD) continue;
        uint32_t nin = op->n_in;
        if (nin > 0) {
            uint32_t v0 = op->in[0];
            if ((uint32_t)(v0 - dlo) <= span && par[v0] != v0) op->in[0] = alias_find(al, v0);
            if (nin > 1) {
                uint32_t v1 = op->in[1];
                if ((uint32_t)(v1 - dlo) <= span && par[v1] != v1) op->in[1] = alias_find(al, v1);
                if (nin > 2) {
                    uint32_t v2 = op->in[2];
                    if ((uint32_t)(v2 - dlo) <= span && par[v2] != v2) op->in[2] = alias_find(al, v2);
                }
            }
        }
        uint32_t ac = op->arg_count;
        if (ac > 0 && ap) {
            uint32_t *p = ap + op->arg_start;
            for (uint32_t k = 0; k < ac; k++) {
                uint32_t v = p[k];
                if ((uint32_t)(v - dlo) <= span && par[v] != v) p[k] = alias_find(al, v);
            }
        }
    }
    if (flush_bbs || f->has_phis) {
        uint32_t nb = f->n_bbs;
        bd_bb *bbs = f->bbs;
        int do_phi = f->has_phis;
        for (uint32_t b = 0; b < nb; b++) {
            bd_bb *bb = &bbs[b];
            if (flush_bbs) {
                for (uint32_t r = 0; r < BD_EXIT_REGS; r++) {
                    uint32_t er = bb->exit_regs[r];
                    if ((uint32_t)(er - dlo) <= span && par[er] != er) bb->exit_regs[r] = alias_find(al, er);
                }
            }
            if (do_phi) {
                uint32_t npc = bb->n_phi_copies;
                uint32_t *ps = bb->phi_src;
                for (uint32_t k = 0; k < npc; k++) {
                    uint32_t sv = ps[k];
                    if ((uint32_t)(sv - dlo) <= span && par[sv] != sv) ps[k] = alias_find(al, sv);
                }
            }
        }
    }
    al->dirty = 0;
    al->dirty_lo = UINT32_MAX;
    al->dirty_hi = 0;
}

static uint32_t find_reaching_reg(const bd_func *f, uint32_t bb, uint32_t reg) {
    int32_t cur = (int32_t)bb;
    int guard = 0;
    while (cur >= 0 && guard++ < (int)f->n_bbs + 2) {
        uint32_t v = f->bbs[cur].exit_regs[reg];
        if (v != BD_VAL_NONE) return v;
        if (cur == f->bbs[cur].idom) break;
        cur = f->bbs[cur].idom;
    }
    return BD_VAL_NONE;
}

static void add_phi_copy(bd_ctx *ctx, uint32_t pred_bb, uint32_t dst_val, uint32_t src_val) {
    if (pred_bb >= ctx->func.n_bbs || dst_val == src_val) return;
    bd_bb *bb = &ctx->func.bbs[pred_bb];
    for (uint32_t i = 0; i < bb->n_phi_copies; i++) {
        if (bb->phi_dst[i] == dst_val) { bb->phi_src[i] = src_val; return; }
    }
    if (bb->n_phi_copies >= bb->phi_copies_cap) {
        uint32_t nc = bb->phi_copies_cap ? bb->phi_copies_cap * 2u : 4u;
        uint32_t *nd = (uint32_t *)bd_arena_alloc(&ctx->arena, nc * sizeof(uint32_t), 4);
        uint32_t *ns = (uint32_t *)bd_arena_alloc(&ctx->arena, nc * sizeof(uint32_t), 4);
        if (bb->n_phi_copies > 0) {
            memcpy(nd, bb->phi_dst, bb->n_phi_copies * sizeof(uint32_t));
            memcpy(ns, bb->phi_src, bb->n_phi_copies * sizeof(uint32_t));
        }
        bb->phi_dst = nd;
        bb->phi_src = ns;
        bb->phi_copies_cap = nc;
    }
    bb->phi_dst[bb->n_phi_copies] = dst_val;
    bb->phi_src[bb->n_phi_copies] = src_val;
    bb->n_phi_copies++;
    ctx->func.has_phis = 1;
}

static uint32_t build_reach_regs(bd_ctx *ctx) {
    bd_func *f = &ctx->func;
    uint32_t need = f->n_bbs * BD_EXIT_REGS;
    if (ctx->reach_cap < need) {
        uint32_t nc = ctx->reach_cap ? ctx->reach_cap : (64u * BD_EXIT_REGS);
        while (nc < need) nc *= 2u;
        uint32_t *np = (uint32_t *)realloc(ctx->reach_regs, (size_t)nc * sizeof(uint32_t));
        if (!np) return 0xFFFFu;
        ctx->reach_regs = np;
        ctx->reach_cap = nc;
    }
    uint32_t *reach = ctx->reach_regs;
    uint32_t def_mask = 0;
    for (uint32_t ri = 0; ri < f->n_rpo; ri++) {
        uint32_t b = f->rpo[ri];
        const bd_bb *bb = &f->bbs[b];
        uint32_t *dst = reach + (size_t)b * BD_EXIT_REGS;
        int32_t d = bb->idom;
        if (ri > 0 && d >= 0 && (uint32_t)d != b) {
            memcpy(dst, reach + (size_t)d * BD_EXIT_REGS, BD_EXIT_REGS * sizeof(uint32_t));
        } else {
            memset(dst, 0xFF, BD_EXIT_REGS * sizeof(uint32_t));
        }
        for (uint32_t r = 0; r < BD_EXIT_REGS; r++) {
            uint32_t er = bb->exit_regs[r];
            if (er != BD_VAL_NONE) {
                dst[r] = er;
                def_mask |= (1u << r);
            }
        }
    }
    return def_mask;
}

// Cross-block register SSA linking — strictly O(N) via reach_regs + union-find batch flush!
static void link_cross_block_regs(bd_ctx *ctx, val_alias *al, int has_loops) {
    bd_func *f = &ctx->func;
    if (f->n_rpo <= 1) return;

    int use_reach = 0;
    uint32_t def_mask = 0;
    uint32_t *reach = NULL;
    if (f->n_bbs >= 128u) {
        def_mask = build_reach_regs(ctx);
        if (!def_mask) goto prune_ret;
        reach = ctx->reach_regs;
        use_reach = (reach != NULL && ctx->reach_cap >= f->n_bbs * BD_EXIT_REGS);
    } else {
        for (uint32_t ri = 0; ri < f->n_rpo; ri++) {
            const uint32_t *er = f->bbs[f->rpo[ri]].exit_regs;
            for (uint32_t r = 0; r < BD_EXIT_REGS; r++) {
                if (er[r] != BD_VAL_NONE) def_mask |= (1u << r);
            }
        }
        if (!def_mask) goto prune_ret;
    }

    if (has_loops) {
        int hdr_changed = 0;
        for (uint32_t ri = 1; ri < f->n_rpo; ri++) {
            uint32_t b = f->rpo[ri];
            bd_bb *bb = &f->bbs[b];
            if (!(bb->flags & BD_BB_LOOP_HDR) || bb->n_preds < 2) continue;

            uint32_t phi_for_reg[BD_EXIT_REGS];
            uint32_t new_phi_mask = 0;
            for (uint32_t dm = def_mask; dm; dm &= (dm - 1u)) {
                uint32_t r = (uint32_t)__builtin_ctz(dm);
                uint32_t p_bbs[16];
                uint32_t p_vals[16];
                uint32_t np = 0;
                uint32_t uniq_first = BD_VAL_NONE;
                int all_same = 1;
                int any_defined_in_pred = 0;
                for (uint32_t p = 0; p < bb->n_preds && np < 16; p++) {
                    uint32_t pr = bb->preds[p];
                    if (f->bbs[pr].exit_regs[r] != BD_VAL_NONE) any_defined_in_pred = 1;
                    uint32_t def = use_reach ? reach[(size_t)pr * BD_EXIT_REGS + r] : find_reaching_reg(f, pr, r);
                    if (def == BD_VAL_NONE) continue;
                    if (al->dirty && (uint32_t)(def - al->dirty_lo) <= (al->dirty_hi - al->dirty_lo) && al->parent[def] != def)
                        def = alias_find(al, def);
                    p_bbs[np] = pr;
                    p_vals[np] = def;
                    np++;
                    if (uniq_first == BD_VAL_NONE) uniq_first = def;
                    else if (def != uniq_first) all_same = 0;
                }
                if (!any_defined_in_pred || np < 2 || all_same) continue;

                hdr_changed = 1;
                uint8_t psz = f->vals[p_vals[0]].size ? f->vals[p_vals[0]].size : 8;
                uint32_t phi_v = bd_val_new(ctx, psz, (uint16_t)r);
                f->vals[phi_v].flags |= BD_VAL_PHI;
                uint32_t op_id = bd_op_new(ctx, BD_VAL_NONE, BD_IR_PHI, psz,
                                           phi_v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, 0, bb->start_vaddr);
                f->ops[op_id].bb = b;
                f->ops[op_id].arg_start = bd_op_push_args(ctx, p_vals, np);
                f->ops[op_id].arg_count = np;
                bd_bb_insert_op_front(ctx, b, op_id);

                phi_for_reg[r] = phi_v;
                new_phi_mask |= (1u << r);
                if (bb->exit_regs[r] == BD_VAL_NONE) bb->exit_regs[r] = phi_v;
                for (uint32_t k = 0; k < np; k++) {
                    add_phi_copy(ctx, p_bbs[k], phi_v, p_vals[k]);
                }
            }
            if (new_phi_mask) {
                bd_op *ops = f->ops;
                const bd_val *vals = f->vals;
                uint32_t nv = f->n_vals;
                const uint32_t *bops = bb->ops;
                uint32_t bop_cnt = bb->op_count;
                for (uint32_t j = 0; j < bop_cnt; j++) {
                    bd_op *op = &ops[bops[j]];
                    if ((op->flags & BD_OP_DEAD) || op->kind == BD_IR_PHI) continue;
                    uint32_t nin = op->n_in;
                    for (uint32_t k = 0; k < nin; k++) {
                        uint32_t iv = op->in[k];
                        if (iv < nv && vals[iv].def_op == BD_VAL_NONE &&
                            !(vals[iv].flags & (BD_VAL_CONST | BD_VAL_PARAM | BD_VAL_PHI))) {
                            uint16_t vr = vals[iv].reg;
                            if (vr < BD_EXIT_REGS && (new_phi_mask & (1u << vr))) {
                                alias_set(al, iv, phi_for_reg[vr]);
                            }
                        }
                    }
                }
            }
        }
        alias_flush(f, al, 1);
        if (hdr_changed && use_reach) {
            def_mask = build_reach_regs(ctx);
            reach = ctx->reach_regs;
            use_reach = (reach != NULL && ctx->reach_cap >= f->n_bbs * BD_EXIT_REGS);
        }
    }

    for (int pass = 0; pass < 2; pass++) {
        int pass_changed = 0;
        for (uint32_t ri = 1; ri < f->n_rpo; ri++) {
            uint32_t b = f->rpo[ri];
            bd_bb *bb = &f->bbs[b];
            if (bb->n_preds == 0 || bb->op_count == 0) continue;

            uint32_t live_in[BD_EXIT_REGS];
            uint32_t live_mask = 0;

            bd_op *ops = f->ops;
            const bd_val *vals = f->vals;
            uint32_t nv = f->n_vals;
            const uint32_t *bops = bb->ops;
            uint32_t bop_cnt = bb->op_count;
            for (uint32_t j = 0; j < bop_cnt; j++) {
                const bd_op *op = &ops[bops[j]];
                if (op->flags & BD_OP_DEAD) continue;
                uint32_t nin = op->n_in;
                if (nin == 0) continue;
                for (uint32_t k = 0; k < nin; k++) {
                    uint32_t iv = op->in[k];
                    if (iv >= nv) continue;
                    const bd_val *v = &vals[iv];
                    if (v->def_op != BD_VAL_NONE || (v->flags & (BD_VAL_CONST | BD_VAL_PARAM | BD_VAL_PHI))) continue;
                    uint16_t vr = v->reg;
                    if (vr >= BD_EXIT_REGS) continue;
                    live_in[vr] = iv;
                    live_mask |= (1u << vr);
                }
            }
            live_mask &= def_mask;
            if (!live_mask) continue;

            for (uint32_t mask = live_mask; mask; mask &= (mask - 1u)) {
                uint32_t r = (uint32_t)__builtin_ctz(mask);
                uint32_t old_v = live_in[r];
                if (bb->n_preds == 1u) {
                    uint32_t pr = bb->preds[0];
                    uint32_t def = use_reach ? reach[(size_t)pr * BD_EXIT_REGS + r] : find_reaching_reg(f, pr, r);
                    if (def == BD_VAL_NONE) continue;
                    if (al->dirty && (uint32_t)(def - al->dirty_lo) <= (al->dirty_hi - al->dirty_lo) && al->parent[def] != def)
                        def = alias_find(al, def);
                    if (def == old_v) continue;
                    pass_changed = 1;
                    alias_set(al, old_v, def);
                    if (bb->exit_regs[r] == BD_VAL_NONE || bb->exit_regs[r] == old_v) {
                        bb->exit_regs[r] = def;
                    }
                    continue;
                }
                uint32_t p_bbs[16];
                uint32_t p_vals[16];
                uint32_t np = 0;
                uint32_t uniq_first = BD_VAL_NONE;
                int all_same = 1;
                for (uint32_t p = 0; p < bb->n_preds && np < 16; p++) {
                    uint32_t pr = bb->preds[p];
                    uint32_t def = use_reach ? reach[(size_t)pr * BD_EXIT_REGS + r] : find_reaching_reg(f, pr, r);
                    if (def == BD_VAL_NONE) continue;
                    if (al->dirty && (uint32_t)(def - al->dirty_lo) <= (al->dirty_hi - al->dirty_lo) && al->parent[def] != def)
                        def = alias_find(al, def);
                    if (def == old_v) continue;
                    p_bbs[np] = pr;
                    p_vals[np] = def;
                    np++;
                    if (uniq_first == BD_VAL_NONE) uniq_first = def;
                    else if (def != uniq_first) all_same = 0;
                }
                if (np == 0) continue;
                pass_changed = 1;
                if (all_same) {
                    alias_set(al, old_v, uniq_first);
                    if (bb->exit_regs[r] == BD_VAL_NONE || bb->exit_regs[r] == old_v) {
                        bb->exit_regs[r] = uniq_first;
                    }
                } else {
                    uint32_t phi_v = bd_val_new(ctx, f->vals[old_v].size, (uint16_t)r);
                    f->vals[phi_v].flags |= BD_VAL_PHI;
                    uint32_t op_id = bd_op_new(ctx, BD_VAL_NONE, BD_IR_PHI, f->vals[old_v].size,
                                               phi_v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, 0, bb->start_vaddr);
                    f->ops[op_id].bb = b;
                    f->ops[op_id].arg_start = bd_op_push_args(ctx, p_vals, np);
                    f->ops[op_id].arg_count = np;
                    bd_bb_insert_op_front(ctx, b, op_id);
                    alias_set(al, old_v, phi_v);
                    if (bb->exit_regs[r] == BD_VAL_NONE || bb->exit_regs[r] == old_v) {
                        bb->exit_regs[r] = phi_v;
                    }
                    for (uint32_t k = 0; k < np; k++) {
                        add_phi_copy(ctx, p_bbs[k], phi_v, p_vals[k]);
                    }
                }
            }
        }
        alias_flush(f, al, pass == 0);
        if (!pass_changed) break;
        if (pass == 0 && use_reach) {
            def_mask = build_reach_regs(ctx);
            reach = ctx->reach_regs;
            use_reach = (reach != NULL && ctx->reach_cap >= f->n_bbs * BD_EXIT_REGS);
        }
    }

prune_ret:;
    if (ctx->reach_cap > 256u * BD_EXIT_REGS) {
        free(ctx->reach_regs);
        ctx->reach_regs = NULL;
        ctx->reach_cap = 0;
    }
    // Prune RET reading a completely undefined entry RAX (true void function)
    bd_op *ops = f->ops;
    const bd_val *vals = f->vals;
    uint32_t no = f->n_ops, nv = f->n_vals;
    for (uint32_t i = 0; i < no; i++) {
        bd_op *op = &ops[i];
        if (op->kind == BD_IR_RET && op->in[0] < nv) {
            const bd_val *v = &vals[op->in[0]];
            if (v->def_op == BD_VAL_NONE && !(v->flags & (BD_VAL_CONST | BD_VAL_PARAM | BD_VAL_PHI))) {
                op->in[0] = BD_VAL_NONE;
                op->n_in = 0;
                op->size = 0;
            }
        }
    }
}

// Local store->load forwarding for non-address-taken stack slots (O(N) via alias table!)
static int promote_stack_slots_local(bd_ctx *ctx, val_alias *al, int *out_fwd_stack_ptr) {
    bd_func *f = &ctx->func;
    if (out_fwd_stack_ptr) *out_fwd_stack_ptr = 0;
    if (!f->has_stack_ptr) return 0;
    int changed = 0;
    int fwd_sp = 0;
    bd_op *ops = f->ops;
    const bd_val *vals_r = f->vals;
    for (uint32_t b = 0; b < f->n_bbs; b++) {
        bd_bb *bb = &f->bbs[b];
        int32_t offs[32];
        uint32_t vals[32];
        uint32_t n_act = 0;
        const uint32_t *bops = bb->ops;
        uint32_t bop_cnt = bb->op_count;
        for (uint32_t j = 0; j < bop_cnt; j++) {
            bd_op *op = &ops[bops[j]];
            if (op->flags & BD_OP_DEAD) continue;
            uint8_t k = op->kind;
            if (k == BD_IR_CALL || k == BD_IR_CALLIND || k == BD_IR_SYSCALL) {
                n_act = 0;
                continue;
            }
            if (k == BD_IR_STORE) {
                uint32_t dst = op->in[0];
                if (dst != BD_VAL_NONE && (vals_r[dst].flags & BD_VAL_STACK_PTR)) {
                    int32_t off = vals_r[dst].stack_off;
                    uint32_t si = bd_slot_get(ctx, off, op->size, 0);
                    if (f->slots[si].flags & 1u) continue;
                    f->has_stack_store = 1;
                    int found = -1;
                    for (uint32_t kk = 0; kk < n_act; kk++) if (offs[kk] == off) { found = (int)kk; break; }
                    uint32_t sv = op->in[1];
                    if (al->dirty && (uint32_t)(sv - al->dirty_lo) <= (al->dirty_hi - al->dirty_lo) && al->parent[sv] != sv)
                        sv = alias_find(al, sv);
                    if (found >= 0) vals[found] = sv;
                    else if (n_act < 32) { offs[n_act] = off; vals[n_act] = sv; n_act++; }
                }
            } else if (k == BD_IR_LOAD && n_act > 0) {
                uint32_t src = op->in[0];
                if (src != BD_VAL_NONE && (vals_r[src].flags & BD_VAL_STACK_PTR)) {
                    int32_t off = vals_r[src].stack_off;
                    for (uint32_t kk = 0; kk < n_act; kk++) {
                        if (offs[kk] == off && op->out != BD_VAL_NONE) {
                            uint32_t fv = vals[kk];
                            if (fv < f->n_vals && (vals_r[fv].flags & BD_VAL_STACK_PTR)) fwd_sp = 1;
                            alias_set(al, op->out, fv);
                            op->flags |= BD_OP_DEAD;
                            changed = 1;
                            break;
                        }
                    }
                }
            }
        }
    }
    if (out_fwd_stack_ptr) *out_fwd_stack_ptr = fwd_sp;
    return changed;
}

static void recompute_use_counts(bd_func *f) {
    uint32_t nv = f->n_vals;
    bd_val *vals = f->vals;
    for (uint32_t i = 0; i < nv; i++) vals[i].use_count = 0;
    const bd_op *ops = f->ops;
    uint32_t no = f->n_ops;
    const uint32_t *ap = f->arg_pool;
    for (uint32_t i = 0; i < no; i++) {
        const bd_op *op = &ops[i];
        if (op->flags & BD_OP_DEAD) continue;
        uint32_t nin = op->n_in;
        if (nin > 0) {
            uint32_t v0 = op->in[0];
            if (v0 < nv) vals[v0].use_count++;
            if (nin > 1) {
                uint32_t v1 = op->in[1];
                if (v1 < nv) vals[v1].use_count++;
                if (nin > 2) {
                    uint32_t v2 = op->in[2];
                    if (v2 < nv) vals[v2].use_count++;
                }
            }
        }
        uint32_t ac = op->arg_count;
        if (ac > 0 && ap) {
            const uint32_t *p = ap + op->arg_start;
            for (uint32_t k = 0; k < ac; k++) {
                uint32_t v = p[k];
                if (v < nv) vals[v].use_count++;
            }
        }
    }
}

static inline int fold_out_const(bd_ctx *ctx, val_alias *al, bd_val **pvals, uint32_t *pnv,
                                 uint32_t out_id, uint64_t val, uint8_t sz) {
    bd_val *vals = *pvals;
    if (__builtin_expect(out_id < *pnv && !(vals[out_id].flags & (BD_VAL_STACK_PTR | BD_VAL_GLOBAL_PTR | BD_VAL_PARAM)), 1)) {
        bd_val *v = &vals[out_id];
        v->flags = BD_VAL_CONST;
        v->reg = BD_REG_NONE;
        v->param_idx = 0;
        v->stack_off = 0;
        v->def_op = BD_VAL_NONE;
        v->size = sz ? sz : 8;
        v->const_val = val;
        return 0;
    }
    uint32_t cv = bd_val_const(ctx, val, sz);
    *pvals = ctx->func.vals;
    *pnv = ctx->func.n_vals;
    alias_set(al, out_id, cv);
    return 1;
}

static int fold_constants_and_algebra(bd_ctx *ctx, val_alias *al) {
    static const uint8_t FOLD_ACTIVE[256] = {
        [BD_IR_COPY]  = 1, [BD_IR_PHI]   = 1,
        [BD_IR_ADD]   = 1, [BD_IR_SUB]   = 1, [BD_IR_MUL]  = 1, [BD_IR_IMUL] = 1,
        [BD_IR_AND]   = 1, [BD_IR_OR]    = 1, [BD_IR_XOR]  = 1,
        [BD_IR_SHL]   = 1, [BD_IR_SHR]   = 1, [BD_IR_SAR]  = 1,
        [BD_IR_EQ]    = 1, [BD_IR_NE]    = 1,
        [BD_IR_ULT]   = 1, [BD_IR_ULE]   = 1, [BD_IR_SLT]  = 1, [BD_IR_SLE]  = 1,
        [BD_IR_ZEXT]  = 1, [BD_IR_TRUNC] = 1, [BD_IR_SEXT] = 1,
        [BD_IR_NOT]   = 1, [BD_IR_NEG]   = 1,
    };
    bd_func *f = &ctx->func;
    int changed = 0;
    bd_op *ops = f->ops;
    uint32_t no = f->n_ops;
    bd_val *vals = f->vals;
    uint32_t nv = f->n_vals;
    const uint32_t *ap = f->arg_pool;
    uint8_t dirty = al->dirty;
    uint32_t *par = al->parent;
    uint32_t dlo = al->dirty_lo;
    uint32_t dspan = al->dirty_hi - dlo;
    #define AL_SYNC() do { dirty = al->dirty; par = al->parent; dlo = al->dirty_lo; dspan = al->dirty_hi - dlo; } while (0)
    for (uint32_t i = 0; i < no; i++) {
        bd_op *op = &ops[i];
        if ((op->flags & BD_OP_DEAD) || op->out == BD_VAL_NONE) continue;
        uint8_t kind = op->kind;
        if (!FOLD_ACTIVE[kind] || (op->n_in == 0 && kind != BD_IR_PHI)) continue;
        uint32_t a = op->in[0];
        uint32_t b = op->in[1];
        if (dirty) {
            if ((uint32_t)(a - dlo) <= dspan && par[a] != a) a = alias_find(al, a);
            if ((uint32_t)(b - dlo) <= dspan && par[b] != b) b = alias_find(al, b);
        }
        int ac = (a < nv && (vals[a].flags & BD_VAL_CONST));
        int bc = (b < nv && (vals[b].flags & BD_VAL_CONST));
        uint64_t av = ac ? vals[a].const_val : 0;
        uint64_t bv = bc ? vals[b].const_val : 0;
        uint64_t m = mask_for_size(op->size);

        if (kind == BD_IR_COPY && a != BD_VAL_NONE) {
            if (ac && !(vals[a].flags & (BD_VAL_STACK_PTR | BD_VAL_GLOBAL_PTR | BD_VAL_PARAM))) {
                if (fold_out_const(ctx, al, &vals, &nv, op->out, av, op->size)) AL_SYNC();
            } else {
                alias_set(al, op->out, a);
                AL_SYNC();
            }
            op->flags |= BD_OP_DEAD;
            changed = 1;
            continue;
        }
        if (kind == BD_IR_PHI && op->arg_count > 0) {
            uint32_t first = BD_VAL_NONE;
            int same = 1;
            const uint32_t *p = ap + op->arg_start;
            for (uint32_t k = 0; k < op->arg_count; k++) {
                uint32_t x = p[k];
                if (dirty && (uint32_t)(x - dlo) <= dspan && par[x] != x) x = alias_find(al, x);
                if (x == op->out) continue;
                if (first == BD_VAL_NONE) first = x;
                else if (x != first) { same = 0; break; }
            }
            if (same && first != BD_VAL_NONE) {
                alias_set(al, op->out, first);
                AL_SYNC();
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
        }

        if (ac && bc) {
            uint64_t res = 0;
            int folded = 1;
            switch (kind) {
            case BD_IR_ADD:  res = (av + bv) & m; break;
            case BD_IR_SUB:  res = (av - bv) & m; break;
            case BD_IR_MUL:
            case BD_IR_IMUL: res = (av * bv) & m; break;
            case BD_IR_AND:  res = (av & bv) & m; break;
            case BD_IR_OR:   res = (av | bv) & m; break;
            case BD_IR_XOR:  res = (av ^ bv) & m; break;
            case BD_IR_SHL:  res = (av << (bv & 63u)) & m; break;
            case BD_IR_SHR:  res = ((av & m) >> (bv & 63u)); break;
            case BD_IR_SAR:  res = (uint64_t)(sign_extend(av, op->size) >> (bv & 63u)) & m; break;
            case BD_IR_EQ:   res = ((av & m) == (bv & m)); break;
            case BD_IR_NE:   res = ((av & m) != (bv & m)); break;
            case BD_IR_ULT:  res = ((av & m) < (bv & m)); break;
            case BD_IR_ULE:  res = ((av & m) <= (bv & m)); break;
            case BD_IR_SLT:  res = (sign_extend(av, op->size) < sign_extend(bv, op->size)); break;
            case BD_IR_SLE:  res = (sign_extend(av, op->size) <= sign_extend(bv, op->size)); break;
            default: folded = 0; break;
            }
            if (folded) {
                if (fold_out_const(ctx, al, &vals, &nv, op->out, res, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD | BD_OP_FOLDED;
                changed = 1;
                continue;
            }
        }

        if (ac) {
            if (kind == BD_IR_ZEXT || kind == BD_IR_TRUNC) {
                uint8_t asz = vals[a].size;
                uint64_t res = av & mask_for_size(asz < op->size ? asz : op->size);
                if (fold_out_const(ctx, al, &vals, &nv, op->out, res, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD | BD_OP_FOLDED;
                changed = 1;
                continue;
            }
            if (kind == BD_IR_SEXT) {
                uint64_t res = (uint64_t)sign_extend(av, vals[a].size) & m;
                if (fold_out_const(ctx, al, &vals, &nv, op->out, res, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD | BD_OP_FOLDED;
                changed = 1;
                continue;
            }
            if (kind == BD_IR_NOT) {
                if (fold_out_const(ctx, al, &vals, &nv, op->out, (~av) & m, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD | BD_OP_FOLDED;
                changed = 1;
                continue;
            }
            if (kind == BD_IR_NEG) {
                if (fold_out_const(ctx, al, &vals, &nv, op->out, (uint64_t)(0 - av) & m, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD | BD_OP_FOLDED;
                changed = 1;
                continue;
            }
        }

        if (bc) {
            if ((kind == BD_IR_ADD || kind == BD_IR_SUB || kind == BD_IR_OR ||
                 kind == BD_IR_XOR || kind == BD_IR_SHL || kind == BD_IR_SHR || kind == BD_IR_SAR) && bv == 0) {
                alias_set(al, op->out, a);
                AL_SYNC();
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
            if ((kind == BD_IR_MUL || kind == BD_IR_IMUL) && bv == 1) {
                alias_set(al, op->out, a);
                AL_SYNC();
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
            if ((kind == BD_IR_MUL || kind == BD_IR_IMUL || kind == BD_IR_AND) && bv == 0) {
                if (fold_out_const(ctx, al, &vals, &nv, op->out, 0, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
        }
        if (a != BD_VAL_NONE && a == b) {
            if (kind == BD_IR_XOR || kind == BD_IR_SUB) {
                if (fold_out_const(ctx, al, &vals, &nv, op->out, 0, op->size)) AL_SYNC();
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
            if (kind == BD_IR_AND || kind == BD_IR_OR) {
                alias_set(al, op->out, a);
                AL_SYNC();
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
        }
        if ((kind == BD_IR_ZEXT || kind == BD_IR_SEXT || kind == BD_IR_TRUNC) &&
            a != BD_VAL_NONE && vals[a].size == op->size) {
            alias_set(al, op->out, a);
            AL_SYNC();
            op->flags |= BD_OP_DEAD;
            changed = 1;
            continue;
        }
        if (kind == BD_IR_TRUNC && a != BD_VAL_NONE && vals[a].def_op != BD_VAL_NONE) {
            const bd_op *src = &ops[vals[a].def_op];
            if ((src->kind == BD_IR_ZEXT || src->kind == BD_IR_SEXT) &&
                src->in[0] != BD_VAL_NONE && vals[src->in[0]].size == op->size) {
                alias_set(al, op->out, src->in[0]);
                dirty = al->dirty; par = al->parent; dlo = al->dirty_lo; dspan = al->dirty_hi - dlo;
                op->flags |= BD_OP_DEAD;
                changed = 1;
                continue;
            }
        }
        if (kind == BD_IR_AND && a != BD_VAL_NONE && b != BD_VAL_NONE &&
            vals[a].def_op != BD_VAL_NONE && vals[b].def_op != BD_VAL_NONE &&
            ops[vals[a].def_op].kind == BD_IR_TRUNC &&
            ops[vals[b].def_op].kind == BD_IR_TRUNC &&
            ops[vals[a].def_op].in[0] == ops[vals[b].def_op].in[0]) {
            alias_set(al, op->out, a);
            dirty = al->dirty; par = al->parent; dlo = al->dirty_lo; dspan = al->dirty_hi - dlo;
            op->flags |= BD_OP_DEAD;
            changed = 1;
            continue;
        }
    }
    alias_flush(f, al, 0);
    #undef AL_SYNC
    return changed;
}

// Single-pass dead stack-store elimination (collects store indices during load scan!)
static int dead_stack_store_elim(bd_ctx *ctx, int dec_uses) {
    bd_func *f = &ctx->func;
    if (f->n_slots == 0) return 0;
    uint32_t cap = 64;
    while (cap < f->n_slots * 4u) cap <<= 1;
    if (ctx->dse_cap < cap) {
        free(ctx->dse_keys);
        free(ctx->dse_state);
        ctx->dse_keys = (int32_t *)malloc((size_t)cap * sizeof(int32_t));
        ctx->dse_state = (uint8_t *)malloc((size_t)cap);
        ctx->dse_cap = (ctx->dse_keys && ctx->dse_state) ? cap : 0;
    }
    if (!ctx->dse_cap) return 0;
    int32_t *keys = ctx->dse_keys;
    uint8_t *state = ctx->dse_state;
    memset(state, 0, cap);
    uint32_t mask = cap - 1u;

    for (uint32_t s = 0; s < f->n_slots; s++) {
        if (f->slots[s].flags & 1u) {
            int32_t off = f->slots[s].offset;
            uint32_t h = ((uint32_t)off * 2654435761u) & mask;
            while ((state[h] & 1u) && keys[h] != off) h = (h + 1u) & mask;
            keys[h] = off;
            state[h] |= 5u;
        }
    }

    uint32_t stores_stack[128];
    uint32_t *stores = stores_stack;
    uint32_t stores_cap = 128;
    uint32_t n_stores = 0;

    const bd_op *ops = f->ops;
    const bd_val *vals = f->vals;
    uint32_t no = f->n_ops;
    for (uint32_t i = 0; i < no; i++) {
        const bd_op *op = &ops[i];
        if (op->flags & BD_OP_DEAD) continue;
        if (op->kind == BD_IR_LOAD) {
            uint32_t a = op->in[0];
            if (a != BD_VAL_NONE && (vals[a].flags & BD_VAL_STACK_PTR)) {
                int32_t off = vals[a].stack_off;
                uint32_t h = ((uint32_t)off * 2654435761u) & mask;
                while ((state[h] & 1u) && keys[h] != off) h = (h + 1u) & mask;
                keys[h] = off;
                state[h] |= 3u;
            }
        } else if (op->kind == BD_IR_STORE) {
            uint32_t dst = op->in[0];
            if (dst != BD_VAL_NONE && (vals[dst].flags & BD_VAL_STACK_PTR)) {
                if (__builtin_expect(n_stores >= stores_cap, 0)) {
                    uint32_t nc = stores_cap * 2u;
                    uint32_t *np = (uint32_t *)bd_arena_alloc(&ctx->arena, (size_t)nc * sizeof(uint32_t), 4);
                    if (!np) continue;
                    memcpy(np, stores, (size_t)n_stores * sizeof(uint32_t));
                    stores = np;
                    stores_cap = nc;
                }
                stores[n_stores++] = i;
            }
        }
    }
    int changed = 0;
    uint32_t nv = f->n_vals;
    bd_val *wvals = f->vals;
    for (uint32_t si = 0; si < n_stores; si++) {
        bd_op *op = &f->ops[stores[si]];
        int32_t off = vals[op->in[0]].stack_off;
        uint32_t h = ((uint32_t)off * 2654435761u) & mask;
        int alive = 0;
        while (state[h] & 1u) {
            if (keys[h] == off) { alive = (state[h] & 6u) != 0; break; }
            h = (h + 1u) & mask;
        }
        if (!alive) {
            op->flags |= BD_OP_DEAD;
            if (dec_uses) {
                uint32_t nin = op->n_in;
                if (nin > 0 && op->in[0] < nv && wvals[op->in[0]].use_count > 0) wvals[op->in[0]].use_count--;
                if (nin > 1 && op->in[1] < nv && wvals[op->in[1]].use_count > 0) wvals[op->in[1]].use_count--;
            }
            changed = 1;
        }
    }
    return changed;
}

static void prune_phi_copies_and_count_src(bd_func *f, int add_use) {
    if (!f->has_phis) return;
    bd_val *vals = f->vals;
    uint32_t nv = f->n_vals;
    const bd_op *ops = f->ops;
    uint32_t no = f->n_ops;
    uint32_t any_phi = 0;
    for (uint32_t b = 0; b < f->n_bbs; b++) {
        bd_bb *bb = &f->bbs[b];
        uint32_t npc = bb->n_phi_copies;
        if (npc == 0) continue;
        uint32_t *pd = bb->phi_dst;
        uint32_t *ps = bb->phi_src;
        uint32_t w = 0;
        for (uint32_t k = 0; k < npc; k++) {
            uint32_t dv = pd[k];
            if (dv >= nv || vals[dv].def_op >= no || (ops[vals[dv].def_op].flags & BD_OP_DEAD)) {
                continue;
            }
            uint32_t sv = ps[k];
            if (add_use && sv < nv) vals[sv].use_count++;
            pd[w] = dv;
            ps[w] = sv;
            w++;
        }
        bb->n_phi_copies = w;
        any_phi |= w;
    }
    if (!any_phi) f->has_phis = 0;
}

// Returns bit0 = any op killed, bit1 = a BD_IR_LOAD op killed, bit2 = a BD_IR_PHI op killed
static int dead_code_elim(bd_func *f, int need_recompute, uint32_t *out_live) {
    int changed = 0;
    bd_val *vals = f->vals;
    uint32_t nv = f->n_vals;
    if (need_recompute) {
        recompute_use_counts(f);
        prune_phi_copies_and_count_src(f, 1);
    }
    uint32_t live = 0;
    bd_op *ops = f->ops;
    const uint32_t *ap = f->arg_pool;
    for (int i = (int)f->n_ops - 1; i >= 0; i--) {
        bd_op *op = &ops[i];
        uint8_t fl = op->flags;
        if (fl & BD_OP_DEAD) continue;
        if (!(fl & (BD_OP_SIDEEFFECT | BD_OP_PINNED)) &&
            op->kind != BD_IR_ARG_IN &&
            op->out != BD_VAL_NONE && vals[op->out].use_count == 0) {
            op->flags = fl | BD_OP_DEAD;
            uint32_t nin = op->n_in;
            if (nin > 0) {
                uint32_t v0 = op->in[0];
                if (v0 < nv && vals[v0].use_count > 0) vals[v0].use_count--;
                if (nin > 1) {
                    uint32_t v1 = op->in[1];
                    if (v1 < nv && vals[v1].use_count > 0) vals[v1].use_count--;
                    if (nin > 2) {
                        uint32_t v2 = op->in[2];
                        if (v2 < nv && vals[v2].use_count > 0) vals[v2].use_count--;
                    }
                }
            }
            uint32_t ac = op->arg_count;
            if (ac > 0 && ap) {
                const uint32_t *p = ap + op->arg_start;
                for (uint32_t k = 0; k < ac; k++) {
                    uint32_t v = p[k];
                    if (v < nv && vals[v].use_count > 0) vals[v].use_count--;
                }
            }
            changed |= 1;
            if (op->kind == BD_IR_LOAD) changed |= 2;
            else if (op->kind == BD_IR_PHI) changed |= 4;
            continue;
        }
        live++;
    }
    if (out_live) *out_live = live;
    return changed;
}

void bd_ssa_build_and_optimize(bd_ctx *ctx, const bd_image *img) {
    (void)img;
    bd_func *f = &ctx->func;
    int has_loops = compute_doms_and_rpo(ctx);
    val_alias al;
    alias_init(&al, ctx, f->n_vals);
    link_cross_block_regs(ctx, &al, has_loops);

    uint32_t iters = 0;
    uint32_t live = f->n_ops;
    int uses_valid = 0;
    int prev_phi_killed = 0;
    for (; iters < 6; iters++) {
        int c_mem = 0;
        if (iters == 0 && f->has_stack_ptr) {
            int fwd_sp = 0;
            c_mem |= promote_stack_slots_local(ctx, &al, &fwd_sp);
            if (fwd_sp) alias_flush(f, &al, 0);
            if (f->has_stack_store && f->n_slots > 0) c_mem |= dead_stack_store_elim(ctx, 0);
        }
        int c_fold = fold_constants_and_algebra(ctx, &al);
        int need_recomp = (iters == 0) || c_fold || !uses_valid || prev_phi_killed;
        int c_dce = dead_code_elim(f, need_recomp, &live);
        uses_valid = 1;
        if ((c_dce & 2) && f->has_stack_store && f->n_slots > 0) {
            if (dead_stack_store_elim(ctx, 1)) {
                c_dce |= dead_code_elim(f, 0, &live);
            }
        }
        prev_phi_killed = (c_dce & 4) != 0;
        if (!c_fold && !prev_phi_killed) {
            iters++;
            break;
        }
        if (!c_mem && !c_fold && !c_dce) {
            break;
        }
    }
    f->opt_iters = iters;

    if (!uses_valid || prev_phi_killed) {
        recompute_use_counts(f);
        prune_phi_copies_and_count_src(f, 1);
    }
    if (f->has_phis) {
        for (uint32_t b = 0; b < f->n_bbs; b++) {
            for (uint32_t k = 0; k < f->bbs[b].n_phi_copies; k++) {
                uint32_t dv = f->bbs[b].phi_dst[k];
                if (dv < f->n_vals) f->vals[dv].use_count++;
            }
        }
    }
    f->ops_live = live;
}
