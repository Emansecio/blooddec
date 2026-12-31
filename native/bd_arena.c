#include "bd_core.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// -----------------------------------------------------------------------------
// Geometric bump arena
// -----------------------------------------------------------------------------

static size_t align_up(size_t v, size_t align) {
    if (align <= 1) return v;
    size_t mask = align - 1;
    return (v + mask) & ~mask;
}

static bd_arena_slab *slab_new(size_t cap) {
    bd_arena_slab *s = (bd_arena_slab *)malloc(sizeof(bd_arena_slab) + cap);
    if (!s) return NULL;
    s->next = NULL;
    s->cap = cap;
    s->used = 0;
    return s;
}

void bd_arena_init(bd_arena *a, size_t initial_cap) {
    memset(a, 0, sizeof(*a));
    if (initial_cap < 16u * 1024u) initial_cap = 32u * 1024u;
    a->default_cap = initial_cap;
    bd_arena_slab *s = slab_new(initial_cap);
    a->head = s;
    a->current = s;
    if (s) {
        a->total_allocated = initial_cap;
        a->peak_allocated = initial_cap;
    }
}

void bd_arena_reset(bd_arena *a) {
    // Keep the head slab warm (zero OS mmap/free churn across functions!)
    // Free any extra overflow slabs if total grew way beyond default.
    if (!a->head) return;
    bd_arena_slab *s = a->head;
    s->used = 0;
    if (a->total_allocated > a->default_cap * 2u) {
        bd_arena_slab *extra = s->next;
        s->next = NULL;
        while (extra) {
            bd_arena_slab *next = extra->next;
            free(extra);
            extra = next;
        }
        a->total_allocated = s->cap;
    } else {
        for (bd_arena_slab *cur = s->next; cur; cur = cur->next) {
            cur->used = 0;
        }
    }
    a->current = s;
}

void bd_arena_free(bd_arena *a) {
    bd_arena_slab *s = a->head;
    while (s) {
        bd_arena_slab *next = s->next;
        free(s);
        s = next;
    }
    memset(a, 0, sizeof(*a));
}

void *bd_arena_alloc(bd_arena *a, size_t size, size_t align) {
    if (size == 0) size = 1;
    if (align == 0) align = 8;

    bd_arena_slab *s = a->current;
    while (s) {
        size_t off = align_up(s->used, align);
        if (off <= s->cap && size <= s->cap - off) {
            void *p = s->data + off;
            s->used = off + size;
            a->current = s;
            return p;
        }
        if (s->next && s->next->used == 0) {
            s = s->next;
        } else {
            break;
        }
    }

    size_t new_cap = a->default_cap;
    if (s && s->cap < (16u << 20)) new_cap = s->cap * 2u;
    size_t need = size + align;
    if (need > new_cap) new_cap = align_up(need, 65536u);

    bd_arena_slab *ns = slab_new(new_cap);
    if (!ns) return NULL;
    if (s) {
        ns->next = s->next;
        s->next = ns;
    } else {
        a->head = ns;
    }
    a->current = ns;
    a->total_allocated += new_cap;
    if (a->total_allocated > a->peak_allocated) {
        a->peak_allocated = a->total_allocated;
    }
    size_t off = align_up(0, align);
    ns->used = off + size;
    return ns->data + off;
}

void *bd_arena_calloc(bd_arena *a, size_t count, size_t size, size_t align) {
    if (count > 0 && size > SIZE_MAX / count) return NULL;
    size_t total = count * size;
    void *p = bd_arena_alloc(a, total, align);
    if (p) memset(p, 0, total);
    return p;
}

char *bd_arena_strdup_n(bd_arena *a, const char *s, size_t n) {
    char *p = (char *)bd_arena_alloc(a, n + 1, 1);
    if (!p) return NULL;
    if (n > 0 && s) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

// -----------------------------------------------------------------------------
// Fast string buffer
// -----------------------------------------------------------------------------

void bd_sb_init_fixed(bd_strbuf *sb, char *buf, size_t cap) {
    sb->data = buf;
    sb->len = 0;
    sb->cap = cap;
    sb->overflow = 0;
    if (buf && cap > 0) buf[0] = '\0';
}

void bd_sb_init_heap(bd_strbuf *sb, size_t cap) {
    if (cap < 4096) cap = 4096;
    sb->data = (char *)malloc(cap);
    sb->len = 0;
    sb->cap = sb->data ? cap : 0;
    sb->overflow = sb->data ? 0 : 1;
    if (sb->data) sb->data[0] = '\0';
}

void bd_sb_free_heap(bd_strbuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->overflow = 0;
}

void bd_sb_reset(bd_strbuf *sb) {
    sb->len = 0;
    sb->overflow = 0;
    if (sb->data && sb->cap > 0) sb->data[0] = '\0';
}

void bd_sb_reserve(bd_strbuf *sb, size_t extra, int heap) {
    if (sb->overflow) return;
    if (extra + 1 <= sb->cap - sb->len) return;
    if (!heap) {
        sb->overflow = 1;
        return;
    }
    size_t ncap = sb->cap ? (sb->cap >= 65536u ? ((sb->cap + (sb->cap >> 1) + 4095u) & ~(size_t)4095u) : sb->cap * 2u) : 4096u;
    size_t need = sb->len + extra + 1u;
    while (ncap < need) {
        if (ncap > (SIZE_MAX >> 1)) {
            sb->overflow = 1;
            return;
        }
        ncap = (ncap >= 65536u) ? ((ncap + (ncap >> 1) + 4095u) & ~(size_t)4095u) : (ncap * 2u);
    }
    char *nd = (char *)realloc(sb->data, ncap);
    if (!nd) {
        sb->overflow = 1;
        return;
    }
    sb->data = nd;
    sb->cap = ncap;
}

void bd_sb_append_n(bd_strbuf *sb, const char *s, size_t n, int heap) {
    if (n == 0 || sb->overflow) return;
    bd_sb_reserve(sb, n, heap);
    if (sb->overflow) return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void bd_sb_append(bd_strbuf *sb, const char *s, int heap) {
    if (!s) return;
    bd_sb_append_n(sb, s, strlen(s), heap);
}

void bd_sb_putc(bd_strbuf *sb, char c, int heap) {
    if (sb->overflow) return;
    if (sb->len + 2 > sb->cap) {
        bd_sb_reserve(sb, 1, heap);
        if (sb->overflow) return;
    }
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
}

void bd_sb_shrink_if_large(bd_strbuf *sb, size_t max_keep, size_t shrink_to) {
    if (!sb->data || sb->cap <= max_keep) return;
    if (shrink_to < 4096) shrink_to = 4096;
    char *nd = (char *)realloc(sb->data, shrink_to);
    if (nd) {
        sb->data = nd;
        sb->cap = shrink_to;
        if (sb->len >= shrink_to) sb->len = shrink_to - 1;
        sb->data[sb->len] = '\0';
    }
}

void bd_sb_u64(bd_strbuf *sb, uint64_t v, int heap) {
    static const char DIGITS2[201] =
        "0001020304050607080910111213141516171819"
        "2021222324252627282930313233343536373839"
        "4041424344454647484950515253545556575859"
        "6061626364656667686970717273747576777879"
        "8081828384858687888990919293949596979899";
    if (__builtin_expect(sb->overflow, 0)) return;
    if (v < 10u) {
        bd_sb_putc_fast(sb, (char)('0' + v), heap);
        return;
    }
    if (v < 100u) {
        bd_sb_append_n_fast(sb, DIGITS2 + (v << 1), 2u, heap);
        return;
    }
    char tmp[24];
    size_t pos = sizeof(tmp);
    while (v >= 100u) {
        uint64_t q = v / 100u;
        uint64_t r = (v - q * 100u) << 1;
        v = q;
        pos -= 2u;
        tmp[pos] = DIGITS2[r];
        tmp[pos + 1u] = DIGITS2[r + 1u];
    }
    if (v >= 10u) {
        uint64_t r = v << 1;
        pos -= 2u;
        tmp[pos] = DIGITS2[r];
        tmp[pos + 1u] = DIGITS2[r + 1u];
    } else {
        tmp[--pos] = (char)('0' + v);
    }
    size_t i = sizeof(tmp) - pos;
    if (__builtin_expect(i + 1u > sb->cap - sb->len, 0)) {
        bd_sb_reserve(sb, i, heap);
        if (sb->overflow) return;
    }
    memcpy(sb->data + sb->len, tmp + pos, i);
    sb->len += i;
    sb->data[sb->len] = '\0';
}

void bd_sb_i64(bd_strbuf *sb, int64_t v, int heap) {
    if (v < 0) {
        bd_sb_putc_fast(sb, '-', heap);
        uint64_t mag = (uint64_t)(-(v + 1)) + 1u;
        bd_sb_u64(sb, mag, heap);
    } else {
        bd_sb_u64(sb, (uint64_t)v, heap);
    }
}

void bd_sb_hex(bd_strbuf *sb, uint64_t v, int heap) {
    static const char HEX[] = "0123456789abcdef";
    if (__builtin_expect(sb->overflow, 0)) return;
    if (v == 0) {
        bd_sb_lit(sb, "0x0", heap);
        return;
    }
    size_t digits = (size_t)((67u - (unsigned)__builtin_clzll(v)) >> 2);
    size_t need = digits + 2u;
    if (__builtin_expect(need + 1u > sb->cap - sb->len, 0)) {
        bd_sb_reserve(sb, need, heap);
        if (sb->overflow) return;
    }
    char *dst = sb->data + sb->len;
    dst[0] = '0';
    dst[1] = 'x';
    for (size_t j = digits; j > 0; j--) {
        dst[1u + j] = HEX[v & 0xFu];
        v >>= 4;
    }
    sb->len += need;
    sb->data[sb->len] = '\0';
}

void bd_sb_json_escaped(bd_strbuf *sb, const char *s, size_t n, int heap) {
    static const char HEX[] = "0123456789abcdef";
    bd_sb_putc(sb, '"', heap);
    size_t run_start = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        const char *esc = NULL;
        char ubuf[6];
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c == '\b') esc = "\\b";
        else if (c == '\f') esc = "\\f";
        else if (c < 0x20u) {
            ubuf[0] = '\\'; ubuf[1] = 'u'; ubuf[2] = '0'; ubuf[3] = '0';
            ubuf[4] = HEX[(c >> 4) & 0xFu];
            ubuf[5] = HEX[c & 0xFu];
            if (i > run_start) bd_sb_append_n(sb, s + run_start, i - run_start, heap);
            bd_sb_append_n(sb, ubuf, 6, heap);
            run_start = i + 1;
            continue;
        }
        if (esc) {
            if (i > run_start) bd_sb_append_n(sb, s + run_start, i - run_start, heap);
            bd_sb_append_n(sb, esc, 2, heap);
            run_start = i + 1;
        }
    }
    if (n > run_start) bd_sb_append_n(sb, s + run_start, n - run_start, heap);
    bd_sb_putc(sb, '"', heap);
}

void bd_sb_printf(bd_strbuf *sb, int heap, const char *fmt, ...) {
    if (sb->overflow) return;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    size_t avail = sb->cap > sb->len ? sb->cap - sb->len : 0;
    int need = vsnprintf(sb->data ? sb->data + sb->len : NULL, avail, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap2);
        return;
    }
    if ((size_t)need + 1 <= avail) {
        sb->len += (size_t)need;
        va_end(ap2);
        return;
    }
    bd_sb_reserve(sb, (size_t)need, heap);
    if (!sb->overflow) {
        vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap2);
        sb->len += (size_t)need;
    }
    va_end(ap2);
}

// -----------------------------------------------------------------------------
// Image binary-search helpers (O(log N), zero allocations)
// -----------------------------------------------------------------------------

static _Thread_local const bd_mem_seg *tl_seg_base = NULL;
static _Thread_local uint32_t tl_seg_idx = 0;
static _Thread_local uint32_t tl_exec_seg_idx = 0;

const uint8_t *bd_img_read(const bd_image *img, uint64_t vaddr, size_t need, size_t *avail_out) {
    if (img->segs == tl_seg_base && tl_seg_idx < img->n_segs) {
        const bd_mem_seg *s = &img->segs[tl_seg_idx];
        if (s->data && s->size > 0 && vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            uint64_t off = vaddr - s->vaddr;
            uint64_t avail = s->size - off;
            if (avail_out) *avail_out = (size_t)avail;
            if (need > 0 && avail < need) return NULL;
            return s->data + off;
        }
    }
    for (uint32_t i = 0; i < img->n_segs; i++) {
        const bd_mem_seg *s = &img->segs[i];
        if (!s->data || s->size == 0) continue;
        if (vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            tl_seg_base = img->segs;
            tl_seg_idx = i;
            uint64_t off = vaddr - s->vaddr;
            uint64_t avail = s->size - off;
            if (avail_out) *avail_out = (size_t)avail;
            if (need > 0 && avail < need) return NULL;
            return s->data + off;
        }
    }
    if (avail_out) *avail_out = 0;
    return NULL;
}

const uint8_t *bd_img_read_exec(const bd_image *img, uint64_t vaddr, size_t need, size_t *avail_out) {
    if (img->segs == tl_seg_base && tl_exec_seg_idx < img->n_segs) {
        const bd_mem_seg *s = &img->segs[tl_exec_seg_idx];
        if ((s->flags & 4u) && s->data && s->size > 0 && vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            uint64_t off = vaddr - s->vaddr;
            uint64_t avail = s->size - off;
            if (avail_out) *avail_out = (size_t)avail;
            if (need > 0 && avail < need) return NULL;
            return s->data + off;
        }
    }
    for (uint32_t i = 0; i < img->n_segs; i++) {
        const bd_mem_seg *s = &img->segs[i];
        if (!(s->flags & 4u) || !s->data || s->size == 0) continue;
        if (vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            tl_seg_base = img->segs;
            tl_exec_seg_idx = i;
            uint64_t off = vaddr - s->vaddr;
            uint64_t avail = s->size - off;
            if (avail_out) *avail_out = (size_t)avail;
            if (need > 0 && avail < need) return NULL;
            return s->data + off;
        }
    }
    return bd_img_read(img, vaddr, need, avail_out);
}

static const bd_sym_entry *bsearch_sym(const bd_sym_entry *arr, uint32_t n, uint64_t vaddr) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (arr[mid].vaddr < vaddr) lo = mid + 1;
        else if (arr[mid].vaddr > vaddr) hi = mid;
        else return &arr[mid];
    }
    return NULL;
}

static const bd_comment_entry *bsearch_comment(const bd_comment_entry *arr, uint32_t n, uint64_t vaddr) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (arr[mid].vaddr < vaddr) lo = mid + 1;
        else if (arr[mid].vaddr > vaddr) hi = mid;
        else return &arr[mid];
    }
    return NULL;
}

const bd_sym_entry *bd_img_find_rename(const bd_image *img, uint64_t vaddr) {
    if (!img->rename_syms || img->n_renames == 0) return NULL;
    return bsearch_sym(img->rename_syms, img->n_renames, vaddr);
}

const bd_sym_entry *bd_img_find_sym(const bd_image *img, uint64_t vaddr) {
    const bd_sym_entry *r = bd_img_find_rename(img, vaddr);
    if (r) return r;
    if (!img->syms || img->n_syms == 0) return NULL;
    return bsearch_sym(img->syms, img->n_syms, vaddr);
}

const bd_comment_entry *bd_img_find_comment(const bd_image *img, uint64_t vaddr) {
    if (!img->comments || img->n_comments == 0) return NULL;
    return bsearch_comment(img->comments, img->n_comments, vaddr);
}

const bd_comment_entry *bd_img_find_sig(const bd_image *img, uint64_t vaddr) {
    if (!img->sig_overrides || img->n_sig_overrides == 0) return NULL;
    return bsearch_comment(img->sig_overrides, img->n_sig_overrides, vaddr);
}

static _Thread_local uint32_t tl_cstr_seg_idx = 0;

static int read_cstr_from_seg(const bd_mem_seg *s, uint64_t vaddr, char *out, size_t cap, size_t *len_out) {
    if (s->flags & 4u) return 0; // skip .text
    uint64_t off = vaddr - s->vaddr;
    size_t avail = (size_t)(s->size - off);
    const uint8_t *p = s->data + off;
    size_t lim = avail < cap - 1 ? avail : cap - 1;
    size_t len = 0;
    while (len < lim && p[len] != 0) {
        uint8_t c = p[len];
        if ((c >= 0x20u && c <= 0x7Eu) || c == '\n' || c == '\r' || c == '\t') {
            out[len++] = (char)c;
        } else {
            return 0;
        }
    }
    if (len == 0 || (len == lim && avail > lim)) {
        if (len < 3) return 0;
    }
    out[len] = '\0';
    if (len_out) *len_out = len;
    return 1;
}

int bd_img_read_cstr(const bd_image *img, uint64_t vaddr, char *out, size_t cap, size_t *len_out) {
    if (cap < 2) return 0;
    if (img->segs == tl_seg_base && tl_cstr_seg_idx < img->n_segs) {
        const bd_mem_seg *s = &img->segs[tl_cstr_seg_idx];
        if (s->data && s->size > 0 && !((s->flags & 4u) && !(s->flags & 1u)) &&
            vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            return read_cstr_from_seg(s, vaddr, out, cap, len_out);
        }
    }
    // Do not treat executable-only code bytes as C strings unless also readable data
    for (uint32_t i = 0; i < img->n_segs; i++) {
        const bd_mem_seg *s = &img->segs[i];
        if (!s->data || s->size == 0) continue;
        if ((s->flags & 4u) && !(s->flags & 1u)) continue;
        if (vaddr >= s->vaddr && vaddr < s->vaddr + s->size) {
            tl_seg_base = img->segs;
            tl_cstr_seg_idx = i;
            return read_cstr_from_seg(s, vaddr, out, cap, len_out);
        }
    }
    return 0;
}

// -----------------------------------------------------------------------------
// Persistent reusable per-ctx IR pools + arena-backed small per-block arrays
// -----------------------------------------------------------------------------

#define BD_GROW_ARENA(a, ptr, count, cap, T, init_cap) do { \
    if (__builtin_expect((count) >= (cap), 0)) { \
        uint32_t _nc = (cap) ? (cap) * 2u : (init_cap); \
        T *_np = (T *)bd_arena_alloc((a), (size_t)_nc * sizeof(T), _Alignof(T)); \
        if (_np && (ptr) && (count) > 0) memcpy(_np, (ptr), (size_t)(count) * sizeof(T)); \
        (ptr) = _np; \
        (cap) = _nc; \
    } \
} while (0)

#define BD_GROW_HEAP(ptr, count, cap, T, init_cap) do { \
    if (__builtin_expect((count) >= (cap), 0)) { \
        uint32_t _nc = (cap) ? (cap) * 2u : (init_cap); \
        T *_np = (T *)realloc((ptr), (size_t)_nc * sizeof(T)); \
        if (_np) { (ptr) = _np; (cap) = _nc; } \
    } \
} while (0)

#define BD_TRIM_HEAP(ptr, cap, max_cap, keep_cap, T) do { \
    if ((ptr) && (cap) > (max_cap)) { \
        T *_np = (T *)realloc((ptr), (size_t)(keep_cap) * sizeof(T)); \
        if (_np) { (ptr) = _np; (cap) = (keep_cap); } \
    } \
} while (0)

void bd_func_reset_keep_pools(bd_ctx *ctx) {
    bd_func *f = &ctx->func;
    bd_inst *insts = f->insts;         uint32_t insts_cap = f->insts_cap;
    bd_op *ops = f->ops;               uint32_t ops_cap = f->ops_cap;
    uint32_t *arg_pool = f->arg_pool;  uint32_t args_cap = f->args_cap;
    bd_val *vals = f->vals;            uint32_t vals_cap = f->vals_cap;
    bd_bb *bbs = f->bbs;               uint32_t bbs_cap = f->bbs_cap;
    bd_switch_table *sw = f->switches; uint32_t sw_cap = f->switches_cap;
    bd_type *types = f->types;         uint32_t types_cap = f->types_cap;
    bd_stack_slot *slots = f->slots;   uint32_t slots_cap = f->slots_cap;
    bd_local_var *vars = f->vars;      uint32_t vars_cap = f->vars_cap;
    uint64_t *callees = f->callees;    uint32_t callees_cap = f->callees_cap;
    uint64_t *drefs = f->data_refs;    uint32_t drefs_cap = f->data_refs_cap;

    // Keep worker footprint lean (avg func: 91 insts, 20 bbs, 145 ops, 3.7 KB arena)
    if (!ctx->skip_pool_trim) {
        BD_TRIM_HEAP(insts, insts_cap, 512u, 256u, bd_inst);
        BD_TRIM_HEAP(ops, ops_cap, 1024u, 256u, bd_op);
        BD_TRIM_HEAP(arg_pool, args_cap, 1024u, 256u, uint32_t);
        BD_TRIM_HEAP(vals, vals_cap, 1024u, 512u, bd_val);
        BD_TRIM_HEAP(bbs, bbs_cap, 128u, 64u, bd_bb);
        BD_TRIM_HEAP(sw, sw_cap, 16u, 8u, bd_switch_table);
        BD_TRIM_HEAP(types, types_cap, 64u, 16u, bd_type);
        BD_TRIM_HEAP(slots, slots_cap, 64u, 32u, bd_stack_slot);
        BD_TRIM_HEAP(vars, vars_cap, 128u, 64u, bd_local_var);
        BD_TRIM_HEAP(callees, callees_cap, 128u, 32u, uint64_t);
        BD_TRIM_HEAP(drefs, drefs_cap, 128u, 32u, uint64_t);
    }

    memset(f, 0, sizeof(*f));
    f->insts = insts;         f->insts_cap = insts_cap;
    f->ops = ops;             f->ops_cap = ops_cap;
    f->arg_pool = arg_pool;   f->args_cap = args_cap;
    f->vals = vals;           f->vals_cap = vals_cap;
    f->bbs = bbs;             f->bbs_cap = bbs_cap;
    f->switches = sw;         f->switches_cap = sw_cap;
    f->types = types;         f->types_cap = types_cap;
    f->slots = slots;         f->slots_cap = slots_cap;
    f->vars = vars;           f->vars_cap = vars_cap;
    f->callees = callees;     f->callees_cap = callees_cap;
    f->data_refs = drefs;     f->data_refs_cap = drefs_cap;

    if (ctx->skip_pool_trim) return;

    // Trim oversized scratch buffers too
    BD_TRIM_HEAP(ctx->wl, ctx->wl_cap, 256u, 128u, uint64_t);
    BD_TRIM_HEAP(ctx->leaders, ctx->leaders_cap, 128u, 64u, uint64_t);
    if (ctx->bb_iarr_cap > 128u) {
        free(ctx->bb_inst_start); free(ctx->bb_inst_count);
        ctx->bb_inst_start = NULL; ctx->bb_inst_count = NULL; ctx->bb_iarr_cap = 0;
    }
    BD_TRIM_HEAP(ctx->alias_parent, ctx->alias_cap, 1024u, 256u, uint32_t);
    if (ctx->aset_cap > 512u) {
        free(ctx->aset_keys); free(ctx->aset_used);
        ctx->aset_keys = NULL; ctx->aset_used = NULL; ctx->aset_cap = 0;
    }
    if (ctx->lset_cap > 256u) {
        free(ctx->lset_keys); free(ctx->lset_used);
        ctx->lset_keys = NULL; ctx->lset_used = NULL; ctx->lset_cap = 0;
    }
    if (ctx->dom_cap > 128u) {
        free(ctx->dom_vis); free(ctx->dom_post); free(ctx->dom_stk_bb); free(ctx->dom_stk_si);
        ctx->dom_vis = NULL; ctx->dom_post = NULL; ctx->dom_stk_bb = NULL; ctx->dom_stk_si = NULL; ctx->dom_cap = 0;
    }
    if (ctx->loop_cap > 128u) {
        free(ctx->in_loop); free(ctx->loop_stk);
        ctx->in_loop = NULL; ctx->loop_stk = NULL; ctx->loop_cap = 0;
    }
    if (ctx->cfg_bits_words_cap > 128u) {
        free(ctx->cfg_seen_bits); free(ctx->cfg_lead_bits);
        ctx->cfg_seen_bits = NULL; ctx->cfg_lead_bits = NULL; ctx->cfg_bits_words_cap = 0;
    }
    if (ctx->slot_ht_cap > 128u) {
        free(ctx->slot_ht_idx);
        ctx->slot_ht_idx = NULL; ctx->slot_ht_cap = 0;
    }
    if (ctx->reach_cap > 128u * BD_EXIT_REGS) {
        free(ctx->reach_regs);
        ctx->reach_regs = NULL; ctx->reach_cap = 0;
    }
    if (ctx->sb_body.cap > 32u * 1024u) bd_sb_shrink_if_large(&ctx->sb_body, 32u * 1024u, 8u * 1024u);
    if (ctx->sb_code.cap > 32u * 1024u) bd_sb_shrink_if_large(&ctx->sb_code, 32u * 1024u, 8u * 1024u);
}

void bd_ctx_release_pools(bd_ctx *ctx) {
    bd_func *f = &ctx->func;
    free(f->insts); free(f->ops); free(f->arg_pool); free(f->vals); free(f->bbs);
    free(f->switches); free(f->types); free(f->slots); free(f->vars);
    free(f->callees); free(f->data_refs);
    free(ctx->wl); free(ctx->leaders);
    free(ctx->bb_inst_start); free(ctx->bb_inst_count);
    free(ctx->alias_parent);
    free(ctx->used_vars); free(ctx->goto_targets);
    free(ctx->emitted); free(ctx->in_loop); free(ctx->loop_stk);
    free(ctx->dse_state); free(ctx->dse_keys);
    free(ctx->aset_keys); free(ctx->aset_used);
    free(ctx->lset_keys); free(ctx->lset_used);
    free(ctx->cfg_seen_bits); free(ctx->cfg_lead_bits);
    free(ctx->slot_ht_idx);
    free(ctx->reach_regs);
    free(ctx->dom_vis); free(ctx->dom_post); free(ctx->dom_stk_bb); free(ctx->dom_stk_si);
    bd_sb_free_heap(&ctx->sb_body);
    bd_sb_free_heap(&ctx->sb_code);
    bd_sb_free_heap(&ctx->sb_sig);
    bd_sb_free_heap(&ctx->sb_line);
    bd_sb_free_heap(&ctx->sb_name);
    memset(&ctx->func, 0, sizeof(ctx->func));
}

void bd_vals_grow(bd_func *f) {
    uint32_t nc = f->vals_cap ? (f->vals_cap >= 1024u ? f->vals_cap + (f->vals_cap >> 1) : f->vals_cap * 2u) : 256u;
    bd_val *np = (bd_val *)realloc(f->vals, (size_t)nc * sizeof(bd_val));
    if (np) { f->vals = np; f->vals_cap = nc; }
}

void bd_ops_grow(bd_func *f) {
    uint32_t nc = f->ops_cap ? (f->ops_cap >= 1024u ? f->ops_cap + (f->ops_cap >> 1) : f->ops_cap * 2u) : 256u;
    bd_op *np = (bd_op *)realloc(f->ops, (size_t)nc * sizeof(bd_op));
    if (np) { f->ops = np; f->ops_cap = nc; }
}

void bd_bb_ops_grow(bd_arena *a, bd_bb *bb) {
    uint32_t nc = bb->ops_cap ? bb->ops_cap * 2u : 16u;
    uint32_t *np = (uint32_t *)bd_arena_alloc(a, (size_t)nc * sizeof(uint32_t), _Alignof(uint32_t));
    if (np && bb->ops && bb->op_count > 0) memcpy(np, bb->ops, (size_t)bb->op_count * sizeof(uint32_t));
    bb->ops = np;
    bb->ops_cap = nc;
}

uint32_t bd_op_push_args(bd_ctx *ctx, const uint32_t *args, uint32_t n) {
    bd_func *f = &ctx->func;
    uint32_t start = f->n_args;
    if (__builtin_expect(f->n_args + n > f->args_cap, 0)) {
        uint32_t nc = f->args_cap ? f->args_cap * 2u : 128u;
        while (nc < f->n_args + n) nc *= 2u;
        uint32_t *np = (uint32_t *)realloc(f->arg_pool, (size_t)nc * sizeof(uint32_t));
        if (np) { f->arg_pool = np; f->args_cap = nc; }
    }
    if (n > 0 && args) memcpy(f->arg_pool + start, args, (size_t)n * sizeof(uint32_t));
    f->n_args += n;
    return start;
}

void bd_bb_insert_op_front(bd_ctx *ctx, uint32_t bb_id, uint32_t op_id) {
    if (bb_id >= ctx->func.n_bbs) return;
    bd_bb *bb = &ctx->func.bbs[bb_id];
    BD_GROW_ARENA(&ctx->arena, bb->ops, bb->op_count, bb->ops_cap, uint32_t, 16u);
    if (bb->op_count > 0) {
        memmove(bb->ops + 1, bb->ops, (size_t)bb->op_count * sizeof(uint32_t));
    }
    bb->ops[0] = op_id;
    bb->op_count++;
}

uint32_t bd_bb_new(bd_ctx *ctx, uint64_t start_vaddr) {
    bd_func *f = &ctx->func;
    BD_GROW_HEAP(f->bbs, f->n_bbs, f->bbs_cap, bd_bb, 32u);
    uint32_t id = f->n_bbs++;
    bd_bb *bb = &f->bbs[id];
    memset(bb, 0, sizeof(*bb));
    bb->id = id;
    bb->start_vaddr = start_vaddr;
    bb->end_vaddr = start_vaddr;
    bb->idom = -1;
    bb->rpo = -1;
    bb->loop_hdr = -1;
    return id;
}

void bd_bb_add_edge(bd_ctx *ctx, uint32_t from, uint32_t to) {
    bd_func *f = &ctx->func;
    if (from >= f->n_bbs || to >= f->n_bbs) return;
    bd_bb *bf = &f->bbs[from];
    bd_bb *bt = &f->bbs[to];
    for (uint32_t i = 0; i < bf->n_succs; i++) {
        if (bf->succs[i] == to) return;
    }
    BD_GROW_ARENA(&ctx->arena, bf->succs, bf->n_succs, bf->succs_cap, uint32_t, 4u);
    bf->succs[bf->n_succs++] = to;
    BD_GROW_ARENA(&ctx->arena, bt->preds, bt->n_preds, bt->preds_cap, uint32_t, 4u);
    bt->preds[bt->n_preds++] = from;
}

void bd_func_add_callee(bd_ctx *ctx, uint64_t target) {
    if (target == 0) return;
    bd_func *f = &ctx->func;
    for (uint32_t i = 0; i < f->n_callees; i++) {
        if (f->callees[i] == target) return;
    }
    BD_GROW_HEAP(f->callees, f->n_callees, f->callees_cap, uint64_t, 16u);
    f->callees[f->n_callees++] = target;
}

void bd_func_add_data_ref(bd_ctx *ctx, uint64_t target) {
    if (target == 0) return;
    bd_func *f = &ctx->func;
    for (uint32_t i = 0; i < f->n_data_refs; i++) {
        if (f->data_refs[i] == target) return;
    }
    BD_GROW_HEAP(f->data_refs, f->n_data_refs, f->data_refs_cap, uint64_t, 16u);
    f->data_refs[f->n_data_refs++] = target;
}

uint32_t bd_type_new(bd_ctx *ctx, uint8_t kind, uint8_t size, uint16_t sub) {
    bd_func *f = &ctx->func;
    for (uint32_t i = 0; i < f->n_types; i++) {
        if (f->types[i].kind == kind && f->types[i].size == size && f->types[i].sub == sub) {
            return i;
        }
    }
    BD_GROW_HEAP(f->types, f->n_types, f->types_cap, bd_type, 16u);
    uint32_t id = f->n_types++;
    f->types[id].kind = kind;
    f->types[id].size = size;
    f->types[id].sub = sub;
    return id;
}

static void slot_ht_rebuild(bd_ctx *ctx, uint32_t min_cap) {
    bd_func *f = &ctx->func;
    uint32_t nc = ctx->slot_ht_cap ? ctx->slot_ht_cap : 32u;
    while (nc < min_cap) nc *= 2u;
    if (nc > ctx->slot_ht_cap) {
        free(ctx->slot_ht_idx);
        ctx->slot_ht_idx = (uint32_t *)malloc((size_t)nc * sizeof(uint32_t));
        ctx->slot_ht_cap = ctx->slot_ht_idx ? nc : 0;
    }
    if (!ctx->slot_ht_idx) return;
    memset(ctx->slot_ht_idx, 0, (size_t)ctx->slot_ht_cap * sizeof(uint32_t));
    uint32_t mask = ctx->slot_ht_cap - 1u;
    for (uint32_t i = 0; i < f->n_slots; i++) {
        uint32_t h = ((uint32_t)f->slots[i].offset * 2654435761u) & mask;
        while (ctx->slot_ht_idx[h]) h = (h + 1u) & mask;
        ctx->slot_ht_idx[h] = i + 1u;
    }
}

uint32_t bd_slot_get(bd_ctx *ctx, int32_t offset, uint8_t size, uint8_t addr_taken) {
    bd_func *f = &ctx->func;
    if (__builtin_expect(f->n_slots < 8u, 1)) {
        for (uint32_t i = 0; i < f->n_slots; i++) {
            if (f->slots[i].offset == offset) {
                if (size > f->slots[i].size) f->slots[i].size = size;
                if (addr_taken) f->slots[i].flags |= 1u;
                f->slots[i].accesses++;
                return i;
            }
        }
        BD_GROW_HEAP(f->slots, f->n_slots, f->slots_cap, bd_stack_slot, 16u);
        uint32_t id = f->n_slots++;
        f->slots[id].offset = offset;
        f->slots[id].size = size ? size : 8;
        f->slots[id].flags = addr_taken ? 1u : 0u;
        f->slots[id].type_id = 0;
        f->slots[id].var_id = BD_VAL_NONE;
        f->slots[id].accesses = 1;
        if (f->n_slots == 8u) slot_ht_rebuild(ctx, 32u);
        return id;
    }
    if (__builtin_expect(!ctx->slot_ht_idx || f->n_slots * 2u >= ctx->slot_ht_cap, 0)) {
        slot_ht_rebuild(ctx, f->n_slots * 4u);
    }
    if (__builtin_expect(ctx->slot_ht_idx != NULL, 1)) {
        uint32_t mask = ctx->slot_ht_cap - 1u;
        uint32_t h = ((uint32_t)offset * 2654435761u) & mask;
        uint32_t ent;
        while ((ent = ctx->slot_ht_idx[h]) != 0) {
            uint32_t idx = ent - 1u;
            if (f->slots[idx].offset == offset) {
                if (size > f->slots[idx].size) f->slots[idx].size = size;
                if (addr_taken) f->slots[idx].flags |= 1u;
                f->slots[idx].accesses++;
                return idx;
            }
            h = (h + 1u) & mask;
        }
        BD_GROW_HEAP(f->slots, f->n_slots, f->slots_cap, bd_stack_slot, 16u);
        uint32_t id = f->n_slots++;
        f->slots[id].offset = offset;
        f->slots[id].size = size ? size : 8;
        f->slots[id].flags = addr_taken ? 1u : 0u;
        f->slots[id].type_id = 0;
        f->slots[id].var_id = BD_VAL_NONE;
        f->slots[id].accesses = 1;
        ctx->slot_ht_idx[h] = id + 1u;
        return id;
    }
    for (uint32_t i = 0; i < f->n_slots; i++) {
        if (f->slots[i].offset == offset) {
            if (size > f->slots[i].size) f->slots[i].size = size;
            if (addr_taken) f->slots[i].flags |= 1u;
            f->slots[i].accesses++;
            return i;
        }
    }
    BD_GROW_HEAP(f->slots, f->n_slots, f->slots_cap, bd_stack_slot, 16u);
    uint32_t id = f->n_slots++;
    f->slots[id].offset = offset;
    f->slots[id].size = size ? size : 8;
    f->slots[id].flags = addr_taken ? 1u : 0u;
    f->slots[id].type_id = 0;
    f->slots[id].var_id = BD_VAL_NONE;
    f->slots[id].accesses = 1;
    return id;
}
