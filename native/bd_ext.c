#include "bd_core.h"

#include <stdlib.h>
#include <string.h>

// -----------------------------------------------------------------------------
// 1. DWARF CFI .eh_frame parser (exact stripped function start & end bounds!)
// -----------------------------------------------------------------------------

static uint64_t read_uleb128(const uint8_t *p, size_t *pos, size_t end) {
    uint64_t res = 0;
    unsigned shift = 0;
    while (*pos < end && shift < 64) {
        uint8_t b = p[(*pos)++];
        res |= (uint64_t)(b & 0x7Fu) << shift;
        if (!(b & 0x80u)) break;
        shift += 7;
    }
    return res;
}

static int64_t read_sleb128(const uint8_t *p, size_t *pos, size_t end) {
    uint64_t res = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (*pos < end && shift < 64) {
        b = p[(*pos)++];
        res |= (uint64_t)(b & 0x7Fu) << shift;
        shift += 7;
        if (!(b & 0x80u)) break;
    }
    if (shift < 64 && (b & 0x40u)) res |= (~0ull << shift);
    return (int64_t)res;
}

static int read_eh_ptr(const uint8_t *p, size_t *pos, size_t end,
                       uint8_t enc, uint64_t sec_vaddr, uint64_t *out) {
    if (enc == 0xFFu) { *out = 0; return 0; } // DW_EH_PE_omit
    uint8_t fmt = enc & 0x0Fu;
    uint8_t app = enc & 0x70u;
    uint64_t field_vaddr = sec_vaddr + *pos;
    uint64_t raw = 0;
    int is_signed = 0;

    if (fmt == 0x00u || fmt == 0x04u) { // absptr / udata8
        if (*pos + 8 > end) return 0;
        memcpy(&raw, p + *pos, 8);
        *pos += 8;
    } else if (fmt == 0x0Cu) { // sdata8
        int64_t v = 0;
        if (*pos + 8 > end) return 0;
        memcpy(&v, p + *pos, 8);
        *pos += 8;
        raw = (uint64_t)v;
        is_signed = 1;
    } else if (fmt == 0x03u) { // udata4
        uint32_t v = 0;
        if (*pos + 4 > end) return 0;
        memcpy(&v, p + *pos, 4);
        *pos += 4;
        raw = v;
    } else if (fmt == 0x0Bu) { // sdata4
        int32_t v = 0;
        if (*pos + 4 > end) return 0;
        memcpy(&v, p + *pos, 4);
        *pos += 4;
        raw = (uint64_t)(int64_t)v;
        is_signed = 1;
    } else if (fmt == 0x02u) { // udata2
        uint16_t v = 0;
        if (*pos + 2 > end) return 0;
        memcpy(&v, p + *pos, 2);
        *pos += 2;
        raw = v;
    } else if (fmt == 0x0Au) { // sdata2
        int16_t v = 0;
        if (*pos + 2 > end) return 0;
        memcpy(&v, p + *pos, 2);
        *pos += 2;
        raw = (uint64_t)(int64_t)v;
        is_signed = 1;
    } else if (fmt == 0x01u) { // uleb128
        raw = read_uleb128(p, pos, end);
    } else if (fmt == 0x09u) { // sleb128
        raw = (uint64_t)read_sleb128(p, pos, end);
        is_signed = 1;
    } else {
        return 0;
    }

    if (app == 0x10u) { // DW_EH_PE_pcrel
        *out = field_vaddr + (is_signed ? (uint64_t)(int64_t)raw : raw);
    } else if (app == 0x30u) { // DW_EH_PE_datarel
        *out = sec_vaddr + raw;
    } else {
        *out = raw;
    }
    return 1;
}

typedef struct cie_entry {
    size_t offset;
    uint8_t fde_enc;
    uint8_t has_aug;
} cie_entry;

static int cmp_eh_func(const void *a, const void *b) {
    uint64_t x = ((const bd_eh_func *)a)->start;
    uint64_t y = ((const bd_eh_func *)b)->start;
    return (x > y) - (x < y);
}

uint64_t bd_api_parse_eh_frame(
    const uint8_t *eh_data, size_t eh_len,
    uint64_t eh_vaddr,
    bd_eh_func *out_funcs, size_t out_cap
) {
    if (!eh_data || eh_len < 8 || !out_funcs || out_cap == 0) return 0;

    cie_entry cies[128];
    size_t n_cies = 0;
    size_t n_out = 0;
    size_t pos = 0;

    while (pos + 4 <= eh_len) {
        size_t rec_start = pos;
        uint32_t len32 = 0;
        memcpy(&len32, eh_data + pos, 4);
        pos += 4;
        if (len32 == 0) break; // terminator

        uint64_t rec_len = len32;
        if (len32 == 0xFFFFFFFFu) {
            if (pos + 8 > eh_len) break;
            memcpy(&rec_len, eh_data + pos, 8);
            pos += 8;
        }
        size_t body_start = pos;
        if (rec_len > eh_len - body_start) break;
        size_t rec_end = body_start + (size_t)rec_len;
        if (body_start + 4 > rec_end) { pos = rec_end; continue; }

        uint32_t cie_id = 0;
        memcpy(&cie_id, eh_data + body_start, 4);
        size_t p = body_start + 4;

        if (cie_id == 0) {
            // CIE record
            uint8_t fde_enc = 0x00u; // default absptr
            uint8_t has_aug = 0;
            if (p < rec_end) {
                uint8_t ver = eh_data[p++];
                size_t aug_start = p;
                while (p < rec_end && eh_data[p] != 0) p++;
                if (p < rec_end) {
                    const char *aug = (const char *)(eh_data + aug_start);
                    size_t aug_len = p - aug_start;
                    p++; // skip NUL
                    if (ver >= 4) {
                        if (p + 2 <= rec_end) p += 2;
                    }
                    (void)read_uleb128(eh_data, &p, rec_end); // code_align
                    (void)read_sleb128(eh_data, &p, rec_end); // data_align
                    if (ver == 1) { if (p < rec_end) p++; }
                    else (void)read_uleb128(eh_data, &p, rec_end);
                    if (aug_len > 0 && aug[0] == 'z') {
                        has_aug = 1;
                        uint64_t adata_len = read_uleb128(eh_data, &p, rec_end);
                        size_t adata_end = (adata_len <= rec_end - p) ? p + (size_t)adata_len : rec_end;
                        for (size_t k = 1; k < aug_len && p < adata_end; k++) {
                            if (aug[k] == 'L') {
                                if (p < adata_end) p++;
                            } else if (aug[k] == 'P') {
                                uint8_t pe = eh_data[p++];
                                uint64_t dummy = 0;
                                read_eh_ptr(eh_data, &p, adata_end, pe, eh_vaddr, &dummy);
                            } else if (aug[k] == 'R') {
                                fde_enc = eh_data[p++];
                            }
                        }
                    }
                }
            }
            if (n_cies < 128) {
                cies[n_cies].offset = rec_start;
                cies[n_cies].fde_enc = fde_enc;
                cies[n_cies].has_aug = has_aug;
                n_cies++;
            }
        } else {
            // FDE record: cie_id is backward offset from body_start
            if (cie_id > body_start) { pos = rec_end; continue; }
            size_t cie_off = body_start - cie_id;
            uint8_t fde_enc = 0x1Bu; // common x86-64 default pcrel|sdata4
            uint8_t has_aug = 1;
            for (size_t ci = 0; ci < n_cies; ci++) {
                if (cies[ci].offset == cie_off) {
                    fde_enc = cies[ci].fde_enc;
                    has_aug = cies[ci].has_aug;
                    break;
                }
            }
            uint64_t pc_begin = 0, pc_range = 0;
            size_t p_rng_enc = fde_enc & 0x0Fu;
            if (read_eh_ptr(eh_data, &p, rec_end, fde_enc, eh_vaddr, &pc_begin) &&
                read_eh_ptr(eh_data, &p, rec_end, (uint8_t)p_rng_enc, eh_vaddr, &pc_range)) {
                (void)has_aug;
                if (pc_begin != 0 && pc_range > 0 && pc_range < (1ull << 24) && n_out < out_cap) {
                    out_funcs[n_out].start = pc_begin;
                    out_funcs[n_out].end = pc_begin + pc_range;
                    n_out++;
                }
            }
        }
        pos = rec_end;
    }

    if (n_out > 1) {
        qsort(out_funcs, n_out, sizeof(bd_eh_func), cmp_eh_func);
        size_t w = 1;
        for (size_t r = 1; r < n_out; r++) {
            if (out_funcs[r].start != out_funcs[w - 1].start) out_funcs[w++] = out_funcs[r];
        }
        n_out = w;
    }
    return (uint64_t)n_out;
}

// -----------------------------------------------------------------------------
// 2. Fast zero-dependency Itanium C++ ABI demangler (_Z...)
// -----------------------------------------------------------------------------

typedef struct dem_st {
    const char *in;
    size_t len;
    size_t pos;
    bd_strbuf sb;
    char subs[32][64];
    uint32_t n_subs;
    int depth;
} dem_st;

static void dem_add_sub(dem_st *d, const char *s, size_t n) {
    if (d->n_subs >= 32 || n == 0 || n >= 64) return;
    memcpy(d->subs[d->n_subs], s, n);
    d->subs[d->n_subs][n] = '\0';
    d->n_subs++;
}

static size_t dem_read_num(dem_st *d) {
    size_t v = 0;
    while (d->pos < d->len && d->in[d->pos] >= '0' && d->in[d->pos] <= '9') {
        v = v * 10u + (size_t)(d->in[d->pos++] - '0');
        if (v > 4096) break;
    }
    return v;
}

static void dem_parse_type(dem_st *d);

static const char *dem_op_name(char a, char b) {
    if (a=='n' && b=='w') return "operator new";
    if (a=='n' && b=='a') return "operator new[]";
    if (a=='d' && b=='l') return "operator delete";
    if (a=='d' && b=='a') return "operator delete[]";
    if (a=='p' && b=='l') return "operator+";
    if (a=='m' && b=='i') return "operator-";
    if (a=='m' && b=='l') return "operator*";
    if (a=='d' && b=='v') return "operator/";
    if (a=='r' && b=='m') return "operator%";
    if (a=='a' && b=='n') return "operator&";
    if (a=='o' && b=='r') return "operator|";
    if (a=='e' && b=='o') return "operator^";
    if (a=='a' && b=='S') return "operator=";
    if (a=='e' && b=='q') return "operator==";
    if (a=='n' && b=='e') return "operator!=";
    if (a=='l' && b=='t') return "operator<";
    if (a=='g' && b=='t') return "operator>";
    if (a=='l' && b=='e') return "operator<=";
    if (a=='g' && b=='e') return "operator>=";
    if (a=='c' && b=='l') return "operator()";
    if (a=='i' && b=='x') return "operator[]";
    if (a=='p' && b=='t') return "operator->";
    if (a=='l' && b=='s') return "operator<<";
    if (a=='r' && b=='s') return "operator>>";
    if (a=='p' && b=='p') return "operator++";
    if (a=='m' && b=='m') return "operator--";
    return NULL;
}

static void dem_parse_template_args(dem_st *d) {
    if (d->pos >= d->len || d->in[d->pos] != 'I' || d->depth > 16) return;
    d->pos++;
    d->depth++;
    bd_sb_putc(&d->sb, '<', 0);
    int first = 1;
    while (d->pos < d->len && d->in[d->pos] != 'E') {
        if (!first) bd_sb_append(&d->sb, ", ", 0);
        first = 0;
        if (d->in[d->pos] == 'L') {
            d->pos++;
            if (d->pos < d->len && (d->in[d->pos] == 'i' || d->in[d->pos] == 'j' || d->in[d->pos] == 'l' || d->in[d->pos] == 'm' || d->in[d->pos] == 'b')) {
                d->pos++;
            }
            if (d->pos < d->len && d->in[d->pos] == 'n') { bd_sb_putc(&d->sb, '-', 0); d->pos++; }
            while (d->pos < d->len && d->in[d->pos] != 'E') bd_sb_putc(&d->sb, d->in[d->pos++], 0);
            if (d->pos < d->len) d->pos++;
        } else {
            dem_parse_type(d);
        }
    }
    if (d->pos < d->len && d->in[d->pos] == 'E') d->pos++;
    bd_sb_putc(&d->sb, '>', 0);
    d->depth--;
}

static int dem_parse_unqual(dem_st *d, const char *prev_name, size_t prev_len) {
    if (d->pos >= d->len) return 0;
    char c = d->in[d->pos];
    if (c >= '0' && c <= '9') {
        size_t n = dem_read_num(d);
        if (n == 0 || d->pos + n > d->len) return 0;
        size_t start_sb = d->sb.len;
        bd_sb_append_n(&d->sb, d->in + d->pos, n, 0);
        dem_add_sub(d, d->in + d->pos, n);
        d->pos += n;
        (void)start_sb;
        return 1;
    }
    if ((c == 'C' || c == 'D') && d->pos + 1 < d->len && d->in[d->pos + 1] >= '0' && d->in[d->pos + 1] <= '5') {
        if (c == 'D') bd_sb_putc(&d->sb, '~', 0);
        if (prev_name && prev_len) bd_sb_append_n(&d->sb, prev_name, prev_len, 0);
        else bd_sb_append(&d->sb, c == 'C' ? "ctor" : "dtor", 0);
        d->pos += 2;
        return 1;
    }
    if (d->pos + 1 < d->len) {
        const char *opn = dem_op_name(d->in[d->pos], d->in[d->pos + 1]);
        if (opn) {
            bd_sb_append(&d->sb, opn, 0);
            d->pos += 2;
            return 1;
        }
    }
    return 0;
}

static int dem_parse_sub(dem_st *d) {
    if (d->pos >= d->len || d->in[d->pos] != 'S') return 0;
    if (d->pos + 1 >= d->len) return 0;
    char n = d->in[d->pos + 1];
    if (n == 't') { bd_sb_append(&d->sb, "std", 0); d->pos += 2; return 1; }
    if (n == 's') { bd_sb_append(&d->sb, "std::string", 0); d->pos += 2; return 1; }
    if (n == 'a') { bd_sb_append(&d->sb, "std::allocator", 0); d->pos += 2; return 1; }
    if (n == 'i') { bd_sb_append(&d->sb, "std::istream", 0); d->pos += 2; return 1; }
    if (n == 'o') { bd_sb_append(&d->sb, "std::ostream", 0); d->pos += 2; return 1; }
    if (n == '_') {
        d->pos += 2;
        if (d->n_subs > 0) bd_sb_append(&d->sb, d->subs[0], 0);
        return 1;
    }
    if ((n >= '0' && n <= '9') || (n >= 'A' && n <= 'Z')) {
        size_t idx = (n >= '0' && n <= '9') ? (size_t)(n - '0' + 1) : (size_t)(n - 'A' + 11);
        d->pos += 2;
        if (d->pos < d->len && d->in[d->pos] == '_') d->pos++;
        if (idx < d->n_subs) bd_sb_append(&d->sb, d->subs[idx], 0);
        return 1;
    }
    return 0;
}

static int dem_parse_name(dem_st *d) {
    if (d->pos >= d->len || d->depth > 16) return 0;
    if (d->in[d->pos] == 'N') {
        d->pos++;
        int is_const = 0;
        if (d->pos < d->len && d->in[d->pos] == 'K') { is_const = 1; d->pos++; }
        (void)is_const;
        int first = 1;
        char last_part[64]; size_t last_len = 0;
        while (d->pos < d->len && d->in[d->pos] != 'E') {
            if (d->in[d->pos] == 'I') {
                dem_parse_template_args(d);
                continue;
            }
            if (!first) bd_sb_append(&d->sb, "::", 0);
            first = 0;
            size_t before = d->sb.len;
            if (d->in[d->pos] == 'S') {
                if (!dem_parse_sub(d)) break;
            } else {
                if (!dem_parse_unqual(d, last_part, last_len)) break;
            }
            size_t wrote = d->sb.len - before;
            if (wrote > 0 && wrote < sizeof(last_part)) {
                memcpy(last_part, d->sb.data + before, wrote);
                last_len = wrote;
            }
        }
        if (d->pos < d->len && d->in[d->pos] == 'E') d->pos++;
        return !first;
    }
    if (d->in[d->pos] == 'S') {
        int ok = dem_parse_sub(d);
        if (ok && d->pos < d->len && d->in[d->pos] == 'I') dem_parse_template_args(d);
        return ok;
    }
    int ok = dem_parse_unqual(d, NULL, 0);
    if (ok && d->pos < d->len && d->in[d->pos] == 'I') dem_parse_template_args(d);
    return ok;
}

static void dem_parse_type(dem_st *d) {
    if (d->pos >= d->len || d->depth > 16) return;
    char c = d->in[d->pos];
    int ptr = 0, ref = 0, rref = 0, is_const = 0;
    while (d->pos < d->len) {
        c = d->in[d->pos];
        if (c == 'P') { ptr++; d->pos++; }
        else if (c == 'R') { ref = 1; d->pos++; }
        else if (c == 'O') { rref = 1; d->pos++; }
        else if (c == 'K') { is_const = 1; d->pos++; }
        else if (c == 'V') { d->pos++; }
        else break;
    }
    if (is_const) bd_sb_append(&d->sb, "const ", 0);
    if (d->pos < d->len) {
        c = d->in[d->pos];
        const char *prim = NULL;
        switch (c) {
        case 'v': prim = "void"; break;
        case 'b': prim = "bool"; break;
        case 'c': prim = "char"; break;
        case 'a': prim = "signed char"; break;
        case 'h': prim = "unsigned char"; break;
        case 's': prim = "short"; break;
        case 't': prim = "unsigned short"; break;
        case 'i': prim = "int"; break;
        case 'j': prim = "unsigned int"; break;
        case 'l': prim = "long"; break;
        case 'm': prim = "unsigned long"; break;
        case 'x': prim = "long long"; break;
        case 'y': prim = "unsigned long long"; break;
        case 'f': prim = "float"; break;
        case 'd': prim = "double"; break;
        case 'e': prim = "long double"; break;
        case 'z': prim = "..."; break;
        default: break;
        }
        if (prim) {
            bd_sb_append(&d->sb, prim, 0);
            d->pos++;
        } else {
            d->depth++;
            dem_parse_name(d);
            d->depth--;
        }
    }
    for (int i = 0; i < ptr; i++) bd_sb_putc(&d->sb, '*', 0);
    if (ref) bd_sb_putc(&d->sb, '&', 0);
    if (rref) bd_sb_append(&d->sb, "&&", 0);
}

int bd_demangle_str(const char *s, size_t len, char *out, size_t cap, size_t *out_len) {
    if (!s || len < 3 || !out || cap < 4) return 0;
    if (!(s[0] == '_' && s[1] == 'Z')) return 0;
    dem_st d;
    memset(&d, 0, sizeof(d));
    d.in = s;
    d.len = len;
    d.pos = 2;
    bd_sb_init_fixed(&d.sb, out, cap);
    if (!dem_parse_name(&d) || d.sb.overflow || d.sb.len == 0) return 0;
    // Parameter list if anything remains
    if (d.pos < d.len && d.in[d.pos] != '@' && d.in[d.pos] != '.') {
        bd_sb_putc(&d.sb, '(', 0);
        int first = 1;
        while (d.pos < d.len && d.in[d.pos] != '@' && d.in[d.pos] != '.' && !d.sb.overflow) {
            if (d.in[d.pos] == 'v' && first && d.pos + 1 >= d.len) { d.pos++; break; }
            if (!first) bd_sb_append(&d.sb, ", ", 0);
            first = 0;
            size_t before = d.pos;
            dem_parse_type(&d);
            if (d.pos == before) break;
        }
        bd_sb_putc(&d.sb, ')', 0);
    }
    if (d.sb.overflow) return 0;
    if (out_len) *out_len = d.sb.len;
    return 1;
}

int32_t bd_api_demangle(
    const uint8_t *name, size_t name_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    size_t len = 0;
    if (!bd_demangle_str((const char *)name, name_len, (char *)out_buf, out_cap, &len)) {
        if (out_buf && out_cap > name_len && name) {
            memcpy(out_buf, name, name_len);
            out_buf[name_len] = '\0';
            if (out_len) *out_len = name_len;
            return BD_OK;
        }
        return BD_ERR_INVALID;
    }
    if (out_len) *out_len = len;
    return BD_OK;
}

// -----------------------------------------------------------------------------
// 3. Global cross-reference builder (calls, tail jumps, RIP-rel data/GOT refs)
// -----------------------------------------------------------------------------

uint64_t bd_api_build_xrefs(
    uint32_t arch,
    const uint8_t *code, size_t code_len,
    uint64_t base_vaddr,
    bd_xref_c *out_xrefs, size_t out_cap
) {
    if (!code || code_len < 4 || !out_xrefs || out_cap == 0) return 0;
    size_t n = 0;
    size_t pos = 0;

    if (arch == BD_ARCH_X86_64) {
        while (pos < code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (!bd_x64_decode_one(code + pos, code_len - pos, va, &ins) || ins.len == 0) {
                pos++;
                continue;
            }
            if (ins.mn == BD_MN_CALL) {
                if (ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
                } else if (ins.op[0].kind == BD_OPND_RIP_MEM) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 3u, 0u };
                }
            } else if (ins.mn == BD_MN_JMP && ins.op[0].kind == BD_OPND_REL) {
                uint64_t tgt = (uint64_t)ins.op[0].disp;
                if (tgt < base_vaddr || tgt >= base_vaddr + code_len ||
                    (tgt > va ? tgt - va : va - tgt) > 0x200u) {
                    out_xrefs[n++] = (bd_xref_c){ va, tgt, 1u, 0u };
                }
            } else if (ins.mn == BD_MN_JMP && ins.op[0].kind == BD_OPND_RIP_MEM) {
                out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 3u, 0u };
            } else {
                for (uint8_t k = 0; k < ins.opnd_count && n < out_cap; k++) {
                    if (ins.op[k].kind == BD_OPND_RIP_MEM) {
                        out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[k].disp, 2u, 0u };
                    }
                }
            }
            pos += ins.len;
        }
    } else if (arch == BD_ARCH_AARCH64) {
        while (pos + 4 <= code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (bd_a64_decode_one(code + pos, code_len - pos, va, &ins)) {
                if (ins.mn == BD_MN_CALL && ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
                } else if (ins.mn == BD_MN_ADRP && ins.op[1].kind == BD_OPND_IMM) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[1].disp, 2u, 0u };
                }
            }
            pos += 4;
        }
    } else if (arch == BD_ARCH_RV64) {
        while (pos + 4 <= code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (bd_rv64_decode_one(code + pos, code_len - pos, va, &ins) && ins.len > 0) {
                if (ins.mn == BD_MN_CALL && ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
                }
                pos += ins.len;
            } else {
                pos += 2;
            }
        }
    } else if (arch == BD_ARCH_MIPS32 || arch == BD_ARCH_PPC32 || arch == BD_ARCH_ARM32) {
        while (pos + 4 <= code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (bd_sleigh_decode_one(arch, code + pos, code_len - pos, va, &ins) && ins.len > 0) {
                if (ins.mn == BD_MN_CALL && ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
                } else if (ins.mn == BD_MN_JMP && ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 1u, 0u };
                }
            }
            pos += 4;
        }
    }
    return (uint64_t)n;
}

uint64_t bd_api_build_callgraph_xrefs(
    uint32_t arch,
    const uint8_t *code, size_t code_len,
    uint64_t base_vaddr,
    bd_xref_c *out_xrefs, size_t out_cap
) {
    if (!code || code_len < 4 || !out_xrefs || out_cap == 0) return 0;
    size_t n = 0;
    size_t pos = 0;

    if (arch == BD_ARCH_X86_64) {
        while (pos < code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (!bd_x64_decode_one(code + pos, code_len - pos, va, &ins) || ins.len == 0) {
                pos++;
                continue;
            }
            if (ins.mn == BD_MN_CALL) {
                if (ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
                } else if (ins.op[0].kind == BD_OPND_RIP_MEM) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 3u, 0u };
                }
            } else if (ins.mn == BD_MN_JMP && ins.op[0].kind == BD_OPND_RIP_MEM) {
                out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 3u, 0u };
            }
            pos += ins.len;
        }
        return (uint64_t)n;
    }
    if (arch == BD_ARCH_AARCH64) {
        while (pos + 4 <= code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (bd_a64_decode_one(code + pos, code_len - pos, va, &ins) &&
                ins.mn == BD_MN_CALL && ins.op[0].kind == BD_OPND_REL) {
                out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
            }
            pos += 4;
        }
        return (uint64_t)n;
    }
    if (arch == BD_ARCH_RV64) {
        while (pos + 4 <= code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (bd_rv64_decode_one(code + pos, code_len - pos, va, &ins) && ins.len > 0) {
                if (ins.mn == BD_MN_CALL && ins.op[0].kind == BD_OPND_REL) {
                    out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
                }
                pos += ins.len;
            } else {
                pos += 2;
            }
        }
        return (uint64_t)n;
    }
    if (arch == BD_ARCH_MIPS32 || arch == BD_ARCH_PPC32 || arch == BD_ARCH_ARM32) {
        while (pos + 4 <= code_len && n < out_cap) {
            bd_inst ins;
            uint64_t va = base_vaddr + pos;
            if (bd_sleigh_decode_one(arch, code + pos, code_len - pos, va, &ins) &&
                ins.mn == BD_MN_CALL && ins.op[0].kind == BD_OPND_REL) {
                out_xrefs[n++] = (bd_xref_c){ va, (uint64_t)ins.op[0].disp, 0u, 0u };
            }
            pos += 4;
        }
        return (uint64_t)n;
    }
    return bd_api_build_xrefs(arch, code, code_len, base_vaddr, out_xrefs, out_cap);
}

// -----------------------------------------------------------------------------
// 4. Fast AOB byte pattern scanner with wildcard mask (`??`)
// -----------------------------------------------------------------------------

uint64_t bd_api_search_bytes(
    const uint8_t *haystack, size_t hay_len,
    uint64_t base_vaddr,
    const uint8_t *pattern, size_t pat_len,
    const uint8_t *mask, size_t mask_len,
    uint64_t *out_vaddrs, size_t out_cap
) {
    if (!haystack || !pattern || !out_vaddrs || out_cap == 0 || pat_len == 0 || pat_len > hay_len) {
        return 0;
    }
    size_t n = 0;
    size_t limit = hay_len - pat_len + 1;
    uint8_t first_fixed = (mask && mask_len > 0) ? mask[0] : 1u;
    uint8_t first_byte = pattern[0];

    for (size_t i = 0; i < limit && n < out_cap; i++) {
        if (first_fixed && haystack[i] != first_byte) continue;
        size_t j = 1;
        for (; j < pat_len; j++) {
            uint8_t m = (mask && j < mask_len) ? mask[j] : 1u;
            if (m && haystack[i + j] != pattern[j]) break;
        }
        if (j == pat_len) {
            out_vaddrs[n++] = base_vaddr + i;
        }
    }
    return (uint64_t)n;
}

// -----------------------------------------------------------------------------
// 5. DWARF v2-v5 .debug_line lookup (including GCC 13 DWARF v5 line_strp & MD5)
// -----------------------------------------------------------------------------

typedef struct dw_fmt {
    uint64_t ct;
    uint64_t form;
} dw_fmt;

static uint64_t dw_read_u(const uint8_t *p, size_t *pos, size_t end, size_t nbytes) {
    if (*pos > end || nbytes > end - *pos) { *pos = end; return 0; }
    if (nbytes > sizeof(uint64_t)) { *pos += nbytes; return 0; }
    uint64_t v = 0;
    memcpy(&v, p + *pos, nbytes);
    *pos += nbytes;
    return v;
}

static void dw_skip_bytes(size_t *pos, size_t end, uint64_t n) {
    *pos = (*pos <= end && n <= (uint64_t)(end - *pos)) ? (*pos + (size_t)n) : end;
}

static const char *dw_read_form_str(
    const uint8_t *dl, size_t *pos, size_t end,
    uint64_t form, uint8_t is64,
    const uint8_t *line_str, size_t line_str_len,
    size_t *out_len
) {
    *out_len = 0;
    if (form == 0x08u) { // DW_FORM_string
        size_t s = *pos;
        while (*pos < end && dl[*pos] != 0) (*pos)++;
        *out_len = *pos - s;
        if (*pos < end) (*pos)++;
        return (const char *)(dl + s);
    }
    if (form == 0x1Fu) { // DW_FORM_line_strp
        uint64_t off = dw_read_u(dl, pos, end, is64 ? 8u : 4u);
        if (line_str && off < line_str_len) {
            size_t e = (size_t)off;
            while (e < line_str_len && line_str[e] != 0 && (e - (size_t)off) < 512u) e++;
            *out_len = e - (size_t)off;
            return (const char *)(line_str + off);
        }
        return NULL;
    }
    if (form == 0x0Eu || form == 0x17u) { dw_skip_bytes(pos, end, is64 ? 8u : 4u); } // strp / sec_offset
    else if (form == 0x06u) { dw_skip_bytes(pos, end, 4u); } // data4
    else if (form == 0x0Bu || form == 0x0Cu) { dw_skip_bytes(pos, end, 1u); } // data1 / flag
    else if (form == 0x05u) { dw_skip_bytes(pos, end, 2u); } // data2
    else if (form == 0x07u || form == 0x01u) { dw_skip_bytes(pos, end, 8u); } // data8 / addr
    else if (form == 0x1Eu) { dw_skip_bytes(pos, end, 16u); } // DW_FORM_data16 (MD5)
    else if (form == 0x0Fu || form == 0x1Au || form == 0x1Bu) { (void)read_uleb128(dl, pos, end); } // udata / strx / addrx
    else if (form == 0x0Du) { (void)read_sleb128(dl, pos, end); } // sdata
    else if (form == 0x09u) { dw_skip_bytes(pos, end, read_uleb128(dl, pos, end)); } // block
    else if (form == 0x0Au) { dw_skip_bytes(pos, end, dw_read_u(dl, pos, end, 1u)); } // block1
    else if (form == 0x03u) { dw_skip_bytes(pos, end, dw_read_u(dl, pos, end, 2u)); } // block2
    else if (form == 0x04u) { dw_skip_bytes(pos, end, dw_read_u(dl, pos, end, 4u)); } // block4
    else if (form == 0x19u || form == 0x21u) { /* flag_present / implicit_const */ }
    return NULL;
}

static uint64_t dw_read_form_u(const uint8_t *dl, size_t *pos, size_t end, uint64_t form, uint8_t is64) {
    if (form == 0x0Bu || form == 0x0Cu) return dw_read_u(dl, pos, end, 1u);
    if (form == 0x05u) return dw_read_u(dl, pos, end, 2u);
    if (form == 0x06u) return dw_read_u(dl, pos, end, 4u);
    if (form == 0x07u) return dw_read_u(dl, pos, end, 8u);
    if (form == 0x0Fu || form == 0x1Au || form == 0x1Bu) return read_uleb128(dl, pos, end);
    if (form == 0x0Du) return (uint64_t)read_sleb128(dl, pos, end);
    if (form == 0x1Eu) { dw_skip_bytes(pos, end, 16u); return 0; }
    size_t dummy = 0;
    (void)dw_read_form_str(dl, pos, end, form, is64, NULL, 0, &dummy);
    return 0;
}

static int32_t fmt_line_hit(const char *path, size_t plen, uint64_t line, uint8_t *out, size_t cap, uint64_t *out_len) {
    bd_strbuf sb;
    bd_sb_init_fixed(&sb, (char *)out, cap);
    if (path && plen > 0) bd_sb_append_n(&sb, path, plen, 0);
    else bd_sb_append(&sb, "?", 0);
    bd_sb_putc(&sb, ':', 0);
    bd_sb_u64(&sb, line, 0);
    if (sb.overflow) return BD_ERR_BUF_SMALL;
    if (out_len) *out_len = sb.len;
    return BD_OK;
}

int32_t bd_api_dwarf_line_lookup(
    const uint8_t *dl, size_t dl_len,
    const uint8_t *line_str, size_t line_str_len,
    uint64_t target_vaddr,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!dl || dl_len < 12 || !out_buf || out_cap < 8) return BD_ERR_NOT_FOUND;
    if (out_len) *out_len = 0;

    size_t pos = 0;
    while (pos + 4 <= dl_len) {
        uint32_t len32 = 0;
        memcpy(&len32, dl + pos, 4);
        pos += 4;
        uint8_t is64 = 0;
        uint64_t unit_len = len32;
        if (len32 == 0xFFFFFFFFu) {
            if (pos + 8 > dl_len) break;
            memcpy(&unit_len, dl + pos, 8);
            pos += 8;
            is64 = 1;
        }
        size_t unit_start = pos;
        if (unit_len > dl_len - unit_start) break;
        size_t unit_end = unit_start + (size_t)unit_len;
        size_t p = unit_start;

        uint16_t ver = (uint16_t)dw_read_u(dl, &p, unit_end, 2u);
        if (ver < 2 || ver > 5) { pos = unit_end; continue; }
        uint8_t addr_sz = 8;
        if (ver >= 5) {
            addr_sz = (uint8_t)dw_read_u(dl, &p, unit_end, 1u);
            (void)dw_read_u(dl, &p, unit_end, 1u); // segment_selector_size
        }
        uint64_t hdr_len = dw_read_u(dl, &p, unit_end, is64 ? 8u : 4u);
        size_t hdr_end = (hdr_len <= unit_end - p) ? p + (size_t)hdr_len : unit_end;

        uint8_t min_inst_len = (uint8_t)dw_read_u(dl, &p, hdr_end, 1u);
        uint8_t max_ops = (ver >= 4) ? (uint8_t)dw_read_u(dl, &p, hdr_end, 1u) : 1u;
        if (min_inst_len == 0) min_inst_len = 1;
        if (max_ops == 0) max_ops = 1;
        uint8_t def_stmt = (uint8_t)dw_read_u(dl, &p, hdr_end, 1u);
        int8_t line_base = (int8_t)dw_read_u(dl, &p, hdr_end, 1u);
        uint8_t line_range = (uint8_t)dw_read_u(dl, &p, hdr_end, 1u);
        uint8_t opcode_base = (uint8_t)dw_read_u(dl, &p, hdr_end, 1u);
        if (line_range == 0) line_range = 1;

        uint8_t std_lens[32];
        memset(std_lens, 0, sizeof(std_lens));
        for (uint8_t oi = 1; oi < opcode_base && p < hdr_end; oi++) {
            uint8_t sl = dl[p++];
            if (oi < 32) std_lens[oi] = sl;
        }

        const char *files[128];
        size_t file_lens[128];
        uint32_t n_files = 0;
        memset(files, 0, sizeof(files));
        memset(file_lens, 0, sizeof(file_lens));

        if (ver >= 5) {
            uint8_t df_cnt = (uint8_t)dw_read_u(dl, &p, hdr_end, 1u);
            dw_fmt dfmts[16];
            for (uint8_t i = 0; i < df_cnt; i++) {
                uint64_t ct = read_uleb128(dl, &p, hdr_end);
                uint64_t fm = read_uleb128(dl, &p, hdr_end);
                if (i < 16) { dfmts[i].ct = ct; dfmts[i].form = fm; }
            }
            uint64_t ndirs = read_uleb128(dl, &p, hdr_end);
            for (uint64_t d = 0; d < ndirs && p < hdr_end; d++) {
                for (uint8_t i = 0; i < df_cnt; i++) {
                    size_t tmp_l = 0;
                    uint64_t fm = (i < 16) ? dfmts[i].form : 0;
                    (void)dw_read_form_str(dl, &p, hdr_end, fm, is64, line_str, line_str_len, &tmp_l);
                }
            }
            uint8_t ff_cnt = (uint8_t)dw_read_u(dl, &p, hdr_end, 1u);
            dw_fmt ffmts[16];
            for (uint8_t i = 0; i < ff_cnt; i++) {
                uint64_t ct = read_uleb128(dl, &p, hdr_end);
                uint64_t fm = read_uleb128(dl, &p, hdr_end);
                if (i < 16) { ffmts[i].ct = ct; ffmts[i].form = fm; }
            }
            uint64_t nf = read_uleb128(dl, &p, hdr_end);
            for (uint64_t fi = 0; fi < nf && p < hdr_end; fi++) {
                const char *fp = NULL;
                size_t fl = 0;
                for (uint8_t i = 0; i < ff_cnt; i++) {
                    uint64_t ct = (i < 16) ? ffmts[i].ct : 0;
                    uint64_t fm = (i < 16) ? ffmts[i].form : 0;
                    if (ct == 1u) { // DW_LNCT_path
                        fp = dw_read_form_str(dl, &p, hdr_end, fm, is64, line_str, line_str_len, &fl);
                    } else {
                        (void)dw_read_form_u(dl, &p, hdr_end, fm, is64);
                    }
                }
                if (n_files < 128) {
                    files[n_files] = fp;
                    file_lens[n_files] = fl;
                    n_files++;
                }
            }
        } else {
            // DWARF v2-v4 include_directories & file_names (1-based indexing)
            while (p < hdr_end && dl[p] != 0) {
                while (p < hdr_end && dl[p] != 0) p++;
                if (p < hdr_end) p++;
            }
            if (p < hdr_end) p++;
            while (p < hdr_end && dl[p] != 0) {
                const char *fp = (const char *)(dl + p);
                size_t fl = 0;
                while (p < hdr_end && dl[p] != 0) { p++; fl++; }
                if (p < hdr_end) p++;
                (void)read_uleb128(dl, &p, hdr_end); // dir idx
                (void)read_uleb128(dl, &p, hdr_end); // mtime
                (void)read_uleb128(dl, &p, hdr_end); // size
                if (n_files < 128) {
                    files[n_files] = fp;
                    file_lens[n_files] = fl;
                    n_files++;
                }
            }
        }

        // Run line-number program state machine
        p = hdr_end;
        uint64_t addr = 0, op_idx = 0, file = 1, line = 1;
        uint8_t is_stmt = def_stmt;
        uint64_t prev_addr = 0, prev_file = 1, prev_line = 1;
        int has_prev = 0;
        (void)is_stmt;

        while (p < unit_end) {
            uint8_t op = dl[p++];
            int emit_row = 0;
            int end_seq = 0;
            if (op == 0) {
                uint64_t elen = read_uleb128(dl, &p, unit_end);
                size_t eend = (elen <= unit_end - p) ? p + (size_t)elen : unit_end;
                if (p < eend) {
                    uint8_t sub = dl[p++];
                    if (sub == 1) { end_seq = 1; emit_row = 1; }
                    else if (sub == 2) { addr = dw_read_u(dl, &p, eend, addr_sz); op_idx = 0; }
                    else if (sub == 3 && ver < 5) {
                        const char *fp = (const char *)(dl + p);
                        size_t fl = 0;
                        while (p < eend && dl[p] != 0) { p++; fl++; }
                        if (p < eend) p++;
                        (void)read_uleb128(dl, &p, eend);
                        (void)read_uleb128(dl, &p, eend);
                        (void)read_uleb128(dl, &p, eend);
                        if (n_files < 128) { files[n_files] = fp; file_lens[n_files] = fl; n_files++; }
                    }
                }
                p = eend;
            } else if (op < opcode_base) {
                switch (op) {
                case 1: emit_row = 1; break; // COPY
                case 2: { // ADVANCE_PC
                    uint64_t adv = read_uleb128(dl, &p, unit_end);
                    addr += min_inst_len * ((op_idx + adv) / max_ops);
                    op_idx = (op_idx + adv) % max_ops;
                    break;
                }
                case 3: line = (uint64_t)((int64_t)line + read_sleb128(dl, &p, unit_end)); break;
                case 4: file = read_uleb128(dl, &p, unit_end); break;
                case 5: (void)read_uleb128(dl, &p, unit_end); break;
                case 6: is_stmt = !is_stmt; break;
                case 7: break;
                case 8: { // CONST_ADD_PC
                    uint64_t adv = (uint64_t)(255 - opcode_base) / line_range;
                    addr += min_inst_len * ((op_idx + adv) / max_ops);
                    op_idx = (op_idx + adv) % max_ops;
                    break;
                }
                case 9: addr += dw_read_u(dl, &p, unit_end, 2u); op_idx = 0; break;
                default: {
                    uint8_t nops = (op < 32) ? std_lens[op] : 0;
                    for (uint8_t k = 0; k < nops; k++) (void)read_uleb128(dl, &p, unit_end);
                    break;
                }
                }
            } else {
                uint8_t adj = (uint8_t)(op - opcode_base);
                uint64_t adv = (uint64_t)(adj / line_range);
                addr += min_inst_len * ((op_idx + adv) / max_ops);
                op_idx = (op_idx + adv) % max_ops;
                line = (uint64_t)((int64_t)line + (int64_t)line_base + (int64_t)(adj % line_range));
                emit_row = 1;
            }

            if (emit_row) {
                if (has_prev && prev_addr != 0 && prev_addr <= target_vaddr && target_vaddr < addr) {
                    size_t fidx = (ver >= 5) ? (size_t)prev_file : (prev_file > 0 ? (size_t)(prev_file - 1) : 0);
                    const char *fp = (fidx < n_files) ? files[fidx] : NULL;
                    size_t fl = (fidx < n_files) ? file_lens[fidx] : 0;
                    return fmt_line_hit(fp, fl, prev_line, out_buf, out_cap, out_len);
                }
                if (end_seq) {
                    has_prev = 0;
                    addr = 0; op_idx = 0; file = 1; line = 1; is_stmt = def_stmt;
                } else {
                    prev_addr = addr; prev_file = file; prev_line = line; has_prev = 1;
                }
            }
        }
        pos = unit_end;
    }
    return BD_ERR_NOT_FOUND;
}

// -----------------------------------------------------------------------------
// 6. DWARF v4/v5 .debug_info / .debug_abbrev type & subprogram recovery -> JSON
// -----------------------------------------------------------------------------

#define DW_MAX_ABBREV  512
#define DW_MAX_ATTRS   32
#define DW_MAX_TYPES   2048
#define DW_MAX_STRUCTS 256
#define DW_MAX_FIELDS  2048
#define DW_MAX_FUNCS   1024
#define DW_MAX_PARAMS  2048

typedef struct dw_attr_spec {
    uint64_t name;
    uint64_t form;
    int64_t  imp_val;
} dw_attr_spec;

typedef struct dw_abbrev {
    uint64_t code;
    uint64_t tag;
    uint8_t  has_children;
    uint16_t n_attrs;
    dw_attr_spec attrs[DW_MAX_ATTRS];
} dw_abbrev;

typedef struct dw_type_rec {
    uint32_t cu_off;     // DIE offset within .debug_info
    uint32_t ref_off;    // DW_AT_type resolved absolute offset
    uint32_t byte_size;
    uint8_t  tag_kind;   // 1=base, 2=ptr, 3=const, 4=struct, 5=typedef, 6=array, 7=enum, 8=union
    char     name[64];
} dw_type_rec;

typedef struct dw_field_rec {
    uint32_t type_off;
    uint32_t offset;
    char     name[64];
} dw_field_rec;

typedef struct dw_struct_rec {
    uint32_t die_off;
    uint32_t size;
    uint32_t f_start;
    uint32_t f_count;
    char     name[64];
} dw_struct_rec;

typedef struct dw_param_rec {
    uint32_t type_off;
    char     name[48];
} dw_param_rec;

typedef struct dw_func_rec {
    uint64_t low_pc;
    uint32_t ret_type_off;
    uint32_t p_start;
    uint32_t p_count;
    char     name[96];
} dw_func_rec;

static void dw_copy_cstr(char *dst, size_t cap, const char *src, size_t len) {
    if (!dst || cap == 0) return;
    if (!src || len == 0) { dst[0] = '\0'; return; }
    size_t n = len < cap - 1 ? len : cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static const char *dw_read_str_any(
    const uint8_t *info, size_t *pos, size_t end,
    uint64_t form, uint8_t is64,
    const uint8_t *str_sec, size_t str_len,
    const uint8_t *line_str, size_t line_str_len,
    size_t *out_len
) {
    *out_len = 0;
    if (form == 0x08u) { // DW_FORM_string
        size_t s = *pos;
        while (*pos < end && info[*pos] != 0) (*pos)++;
        *out_len = *pos - s;
        if (*pos < end) (*pos)++;
        return (const char *)(info + s);
    }
    if (form == 0x0Eu || form == 0x1Fu) { // strp / line_strp
        uint64_t off = dw_read_u(info, pos, end, is64 ? 8u : 4u);
        const uint8_t *tab = (form == 0x1Fu) ? line_str : str_sec;
        size_t tlen = (form == 0x1Fu) ? line_str_len : str_len;
        if (tab && off < tlen) {
            size_t e = (size_t)off;
            while (e < tlen && tab[e] != 0 && (e - (size_t)off) < 120u) e++;
            *out_len = e - (size_t)off;
            return (const char *)(tab + off);
        }
        return NULL;
    }
    return NULL;
}

static void dw_skip_attr(const uint8_t *info, size_t *pos, size_t end, uint64_t form, uint8_t is64, uint8_t addr_sz) {
    switch (form) {
    case 0x01u: dw_skip_bytes(pos, end, addr_sz); break;           // addr
    case 0x03u: dw_skip_bytes(pos, end, dw_read_u(info, pos, end, 2u)); break; // block2
    case 0x04u: dw_skip_bytes(pos, end, dw_read_u(info, pos, end, 4u)); break; // block4
    case 0x05u: dw_skip_bytes(pos, end, 2u); break;                // data2
    case 0x06u: dw_skip_bytes(pos, end, 4u); break;                // data4
    case 0x07u: dw_skip_bytes(pos, end, 8u); break;                // data8
    case 0x08u: while (*pos < end && info[*pos] != 0) (*pos)++; if (*pos < end) (*pos)++; break;
    case 0x09u: case 0x18u: dw_skip_bytes(pos, end, read_uleb128(info, pos, end)); break; // block/exprloc
    case 0x0Au: dw_skip_bytes(pos, end, dw_read_u(info, pos, end, 1u)); break; // block1
    case 0x0Bu: case 0x0Cu: case 0x11u: case 0x25u: case 0x29u: dw_skip_bytes(pos, end, 1u); break;
    case 0x0Du: (void)read_sleb128(info, pos, end); break;         // sdata
    case 0x0Eu: case 0x17u: case 0x1Fu: dw_skip_bytes(pos, end, is64 ? 8u : 4u); break;
    case 0x0Fu: case 0x15u: case 0x1Au: case 0x1Bu: case 0x22u: case 0x23u:
        (void)read_uleb128(info, pos, end); break;
    case 0x10u: dw_skip_bytes(pos, end, is64 ? 8u : 4u); break;    // ref_addr
    case 0x12u: case 0x26u: case 0x2Au: dw_skip_bytes(pos, end, 2u); break;
    case 0x13u: case 0x28u: case 0x2Cu: dw_skip_bytes(pos, end, 4u); break;
    case 0x14u: case 0x20u: dw_skip_bytes(pos, end, 8u); break;    // ref8 / ref_sig8
    case 0x19u: case 0x21u: break;                                 // flag_present / implicit_const
    case 0x1Eu: dw_skip_bytes(pos, end, 16u); break;               // data16
    case 0x27u: case 0x2Bu: dw_skip_bytes(pos, end, 3u); break;    // strx3 / addrx3
    default: break;
    }
}

static uint64_t dw_read_ref(const uint8_t *info, size_t *pos, size_t end, uint64_t form, uint8_t is64, size_t cu_start) {
    if (form == 0x11u) return cu_start + dw_read_u(info, pos, end, 1u);
    if (form == 0x12u) return cu_start + dw_read_u(info, pos, end, 2u);
    if (form == 0x13u) return cu_start + dw_read_u(info, pos, end, 4u);
    if (form == 0x14u) return cu_start + dw_read_u(info, pos, end, 8u);
    if (form == 0x15u) return cu_start + read_uleb128(info, pos, end);
    if (form == 0x10u) return dw_read_u(info, pos, end, is64 ? 8u : 4u);
    dw_skip_attr(info, pos, end, form, is64, 8u);
    return 0;
}

static uint64_t dw_read_val(const uint8_t *info, size_t *pos, size_t end, uint64_t form, int64_t imp_val, uint8_t is64, uint8_t addr_sz) {
    if (form == 0x21u) return (uint64_t)imp_val;
    if (form == 0x0Bu || form == 0x0Cu) return dw_read_u(info, pos, end, 1u);
    if (form == 0x05u) return dw_read_u(info, pos, end, 2u);
    if (form == 0x06u) return dw_read_u(info, pos, end, 4u);
    if (form == 0x07u) return dw_read_u(info, pos, end, 8u);
    if (form == 0x01u) return dw_read_u(info, pos, end, addr_sz);
    if (form == 0x0Fu) return read_uleb128(info, pos, end);
    if (form == 0x0Du) return (uint64_t)read_sleb128(info, pos, end);
    if (form == 0x18u || form == 0x0Au) { // DW_OP_plus_uconst in exprloc/block1
        uint64_t blen = (form == 0x18u) ? read_uleb128(info, pos, end) : dw_read_u(info, pos, end, 1u);
        size_t bend = (*pos <= end && blen <= end - *pos) ? *pos + (size_t)blen : end;
        uint64_t v = 0;
        if (*pos < bend && info[*pos] == 0x23u) { (*pos)++; v = read_uleb128(info, pos, bend); }
        *pos = bend;
        return v;
    }
    dw_skip_attr(info, pos, end, form, is64, addr_sz);
    return 0;
}

static const dw_type_rec *dw_find_type(const dw_type_rec *types, uint32_t n_types, uint32_t off) {
    if (off == 0) return NULL;
    for (uint32_t i = 0; i < n_types; i++) {
        if (types[i].cu_off == off) return &types[i];
    }
    return NULL;
}

static void dw_format_type(const dw_type_rec *types, uint32_t n_types, uint32_t off, char *out, size_t cap, int depth) {
    if (!out || cap == 0) return;
    if (off == 0 || depth > 8) { dw_copy_cstr(out, cap, "void", 4); return; }
    const dw_type_rec *t = dw_find_type(types, n_types, off);
    if (!t) { dw_copy_cstr(out, cap, "uint64_t", 8); return; }
    if (t->tag_kind == 2) { // pointer
        char inner[64];
        dw_format_type(types, n_types, t->ref_off, inner, sizeof(inner), depth + 1);
        bd_strbuf sb;
        bd_sb_init_fixed(&sb, out, cap);
        bd_sb_append(&sb, inner, 0);
        bd_sb_append(&sb, " *", 0);
        out[sb.len < cap ? sb.len : cap - 1] = '\0';
        return;
    }
    if (t->tag_kind == 3) { // const
        char inner[64];
        dw_format_type(types, n_types, t->ref_off, inner, sizeof(inner), depth + 1);
        bd_strbuf sb;
        bd_sb_init_fixed(&sb, out, cap);
        bd_sb_append(&sb, "const ", 0);
        bd_sb_append(&sb, inner, 0);
        out[sb.len < cap ? sb.len : cap - 1] = '\0';
        return;
    }
    if (t->name[0]) {
        dw_copy_cstr(out, cap, t->name, strlen(t->name));
        return;
    }
    if (t->ref_off) {
        dw_format_type(types, n_types, t->ref_off, out, cap, depth + 1);
        return;
    }
    bd_strbuf sb;
    bd_sb_init_fixed(&sb, out, cap);
    bd_sb_append(&sb, "uint", 0);
    bd_sb_u64(&sb, t->byte_size ? (uint64_t)t->byte_size * 8u : 64u, 0);
    bd_sb_append(&sb, "_t", 0);
    out[sb.len < cap ? sb.len : cap - 1] = '\0';
}

static uint32_t dw_parse_abbrevs(const uint8_t *ab, size_t ab_len, size_t off, dw_abbrev *out, uint32_t cap) {
    uint32_t n = 0;
    size_t p = off;
    while (p < ab_len && n < cap) {
        uint64_t code = read_uleb128(ab, &p, ab_len);
        if (code == 0) break;
        uint64_t tag = read_uleb128(ab, &p, ab_len);
        if (p >= ab_len) break;
        uint8_t has_ch = ab[p++];
        dw_abbrev *a = &out[n++];
        a->code = code;
        a->tag = tag;
        a->has_children = has_ch;
        a->n_attrs = 0;
        while (p < ab_len) {
            uint64_t an = read_uleb128(ab, &p, ab_len);
            uint64_t af = read_uleb128(ab, &p, ab_len);
            int64_t iv = 0;
            if (af == 0x21u) iv = read_sleb128(ab, &p, ab_len);
            if (an == 0 && af == 0) break;
            if (a->n_attrs < DW_MAX_ATTRS) {
                a->attrs[a->n_attrs++] = (dw_attr_spec){ an, af, iv };
            }
        }
    }
    return n;
}

static const dw_abbrev *dw_find_abbrev(const dw_abbrev *arr, uint32_t n, uint64_t code) {
    for (uint32_t i = 0; i < n; i++) if (arr[i].code == code) return &arr[i];
    return NULL;
}

int32_t bd_api_parse_dwarf_types(
    const uint8_t *info_data, size_t info_len,
    const uint8_t *abbrev_data, size_t abbrev_len,
    const uint8_t *str_data, size_t str_len,
    const uint8_t *line_str_data, size_t line_str_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (!out_buf || out_cap < 32) return BD_ERR_BUF_SMALL;
    if (out_len) *out_len = 0;
    if (!info_data || info_len < 12 || !abbrev_data || abbrev_len < 4) {
        const char *empty = "{\"structs\":[],\"subprograms\":[],\"types_count\":0}\n";
        size_t el = strlen(empty);
        if (el > out_cap) return BD_ERR_BUF_SMALL;
        memcpy(out_buf, empty, el);
        if (out_len) *out_len = el;
        return BD_OK;
    }

    dw_abbrev *abbrevs = (dw_abbrev *)calloc(DW_MAX_ABBREV, sizeof(dw_abbrev));
    dw_type_rec *types = (dw_type_rec *)calloc(DW_MAX_TYPES, sizeof(dw_type_rec));
    dw_struct_rec *structs = (dw_struct_rec *)calloc(DW_MAX_STRUCTS, sizeof(dw_struct_rec));
    dw_field_rec *fields = (dw_field_rec *)calloc(DW_MAX_FIELDS, sizeof(dw_field_rec));
    dw_func_rec *funcs = (dw_func_rec *)calloc(DW_MAX_FUNCS, sizeof(dw_func_rec));
    dw_param_rec *params = (dw_param_rec *)calloc(DW_MAX_PARAMS, sizeof(dw_param_rec));
    if (!abbrevs || !types || !structs || !fields || !funcs || !params) {
        free(abbrevs); free(types); free(structs); free(fields); free(funcs); free(params);
        return BD_ERR_OOM;
    }

    uint32_t n_types = 0, n_structs = 0, n_fields = 0, n_funcs = 0, n_params = 0;
    size_t pos = 0;
    while (pos + 11 < info_len) {
        size_t cu_start = pos;
        uint64_t ulen = dw_read_u(info_data, &pos, info_len, 4u);
        uint8_t is64 = 0;
        if (ulen == 0xFFFFFFFFu) {
            is64 = 1;
            ulen = dw_read_u(info_data, &pos, info_len, 8u);
        }
        size_t cu_end = (ulen <= info_len - pos) ? pos + (size_t)ulen : info_len;
        if (pos + 7 > cu_end) { pos = cu_end; continue; }
        uint16_t ver = (uint16_t)dw_read_u(info_data, &pos, cu_end, 2u);
        uint64_t ab_off = 0;
        uint8_t addr_sz = 8;
        if (ver >= 5) {
            (void)dw_read_u(info_data, &pos, cu_end, 1u); // unit_type
            addr_sz = (uint8_t)dw_read_u(info_data, &pos, cu_end, 1u);
            ab_off = dw_read_u(info_data, &pos, cu_end, is64 ? 8u : 4u);
        } else {
            ab_off = dw_read_u(info_data, &pos, cu_end, is64 ? 8u : 4u);
            addr_sz = (uint8_t)dw_read_u(info_data, &pos, cu_end, 1u);
        }
        if (addr_sz != 4 && addr_sz != 8) addr_sz = 8;
        if (ab_off >= abbrev_len) { pos = cu_end; continue; }

        uint32_t n_ab = dw_parse_abbrevs(abbrev_data, abbrev_len, (size_t)ab_off, abbrevs, DW_MAX_ABBREV);
        int32_t depth = 0;
        int32_t struct_stack[16];
        int32_t func_stack[16];
        for (int k = 0; k < 16; k++) { struct_stack[k] = -1; func_stack[k] = -1; }

        while (pos < cu_end) {
            size_t die_off = pos;
            uint64_t acode = read_uleb128(info_data, &pos, cu_end);
            if (acode == 0) {
                if (depth > 0) {
                    if (depth < 16) { struct_stack[depth] = -1; func_stack[depth] = -1; }
                    depth--;
                }
                continue;
            }
            const dw_abbrev *ab = dw_find_abbrev(abbrevs, n_ab, acode);
            if (!ab) break;

            const char *name_p = NULL;
            size_t name_l = 0;
            uint64_t type_ref = 0, byte_sz = 0, member_loc = 0, low_pc = 0;
            uint8_t is_decl = 0;

            for (uint16_t ai = 0; ai < ab->n_attrs; ai++) {
                uint64_t an = ab->attrs[ai].name;
                uint64_t af = ab->attrs[ai].form;
                int64_t iv = ab->attrs[ai].imp_val;
                if (an == 0x03u) { // DW_AT_name
                    size_t saved = pos;
                    size_t tl = 0;
                    const char *tp = dw_read_str_any(info_data, &pos, cu_end, af, is64, str_data, str_len, line_str_data, line_str_len, &tl);
                    if (tp) { name_p = tp; name_l = tl; }
                    else { pos = saved; dw_skip_attr(info_data, &pos, cu_end, af, is64, addr_sz); }
                } else if (an == 0x49u) { // DW_AT_type
                    type_ref = dw_read_ref(info_data, &pos, cu_end, af, is64, cu_start);
                } else if (an == 0x0Bu) { // DW_AT_byte_size
                    byte_sz = dw_read_val(info_data, &pos, cu_end, af, iv, is64, addr_sz);
                } else if (an == 0x38u) { // DW_AT_data_member_location
                    member_loc = dw_read_val(info_data, &pos, cu_end, af, iv, is64, addr_sz);
                } else if (an == 0x11u) { // DW_AT_low_pc
                    low_pc = dw_read_val(info_data, &pos, cu_end, af, iv, is64, addr_sz);
                } else if (an == 0x3Cu) { // DW_AT_declaration
                    is_decl = (af == 0x19u) ? 1u : (uint8_t)(dw_read_val(info_data, &pos, cu_end, af, iv, is64, addr_sz) != 0);
                } else {
                    dw_skip_attr(info_data, &pos, cu_end, af, is64, addr_sz);
                }
            }

            uint8_t tkind = 0;
            if (ab->tag == 0x24u) tkind = 1; // base_type
            else if (ab->tag == 0x0Fu) tkind = 2; // pointer_type
            else if (ab->tag == 0x26u) tkind = 3; // const_type
            else if (ab->tag == 0x13u) tkind = 4; // structure_type
            else if (ab->tag == 0x16u) tkind = 5; // typedef
            else if (ab->tag == 0x01u) tkind = 6; // array_type
            else if (ab->tag == 0x04u) tkind = 7; // enumeration_type
            else if (ab->tag == 0x17u) tkind = 8; // union_type

            if (tkind && n_types < DW_MAX_TYPES) {
                dw_type_rec *tr = &types[n_types++];
                tr->cu_off = (uint32_t)die_off;
                tr->ref_off = (uint32_t)type_ref;
                tr->byte_size = (uint32_t)byte_sz;
                tr->tag_kind = tkind;
                dw_copy_cstr(tr->name, sizeof(tr->name), name_p, name_l);
            }

            int32_t cur_struct_idx = -1;
            int32_t cur_func_idx = -1;
            if (ab->tag == 0x13u && !is_decl && n_structs < DW_MAX_STRUCTS) {
                dw_struct_rec *sr = &structs[n_structs];
                sr->die_off = (uint32_t)die_off;
                sr->size = (uint32_t)byte_sz;
                sr->f_start = n_fields;
                sr->f_count = 0;
                dw_copy_cstr(sr->name, sizeof(sr->name), name_p, name_l);
                cur_struct_idx = (int32_t)n_structs++;
            } else if (ab->tag == 0x0Du && depth > 0 && depth < 16 && struct_stack[depth] >= 0 && n_fields < DW_MAX_FIELDS) {
                dw_struct_rec *sr = &structs[struct_stack[depth]];
                if (sr->f_start + sr->f_count == n_fields) {
                    dw_field_rec *fr = &fields[n_fields++];
                    fr->type_off = (uint32_t)type_ref;
                    fr->offset = (uint32_t)member_loc;
                    dw_copy_cstr(fr->name, sizeof(fr->name), name_p, name_l);
                    sr->f_count++;
                }
            } else if (ab->tag == 0x2Eu && !is_decl && low_pc != 0 && name_p && name_l > 0 && n_funcs < DW_MAX_FUNCS) {
                dw_func_rec *fn = &funcs[n_funcs];
                fn->low_pc = low_pc;
                fn->ret_type_off = (uint32_t)type_ref;
                fn->p_start = n_params;
                fn->p_count = 0;
                dw_copy_cstr(fn->name, sizeof(fn->name), name_p, name_l);
                cur_func_idx = (int32_t)n_funcs++;
            } else if (ab->tag == 0x05u && depth > 0 && depth < 16 && func_stack[depth] >= 0 && n_params < DW_MAX_PARAMS) {
                dw_func_rec *fn = &funcs[func_stack[depth]];
                if (fn->p_start + fn->p_count == n_params) {
                    dw_param_rec *pr = &params[n_params++];
                    pr->type_off = (uint32_t)type_ref;
                    dw_copy_cstr(pr->name, sizeof(pr->name), name_p, name_l);
                    fn->p_count++;
                }
            }

            if (ab->has_children) {
                depth++;
                if (depth < 16) {
                    struct_stack[depth] = cur_struct_idx;
                    func_stack[depth] = cur_func_idx;
                }
            }
        }
        pos = cu_end;
    }

    // Backfill anonymous struct names from typedef pointing to them (e.g. `typedef struct { ... } Packet;`)
    for (uint32_t i = 0; i < n_types; i++) {
        if (types[i].tag_kind == 5 && types[i].name[0] && types[i].ref_off) {
            for (uint32_t s = 0; s < n_structs; s++) {
                if (structs[s].die_off == types[i].ref_off && !structs[s].name[0]) {
                    dw_copy_cstr(structs[s].name, sizeof(structs[s].name), types[i].name, strlen(types[i].name));
                    for (uint32_t t = 0; t < n_types; t++) {
                        if (types[t].cu_off == structs[s].die_off) {
                            dw_copy_cstr(types[t].name, sizeof(types[t].name), types[i].name, strlen(types[i].name));
                        }
                    }
                }
            }
        }
    }

    bd_strbuf sb;
    bd_sb_init_fixed(&sb, (char *)out_buf, out_cap);
    bd_sb_append(&sb, "{\"structs\":[", 0);
    uint32_t em_s = 0;
    for (uint32_t s = 0; s < n_structs; s++) {
        if (!structs[s].name[0] || structs[s].f_count == 0) continue;
        if (em_s++ > 0) bd_sb_putc(&sb, ',', 0);
        bd_sb_append(&sb, "{\"name\":", 0);
        bd_sb_json_escaped(&sb, structs[s].name, strlen(structs[s].name), 0);
        bd_sb_append(&sb, ",\"size\":", 0);
        bd_sb_u64(&sb, structs[s].size, 0);
        bd_sb_append(&sb, ",\"fields\":[", 0);
        for (uint32_t fi = 0; fi < structs[s].f_count; fi++) {
            const dw_field_rec *fr = &fields[structs[s].f_start + fi];
            char tbuf[96];
            dw_format_type(types, n_types, fr->type_off, tbuf, sizeof(tbuf), 0);
            if (fi > 0) bd_sb_putc(&sb, ',', 0);
            bd_sb_append(&sb, "{\"name\":", 0);
            bd_sb_json_escaped(&sb, fr->name, strlen(fr->name), 0);
            bd_sb_append(&sb, ",\"type\":", 0);
            bd_sb_json_escaped(&sb, tbuf, strlen(tbuf), 0);
            bd_sb_append(&sb, ",\"offset\":", 0);
            bd_sb_u64(&sb, fr->offset, 0);
            bd_sb_putc(&sb, '}', 0);
        }
        bd_sb_append(&sb, "]}", 0);
    }
    bd_sb_append(&sb, "],\"subprograms\":[", 0);
    for (uint32_t f = 0; f < n_funcs; f++) {
        const dw_func_rec *fn = &funcs[f];
        char rbuf[96];
        dw_format_type(types, n_types, fn->ret_type_off, rbuf, sizeof(rbuf), 0);
        if (f > 0) bd_sb_putc(&sb, ',', 0);
        bd_sb_append(&sb, "{\"name\":", 0);
        bd_sb_json_escaped(&sb, fn->name, strlen(fn->name), 0);
        bd_sb_append(&sb, ",\"addr\":\"", 0);
        bd_sb_hex(&sb, fn->low_pc, 0);
        bd_sb_append(&sb, "\",\"ret\":", 0);
        bd_sb_json_escaped(&sb, rbuf, strlen(rbuf), 0);
        bd_sb_append(&sb, ",\"params\":[", 0);
        for (uint32_t pi = 0; pi < fn->p_count; pi++) {
            const dw_param_rec *pr = &params[fn->p_start + pi];
            char pbuf[96];
            dw_format_type(types, n_types, pr->type_off, pbuf, sizeof(pbuf), 0);
            if (pi > 0) bd_sb_putc(&sb, ',', 0);
            bd_sb_append(&sb, "{\"name\":", 0);
            bd_sb_json_escaped(&sb, pr->name, strlen(pr->name), 0);
            bd_sb_append(&sb, ",\"type\":", 0);
            bd_sb_json_escaped(&sb, pbuf, strlen(pbuf), 0);
            bd_sb_putc(&sb, '}', 0);
        }
        bd_sb_append(&sb, "]}", 0);
    }
    bd_sb_append(&sb, "],\"types_count\":", 0);
    bd_sb_u64(&sb, n_types, 0);
    bd_sb_append(&sb, "}\n", 0);

    free(abbrevs); free(types); free(structs); free(fields); free(funcs); free(params);
    if (sb.overflow) return BD_ERR_BUF_SMALL;
    if (out_len) *out_len = sb.len;
    return BD_OK;
}

// -----------------------------------------------------------------------------
// 7. Windows PDB (MSF v7.00 + CodeView S_PUB32/S_GPROC32/S_LPROC32) -> JSON
// -----------------------------------------------------------------------------

static uint32_t pdb_u32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4); return v;
}
static uint16_t pdb_u16(const uint8_t *p) {
    uint16_t v; memcpy(&v, p, 2); return v;
}

static uint8_t *pdb_read_stream(
    const uint8_t *pdb, size_t pdb_len,
    uint32_t blk_sz, const uint32_t *blocks, uint32_t n_blocks, uint32_t stream_sz
) {
    if (stream_sz == 0 || stream_sz > (32u << 20)) return NULL;
    uint8_t *buf = (uint8_t *)malloc(stream_sz);
    if (!buf) return NULL;
    uint32_t copied = 0;
    for (uint32_t i = 0; i < n_blocks && copied < stream_sz; i++) {
        uint64_t off = (uint64_t)blocks[i] * blk_sz;
        if (off >= pdb_len) { free(buf); return NULL; }
        uint32_t take = stream_sz - copied;
        if (take > blk_sz) take = blk_sz;
        if (off + take > pdb_len) take = (uint32_t)(pdb_len - off);
        memcpy(buf + copied, pdb + off, take);
        copied += take;
    }
    if (copied < stream_sz) { free(buf); return NULL; }
    return buf;
}

int32_t bd_api_parse_pdb(
    const uint8_t *pdb, size_t pdb_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    static const char MSF7_MAGIC[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0\0";
    if (!out_buf || out_cap < 32) return BD_ERR_BUF_SMALL;
    if (out_len) *out_len = 0;
    if (!pdb || pdb_len < 56 || memcmp(pdb, MSF7_MAGIC, 32) != 0) {
        return BD_ERR_INVALID;
    }
    uint32_t blk_sz = pdb_u32(pdb + 32);
    uint32_t dir_sz = pdb_u32(pdb + 44);
    uint32_t blk_map_blk = pdb_u32(pdb + 52);
    if ((blk_sz != 512 && blk_sz != 1024 && blk_sz != 2048 && blk_sz != 4096) || dir_sz < 8 || dir_sz > (16u << 20)) {
        return BD_ERR_INVALID;
    }
    uint64_t map_off = (uint64_t)blk_map_blk * blk_sz;
    uint32_t n_dir_blks = (uint32_t)(((uint64_t)dir_sz + blk_sz - 1u) / blk_sz);
    if (map_off > pdb_len || (uint64_t)n_dir_blks * 4u > pdb_len - map_off) return BD_ERR_INVALID;

    uint32_t *dir_blks = (uint32_t *)malloc(n_dir_blks * 4u);
    if (!dir_blks) return BD_ERR_OOM;
    for (uint32_t i = 0; i < n_dir_blks; i++) dir_blks[i] = pdb_u32(pdb + map_off + i * 4u);
    uint8_t *dir = pdb_read_stream(pdb, pdb_len, blk_sz, dir_blks, n_dir_blks, dir_sz);
    free(dir_blks);
    if (!dir) return BD_ERR_INVALID;

    uint32_t n_streams = pdb_u32(dir);
    if (4u + (uint64_t)n_streams * 4u > dir_sz) { free(dir); return BD_ERR_INVALID; }
    size_t pos = 4u + (size_t)n_streams * 4u;

    bd_strbuf sb;
    bd_sb_init_fixed(&sb, (char *)out_buf, out_cap);
    bd_sb_append(&sb, "{\"msf_version\":\"7.00\",\"block_size\":", 0);
    bd_sb_u64(&sb, blk_sz, 0);
    bd_sb_append(&sb, ",\"streams\":", 0);
    bd_sb_u64(&sb, n_streams, 0);
    bd_sb_append(&sb, ",\"symbols\":[", 0);
    uint32_t em = 0;

    // Scan CodeView symbol records in stream 4+ (and DBI sym stream if referenced)
    uint32_t max_streams = n_streams < 64u ? n_streams : 64u;
    for (uint32_t si = 0; si < max_streams; si++) {
        uint32_t ssz = pdb_u32(dir + 4u + si * 4u);
        if (ssz == 0 || ssz == 0xFFFFFFFFu) continue;
        uint64_t nb = ((uint64_t)ssz + (uint64_t)blk_sz - 1u) / (uint64_t)blk_sz;
        if (nb > (uint64_t)(dir_sz - pos) / 4u) { free(dir); return BD_ERR_INVALID; }
        if (si >= 4 && ssz <= (8u << 20)) {
            uint32_t *sb_arr = (uint32_t *)malloc((size_t)nb * 4u);
            if (sb_arr) {
                for (uint32_t k = 0; k < (uint32_t)nb; k++) sb_arr[k] = pdb_u32(dir + pos + k * 4u);
                uint8_t *sdata = pdb_read_stream(pdb, pdb_len, blk_sz, sb_arr, (uint32_t)nb, ssz);
                free(sb_arr);
                if (sdata) {
                    size_t rp = 0;
                    while (rp + 4 <= ssz && em < 4096u) {
                        uint16_t rlen = pdb_u16(sdata + rp);
                        uint16_t rtyp = pdb_u16(sdata + rp + 2);
                        if (rlen < 2 || rp + 2 + rlen > ssz) break;
                        const uint8_t *rec = sdata + rp + 4;
                        size_t rec_len = rlen - 2;
                        if (rtyp == 0x110Eu && rec_len > 10) { // S_PUB32
                            uint32_t off = pdb_u32(rec + 4);
                            uint16_t seg = pdb_u16(rec + 8);
                            const char *nm = (const char *)(rec + 10);
                            size_t nl = 0;
                            while (10 + nl < rec_len && nm[nl] != '\0' && nl < 128) nl++;
                            if (nl > 0 && nm[0] >= 0x20 && nm[0] <= 0x7E) {
                                if (em++ > 0) bd_sb_putc(&sb, ',', 0);
                                bd_sb_append(&sb, "{\"kind\":\"pub32\",\"seg\":", 0);
                                bd_sb_u64(&sb, seg, 0);
                                bd_sb_append(&sb, ",\"offset\":\"", 0);
                                bd_sb_hex(&sb, off, 0);
                                bd_sb_append(&sb, "\",\"name\":", 0);
                                bd_sb_json_escaped(&sb, nm, nl, 0);
                                bd_sb_putc(&sb, '}', 0);
                            }
                        } else if ((rtyp == 0x110Fu || rtyp == 0x1110u) && rec_len > 35) { // S_LPROC32 / S_GPROC32
                            uint32_t off = pdb_u32(rec + 28);
                            uint16_t seg = pdb_u16(rec + 32);
                            const char *nm = (const char *)(rec + 35);
                            size_t nl = 0;
                            while (35 + nl < rec_len && nm[nl] != '\0' && nl < 128) nl++;
                            if (nl > 0 && nm[0] >= 0x20 && nm[0] <= 0x7E) {
                                if (em++ > 0) bd_sb_putc(&sb, ',', 0);
                                bd_sb_append(&sb, "{\"kind\":\"proc32\",\"seg\":", 0);
                                bd_sb_u64(&sb, seg, 0);
                                bd_sb_append(&sb, ",\"offset\":\"", 0);
                                bd_sb_hex(&sb, off, 0);
                                bd_sb_append(&sb, "\",\"name\":", 0);
                                bd_sb_json_escaped(&sb, nm, nl, 0);
                                bd_sb_putc(&sb, '}', 0);
                            }
                        }
                        rp += (size_t)rlen + 2;
                    }
                    free(sdata);
                }
            }
        }
        pos += (size_t)nb * 4u;
    }
    free(dir);
    bd_sb_append(&sb, "]}\n", 0);
    if (sb.overflow) return BD_ERR_BUF_SMALL;
    if (out_len) *out_len = sb.len;
    return BD_OK;
}
