#include "bd_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// -----------------------------------------------------------------------------
// Shared naming helpers
// -----------------------------------------------------------------------------

static const char *ir_op_name(uint8_t kind) {
    switch (kind) {
    case BD_IR_NOP: return "nop";
    case BD_IR_COPY: return "copy";
    case BD_IR_CONST: return "const";
    case BD_IR_LOAD: return "load";
    case BD_IR_STORE: return "store";
    case BD_IR_ZEXT: return "zext";
    case BD_IR_SEXT: return "sext";
    case BD_IR_TRUNC: return "trunc";
    case BD_IR_ADD: return "add";
    case BD_IR_SUB: return "sub";
    case BD_IR_MUL: return "mul";
    case BD_IR_IMUL: return "imul";
    case BD_IR_UDIV: return "udiv";
    case BD_IR_SDIV: return "sdiv";
    case BD_IR_UREM: return "urem";
    case BD_IR_SREM: return "srem";
    case BD_IR_AND: return "and";
    case BD_IR_OR: return "or";
    case BD_IR_XOR: return "xor";
    case BD_IR_NOT: return "not";
    case BD_IR_NEG: return "neg";
    case BD_IR_SHL: return "shl";
    case BD_IR_SHR: return "shr";
    case BD_IR_SAR: return "sar";
    case BD_IR_ROL: return "rol";
    case BD_IR_ROR: return "ror";
    case BD_IR_EQ: return "eq";
    case BD_IR_NE: return "ne";
    case BD_IR_SLT: return "slt";
    case BD_IR_SLE: return "sle";
    case BD_IR_ULT: return "ult";
    case BD_IR_ULE: return "ule";
    case BD_IR_SELECT: return "select";
    case BD_IR_FADD: return "fadd";
    case BD_IR_FSUB: return "fsub";
    case BD_IR_FMUL: return "fmul";
    case BD_IR_FDIV: return "fdiv";
    case BD_IR_FCMP_LT: return "fcmp_lt";
    case BD_IR_FCMP_EQ: return "fcmp_eq";
    case BD_IR_FNEG: return "fneg";
    case BD_IR_FCVT: return "fcvt";
    case BD_IR_PHI: return "phi";
    case BD_IR_CALL: return "call";
    case BD_IR_CALLIND: return "callind";
    case BD_IR_BR: return "br";
    case BD_IR_CBRANCH: return "cbranch";
    case BD_IR_SWITCH: return "switch";
    case BD_IR_RET: return "ret";
    case BD_IR_TRAP: return "trap";
    case BD_IR_SYSCALL: return "syscall";
    case BD_IR_STACK_ADDR: return "stack_addr";
    case BD_IR_GLOBAL_ADDR: return "global_addr";
    case BD_IR_ARG_IN: return "arg_in";
    case BD_IR_BSWAP: return "bswap";
    case BD_IR_POPCNT: return "popcnt";
    case BD_IR_BSF: return "bsf";
    case BD_IR_BSR: return "bsr";
    case BD_IR_MEMCPY: return "memcpy";
    case BD_IR_MEMSET: return "memset";
    default: return "?";
    }
}

static inline void emit_c_type(bd_strbuf *sb, uint8_t sz, int is_signed, int heap) {
    if (sz == 8) {
        if (is_signed) bd_sb_lit_raw(sb, "int64_t", heap);
        else bd_sb_lit_raw(sb, "uint64_t", heap);
    } else if (sz == 4) {
        if (is_signed) bd_sb_lit_raw(sb, "int32_t", heap);
        else bd_sb_lit_raw(sb, "uint32_t", heap);
    } else if (sz == 1) {
        if (is_signed) bd_sb_lit_raw(sb, "int8_t", heap);
        else bd_sb_lit_raw(sb, "uint8_t", heap);
    } else if (sz == 2) {
        if (is_signed) bd_sb_lit_raw(sb, "int16_t", heap);
        else bd_sb_lit_raw(sb, "uint16_t", heap);
    } else if (sz == 0) {
        bd_sb_lit_raw(sb, "void", heap);
    } else {
        bd_sb_lit_raw(sb, "uint128_t", heap);
    }
}

static inline void emit_cstr_fast(bd_strbuf *sb, const char *s, int heap) {
    if (!s) return;
    bd_sb_append_n_raw(sb, s, strlen(s), heap);
}

static inline void emit_indent(bd_strbuf *sb, int indent, int heap) {
    static const char SPACES[64] =
        "                                                                ";
    int need = indent * 4;
    if (__builtin_expect(need <= 64, 1)) {
        if (need > 0) bd_sb_append_n_raw(sb, SPACES, (size_t)need, heap);
        return;
    }
    while (need > 0) {
        int chunk = need > 64 ? 64 : need;
        bd_sb_append_n_raw(sb, SPACES, (size_t)chunk, heap);
        need -= chunk;
    }
}

static void emit_func_name(const bd_func *f, const bd_image *img, uint64_t addr, bd_strbuf *sb, int heap) {
    (void)f;
    const bd_sym_entry *sym = img ? bd_img_find_sym(img, addr) : NULL;
    if (sym && sym->name && sym->name_len) {
        if (sym->name_len >= 2 && sym->name[0] == '_' && sym->name[1] == 'Z') {
            char dmb[256];
            size_t dlen = 0;
            if (bd_demangle_str(sym->name, sym->name_len, dmb, sizeof(dmb), &dlen)) {
                bd_sb_append_n_raw(sb, dmb, dlen, heap);
                return;
            }
        }
        bd_sb_append_n_raw(sb, sym->name, sym->name_len, heap);
    } else {
        bd_sb_lit_raw(sb, "sub_", heap);
        static const char HEX[] = "0123456789abcdef";
        char tmp[16];
        int i = 0;
        uint64_t v = addr;
        if (v == 0) tmp[i++] = '0';
        while (v > 0 && i < 16) { tmp[i++] = HEX[v & 0xFu]; v >>= 4; }
        char out[16];
        for (int j = 0; j < i; j++) out[j] = tmp[i - 1 - j];
        bd_sb_append_n_raw(sb, out, (size_t)i, heap);
    }
}

static void emit_val_ref(const bd_func *f, const bd_image *img, uint32_t vid,
                         int depth, int invert_cmp, bd_strbuf *sb, int heap);

static inline int is_non_inline_kind(uint8_t kind) {
    return kind == BD_IR_PHI || kind == BD_IR_CALL || kind == BD_IR_CALLIND ||
           kind == BD_IR_SYSCALL || kind == BD_IR_ARG_IN || kind == BD_IR_STORE ||
           kind == BD_IR_BR || kind == BD_IR_CBRANCH || kind == BD_IR_RET ||
           kind == BD_IR_SWITCH || kind == BD_IR_TRAP ||
           kind == BD_IR_MEMCPY || kind == BD_IR_MEMSET;
}

static inline int is_inlineable_op(const bd_func *f, const bd_op *op) {
    if (!op || (op->flags & BD_OP_DEAD) || is_non_inline_kind(op->kind)) return 0;
    if (op->out == BD_VAL_NONE || op->out >= f->n_vals) return 0;
    return f->vals[op->out].var_id == BD_VAL_NONE;
}

static inline void emit_bin_op_sym(bd_strbuf *sb, uint8_t kind, int invert, int heap) {
    if (invert) {
        switch (kind) {
        case BD_IR_EQ:  bd_sb_lit_raw(sb, " != ", heap); return;
        case BD_IR_NE:  bd_sb_lit_raw(sb, " == ", heap); return;
        case BD_IR_SLT:
        case BD_IR_ULT: bd_sb_lit_raw(sb, " >= ", heap); return;
        case BD_IR_SLE:
        case BD_IR_ULE: bd_sb_lit_raw(sb, " > ", heap);  return;
        default: break;
        }
    }
    switch (kind) {
    case BD_IR_ADD:  case BD_IR_FADD: bd_sb_lit_raw(sb, " + ", heap); return;
    case BD_IR_SUB:  case BD_IR_FSUB: bd_sb_lit_raw(sb, " - ", heap); return;
    case BD_IR_MUL:  case BD_IR_IMUL: case BD_IR_FMUL: bd_sb_lit_raw(sb, " * ", heap); return;
    case BD_IR_UDIV: case BD_IR_SDIV: case BD_IR_FDIV: bd_sb_lit_raw(sb, " / ", heap); return;
    case BD_IR_UREM: case BD_IR_SREM: bd_sb_lit_raw(sb, " % ", heap); return;
    case BD_IR_AND:  bd_sb_lit_raw(sb, " & ", heap); return;
    case BD_IR_OR:   bd_sb_lit_raw(sb, " | ", heap); return;
    case BD_IR_XOR:  bd_sb_lit_raw(sb, " ^ ", heap); return;
    case BD_IR_SHL:  bd_sb_lit_raw(sb, " << ", heap); return;
    case BD_IR_SHR:  case BD_IR_SAR: bd_sb_lit_raw(sb, " >> ", heap); return;
    case BD_IR_EQ:   bd_sb_lit_raw(sb, " == ", heap); return;
    case BD_IR_NE:   bd_sb_lit_raw(sb, " != ", heap); return;
    case BD_IR_SLT:  case BD_IR_ULT: bd_sb_lit_raw(sb, " < ", heap); return;
    case BD_IR_SLE:  case BD_IR_ULE: bd_sb_lit_raw(sb, " <= ", heap); return;
    default: bd_sb_lit_raw(sb, " ? ", heap); return;
    }
}

static void emit_cstr_literal(const char *s, size_t len, bd_strbuf *sb, int heap) {
    bd_sb_json_escaped(sb, s, len > 96 ? 96 : len, heap);
}

static void emit_global_addr(const bd_image *img, uint64_t addr, bd_strbuf *sb, int heap) {
    if (addr == 0xFFFFFFFFFF000028ull) {
        bd_sb_lit_raw(sb, "__stack_chk_guard", heap);
        return;
    }
    char cbuf[128];
    size_t clen = 0;
    if (img && bd_img_read_cstr(img, addr, cbuf, sizeof(cbuf), &clen) && clen >= 2) {
        emit_cstr_literal(cbuf, clen, sb, heap);
        return;
    }
    const bd_sym_entry *sym = img ? bd_img_find_sym(img, addr) : NULL;
    if (sym && sym->name && sym->name_len) {
        bd_sb_putc_raw(sb, '&', heap);
        if (sym->name_len >= 2 && sym->name[0] == '_' && sym->name[1] == 'Z') {
            char dmb[256]; size_t dlen = 0;
            if (bd_demangle_str(sym->name, sym->name_len, dmb, sizeof(dmb), &dlen)) {
                bd_sb_append_n_raw(sb, dmb, dlen, heap);
                return;
            }
        }
        bd_sb_append_n_raw(sb, sym->name, sym->name_len, heap);
        return;
    }
    bd_sb_lit_raw(sb, "DAT_", heap);
    bd_sb_hex(sb, addr, heap);
}

static _Thread_local uint8_t *g_emit_used_vars = NULL;
static _Thread_local uint32_t g_emit_used_vars_n = 0;
static _Thread_local uint8_t *g_goto_targets = NULL;
static _Thread_local uint32_t g_goto_targets_n = 0;
static _Thread_local int32_t g_param_struct[8] = { -1,-1,-1,-1,-1,-1,-1,-1 };
static _Thread_local bd_ctx *g_emit_ctx = NULL;

static inline void mark_var_used(uint32_t var_id);

static const bd_local_var *find_and_mark_slot_var(const bd_func *f, int32_t off) {
    const bd_ctx *cctx = g_emit_ctx;
    if (f->n_slots >= 8u && cctx && cctx->slot_ht_idx && cctx->slot_ht_cap > 0) {
        uint32_t mask = cctx->slot_ht_cap - 1u;
        uint32_t h = ((uint32_t)off * 2654435761u) & mask;
        uint32_t ent;
        while ((ent = cctx->slot_ht_idx[h]) != 0) {
            uint32_t idx = ent - 1u;
            if (f->slots[idx].offset == off) {
                uint32_t vid = f->slots[idx].var_id;
                if (vid < f->n_vars) {
                    mark_var_used(vid);
                    return &f->vars[vid];
                }
                return NULL;
            }
            h = (h + 1u) & mask;
        }
        return NULL;
    }
    for (uint32_t i = 0; i < f->n_slots; i++) {
        if (f->slots[i].offset == off) {
            uint32_t vid = f->slots[i].var_id;
            if (vid < f->n_vars) {
                mark_var_used(vid);
                return &f->vars[vid];
            }
            return NULL;
        }
    }
    return NULL;
}

static int count_sig_params(const char *sig, size_t len);

static int lookup_known_libc_arity(const char *name, uint32_t len) {
    struct kn { const char *s; uint8_t len; int8_t n; };
    #define KN(str, ar) { str, (uint8_t)(sizeof(str) - 1u), (ar) }
    static const struct kn TAB[] = {
        KN("abort", 0), KN("__stack_chk_fail", 0), KN("exit", 1), KN("_exit", 1),
        KN("puts", 1), KN("putchar", 1), KN("strlen", 1), KN("malloc", 1),
        KN("free", 1), KN("getenv", 1), KN("atoi", 1), KN("atol", 1),
        KN("strcmp", 2), KN("strcpy", 2), KN("strcat", 2), KN("strchr", 2),
        KN("strstr", 2), KN("calloc", 2), KN("realloc", 2), KN("fopen", 2),
        KN("fputs", 2), KN("fclose", 1), KN("strncmp", 3), KN("strncpy", 3),
        KN("memcpy", 3), KN("memmove", 3), KN("memset", 3), KN("memcmp", 3),
        KN("read", 3), KN("write", 3), KN("fread", 4), KN("fwrite", 4),
        KN("__printf_chk", -1), KN("printf", -1), KN("fprintf", -1),
        KN("sprintf", -1), KN("snprintf", -1), KN("scanf", -1),
    };
    #undef KN
    for (size_t i = 0; i < sizeof(TAB) / sizeof(TAB[0]); i++) {
        if (TAB[i].len == len && memcmp(name, TAB[i].s, TAB[i].len) == 0) return TAB[i].n;
    }
    return -2; // unknown
}

static int x64_arg_idx(uint32_t cc, uint16_t reg) {
    if (cc == BD_CC_WIN64) {
        if (reg == BD_X64_RCX) return 0;
        if (reg == BD_X64_RDX) return 1;
        if (reg == BD_X64_R8)  return 2;
        if (reg == BD_X64_R9)  return 3;
        return -1;
    }
    if (reg == BD_X64_RDI) return 0;
    if (reg == BD_X64_RSI) return 1;
    if (reg == BD_X64_RDX) return 2;
    if (reg == BD_X64_RCX) return 3;
    if (reg == BD_X64_R8)  return 4;
    if (reg == BD_X64_R9)  return 5;
    return -1;
}

static void mark_x64_reg_read(uint32_t cc, uint16_t reg, uint32_t written, int *max_p) {
    int ai = x64_arg_idx(cc, reg);
    if (ai >= 0 && !(written & (1u << ai))) {
        if (ai + 1 > *max_p) *max_p = ai + 1;
    }
}

static void mark_x64_opnd_reads(uint32_t cc, const bd_opnd *o, uint32_t written, int *max_p) {
    if (o->kind == BD_OPND_REG) {
        mark_x64_reg_read(cc, o->reg, written, max_p);
    } else if (o->kind == BD_OPND_MEM) {
        if (o->reg != BD_REG_NONE) mark_x64_reg_read(cc, o->reg, written, max_p);
        if (o->index != BD_REG_NONE) mark_x64_reg_read(cc, o->index, written, max_p);
    }
}

static int infer_callee_arity(const bd_func *caller, const bd_image *img, uint64_t target) {
    if (!img || target == 0) return -1;
    if (caller && target == caller->entry_vaddr) return (int)caller->n_params;

    const bd_comment_entry *sigo = bd_img_find_sig(img, target);
    if (sigo && sigo->text && sigo->text_len) {
        return count_sig_params(sigo->text, sigo->text_len);
    }

    bd_ctx *cctx = g_emit_ctx;
    uint32_t slot = 0;
    if (cctx) {
        if (cctx->arity_segs_ptr != img->segs || cctx->arity_arch != img->arch || cctx->arity_cc != img->cc) {
            memset(cctx->arity_keys, 0, sizeof(cctx->arity_keys));
            memset(cctx->arity_vals, -2, sizeof(cctx->arity_vals));
            cctx->arity_segs_ptr = img->segs;
            cctx->arity_arch = img->arch;
            cctx->arity_cc = img->cc;
        }
        uint64_t h = target ^ (target >> 12);
        h *= 0x9e3779b97f4a7c15ull;
        slot = (uint32_t)(h >> 54) & (BD_ARITY_CACHE_SZ - 1u);
        if (cctx->arity_keys[slot] == target && cctx->arity_vals[slot] >= -1) {
            return (int)cctx->arity_vals[slot];
        }
    }

    const bd_sym_entry *sym = bd_img_find_sym(img, target);
    if (sym && sym->name && sym->name_len) {
        int kn = lookup_known_libc_arity(sym->name, sym->name_len);
        if (kn != -2) {
            if (cctx) { cctx->arity_keys[slot] = target; cctx->arity_vals[slot] = (int8_t)kn; }
            return kn;
        }
    }

    size_t avail = 0;
    const uint8_t *code = bd_img_read_exec(img, target, 1, &avail);
    if (!code || avail == 0) {
        if (cctx) { cctx->arity_keys[slot] = target; cctx->arity_vals[slot] = -1; }
        return -1;
    }

    int res = -1;
    if (img->arch == BD_ARCH_X86_64) {
        uint32_t written = 0;
        int max_p = 0;
        size_t pos = 0;
        uint64_t pc = target;
        int limit_insts = 28;
        int is_thunk = 0;
        for (int n = 0; n < limit_insts && pos < avail; n++) {
            bd_inst ins;
            if (!bd_x64_decode_one(code + pos, avail - pos, pc, &ins) || ins.len == 0) break;
            if (ins.mn == BD_MN_JMP && (ins.flags & BD_INST_INDIRECT) && ins.op[0].kind == BD_OPND_RIP_MEM) {
                is_thunk = 1;
                break;
            }
            if (ins.mn == BD_MN_RET || ins.mn == BD_MN_INT3 || ins.mn == BD_MN_HLT || ins.mn == BD_MN_UD2) break;
            if (ins.mn == BD_MN_CALL || ins.mn == BD_MN_SYSCALL) break;

            if ((ins.mn == BD_MN_XOR || ins.mn == BD_MN_SUB) &&
                ins.opnd_count == 2 && ins.op[0].kind == BD_OPND_REG && ins.op[1].kind == BD_OPND_REG &&
                ins.op[0].reg == ins.op[1].reg) {
                int ai = x64_arg_idx(img->cc, ins.op[0].reg);
                if (ai >= 0) written |= (1u << ai);
            } else if (ins.mn == BD_MN_MOV || ins.mn == BD_MN_MOVZX || ins.mn == BD_MN_MOVSX ||
                       ins.mn == BD_MN_MOVSXD || ins.mn == BD_MN_LEA) {
                if (ins.opnd_count >= 2) mark_x64_opnd_reads(img->cc, &ins.op[1], written, &max_p);
                if (ins.op[0].kind == BD_OPND_MEM) mark_x64_opnd_reads(img->cc, &ins.op[0], written, &max_p);
                else if (ins.op[0].kind == BD_OPND_REG) {
                    int ai = x64_arg_idx(img->cc, ins.op[0].reg);
                    if (ai >= 0) written |= (1u << ai);
                }
            } else if (ins.mn == BD_MN_CMP || ins.mn == BD_MN_TEST || ins.mn == BD_MN_PUSH ||
                       ins.mn == BD_MN_BT) {
                for (uint8_t k = 0; k < ins.opnd_count; k++) mark_x64_opnd_reads(img->cc, &ins.op[k], written, &max_p);
            } else if (ins.mn == BD_MN_POP) {
                if (ins.op[0].kind == BD_OPND_REG) {
                    int ai = x64_arg_idx(img->cc, ins.op[0].reg);
                    if (ai >= 0) written |= (1u << ai);
                }
            } else if (ins.mn == BD_MN_CDQ || ins.mn == BD_MN_CQO) {
                int ai = x64_arg_idx(img->cc, BD_X64_RDX);
                if (ai >= 0) written |= (1u << ai);
            } else if (ins.mn == BD_MN_IDIV || ins.mn == BD_MN_DIV) {
                mark_x64_opnd_reads(img->cc, &ins.op[0], written, &max_p);
                int ai = x64_arg_idx(img->cc, BD_X64_RDX);
                if (ai >= 0) written |= (1u << ai);
            } else {
                for (uint8_t k = 0; k < ins.opnd_count; k++) mark_x64_opnd_reads(img->cc, &ins.op[k], written, &max_p);
            }
            if (ins.mn == BD_MN_JMP && ins.op[0].kind == BD_OPND_REL) break;
            pos += ins.len;
            pc += ins.len;
        }
        res = is_thunk ? -1 : max_p;
    }
    if (cctx) { cctx->arity_keys[slot] = target; cctx->arity_vals[slot] = (int8_t)res; }
    return res;
}

static int count_sig_params(const char *sig, size_t len) {
    const char *lp = (const char *)memchr(sig, '(', len);
    if (!lp) return -1;
    const char *rp = (const char *)memchr(lp + 1, ')', (size_t)((sig + len) - (lp + 1)));
    if (!rp) return -1;
    const char *p = lp + 1;
    while (p < rp && (*p == ' ' || *p == '\t')) p++;
    if (p == rp) return 0;
    if ((size_t)(rp - p) >= 4 && memcmp(p, "void", 4) == 0) {
        const char *q = p + 4;
        while (q < rp && (*q == ' ' || *q == '\t')) q++;
        if (q == rp) return 0;
    }
    int commas = 0;
    for (const char *c = p; c < rp; c++) {
        if (*c == '.') return -1; // variadic (...)
        if (*c == ',') commas++;
    }
    return commas + 1;
}

static void parse_sig_structs(const bd_func *f, const bd_image *img) {
    for (int i = 0; i < 8; i++) g_param_struct[i] = -1;
    if (!img || !img->structs || img->n_structs == 0 || !f->sig_override || f->sig_override_len == 0) return;
    const char *sig = f->sig_override;
    size_t len = f->sig_override_len;
    const char *lp = (const char *)memchr(sig, '(', len);
    if (!lp) return;
    const char *rp = (const char *)memchr(lp + 1, ')', (size_t)((sig + len) - (lp + 1)));
    if (!rp) return;
    const char *cur = lp + 1;
    int pidx = 0;
    while (cur < rp && pidx < 8) {
        const char *comma = (const char *)memchr(cur, ',', (size_t)(rp - cur));
        const char *end = comma ? comma : rp;
        const char *star = (const char *)memchr(cur, '*', (size_t)(end - cur));
        if (star) {
            for (uint32_t si = 0; si < img->n_structs; si++) {
                const bd_struct_entry *se = &img->structs[si];
                if (!se->name || se->name_len == 0) continue;
                size_t slen = (size_t)(star - cur);
                for (size_t k = 0; k + se->name_len <= slen; k++) {
                    if (memcmp(cur + k, se->name, se->name_len) == 0) {
                        char prev = (k > 0) ? cur[k - 1] : ' ';
                        char next = cur[k + se->name_len];
                        int p_ok = !(prev >= 'a' && prev <= 'z') && !(prev >= 'A' && prev <= 'Z') && !(prev >= '0' && prev <= '9') && prev != '_';
                        int n_ok = (next == ' ' || next == '\t' || next == '*');
                        if (p_ok && n_ok) { g_param_struct[pidx] = (int32_t)si; break; }
                    }
                }
                if (g_param_struct[pidx] >= 0) break;
            }
        }
        pidx++;
        cur = comma ? (comma + 1) : rp;
    }
}

static int try_emit_struct_field(const bd_func *f, const bd_image *img, uint32_t addr_vid, bd_strbuf *sb, int heap) {
    if (!img || !img->structs || img->n_structs == 0 || addr_vid == BD_VAL_NONE || addr_vid >= f->n_vals) return 0;
    uint32_t base_vid = addr_vid;
    int64_t off = 0;
    const bd_val *av = &f->vals[addr_vid];
    if (av->def_op != BD_VAL_NONE && av->def_op < f->n_ops) {
        const bd_op *ao = &f->ops[av->def_op];
        if ((ao->kind == BD_IR_ADD || ao->kind == BD_IR_SUB) && ao->in[0] < f->n_vals && ao->in[1] < f->n_vals) {
            const bd_val *cv = &f->vals[ao->in[1]];
            if (cv->flags & BD_VAL_CONST) {
                base_vid = ao->in[0];
                off = (ao->kind == BD_IR_SUB) ? -(int64_t)cv->const_val : (int64_t)cv->const_val;
            }
        }
    }
    if (off < 0 || off > 65536 || base_vid >= f->n_vals) return 0;
    const bd_val *bv = &f->vals[base_vid];
    // Unwrap copy/zext if any
    if (!(bv->flags & BD_VAL_PARAM) && bv->def_op != BD_VAL_NONE && bv->def_op < f->n_ops) {
        const bd_op *bo = &f->ops[bv->def_op];
        if (bo->kind == BD_IR_COPY && bo->in[0] < f->n_vals) bv = &f->vals[bo->in[0]];
    }
    if (!(bv->flags & BD_VAL_PARAM) || bv->param_idx >= 8) return 0;
    int32_t sidx = g_param_struct[bv->param_idx];
    if (sidx < 0 || (uint32_t)sidx >= img->n_structs) return 0;
    const bd_struct_entry *se = &img->structs[sidx];
    for (uint32_t fi = 0; fi < se->n_fields; fi++) {
        if ((int64_t)se->fields[fi].offset == off && se->fields[fi].name && se->fields[fi].name_len > 0) {
            if (bv->var_id != BD_VAL_NONE && bv->var_id < f->n_vars) {
                mark_var_used(bv->var_id);
                bd_sb_append_n_raw(sb, f->vars[bv->var_id].name, f->vars[bv->var_id].name_len, heap);
            } else {
                bd_sb_lit_raw(sb, "arg", heap);
                bd_sb_u64(sb, bv->param_idx, heap);
            }
            bd_sb_lit_raw(sb, "->", heap);
            bd_sb_append_n_raw(sb, se->fields[fi].name, se->fields[fi].name_len, heap);
            return 1;
        }
    }
    return 0;
}

static inline void mark_var_used(uint32_t var_id) {
    if (g_emit_used_vars && var_id < g_emit_used_vars_n) g_emit_used_vars[var_id] = 1;
}

static void emit_op_expr(const bd_func *f, const bd_image *img, const bd_op *op,
                         int depth, int invert_cmp, bd_strbuf *sb, int heap) {
    uint8_t kind = op->kind;
    if (kind == BD_IR_STACK_ADDR) {
        const bd_local_var *sv = find_and_mark_slot_var(f, (int32_t)op->imm);
        if (sv) {
            bd_sb_putc_raw(sb, '&', heap);
            bd_sb_append_n_raw(sb, sv->name, sv->name_len, heap);
        } else {
            bd_sb_lit_raw(sb, "&stack_", heap);
            bd_sb_i64(sb, (int64_t)op->imm, heap);
        }
        return;
    }
    if (kind == BD_IR_GLOBAL_ADDR) {
        emit_global_addr(img, op->imm, sb, heap);
        return;
    }
    if (kind == BD_IR_LOAD) {
        uint32_t addr = op->in[0];
        if (addr < f->n_vals) {
            uint8_t afl = f->vals[addr].flags;
            if (afl & BD_VAL_STACK_PTR) {
                const bd_local_var *sv = find_and_mark_slot_var(f, f->vals[addr].stack_off);
                if (sv) {
                    bd_sb_append_n_raw(sb, sv->name, sv->name_len, heap);
                    return;
                }
            }
            if (afl & BD_VAL_GLOBAL_PTR) {
                emit_global_addr(img, f->vals[addr].const_val, sb, heap);
                return;
            }
        }
        if (try_emit_struct_field(f, img, addr, sb, heap)) {
            return;
        }
        bd_sb_lit_raw(sb, "*(", heap);
        emit_c_type(sb, op->size, 0, heap);
        bd_sb_lit_raw(sb, " *)(", heap);
        emit_val_ref(f, img, addr, depth + 1, 0, sb, heap);
        bd_sb_putc_raw(sb, ')', heap);
        return;
    }
    if (kind == BD_IR_ZEXT || kind == BD_IR_SEXT || kind == BD_IR_TRUNC || kind == BD_IR_FCVT) {
        // Collapse redundant double casts like (int32_t)(uint32_t)x -> (int32_t)x or same-size unsigned cast
        uint32_t in_id = op->in[0];
        if (in_id < f->n_vals) {
            const bd_val *iv = &f->vals[in_id];
            if (kind != BD_IR_FCVT && kind != BD_IR_SEXT && iv->def_op != BD_VAL_NONE && iv->def_op < f->n_ops) {
                const bd_op *iop = &f->ops[iv->def_op];
                if (iv->var_id == BD_VAL_NONE && is_inlineable_op(f, iop) &&
                    (iop->kind == BD_IR_ZEXT || iop->kind == BD_IR_TRUNC) && iop->size == op->size) {
                    in_id = iop->in[0];
                }
            }
            // Strip redundant cast on integer constant or identical-width non-signed cast
            if (kind == BD_IR_ZEXT && (iv->flags & BD_VAL_CONST)) {
                emit_val_ref(f, img, in_id, depth, 0, sb, heap);
                return;
            }
            if (kind != BD_IR_FCVT && kind != BD_IR_SEXT &&
                iv->size == op->size && iv->var_id != BD_VAL_NONE) {
                emit_val_ref(f, img, in_id, depth, 0, sb, heap);
                return;
            }
        }
        bd_sb_putc_raw(sb, '(', heap);
        emit_c_type(sb, op->size, kind == BD_IR_SEXT, heap);
        bd_sb_putc_raw(sb, ')', heap);
        emit_val_ref(f, img, in_id, depth + 1, 0, sb, heap);
        return;
    }
    if (kind == BD_IR_NOT) {
        bd_sb_putc_raw(sb, '~', heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        return;
    }
    if (kind == BD_IR_NEG) {
        bd_sb_putc_raw(sb, '-', heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        return;
    }
    if (kind == BD_IR_BSWAP) {
        if (op->size == 8) bd_sb_lit_raw(sb, "__builtin_bswap64(", heap);
        else bd_sb_lit_raw(sb, "__builtin_bswap32(", heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        bd_sb_putc_raw(sb, ')', heap);
        return;
    }
    if (kind == BD_IR_POPCNT) {
        if (op->size == 8) bd_sb_lit_raw(sb, "__builtin_popcountll(", heap);
        else bd_sb_lit_raw(sb, "__builtin_popcount(", heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        bd_sb_putc_raw(sb, ')', heap);
        return;
    }
    if (kind == BD_IR_BSF) {
        if (op->size == 8) bd_sb_lit_raw(sb, "__builtin_ctzll(", heap);
        else bd_sb_lit_raw(sb, "__builtin_ctz(", heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        bd_sb_putc_raw(sb, ')', heap);
        return;
    }
    if (kind == BD_IR_BSR) {
        if (op->size == 8) bd_sb_lit_raw(sb, "(63 - __builtin_clzll(", heap);
        else bd_sb_lit_raw(sb, "(31 - __builtin_clz(", heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        bd_sb_lit_raw(sb, "))", heap);
        return;
    }
    if (kind == BD_IR_SELECT) {
        bd_sb_putc_raw(sb, '(', heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        bd_sb_lit_raw(sb, " ? ", heap);
        emit_val_ref(f, img, op->in[1], depth + 1, 0, sb, heap);
        bd_sb_lit_raw(sb, " : ", heap);
        emit_val_ref(f, img, op->in[2], depth + 1, 0, sb, heap);
        bd_sb_putc_raw(sb, ')', heap);
        return;
    }
    if (kind == BD_IR_ROL || kind == BD_IR_ROR) {
        if (kind == BD_IR_ROL) bd_sb_lit_raw(sb, "rol(", heap);
        else bd_sb_lit_raw(sb, "ror(", heap);
        emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
        bd_sb_lit_raw(sb, ", ", heap);
        emit_val_ref(f, img, op->in[1], depth + 1, 0, sb, heap);
        bd_sb_putc_raw(sb, ')', heap);
        return;
    }

    int wrap = (depth > 0);
    // Polish `x + -N` -> `x - N`
    if (kind == BD_IR_ADD && op->in[1] < f->n_vals &&
        (f->vals[op->in[1]].flags & BD_VAL_CONST)) {
        const bd_val *cv = &f->vals[op->in[1]];
        int64_t sv = (cv->size == 4) ? (int64_t)(int32_t)cv->const_val : (int64_t)cv->const_val;
        if (sv < 0 && sv > -4096) {
            if (wrap) bd_sb_putc_raw(sb, '(', heap);
            emit_val_ref(f, img, op->in[0], depth + 1, 0, sb, heap);
            bd_sb_lit_raw(sb, " - ", heap);
            bd_sb_u64(sb, (uint64_t)(-sv), heap);
            if (wrap) bd_sb_putc_raw(sb, ')', heap);
            return;
        }
    }

    int is_signed_cmp = (kind == BD_IR_SLT || kind == BD_IR_SLE);
    uint8_t cmp_sz = (op->in[0] < f->n_vals) ? f->vals[op->in[0]].size : 8;
    uint32_t lhs_id = op->in[0], rhs_id = op->in[1];
    if (is_signed_cmp) {
        if (lhs_id < f->n_vals && f->vals[lhs_id].var_id == BD_VAL_NONE &&
            f->vals[lhs_id].def_op < f->n_ops) {
            const bd_op *lo = &f->ops[f->vals[lhs_id].def_op];
            if (is_inlineable_op(f, lo) && lo->kind == BD_IR_TRUNC && lo->size == cmp_sz) lhs_id = lo->in[0];
        }
        if (rhs_id < f->n_vals && f->vals[rhs_id].var_id == BD_VAL_NONE &&
            f->vals[rhs_id].def_op < f->n_ops) {
            const bd_op *ro = &f->ops[f->vals[rhs_id].def_op];
            if (is_inlineable_op(f, ro) && ro->kind == BD_IR_TRUNC && ro->size == cmp_sz) rhs_id = ro->in[0];
        }
    }
    if (wrap) bd_sb_putc_raw(sb, '(', heap);
    if (invert_cmp && (kind == BD_IR_SLE || kind == BD_IR_ULE)) {
        if (is_signed_cmp) { bd_sb_putc_raw(sb, '(', heap); emit_c_type(sb, cmp_sz, 1, heap); bd_sb_putc_raw(sb, ')', heap); }
        emit_val_ref(f, img, rhs_id, depth + 1, 0, sb, heap);
        bd_sb_lit_raw(sb, " < ", heap);
        if (is_signed_cmp) { bd_sb_putc_raw(sb, '(', heap); emit_c_type(sb, cmp_sz, 1, heap); bd_sb_putc_raw(sb, ')', heap); }
        emit_val_ref(f, img, lhs_id, depth + 1, 0, sb, heap);
    } else if (invert_cmp && (kind == BD_IR_SLT || kind == BD_IR_ULT)) {
        if (is_signed_cmp) { bd_sb_putc_raw(sb, '(', heap); emit_c_type(sb, cmp_sz, 1, heap); bd_sb_putc_raw(sb, ')', heap); }
        emit_val_ref(f, img, rhs_id, depth + 1, 0, sb, heap);
        bd_sb_lit_raw(sb, " <= ", heap);
        if (is_signed_cmp) { bd_sb_putc_raw(sb, '(', heap); emit_c_type(sb, cmp_sz, 1, heap); bd_sb_putc_raw(sb, ')', heap); }
        emit_val_ref(f, img, lhs_id, depth + 1, 0, sb, heap);
    } else {
        if (is_signed_cmp) { bd_sb_putc_raw(sb, '(', heap); emit_c_type(sb, cmp_sz, 1, heap); bd_sb_putc_raw(sb, ')', heap); }
        emit_val_ref(f, img, lhs_id, depth + 1, 0, sb, heap);
        emit_bin_op_sym(sb, kind, invert_cmp, heap);
        if (is_signed_cmp) { bd_sb_putc_raw(sb, '(', heap); emit_c_type(sb, cmp_sz, 1, heap); bd_sb_putc_raw(sb, ')', heap); }
        emit_val_ref(f, img, rhs_id, depth + 1, 0, sb, heap);
    }
    if (wrap) bd_sb_putc_raw(sb, ')', heap);
}

static void emit_val_ref(const bd_func *f, const bd_image *img, uint32_t vid,
                         int depth, int invert_cmp, bd_strbuf *sb, int heap) {
    if (__builtin_expect(vid >= f->n_vals, 0)) {
        bd_sb_lit_raw(sb, "undef", heap);
        return;
    }
    const bd_val *v = &f->vals[vid];
    uint8_t fl = v->flags;
    if (fl & BD_VAL_GLOBAL_PTR) {
        emit_global_addr(img, v->const_val, sb, heap);
        return;
    }
    if (fl & BD_VAL_CONST) {
        if (invert_cmp) {
            bd_sb_putc_raw(sb, v->const_val ? '0' : '1', heap);
            return;
        }
        int64_t sv = (int64_t)v->const_val;
        if (v->const_val < 10u) {
            bd_sb_putc_raw(sb, (char)('0' + v->const_val), heap);
        } else if (v->const_val <= 15u) {
            char d2[2] = { '1', (char)('0' + (v->const_val - 10u)) };
            bd_sb_append_n_raw(sb, d2, 2u, heap);
        } else if (v->size == 4 && (int32_t)v->const_val < 0 && (int32_t)v->const_val > -4096) {
            bd_sb_i64(sb, (int64_t)(int32_t)v->const_val, heap);
        } else if (sv < 0 && sv > -4096) {
            bd_sb_i64(sb, sv, heap);
        } else {
            uint64_t cv = (v->size == 4) ? (v->const_val & 0xFFFFFFFFull) :
                          (v->size == 2 ? (v->const_val & 0xFFFFull) :
                          (v->size == 1 ? (v->const_val & 0xFFull) : v->const_val));
            bd_sb_hex(sb, cv, heap);
        }
        return;
    }
    if (v->var_id < f->n_vars) {
        mark_var_used(v->var_id);
        if (invert_cmp) bd_sb_putc_raw(sb, '!', heap);
        const bd_local_var *lv = &f->vars[v->var_id];
        bd_sb_append_n_raw(sb, lv->name, lv->name_len, heap);
        return;
    }
    if (depth < 16 && v->def_op < f->n_ops) {
        const bd_op *op = &f->ops[v->def_op];
        if (is_inlineable_op(f, op)) {
            int is_cmp = (op->kind >= BD_IR_EQ && op->kind <= BD_IR_ULE);
            if (invert_cmp && !is_cmp) bd_sb_lit_raw(sb, "!(", heap);
            emit_op_expr(f, img, op, depth, is_cmp ? invert_cmp : 0, sb, heap);
            if (invert_cmp && !is_cmp) bd_sb_putc_raw(sb, ')', heap);
            return;
        }
    }
    if (v->reg != BD_REG_NONE) {
        if (invert_cmp) bd_sb_putc_raw(sb, '!', heap);
        const char *rn = (f->arch == BD_ARCH_X86_64) ? bd_x64_reg_name(v->reg, v->size)
                       : (f->arch == BD_ARCH_AARCH64 ? bd_a64_reg_name(v->reg, v->size)
                       : (f->arch == BD_ARCH_RV64 ? bd_rv64_reg_name(v->reg, v->size)
                       : ((f->arch == BD_ARCH_MIPS32 || f->arch == BD_ARCH_PPC32 || f->arch == BD_ARCH_ARM32)
                              ? bd_sleigh_reg_name(f->arch, v->reg)
                              : bd_x64_reg_name(v->reg, v->size))));
        emit_cstr_fast(sb, rn, heap);
        return;
    }
    bd_sb_lit_raw(sb, "tmp_", heap);
    bd_sb_u64(sb, vid, heap);
}

static void emit_call_args(const bd_func *f, const bd_image *img, const bd_op *op, bd_strbuf *sb, int heap) {
    uint32_t n = op->arg_count;
    if (op->kind == BD_IR_CALL) {
        int ar = infer_callee_arity(f, img, op->imm);
        if (ar >= 0 && (uint32_t)ar < n) n = (uint32_t)ar;
    }
    bd_sb_putc_raw(sb, '(', heap);
    for (uint32_t k = 0; k < n; k++) {
        if (k > 0) bd_sb_lit_raw(sb, ", ", heap);
        emit_val_ref(f, img, f->arg_pool[op->arg_start + k], 0, 0, sb, heap);
    }
    bd_sb_putc_raw(sb, ')', heap);
}

static void emit_bb_ops(const bd_func *f, const bd_image *img, uint32_t bb_id, int indent, bd_strbuf *sb, int heap) {
    if (bb_id >= f->n_bbs) return;
    const bd_bb *bb = &f->bbs[bb_id];
    const bd_op *ops = f->ops;
    const bd_val *vals = f->vals;
    uint32_t nv = f->n_vals;
    uint64_t last_comment_addr = UINT64_MAX;
    for (uint32_t i = 0; i < bb->op_count; i++) {
        const bd_op *op = &ops[bb->ops[i]];
        if (op->flags & BD_OP_DEAD) continue;
        uint8_t kind = op->kind;
        if (kind == BD_IR_ARG_IN || kind == BD_IR_BR || kind == BD_IR_CBRANCH ||
            kind == BD_IR_SWITCH || kind == BD_IR_PHI) {
            continue;
        }
        // Skip inlineable single-use temps
        if (op->out < nv && vals[op->out].var_id == BD_VAL_NONE && !is_non_inline_kind(kind)) {
            continue;
        }

        // Emit agent overlay comment attached to this provenance address
        if (img && img->n_comments > 0 && op->src_vaddr != last_comment_addr) {
            const bd_comment_entry *ce = bd_img_find_comment(img, op->src_vaddr);
            if (ce && ce->text && ce->text_len) {
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "// ", heap);
                bd_sb_append_n_raw(sb, ce->text, ce->text_len, heap);
                bd_sb_putc_raw(sb, '\n', heap);
                last_comment_addr = op->src_vaddr;
            }
        }

        if (kind == BD_IR_STORE) {
            emit_indent(sb, indent, heap);
            uint32_t dst = op->in[0];
            if (dst < nv && (vals[dst].flags & BD_VAL_STACK_PTR)) {
                const bd_local_var *sv = find_and_mark_slot_var(f, vals[dst].stack_off);
                if (sv) { bd_sb_append_n_raw(sb, sv->name, sv->name_len, heap); }
                else { bd_sb_lit_raw(sb, "*(", heap); emit_c_type(sb, op->size, 0, heap); bd_sb_lit_raw(sb, " *)", heap); emit_val_ref(f, img, dst, 0, 0, sb, heap); }
            } else if (!try_emit_struct_field(f, img, dst, sb, heap)) {
                bd_sb_lit_raw(sb, "*(", heap);
                emit_c_type(sb, op->size, 0, heap);
                bd_sb_lit_raw(sb, " *)(", heap);
                emit_val_ref(f, img, dst, 0, 0, sb, heap);
                bd_sb_putc_raw(sb, ')', heap);
            }
            bd_sb_lit_raw(sb, " = ", heap);
            emit_val_ref(f, img, op->in[1], 0, 0, sb, heap);
            bd_sb_lit_raw(sb, ";\n", heap);
        } else if (kind == BD_IR_MEMCPY || kind == BD_IR_MEMSET) {
            emit_indent(sb, indent, heap);
            if (kind == BD_IR_MEMCPY) bd_sb_lit_raw(sb, "memcpy(", heap);
            else bd_sb_lit_raw(sb, "memset(", heap);
            emit_val_ref(f, img, op->in[0], 0, 0, sb, heap);
            bd_sb_lit_raw(sb, ", ", heap);
            emit_val_ref(f, img, op->in[1], 0, 0, sb, heap);
            bd_sb_lit_raw(sb, ", ", heap);
            emit_val_ref(f, img, op->in[2], 0, 0, sb, heap);
            bd_sb_lit_raw(sb, ");\n", heap);
        } else if (kind == BD_IR_CALL) {
            emit_indent(sb, indent, heap);
            if (op->out < nv && vals[op->out].use_count > 0 && vals[op->out].var_id != BD_VAL_NONE) {
                uint32_t vid = vals[op->out].var_id;
                mark_var_used(vid);
                bd_sb_append_n_raw(sb, f->vars[vid].name, f->vars[vid].name_len, heap);
                bd_sb_lit_raw(sb, " = ", heap);
            }
            emit_func_name(f, img, op->imm, sb, heap);
            emit_call_args(f, img, op, sb, heap);
            bd_sb_lit_raw(sb, ";\n", heap);
        } else if (kind == BD_IR_CALLIND) {
            emit_indent(sb, indent, heap);
            if (op->out < nv && vals[op->out].use_count > 0 && vals[op->out].var_id != BD_VAL_NONE) {
                uint32_t vid = vals[op->out].var_id;
                mark_var_used(vid);
                bd_sb_append_n_raw(sb, f->vars[vid].name, f->vars[vid].name_len, heap);
                bd_sb_lit_raw(sb, " = ", heap);
            }
            bd_sb_lit_raw(sb, "(*", heap);
            emit_val_ref(f, img, op->in[0], 0, 0, sb, heap);
            bd_sb_putc_raw(sb, ')', heap);
            emit_call_args(f, img, op, sb, heap);
            bd_sb_lit_raw(sb, ";\n", heap);
        } else if (kind == BD_IR_SYSCALL) {
            emit_indent(sb, indent, heap);
            if (op->out < nv && vals[op->out].use_count > 0 && vals[op->out].var_id != BD_VAL_NONE) {
                uint32_t vid = vals[op->out].var_id;
                mark_var_used(vid);
                bd_sb_append_n_raw(sb, f->vars[vid].name, f->vars[vid].name_len, heap);
                bd_sb_lit_raw(sb, " = ", heap);
            }
            bd_sb_lit_raw(sb, "syscall", heap);
            emit_call_args(f, img, op, sb, heap);
            bd_sb_lit_raw(sb, ";\n", heap);
        } else if (kind == BD_IR_RET) {
            emit_indent(sb, indent, heap);
            if (op->in[0] != BD_VAL_NONE && f->has_return_val) {
                bd_sb_lit_raw(sb, "return ", heap);
                uint32_t rv = op->in[0];
                if (rv < nv && vals[rv].var_id == BD_VAL_NONE && vals[rv].def_op < f->n_ops &&
                    ops[vals[rv].def_op].kind == BD_IR_ZEXT &&
                    ops[vals[rv].def_op].size == f->ret_size) {
                    emit_val_ref(f, img, ops[vals[rv].def_op].in[0], 0, 0, sb, heap);
                } else {
                    emit_val_ref(f, img, rv, 0, 0, sb, heap);
                }
                bd_sb_lit_raw(sb, ";\n", heap);
            } else {
                bd_sb_lit_raw(sb, "return;\n", heap);
            }
        } else if (kind == BD_IR_TRAP) {
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "__builtin_trap();\n", heap);
        } else if (op->out < nv && vals[op->out].var_id != BD_VAL_NONE) {
            uint32_t vid = vals[op->out].var_id;
            mark_var_used(vid);
            emit_indent(sb, indent, heap);
            bd_sb_append_n_raw(sb, f->vars[vid].name, f->vars[vid].name_len, heap);
            bd_sb_lit_raw(sb, " = ", heap);
            emit_op_expr(f, img, op, 0, 0, sb, heap);
            bd_sb_lit_raw(sb, ";\n", heap);
        }
    }

    // Emit out-of-SSA PHI copies right at block exit (before edge jump)
    for (uint32_t k = 0; k < bb->n_phi_copies; k++) {
        uint32_t dv = bb->phi_dst[k];
        uint32_t sv = bb->phi_src[k];
        if (dv >= nv || sv == dv) continue;
        uint32_t vid = vals[dv].var_id;
        if (vid == BD_VAL_NONE) continue;
        mark_var_used(vid);
        emit_indent(sb, indent, heap);
        bd_sb_append_n_raw(sb, f->vars[vid].name, f->vars[vid].name_len, heap);
        bd_sb_lit_raw(sb, " = ", heap);
        emit_val_ref(f, img, sv, 0, 0, sb, heap);
        bd_sb_lit_raw(sb, ";\n", heap);
    }
}

static int bb_is_inline_switch_case(const bd_func *f, uint32_t bb_id) {
    if (bb_id >= f->n_bbs) return 0;
    const bd_bb *b = &f->bbs[bb_id];
    if (b->n_preds != 1 || (b->flags & BD_BB_LOOP_HDR)) return 0;
    if (b->n_succs == 0) return 1;
    if (b->n_succs == 1 && f->bbs[b->succs[0]].n_preds >= 2) return 1;
    return 0;
}

static void collect_goto_targets(const bd_func *f, const bd_stmt *s, uint8_t *targets, uint32_t n) {
    while (s) {
        if (s->kind == BD_ST_GOTO && s->bb < n) {
            targets[s->bb] = 1;
        } else if (s->kind == BD_ST_SWITCH && s->switch_idx < f->n_switches) {
            const bd_switch_table *sw = &f->switches[s->switch_idx];
            for (uint32_t k = 0; k < sw->n_cases; k++) {
                uint32_t tb = sw->cases[k].target_bb;
                if (tb < n && !bb_is_inline_switch_case(f, tb)) targets[tb] = 1;
            }
        }
        if (s->a) collect_goto_targets(f, s->a, targets, n);
        if (s->b) collect_goto_targets(f, s->b, targets, n);
        s = s->next;
    }
}

static void emit_stmt_list(const bd_func *f, const bd_image *img, const bd_stmt *s, int indent, bd_strbuf *sb, int heap) {
    while (s) {
        if (g_goto_targets &&
            (s->kind == BD_ST_BLOCK || s->kind == BD_ST_DO_WHILE || s->kind == BD_ST_WHILE || s->kind == BD_ST_LOOP) &&
            s->bb < g_goto_targets_n && g_goto_targets[s->bb]) {
            bd_sb_lit_raw(sb, "L_bb", heap);
            bd_sb_u64(sb, s->bb, heap);
            bd_sb_lit_raw(sb, ":\n", heap);
            g_goto_targets[s->bb] = 0;
        }
        switch (s->kind) {
        case BD_ST_BLOCK:
            emit_bb_ops(f, img, s->bb, indent, sb, heap);
            break;
        case BD_ST_IF: {
            const bd_stmt *cur_if = s;
            if (!cur_if->b && cur_if->a && cur_if->a->kind == BD_ST_IF && !cur_if->a->b && !cur_if->a->next) {
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "if ((", heap);
                emit_val_ref(f, img, cur_if->cond_val, 0, cur_if->invert_cond, sb, heap);
                bd_sb_lit_raw(sb, ") && (", heap);
                const bd_stmt *inner = cur_if->a;
                emit_val_ref(f, img, inner->cond_val, 0, inner->invert_cond, sb, heap);
                bd_sb_lit_raw(sb, ")) {\n", heap);
                emit_stmt_list(f, img, inner->a, indent + 1, sb, heap);
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "}\n", heap);
                break;
            }
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "if (", heap);
            emit_val_ref(f, img, s->cond_val, 0, s->invert_cond, sb, heap);
            bd_sb_lit_raw(sb, ") {\n", heap);
            emit_stmt_list(f, img, s->a, indent + 1, sb, heap);
            const bd_stmt *eb = s->b;
            while (eb && eb->kind == BD_ST_IF && eb->next == NULL &&
                   !(eb->a && eb->a->kind == BD_ST_RETURN && !eb->b)) {
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "} else if (", heap);
                emit_val_ref(f, img, eb->cond_val, 0, eb->invert_cond, sb, heap);
                bd_sb_lit_raw(sb, ") {\n", heap);
                emit_stmt_list(f, img, eb->a, indent + 1, sb, heap);
                eb = eb->b;
            }
            if (eb) {
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "} else {\n", heap);
                emit_stmt_list(f, img, eb, indent + 1, sb, heap);
            }
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "}\n", heap);
            break;
        }
        case BD_ST_WHILE:
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "while (", heap);
            emit_val_ref(f, img, s->cond_val, 0, s->invert_cond, sb, heap);
            bd_sb_lit_raw(sb, ") {\n", heap);
            emit_stmt_list(f, img, s->a, indent + 1, sb, heap);
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "}\n", heap);
            break;
        case BD_ST_DO_WHILE:
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "do {\n", heap);
            emit_stmt_list(f, img, s->a, indent + 1, sb, heap);
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "} while (", heap);
            emit_val_ref(f, img, s->cond_val, 0, s->invert_cond, sb, heap);
            bd_sb_lit_raw(sb, ");\n", heap);
            break;
        case BD_ST_LOOP:
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "while (1) {\n", heap);
            emit_stmt_list(f, img, s->a, indent + 1, sb, heap);
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "}\n", heap);
            break;
        case BD_ST_SWITCH:
            if (s->switch_idx < f->n_switches) {
                const bd_switch_table *sw = &f->switches[s->switch_idx];
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "switch (idx) {\n", heap);
                for (uint32_t k = 0; k < sw->n_cases; k++) {
                    uint32_t tb = sw->cases[k].target_bb;
                    emit_indent(sb, indent, heap);
                    bd_sb_lit_raw(sb, "case ", heap);
                    bd_sb_i64(sb, sw->cases[k].value, heap);
                    if (bb_is_inline_switch_case(f, tb)) {
                        bd_sb_lit_raw(sb, ":\n", heap);
                        emit_bb_ops(f, img, tb, indent + 1, sb, heap);
                        if (!(f->bbs[tb].flags & BD_BB_IS_RET)) {
                            emit_indent(sb, indent + 1, heap);
                            bd_sb_lit_raw(sb, "break;\n", heap);
                        }
                    } else {
                        bd_sb_lit_raw(sb, ": goto L_bb", heap);
                        bd_sb_u64(sb, tb, heap);
                        bd_sb_lit_raw(sb, ";\n", heap);
                    }
                }
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "}\n", heap);
            }
            break;
        case BD_ST_BREAK:
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "break;\n", heap);
            break;
        case BD_ST_CONTINUE:
            if (s->next != NULL) {
                emit_indent(sb, indent, heap);
                bd_sb_lit_raw(sb, "continue;\n", heap);
            }
            break;
        case BD_ST_GOTO:
            emit_indent(sb, indent, heap);
            bd_sb_lit_raw(sb, "goto L_bb", heap);
            bd_sb_u64(sb, s->bb, heap);
            bd_sb_lit_raw(sb, ";\n", heap);
            break;
        case BD_ST_LABEL:
            if (!g_goto_targets || s->bb >= g_goto_targets_n || g_goto_targets[s->bb]) {
                bd_sb_lit_raw(sb, "L_bb", heap);
                bd_sb_u64(sb, s->bb, heap);
                bd_sb_lit_raw(sb, ":\n", heap);
                if (g_goto_targets && s->bb < g_goto_targets_n) g_goto_targets[s->bb] = 0;
            }
            break;
        default:
            break;
        }
        s = s->next;
    }
}

static void emit_signature(const bd_func *f, const bd_image *img, bd_strbuf *sb, int heap) {
    if (f->sig_override && f->sig_override_len) {
        bd_sb_append_n_raw(sb, f->sig_override, f->sig_override_len, heap);
        return;
    }
    if (f->has_return_val) emit_c_type(sb, f->ret_size, 0, heap);
    else bd_sb_lit_raw(sb, "void", heap);
    bd_sb_putc_raw(sb, ' ', heap);
    emit_func_name(f, img, f->entry_vaddr, sb, heap);
    bd_sb_putc_raw(sb, '(', heap);
    if (f->n_params == 0) {
        bd_sb_lit_raw(sb, "void", heap);
    } else {
        int is32 = (f->arch == BD_ARCH_X86_32 || f->arch == BD_ARCH_MIPS32 ||
                    f->arch == BD_ARCH_ARM32 || f->arch == BD_ARCH_PPC32);
        for (uint32_t p = 0; p < f->n_params; p++) {
            if (p > 0) bd_sb_lit_raw(sb, ", ", heap);
            if (is32) bd_sb_lit_raw(sb, "uint32_t arg", heap);
            else bd_sb_lit_raw(sb, "uint64_t arg", heap);
            bd_sb_u64(sb, p, heap);
        }
    }
    bd_sb_putc_raw(sb, ')', heap);
}

static void emit_c_body_split(bd_ctx *ctx, const bd_func *f, const bd_image *img, bd_strbuf *sb, int heap) {
    bd_sb_lit_raw(sb, "// blooddec ", heap);
    bd_sb_hex(sb, f->entry_vaddr, heap);
    bd_sb_lit_raw(sb, " (insts=", heap);
    bd_sb_u64(sb, f->n_insts, heap);
    bd_sb_lit_raw(sb, ", bbs=", heap);
    bd_sb_u64(sb, f->n_bbs, heap);
    bd_sb_lit_raw(sb, ", ir=", heap);
    bd_sb_u64(sb, f->ops_raw, heap);
    bd_sb_lit_raw(sb, "->", heap);
    bd_sb_u64(sb, f->ops_live, heap);
    bd_sb_lit_raw(sb, ")\n", heap);

    if (img && img->n_comments > 0) {
        const bd_comment_entry *fce = bd_img_find_comment(img, f->entry_vaddr);
        if (fce && fce->text && fce->text_len) {
            bd_sb_lit_raw(sb, "// ", heap);
            bd_sb_append_n_raw(sb, fce->text, fce->text_len, heap);
            bd_sb_putc_raw(sb, '\n', heap);
        }
    }
    emit_signature(f, img, sb, heap);
    bd_sb_lit_raw(sb, " {\n", heap);

    parse_sig_structs(f, img);
    // Reuse ctx->used_vars / ctx->goto_targets so even huge functions prune dead locals/labels
    uint8_t *used_ptr = NULL;
    if (f->n_vars > 0) {
        if (ctx->used_vars_cap < f->n_vars) {
            uint32_t nc = ctx->used_vars_cap ? ctx->used_vars_cap : 256u;
            while (nc < f->n_vars) nc *= 2u;
            uint8_t *np = (uint8_t *)realloc(ctx->used_vars, nc);
            if (np) { ctx->used_vars = np; ctx->used_vars_cap = nc; }
        }
        if (ctx->used_vars_cap >= f->n_vars) {
            used_ptr = ctx->used_vars;
            memset(used_ptr, 0, f->n_vars);
        }
    }
    uint8_t *gt_ptr = NULL;
    if (f->n_bbs > 0 && (f->has_irreducible || f->n_switches > 0)) {
        if (ctx->goto_targets_cap < f->n_bbs) {
            uint32_t nc = ctx->goto_targets_cap ? ctx->goto_targets_cap : 256u;
            while (nc < f->n_bbs) nc *= 2u;
            uint8_t *np = (uint8_t *)realloc(ctx->goto_targets, nc);
            if (np) { ctx->goto_targets = np; ctx->goto_targets_cap = nc; }
        }
        if (ctx->goto_targets_cap >= f->n_bbs) {
            gt_ptr = ctx->goto_targets;
            memset(gt_ptr, 0, f->n_bbs);
            collect_goto_targets(f, f->ast, gt_ptr, f->n_bbs);
        }
    }
    if (!ctx->sb_body.data) bd_sb_init_heap(&ctx->sb_body, 4u * 1024u);
    bd_sb_reset(&ctx->sb_body);

    g_emit_ctx = ctx;
    g_emit_used_vars = used_ptr;
    g_emit_used_vars_n = f->n_vars;
    g_goto_targets = gt_ptr;
    g_goto_targets_n = f->n_bbs;
    emit_stmt_list(f, img, f->ast, 1, &ctx->sb_body, 1);
    bd_sb_terminate(&ctx->sb_body);
    g_emit_used_vars = NULL;
    g_emit_used_vars_n = 0;
    g_goto_targets = NULL;
    g_goto_targets_n = 0;
    g_emit_ctx = NULL;

    int decl_any = 0;
    for (uint32_t i = 0; i < f->n_vars; i++) {
        const bd_local_var *lv = &f->vars[i];
        if (lv->is_param || !lv->is_used) continue;
        if (used_ptr && !used_ptr[i]) continue;
        emit_indent(sb, 1, heap);
        emit_c_type(sb, lv->size, 0, heap);
        bd_sb_putc_raw(sb, ' ', heap);
        bd_sb_append_n_raw(sb, lv->name, lv->name_len, heap);
        bd_sb_lit_raw(sb, ";\n", heap);
        decl_any = 1;
    }
    if (decl_any) bd_sb_putc_raw(sb, '\n', heap);
    bd_sb_terminate(sb);
}

static void emit_c_body(bd_ctx *ctx, const bd_func *f, const bd_image *img, bd_strbuf *sb, int heap) {
    emit_c_body_split(ctx, f, img, sb, heap);
    bd_sb_append_n_raw(sb, ctx->sb_body.data, ctx->sb_body.len, heap);
    bd_sb_lit_raw(sb, "}\n", heap);
    bd_sb_terminate(sb);
}

size_t bd_emit_c_split(bd_ctx *ctx, const bd_image *img, bd_strbuf *hdr_sb, int heap,
                       const char **out_body, size_t *out_body_len) {
    emit_c_body_split(ctx, &ctx->func, img, hdr_sb, heap);
    if (out_body) *out_body = ctx->sb_body.data ? ctx->sb_body.data : "";
    if (out_body_len) *out_body_len = ctx->sb_body.len;
    return hdr_sb->len + ctx->sb_body.len + 2u;
}

void bd_emit_c(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int emit_json_meta) {
    const bd_func *f = &ctx->func;
    if (!emit_json_meta) {
        emit_c_body(ctx, f, img, sb, heap);
        return;
    }
    if (!ctx->sb_code.data) bd_sb_init_heap(&ctx->sb_code, 4u * 1024u);
    bd_sb_reset(&ctx->sb_code);
    emit_c_body(ctx, f, img, &ctx->sb_code, 1);

    if (!ctx->sb_sig.data) bd_sb_init_heap(&ctx->sb_sig, 256u);
    bd_sb_reset(&ctx->sb_sig);
    emit_signature(f, img, &ctx->sb_sig, 1);
    bd_sb_terminate(&ctx->sb_sig);

    bd_sb_lit(sb, "{\"entry\":\"", heap);
    bd_sb_hex(sb, f->entry_vaddr, heap);
    bd_sb_lit(sb, "\",\"end\":\"", heap);
    bd_sb_hex(sb, f->end_vaddr, heap);
    bd_sb_lit(sb, "\",\"name\":", heap);
    if (f->name && f->name_len) bd_sb_json_escaped(sb, f->name, f->name_len, heap);
    else {
        if (!ctx->sb_name.data) bd_sb_init_heap(&ctx->sb_name, 128u);
        bd_sb_reset(&ctx->sb_name);
        emit_func_name(f, img, f->entry_vaddr, &ctx->sb_name, 1);
        bd_sb_json_escaped(sb, ctx->sb_name.data, ctx->sb_name.len, heap);
    }
    bd_sb_lit(sb, ",\"signature\":", heap);
    bd_sb_json_escaped(sb, ctx->sb_sig.data, ctx->sb_sig.len, heap);
    bd_sb_lit(sb, ",\"c_code\":", heap);
    bd_sb_json_escaped(sb, ctx->sb_code.data, ctx->sb_code.len, heap);
    bd_sb_lit(sb, ",\"callees\":[", heap);
    for (uint32_t i = 0; i < f->n_callees; i++) {
        if (i > 0) bd_sb_putc_fast(sb, ',', heap);
        bd_sb_putc_fast(sb, '"', heap);
        bd_sb_hex(sb, f->callees[i], heap);
        bd_sb_putc_fast(sb, '"', heap);
    }
    bd_sb_lit(sb, "],\"data_refs\":[", heap);
    for (uint32_t i = 0; i < f->n_data_refs; i++) {
        if (i > 0) bd_sb_putc_fast(sb, ',', heap);
        bd_sb_putc_fast(sb, '"', heap);
        bd_sb_hex(sb, f->data_refs[i], heap);
        bd_sb_putc_fast(sb, '"', heap);
    }
    bd_sb_lit(sb, "],\"stats\":{\"insts\":", heap);
    bd_sb_u64(sb, f->n_insts, heap);
    bd_sb_lit(sb, ",\"bbs\":", heap);
    bd_sb_u64(sb, f->n_bbs, heap);
    bd_sb_lit(sb, ",\"ops_raw\":", heap);
    bd_sb_u64(sb, f->ops_raw, heap);
    bd_sb_lit(sb, ",\"ops_live\":", heap);
    bd_sb_u64(sb, f->ops_live, heap);
    bd_sb_lit(sb, ",\"opt_iters\":", heap);
    bd_sb_u64(sb, f->opt_iters, heap);
    bd_sb_lit(sb, ",\"params\":", heap);
    bd_sb_u64(sb, f->n_params, heap);
    bd_sb_lit(sb, ",\"locals\":", heap);
    bd_sb_u64(sb, f->n_vars, heap);
    bd_sb_lit(sb, ",\"switches\":", heap);
    bd_sb_u64(sb, f->n_switches, heap);
    bd_sb_lit(sb, ",\"code_bytes\":", heap);
    bd_sb_u64(sb, f->code_bytes, heap);
    bd_sb_lit(sb, ",\"irreducible\":", heap);
    if (f->has_irreducible) bd_sb_lit(sb, "true", heap);
    else bd_sb_lit(sb, "false", heap);
    bd_sb_lit(sb, ",\"elapsed_ns\":", heap);
    bd_sb_u64(sb, f->elapsed_ns, heap);
    bd_sb_lit(sb, "}}\n", heap);
}

// -----------------------------------------------------------------------------
// Micro-IR / SSA emitter
// -----------------------------------------------------------------------------

void bd_emit_ir(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int as_json) {
    (void)img;
    const bd_func *f = &ctx->func;
    if (!as_json) {
        bd_sb_append(sb, "func ", heap);
        bd_sb_hex(sb, f->entry_vaddr, heap);
        bd_sb_append(sb, " (raw=", heap);
        bd_sb_u64(sb, f->ops_raw, heap);
        bd_sb_append(sb, ", live=", heap);
        bd_sb_u64(sb, f->ops_live, heap);
        bd_sb_append(sb, ")\n", heap);
        for (uint32_t b = 0; b < f->n_bbs; b++) {
            const bd_bb *bb = &f->bbs[b];
            bd_sb_append(sb, "bb", heap);
            bd_sb_u64(sb, b, heap);
            bd_sb_append(sb, " @", heap);
            bd_sb_hex(sb, bb->start_vaddr, heap);
            bd_sb_append(sb, ":\n", heap);
            for (uint32_t j = 0; j < bb->op_count; j++) {
                const bd_op *op = &f->ops[bb->ops[j]];
                if (op->flags & BD_OP_DEAD) continue;
                bd_sb_append(sb, "  ", heap);
                if (op->out != BD_VAL_NONE) {
                    bd_sb_putc(sb, '%', heap);
                    bd_sb_u64(sb, op->out, heap);
                    bd_sb_append(sb, " = ", heap);
                }
                bd_sb_append(sb, ir_op_name(op->kind), heap);
                if (op->size) { bd_sb_putc(sb, '.', heap); bd_sb_u64(sb, op->size * 8u, heap); }
                for (int k = 0; k < 3; k++) {
                    if (op->in[k] != BD_VAL_NONE) {
                        bd_sb_append(sb, k == 0 ? " " : ", ", heap);
                        uint32_t v = op->in[k];
                        if (v < f->n_vals && (f->vals[v].flags & BD_VAL_CONST)) {
                            bd_sb_hex(sb, f->vals[v].const_val, heap);
                        } else {
                            bd_sb_putc(sb, '%', heap);
                            bd_sb_u64(sb, v, heap);
                        }
                    }
                }
                if (op->arg_count > 0) {
                    bd_sb_append(sb, " (", heap);
                    for (uint32_t k = 0; k < op->arg_count; k++) {
                        if (k > 0) bd_sb_append(sb, ", ", heap);
                        bd_sb_putc(sb, '%', heap);
                        bd_sb_u64(sb, f->arg_pool[op->arg_start + k], heap);
                    }
                    bd_sb_putc(sb, ')', heap);
                }
                if (op->imm != 0 || op->kind == BD_IR_BR || op->kind == BD_IR_CALL) {
                    bd_sb_append(sb, " #", heap);
                    bd_sb_hex(sb, op->imm, heap);
                }
                bd_sb_putc(sb, '\n', heap);
            }
        }
        return;
    }

    bd_sb_append(sb, "{\"entry\":\"", heap);
    bd_sb_hex(sb, f->entry_vaddr, heap);
    bd_sb_append(sb, "\",\"raw\":", heap);
    bd_sb_append(sb, (as_json == 2) ? "true" : "false", heap);
    bd_sb_append(sb, ",\"ops_raw\":", heap);
    bd_sb_u64(sb, f->ops_raw, heap);
    bd_sb_append(sb, ",\"ops_live\":", heap);
    bd_sb_u64(sb, f->ops_live, heap);
    bd_sb_append(sb, ",\"ops\":[", heap);
    int first = 1;
    for (uint32_t b = 0; b < f->n_bbs; b++) {
        const bd_bb *bb = &f->bbs[b];
        for (uint32_t j = 0; j < bb->op_count; j++) {
            const bd_op *op = &f->ops[bb->ops[j]];
            if (op->flags & BD_OP_DEAD) continue;
            if (!first) bd_sb_putc(sb, ',', heap);
            first = 0;
            bd_sb_append(sb, "{\"bb\":", heap);
            bd_sb_u64(sb, b, heap);
            bd_sb_append(sb, ",\"op\":\"", heap);
            bd_sb_append(sb, ir_op_name(op->kind), heap);
            bd_sb_append(sb, "\",\"size\":", heap);
            bd_sb_u64(sb, op->size, heap);
            bd_sb_append(sb, ",\"out\":", heap);
            if (op->out == BD_VAL_NONE) bd_sb_append(sb, "null", heap);
            else bd_sb_u64(sb, op->out, heap);
            bd_sb_append(sb, ",\"pc\":\"", heap);
            bd_sb_hex(sb, op->src_vaddr, heap);
            bd_sb_append(sb, "\"}", heap);
        }
    }
    bd_sb_append(sb, "]}\n", heap);
}

// -----------------------------------------------------------------------------
// CFG emitter
// -----------------------------------------------------------------------------

void bd_emit_cfg(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int as_json) {
    (void)img;
    const bd_func *f = &ctx->func;
    if (!as_json) {
        bd_sb_append(sb, "flowchart TD\n", heap);
        for (uint32_t b = 0; b < f->n_bbs; b++) {
            const bd_bb *bb = &f->bbs[b];
            bd_sb_append(sb, "  bb", heap);
            bd_sb_u64(sb, b, heap);
            bd_sb_append(sb, "[\"bb", heap);
            bd_sb_u64(sb, b, heap);
            bd_sb_append(sb, " ", heap);
            bd_sb_hex(sb, bb->start_vaddr, heap);
            bd_sb_append(sb, "..", heap);
            bd_sb_hex(sb, bb->end_vaddr, heap);
            if (bb->flags & BD_BB_LOOP_HDR) bd_sb_append(sb, " LOOP", heap);
            bd_sb_append(sb, "\"]\n", heap);
            for (uint32_t s = 0; s < bb->n_succs; s++) {
                bd_sb_append(sb, "  bb", heap);
                bd_sb_u64(sb, b, heap);
                bd_sb_append(sb, " --> bb", heap);
                bd_sb_u64(sb, bb->succs[s], heap);
                bd_sb_putc(sb, '\n', heap);
            }
        }
        return;
    }

    bd_sb_append(sb, "{\"entry\":\"", heap);
    bd_sb_hex(sb, f->entry_vaddr, heap);
    bd_sb_append(sb, "\",\"blocks\":[", heap);
    for (uint32_t b = 0; b < f->n_bbs; b++) {
        const bd_bb *bb = &f->bbs[b];
        if (b > 0) bd_sb_putc(sb, ',', heap);
        bd_sb_append(sb, "{\"id\":", heap);
        bd_sb_u64(sb, b, heap);
        bd_sb_append(sb, ",\"start\":\"", heap);
        bd_sb_hex(sb, bb->start_vaddr, heap);
        bd_sb_append(sb, "\",\"end\":\"", heap);
        bd_sb_hex(sb, bb->end_vaddr, heap);
        bd_sb_append(sb, "\",\"idom\":", heap);
        bd_sb_i64(sb, bb->idom, heap);
        bd_sb_append(sb, ",\"rpo\":", heap);
        bd_sb_i64(sb, bb->rpo, heap);
        bd_sb_append(sb, ",\"loop_hdr\":", heap);
        bd_sb_append(sb, (bb->flags & BD_BB_LOOP_HDR) ? "true" : "false", heap);
        bd_sb_append(sb, ",\"succs\":[", heap);
        for (uint32_t s = 0; s < bb->n_succs; s++) {
            if (s > 0) bd_sb_putc(sb, ',', heap);
            bd_sb_u64(sb, bb->succs[s], heap);
        }
        bd_sb_append(sb, "],\"preds\":[", heap);
        for (uint32_t p = 0; p < bb->n_preds; p++) {
            if (p > 0) bd_sb_putc(sb, ',', heap);
            bd_sb_u64(sb, bb->preds[p], heap);
        }
        bd_sb_append(sb, "]}", heap);
    }
    bd_sb_append(sb, "]}\n", heap);
}

// -----------------------------------------------------------------------------
// Disassembly emitter
// -----------------------------------------------------------------------------

void bd_emit_disasm(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int as_json) {
    const bd_func *f = &ctx->func;
    if (!as_json) {
        for (uint32_t i = 0; i < f->n_insts; i++) {
            const bd_inst *ins = &f->insts[i];
            bd_sb_hex(sb, ins->vaddr, heap);
            bd_sb_append(sb, ":\t", heap);
            if (f->arch == BD_ARCH_AARCH64) bd_a64_format_inst(ins, img, sb, heap);
            else if (f->arch == BD_ARCH_RV64) bd_rv64_format_inst(ins, img, sb, heap);
            else if (f->arch == BD_ARCH_MIPS32 || f->arch == BD_ARCH_PPC32 || f->arch == BD_ARCH_ARM32)
                bd_sleigh_format_inst(f->arch, ins, img, sb, heap);
            else bd_x64_format_inst(ins, img, sb, heap);
            bd_sb_putc(sb, '\n', heap);
        }
        return;
    }

    bd_sb_append(sb, "{\"entry\":\"", heap);
    bd_sb_hex(sb, f->entry_vaddr, heap);
    bd_sb_append(sb, "\",\"instructions\":[", heap);
    if (!ctx->sb_line.data) bd_sb_init_heap(&ctx->sb_line, 128u);
    for (uint32_t i = 0; i < f->n_insts; i++) {
        const bd_inst *ins = &f->insts[i];
        if (i > 0) bd_sb_putc_fast(sb, ',', heap);
        bd_sb_reset(&ctx->sb_line);
        if (f->arch == BD_ARCH_AARCH64) bd_a64_format_inst(ins, img, &ctx->sb_line, 1);
        else if (f->arch == BD_ARCH_RV64) bd_rv64_format_inst(ins, img, &ctx->sb_line, 1);
        else if (f->arch == BD_ARCH_MIPS32 || f->arch == BD_ARCH_PPC32 || f->arch == BD_ARCH_ARM32)
            bd_sleigh_format_inst(f->arch, ins, img, &ctx->sb_line, 1);
        else bd_x64_format_inst(ins, img, &ctx->sb_line, 1);
        bd_sb_lit(sb, "{\"addr\":\"", heap);
        bd_sb_hex(sb, ins->vaddr, heap);
        bd_sb_lit(sb, "\",\"len\":", heap);
        bd_sb_u64(sb, ins->len, heap);
        bd_sb_lit(sb, ",\"text\":", heap);
        bd_sb_json_escaped(sb, ctx->sb_line.data, ctx->sb_line.len, heap);
        bd_sb_putc_fast(sb, '}', heap);
    }
    bd_sb_lit(sb, "]}\n", heap);
}
