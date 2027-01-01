#include "bd_core.h"

#include <string.h>

const char *bd_a64_reg_name(uint16_t reg, uint8_t size) {
    static const char *X[32] = {
        "x0","x1","x2","x3","x4","x5","x6","x7",
        "x8","x9","x10","x11","x12","x13","x14","x15",
        "x16","x17","x18","x19","x20","x21","x22","x23",
        "x24","x25","x26","x27","x28","x29","x30","sp"
    };
    static const char *W[32] = {
        "w0","w1","w2","w3","w4","w5","w6","w7",
        "w8","w9","w10","w11","w12","w13","w14","w15",
        "w16","w17","w18","w19","w20","w21","w22","w23",
        "w24","w25","w26","w27","w28","w29","w30","wsp"
    };
    if (reg == BD_A64_XZR) return size == 4 ? "wzr" : "xzr";
    if (reg >= BD_A64_V0 && reg < BD_A64_V0 + 32) return "v";
    if (reg == BD_A64_FLAGS) return "nzcv";
    if (reg >= 32) return "x?";
    return size == 4 ? W[reg] : X[reg];
}

static inline int64_t sext64(uint64_t v, unsigned bits) {
    uint64_t m = 1ull << (bits - 1);
    return (int64_t)((v ^ m) - m);
}

static inline uint8_t a64_cc_to_bd(uint8_t c) {
    // Map AArch64 condition encodings to BD_CC_*
    static const uint8_t M[16] = {
        BD_CC_E, BD_CC_NE, BD_CC_AE, BD_CC_B,
        BD_CC_S, BD_CC_NS, BD_CC_O,  BD_CC_NO,
        BD_CC_A, BD_CC_BE, BD_CC_GE, BD_CC_L,
        BD_CC_G, BD_CC_LE, BD_CC_ALWAYS, BD_CC_ALWAYS
    };
    return M[c & 15u];
}

static inline bd_opnd a64_reg(uint8_t r, uint8_t sz, int is_sp) {
    uint16_t id = (r == 31) ? (is_sp ? BD_A64_SP : BD_A64_XZR) : r;
    bd_opnd o = {BD_OPND_REG, sz, 0, 0, id, BD_REG_NONE, 0};
    return o;
}

int bd_a64_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    memset(out, 0, sizeof(*out));
    out->vaddr = vaddr;
    out->cond = BD_CC_NONE;
    if (!code || max_len < 4) return 0;

    uint32_t w;
    memcpy(&w, code, 4);
    out->len = 4;

    uint8_t sf = (w >> 31) & 1u;
    uint8_t sz = sf ? 8 : 4;
    uint8_t rd = w & 31u;
    uint8_t rn = (w >> 5) & 31u;
    uint8_t rm = (w >> 16) & 31u;

    // NOP / HINT
    if (w == 0xD503201Fu || (w & 0xFFFFF01Fu) == 0xD503201Fu) {
        out->mn = BD_MN_NOP;
        return 1;
    }
    // RET (default x30)
    if ((w & 0xFFFFFC1Fu) == 0xD65F0000u) {
        out->mn = BD_MN_RET;
        out->flags |= BD_INST_RET | BD_INST_TERM;
        if (rn != 30) { out->op[0] = a64_reg(rn, 8, 0); out->opnd_count = 1; }
        return 1;
    }
    // B / BL
    if ((w & 0x7C000000u) == 0x14000000u) {
        int64_t off = sext64(w & 0x03FFFFFFu, 26) * 4;
        uint8_t is_bl = (w >> 31) & 1u;
        out->mn = is_bl ? BD_MN_CALL : BD_MN_JMP;
        out->flags |= is_bl ? BD_INST_CALL : (BD_INST_BRANCH | BD_INST_TERM);
        out->op[0].kind = BD_OPND_REL;
        out->op[0].size = 8;
        out->op[0].disp = (int64_t)(vaddr + off);
        out->opnd_count = 1;
        return 1;
    }
    // BR / BLR
    if ((w & 0xFFFFFC1Fu) == 0xD61F0000u || (w & 0xFFFFFC1Fu) == 0xD63F0000u) {
        uint8_t is_blr = (w >> 21) & 1u;
        out->mn = is_blr ? BD_MN_CALL : BD_MN_JMP;
        out->flags |= BD_INST_INDIRECT | (is_blr ? BD_INST_CALL : (BD_INST_BRANCH | BD_INST_TERM));
        out->op[0] = a64_reg(rn, 8, 0);
        out->opnd_count = 1;
        return 1;
    }
    // B.cond
    if ((w & 0xFF000010u) == 0x54000000u) {
        int64_t off = sext64((w >> 5) & 0x7FFFFu, 19) * 4;
        out->mn = BD_MN_JCC;
        out->cond = a64_cc_to_bd((uint8_t)(w & 15u));
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0].kind = BD_OPND_REL;
        out->op[0].size = 8;
        out->op[0].disp = (int64_t)(vaddr + off);
        out->opnd_count = 1;
        return 1;
    }
    // CBZ / CBNZ
    if ((w & 0x7E000000u) == 0x34000000u) {
        int64_t off = sext64((w >> 5) & 0x7FFFFu, 19) * 4;
        out->mn = ((w >> 24) & 1u) ? BD_MN_CBNZ : BD_MN_CBZ;
        out->cond = ((w >> 24) & 1u) ? BD_CC_NE : BD_CC_E;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0] = a64_reg(rd, sz, 0);
        out->op[1].kind = BD_OPND_REL;
        out->op[1].size = 8;
        out->op[1].disp = (int64_t)(vaddr + off);
        out->opnd_count = 2;
        return 1;
    }
    // TBZ / TBNZ
    if ((w & 0x7E000000u) == 0x36000000u) {
        uint8_t bit = (uint8_t)((((w >> 31) & 1u) << 5) | ((w >> 19) & 31u));
        int64_t off = sext64((w >> 5) & 0x3FFFu, 14) * 4;
        out->mn = ((w >> 24) & 1u) ? BD_MN_TBNZ : BD_MN_TBZ;
        out->cond = ((w >> 24) & 1u) ? BD_CC_NE : BD_CC_E;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0] = a64_reg(rd, (bit >= 32) ? 8 : 4, 0);
        out->op[1].kind = BD_OPND_IMM; out->op[1].size = 1; out->op[1].disp = bit;
        out->op[2].kind = BD_OPND_REL; out->op[2].size = 8; out->op[2].disp = (int64_t)(vaddr + off);
        out->opnd_count = 3;
        return 1;
    }
    // ADRP / ADR
    if ((w & 0x1F000000u) == 0x10000000u) {
        uint64_t imm = (((uint64_t)((w >> 5) & 0x7FFFFu)) << 2) | ((w >> 29) & 3u);
        int64_t simm = sext64(imm, 21);
        uint64_t tgt = ((w >> 31) & 1u) ? ((vaddr & ~0xFFFull) + (uint64_t)(simm * 4096)) : (vaddr + (uint64_t)simm);
        out->mn = BD_MN_ADRP;
        out->op[0] = a64_reg(rd, 8, 0);
        out->op[1].kind = BD_OPND_IMM;
        out->op[1].size = 8;
        out->op[1].disp = (int64_t)tgt;
        out->opnd_count = 2;
        return 1;
    }
    // MOVZ / MOVN / MOVK
    if ((w & 0x1F800000u) == 0x12800000u) {
        uint8_t opc = (w >> 29) & 3u;
        uint16_t imm16 = (uint16_t)((w >> 5) & 0xFFFFu);
        uint8_t sh = (uint8_t)(((w >> 21) & 3u) * 16u);
        uint64_t val = ((uint64_t)imm16) << sh;
        if (opc == 0) val = ~val;
        out->mn = (opc == 3) ? BD_MN_MOVK : BD_MN_MOV;
        out->op[0] = a64_reg(rd, sz, 0);
        out->op[1].kind = BD_OPND_IMM;
        out->op[1].size = sz;
        out->op[1].disp = (int64_t)(sf ? val : (val & 0xFFFFFFFFull));
        out->opnd_count = 2;
        return 1;
    }
    // UBFM / SBFM (LSL/LSR/ASR/UXT/SXT aliases)
    if ((w & 0x1F800000u) == 0x13000000u) {
        uint8_t is_signed = ((w >> 29) & 3u) == 0;
        uint8_t immr = (uint8_t)((w >> 16) & 63u);
        uint8_t imms = (uint8_t)((w >> 10) & 63u);
        out->mn = is_signed ? BD_MN_SBFM : BD_MN_UBFM;
        out->arch_tag = (uint16_t)((immr << 8) | imms);
        out->op[0] = a64_reg(rd, sz, 0);
        out->op[1] = a64_reg(rn, sz, 0);
        out->op[2].kind = BD_OPND_IMM; out->op[2].size = 1; out->op[2].disp = immr;
        out->opnd_count = 3;
        return 1;
    }
    // ADD / ADDS / SUB / SUBS (immediate)
    if ((w & 0x1F000000u) == 0x11000000u) {
        uint8_t is_sub = (w >> 30) & 1u;
        uint8_t set_f = (w >> 29) & 1u;
        uint64_t imm12 = (w >> 10) & 0xFFFu;
        if ((w >> 22) & 1u) imm12 <<= 12;
        out->mn = (is_sub && set_f && rd == 31) ? BD_MN_CMP : (is_sub ? BD_MN_SUB : BD_MN_ADD);
        out->arch_tag = set_f;
        if (out->mn == BD_MN_CMP) {
            out->op[0] = a64_reg(rn, sz, 1);
            out->op[1].kind = BD_OPND_IMM; out->op[1].size = sz; out->op[1].disp = (int64_t)imm12;
            out->opnd_count = 2;
        } else {
            out->op[0] = a64_reg(rd, sz, !set_f);
            out->op[1] = a64_reg(rn, sz, 1);
            out->op[2].kind = BD_OPND_IMM; out->op[2].size = sz; out->op[2].disp = (int64_t)imm12;
            out->opnd_count = 3;
        }
        return 1;
    }
    // ADD / SUB / CMP (shifted register)
    if ((w & 0x1F200000u) == 0x0B000000u) {
        uint8_t is_sub = (w >> 30) & 1u;
        uint8_t set_f = (w >> 29) & 1u;
        out->mn = (is_sub && set_f && rd == 31) ? BD_MN_CMP : (is_sub ? BD_MN_SUB : BD_MN_ADD);
        out->arch_tag = set_f;
        if (out->mn == BD_MN_CMP) {
            out->op[0] = a64_reg(rn, sz, 0);
            out->op[1] = a64_reg(rm, sz, 0);
            out->opnd_count = 2;
        } else {
            out->op[0] = a64_reg(rd, sz, 0);
            out->op[1] = a64_reg(rn, sz, 0);
            out->op[2] = a64_reg(rm, sz, 0);
            out->opnd_count = 3;
        }
        return 1;
    }
    // ORR (MOV alias when rn == 31)
    if ((w & 0x7FE0FFE0u) == 0x2A0003E0u) {
        out->mn = BD_MN_MOV;
        out->op[0] = a64_reg(rd, sz, 0);
        out->op[1] = a64_reg(rm, sz, 0);
        out->opnd_count = 2;
        return 1;
    }
    // Logical (shifted register): AND, ORR, EOR, ANDS (BIC/ORN/EON subset)
    if ((w & 0x1F000000u) == 0x0A000000u) {
        uint8_t opc = (w >> 29) & 3u;
        uint8_t nbit = (w >> 21) & 1u;
        if (opc == 0) out->mn = BD_MN_AND;
        else if (opc == 1) out->mn = BD_MN_OR;
        else if (opc == 2) out->mn = BD_MN_XOR;
        else { out->mn = (rd == 31) ? BD_MN_TEST : BD_MN_AND; out->arch_tag = 1; }
        if (nbit) out->arch_tag |= 2u; // inverted rm (BIC/ORN/EON)
        if (out->mn == BD_MN_TEST) {
            out->op[0] = a64_reg(rn, sz, 0);
            out->op[1] = a64_reg(rm, sz, 0);
            out->opnd_count = 2;
        } else {
            out->op[0] = a64_reg(rd, sz, 0);
            out->op[1] = a64_reg(rn, sz, 0);
            out->op[2] = a64_reg(rm, sz, 0);
            out->opnd_count = 3;
        }
        return 1;
    }
    // Data-processing (2 source): UDIV / SDIV / LSLV / LSRV / ASRV
    if ((w & 0x5FE0E000u) == 0x1AC00000u) {
        uint8_t op2 = (uint8_t)((w >> 10) & 63u);
        if (op2 == 2) out->mn = BD_MN_DIV;
        else if (op2 == 3) out->mn = BD_MN_IDIV;
        else if (op2 == 8) out->mn = BD_MN_SHL;
        else if (op2 == 9) out->mn = BD_MN_SHR;
        else if (op2 == 10) out->mn = BD_MN_SAR;
        else { out->mn = BD_MN_INVALID; return 1; }
        out->op[0] = a64_reg(rd, sz, 0);
        out->op[1] = a64_reg(rn, sz, 0);
        out->op[2] = a64_reg(rm, sz, 0);
        out->opnd_count = 3;
        return 1;
    }
    // MADD / MSUB (MUL when ra == 31)
    if ((w & 0x7FE00000u) == 0x1B000000u) {
        uint8_t ra = (w >> 10) & 31u;
        uint8_t is_sub = (w >> 15) & 1u;
        if (ra == 31 && !is_sub) {
            out->mn = BD_MN_MUL;
            out->op[0] = a64_reg(rd, sz, 0);
            out->op[1] = a64_reg(rn, sz, 0);
            out->op[2] = a64_reg(rm, sz, 0);
            out->opnd_count = 3;
        } else {
            out->mn = BD_MN_MADD;
            out->arch_tag = (uint16_t)(is_sub | ((uint16_t)ra << 1));
            out->op[0] = a64_reg(rd, sz, 0);
            out->op[1] = a64_reg(rn, sz, 0);
            out->op[2] = a64_reg(rm, sz, 0);
            out->opnd_count = 3;
        }
        return 1;
    }
    // CSEL / CSINC (CSET alias when rn==31 && rm==31)
    if ((w & 0x5FE00800u) == 0x1A800000u) {
        uint8_t op2 = (uint8_t)((w >> 10) & 3u);
        uint8_t is_inv = (w >> 30) & 1u;
        out->mn = BD_MN_CSINC;
        out->cond = a64_cc_to_bd((uint8_t)((w >> 12) & 15u));
        out->arch_tag = (uint16_t)(op2 | (is_inv << 4));
        out->op[0] = a64_reg(rd, sz, 0);
        out->op[1] = a64_reg(rn, sz, 0);
        out->op[2] = a64_reg(rm, sz, 0);
        out->opnd_count = 3;
        return 1;
    }
    // LDR / STR unsigned immediate offset
    if ((w & 0x3B000000u) == 0x39000000u) {
        uint8_t lsz = 1u << ((w >> 30) & 3u);
        uint8_t is_ldr = (w >> 22) & 1u;
        int64_t off = (int64_t)(((w >> 10) & 0xFFFu) * lsz);
        bd_opnd mem = {BD_OPND_MEM, lsz, 1, 0, (rn == 31 ? BD_A64_SP : rn), BD_REG_NONE, off};
        out->mn = BD_MN_MOV;
        if (is_ldr) { out->op[0] = a64_reg(rd, lsz == 8 ? 8 : 4, 0); out->op[1] = mem; }
        else { out->op[0] = mem; out->op[1] = a64_reg(rd, lsz == 8 ? 8 : 4, 0); }
        out->opnd_count = 2;
        return 1;
    }
    // STP / LDP (with base reg + signed offset!)
    if ((w & 0x3A000000u) == 0x28000000u) {
        uint8_t lsz = ((w >> 31) & 1u) ? 8 : 4;
        int64_t off = sext64((w >> 15) & 0x7Fu, 7) * (int64_t)lsz;
        out->mn = ((w >> 22) & 1u) ? BD_MN_LDP : BD_MN_STP;
        out->arch_tag = (uint16_t)(((w >> 23) & 3u)); // 1=post, 2=signed, 3=pre
        out->op[0] = a64_reg(rd, lsz, 0);
        out->op[1] = a64_reg((w >> 10) & 31u, lsz, 0);
        out->op[2] = (bd_opnd){BD_OPND_MEM, lsz, 1, 0, (rn == 31 ? BD_A64_SP : rn), BD_REG_NONE, off};
        out->opnd_count = 3;
        return 1;
    }
    // SVC
    if ((w & 0xFFE0001Fu) == 0xD4000001u) {
        out->mn = BD_MN_SYSCALL;
        return 1;
    }
    out->mn = BD_MN_INVALID;
    return 1;
}

void bd_a64_format_inst(const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap) {
    (void)img;
    const char *m = "udf";
    switch (ins->mn) {
    case BD_MN_NOP: m = "nop"; break;
    case BD_MN_RET: m = "ret"; break;
    case BD_MN_CALL: m = (ins->flags & BD_INST_INDIRECT) ? "blr" : "bl"; break;
    case BD_MN_JMP: m = (ins->flags & BD_INST_INDIRECT) ? "br" : "b"; break;
    case BD_MN_JCC: m = "b.cond"; break;
    case BD_MN_CBZ: m = "cbz"; break;
    case BD_MN_CBNZ: m = "cbnz"; break;
    case BD_MN_TBZ: m = "tbz"; break;
    case BD_MN_TBNZ: m = "tbnz"; break;
    case BD_MN_ADRP: m = "adrp"; break;
    case BD_MN_MOV: m = "mov"; break;
    case BD_MN_MOVK: m = "movk"; break;
    case BD_MN_ADD: m = "add"; break;
    case BD_MN_SUB: m = "sub"; break;
    case BD_MN_MUL: m = "mul"; break;
    case BD_MN_MADD: m = (ins->arch_tag & 1u) ? "msub" : "madd"; break;
    case BD_MN_DIV: m = "udiv"; break;
    case BD_MN_IDIV: m = "sdiv"; break;
    case BD_MN_AND: m = (ins->arch_tag & 2u) ? "bic" : "and"; break;
    case BD_MN_OR: m = (ins->arch_tag & 2u) ? "orn" : "orr"; break;
    case BD_MN_XOR: m = (ins->arch_tag & 2u) ? "eon" : "eor"; break;
    case BD_MN_TEST: m = "tst"; break;
    case BD_MN_SHL: m = "lsl"; break;
    case BD_MN_SHR: m = "lsr"; break;
    case BD_MN_SAR: m = "asr"; break;
    case BD_MN_UBFM: m = "ubfm"; break;
    case BD_MN_SBFM: m = "sbfm"; break;
    case BD_MN_CSINC: m = (ins->arch_tag & 1u) ? "csinc" : "csel"; break;
    case BD_MN_CMP: m = "cmp"; break;
    case BD_MN_STP: m = "stp"; break;
    case BD_MN_LDP: m = "ldp"; break;
    case BD_MN_SYSCALL: m = "svc"; break;
    default: break;
    }
    bd_sb_append(sb, m, heap);
    for (uint8_t i = 0; i < ins->opnd_count; i++) {
        bd_sb_append(sb, i == 0 ? " " : ", ", heap);
        const bd_opnd *o = &ins->op[i];
        if (o->kind == BD_OPND_REG) bd_sb_append(sb, bd_a64_reg_name(o->reg, o->size), heap);
        else if (o->kind == BD_OPND_IMM || o->kind == BD_OPND_REL) bd_sb_hex(sb, (uint64_t)o->disp, heap);
        else if (o->kind == BD_OPND_MEM) {
            bd_sb_putc(sb, '[', heap);
            bd_sb_append(sb, bd_a64_reg_name(o->reg, 8), heap);
            if (o->disp != 0) { bd_sb_append(sb, ", #", heap); bd_sb_i64(sb, o->disp, heap); }
            bd_sb_putc(sb, ']', heap);
        }
    }
    if (ins->mn == BD_MN_MADD) {
        uint8_t rsz = ins->op[0].size ? ins->op[0].size : 8;
        uint16_t ra_reg = a64_reg((uint8_t)((ins->arch_tag >> 1) & 31u), rsz, 0).reg;
        bd_sb_append(sb, ", ", heap);
        bd_sb_append(sb, bd_a64_reg_name(ra_reg, rsz), heap);
    } else if (ins->mn == BD_MN_UBFM || ins->mn == BD_MN_SBFM) {
        bd_sb_append(sb, ", ", heap);
        bd_sb_hex(sb, (uint64_t)(ins->arch_tag & 0xFFu), heap);
    }
}

static uint32_t a64_get(bd_ctx *ctx, uint32_t *regs, uint16_t r, uint8_t sz) {
    if (r == BD_A64_XZR) return bd_val_const(ctx, 0, sz);
    if (r >= BD_REG_MAX) return bd_val_const(ctx, 0, sz);
    if (regs[r] == BD_VAL_NONE) regs[r] = bd_val_new(ctx, sz, r);
    return regs[r];
}

static uint32_t a64_cond_val(bd_ctx *ctx, uint32_t bb_id, uint8_t cc, uint32_t flag_lhs, uint32_t flag_rhs, uint8_t flag_sz, uint64_t pc) {
    uint32_t a = flag_lhs != BD_VAL_NONE ? flag_lhs : bd_val_const(ctx, 0, flag_sz);
    uint32_t b = flag_rhs != BD_VAL_NONE ? flag_rhs : bd_val_const(ctx, 0, flag_sz);
    uint8_t irk = BD_IR_NE;
    int swap = 0;
    switch (cc) {
    case BD_CC_E:  irk = BD_IR_EQ; break;
    case BD_CC_NE: irk = BD_IR_NE; break;
    case BD_CC_L:  irk = BD_IR_SLT; break;
    case BD_CC_LE: irk = BD_IR_SLE; break;
    case BD_CC_G:  irk = BD_IR_SLT; swap = 1; break;
    case BD_CC_GE: irk = BD_IR_SLE; swap = 1; break;
    case BD_CC_B:  irk = BD_IR_ULT; break;
    case BD_CC_BE: irk = BD_IR_ULE; break;
    case BD_CC_A:  irk = BD_IR_ULT; swap = 1; break;
    case BD_CC_AE: irk = BD_IR_ULE; swap = 1; break;
    default: irk = BD_IR_NE; break;
    }
    if (swap) { uint32_t t = a; a = b; b = t; }
    uint32_t c = bd_val_new(ctx, 1, BD_REG_NONE);
    bd_op_new(ctx, bb_id, irk, 1, c, a, b, BD_VAL_NONE, 0, pc);
    return c;
}

void bd_a64_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                       const bd_inst *insts, uint32_t start, uint32_t count) {
    (void)img;
    uint32_t regs[BD_REG_MAX];
    for (uint32_t i = 0; i < BD_REG_MAX; i++) regs[i] = BD_VAL_NONE;
    uint32_t flag_lhs = BD_VAL_NONE, flag_rhs = BD_VAL_NONE;
    uint8_t flag_sz = 8;
    int32_t sp_delta = 0;

    if (bb_id == 0) {
        for (uint32_t p = 0; p < 8; p++) {
            uint32_t pv = bd_val_new(ctx, 8, (uint16_t)p);
            ctx->func.vals[pv].flags |= BD_VAL_PARAM;
            ctx->func.vals[pv].param_idx = (uint16_t)p;
            bd_op_new(ctx, bb_id, BD_IR_ARG_IN, 8, pv, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, p, insts[start].vaddr);
            regs[p] = pv;
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        const bd_inst *ins = &insts[start + i];
        uint64_t pc = ins->vaddr;
        uint8_t sz = ins->op[0].size ? ins->op[0].size : 8;
        if (ins->mn == BD_MN_ADRP) {
            uint32_t gv = bd_val_new(ctx, 8, ins->op[0].reg);
            ctx->func.vals[gv].flags |= BD_VAL_GLOBAL_PTR;
            ctx->func.vals[gv].const_val = (uint64_t)ins->op[1].disp;
            bd_op_new(ctx, bb_id, BD_IR_GLOBAL_ADDR, 8, gv, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[1].disp, pc);
            if (ins->op[0].reg < BD_REG_MAX) regs[ins->op[0].reg] = gv;
        } else if (ins->mn == BD_MN_MOV) {
            uint32_t v = BD_VAL_NONE;
            if (ins->op[1].kind == BD_OPND_IMM) v = bd_val_const(ctx, (uint64_t)ins->op[1].disp, sz);
            else if (ins->op[1].kind == BD_OPND_REG) v = a64_get(ctx, regs, ins->op[1].reg, sz);
            else {
                uint32_t base = a64_get(ctx, regs, ins->op[1].reg, 8);
                uint32_t ea = ins->op[1].disp ? bd_val_new(ctx, 8, BD_REG_NONE) : base;
                if (ins->op[1].disp) bd_op_new(ctx, bb_id, BD_IR_ADD, 8, ea, base, bd_val_const(ctx, (uint64_t)ins->op[1].disp, 8), BD_VAL_NONE, 0, pc);
                v = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_LOAD, sz, v, ea, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            if (ins->op[0].kind == BD_OPND_REG && ins->op[0].reg < BD_REG_MAX) regs[ins->op[0].reg] = v;
            else if (ins->op[0].kind == BD_OPND_MEM) {
                uint32_t base = a64_get(ctx, regs, ins->op[0].reg, 8);
                uint32_t ea = ins->op[0].disp ? bd_val_new(ctx, 8, BD_REG_NONE) : base;
                if (ins->op[0].disp) bd_op_new(ctx, bb_id, BD_IR_ADD, 8, ea, base, bd_val_const(ctx, (uint64_t)ins->op[0].disp, 8), BD_VAL_NONE, 0, pc);
                bd_op_new(ctx, bb_id, BD_IR_STORE, sz, BD_VAL_NONE, ea, v, BD_VAL_NONE, 0, pc);
            }
        } else if (ins->mn == BD_MN_ADD || ins->mn == BD_MN_SUB || ins->mn == BD_MN_MUL ||
                   ins->mn == BD_MN_DIV || ins->mn == BD_MN_IDIV || ins->mn == BD_MN_AND ||
                   ins->mn == BD_MN_OR || ins->mn == BD_MN_XOR || ins->mn == BD_MN_SHL ||
                   ins->mn == BD_MN_SHR || ins->mn == BD_MN_SAR) {
            // ADRP + ADD page+offset folding into direct GLOBAL_ADDR
            if (ins->mn == BD_MN_ADD && ins->op[2].kind == BD_OPND_IMM && ins->op[1].reg < BD_REG_MAX) {
                uint32_t bv = regs[ins->op[1].reg];
                if (bv != BD_VAL_NONE && (ctx->func.vals[bv].flags & BD_VAL_GLOBAL_PTR)) {
                    uint64_t addr = ctx->func.vals[bv].const_val + (uint64_t)ins->op[2].disp;
                    bd_func_add_data_ref(ctx, addr);
                    uint32_t gv = bd_val_new(ctx, 8, ins->op[0].reg);
                    ctx->func.vals[gv].flags |= BD_VAL_GLOBAL_PTR;
                    ctx->func.vals[gv].const_val = addr;
                    bd_op_new(ctx, bb_id, BD_IR_GLOBAL_ADDR, 8, gv, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, addr, pc);
                    if (ins->op[0].reg < BD_REG_MAX) regs[ins->op[0].reg] = gv;
                    continue;
                }
            }
            if (ins->op[0].reg == BD_A64_SP && ins->op[1].reg == BD_A64_SP && ins->op[2].kind == BD_OPND_IMM) {
                sp_delta += (ins->mn == BD_MN_SUB) ? -(int32_t)ins->op[2].disp : (int32_t)ins->op[2].disp;
                continue;
            }
            uint32_t a = a64_get(ctx, regs, ins->op[1].reg, sz);
            uint32_t b = (ins->op[2].kind == BD_OPND_IMM) ? bd_val_const(ctx, (uint64_t)ins->op[2].disp, sz)
                       : a64_get(ctx, regs, ins->op[2].reg, sz);
            if (ins->arch_tag & 2u) {
                uint32_t nb = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_NOT, sz, nb, b, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                b = nb;
            }
            uint8_t irk = BD_IR_ADD;
            if (ins->mn == BD_MN_SUB) irk = BD_IR_SUB;
            else if (ins->mn == BD_MN_MUL) irk = BD_IR_MUL;
            else if (ins->mn == BD_MN_DIV) irk = BD_IR_UDIV;
            else if (ins->mn == BD_MN_IDIV) irk = BD_IR_SDIV;
            else if (ins->mn == BD_MN_AND) irk = BD_IR_AND;
            else if (ins->mn == BD_MN_OR) irk = BD_IR_OR;
            else if (ins->mn == BD_MN_XOR) irk = BD_IR_XOR;
            else if (ins->mn == BD_MN_SHL) irk = BD_IR_SHL;
            else if (ins->mn == BD_MN_SHR) irk = BD_IR_SHR;
            else if (ins->mn == BD_MN_SAR) irk = BD_IR_SAR;
            uint32_t r = bd_val_new(ctx, sz, ins->op[0].reg);
            bd_op_new(ctx, bb_id, irk, sz, r, a, b, BD_VAL_NONE, 0, pc);
            if (ins->op[0].reg < BD_REG_MAX && ins->op[0].reg != BD_A64_XZR) regs[ins->op[0].reg] = r;
            if (ins->arch_tag & 1u) { flag_lhs = r; flag_rhs = bd_val_const(ctx, 0, sz); flag_sz = sz; }
        } else if (ins->mn == BD_MN_MADD) {
            uint32_t a = a64_get(ctx, regs, ins->op[1].reg, sz);
            uint32_t b = a64_get(ctx, regs, ins->op[2].reg, sz);
            uint16_t ra_reg = a64_reg((uint8_t)((ins->arch_tag >> 1) & 31u), sz, 0).reg;
            uint32_t c = a64_get(ctx, regs, ra_reg, sz);
            uint32_t p = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_MUL, sz, p, a, b, BD_VAL_NONE, 0, pc);
            uint32_t r = bd_val_new(ctx, sz, ins->op[0].reg);
            bd_op_new(ctx, bb_id, (ins->arch_tag & 1u) ? BD_IR_SUB : BD_IR_ADD, sz, r, c, p, BD_VAL_NONE, 0, pc);
            if (ins->op[0].reg < BD_REG_MAX) regs[ins->op[0].reg] = r;
        } else if (ins->mn == BD_MN_UBFM || ins->mn == BD_MN_SBFM) {
            uint8_t immr = (uint8_t)(ins->arch_tag >> 8);
            uint8_t imms = (uint8_t)(ins->arch_tag & 0xFFu);
            uint8_t wbits = (sz == 8) ? 64 : 32;
            uint32_t src = a64_get(ctx, regs, ins->op[1].reg, sz);
            uint32_t r = bd_val_new(ctx, sz, ins->op[0].reg);
            if (imms == wbits - 1) {
                bd_op_new(ctx, bb_id, ins->mn == BD_MN_SBFM ? BD_IR_SAR : BD_IR_SHR, sz, r, src, bd_val_const(ctx, immr, 1), BD_VAL_NONE, 0, pc);
            } else if (imms + 1 == immr) {
                bd_op_new(ctx, bb_id, BD_IR_SHL, sz, r, src, bd_val_const(ctx, wbits - immr, 1), BD_VAL_NONE, 0, pc);
            } else {
                uint64_t mask = (imms >= 63) ? ~0ull : ((1ull << (imms + 1)) - 1ull);
                bd_op_new(ctx, bb_id, BD_IR_AND, sz, r, src, bd_val_const(ctx, mask, sz), BD_VAL_NONE, 0, pc);
            }
            if (ins->op[0].reg < BD_REG_MAX) regs[ins->op[0].reg] = r;
        } else if (ins->mn == BD_MN_CSINC) {
            uint32_t c = a64_cond_val(ctx, bb_id, ins->cond, flag_lhs, flag_rhs, flag_sz, pc);
            uint32_t tval = a64_get(ctx, regs, ins->op[1].reg, sz);
            uint32_t fval = a64_get(ctx, regs, ins->op[2].reg, sz);
            if (ins->arch_tag & 1u) {
                uint32_t inc = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_ADD, sz, inc, fval, bd_val_const(ctx, 1, sz), BD_VAL_NONE, 0, pc);
                fval = inc;
            }
            uint32_t r = bd_val_new(ctx, sz, ins->op[0].reg);
            bd_op_new(ctx, bb_id, BD_IR_SELECT, sz, r, c, tval, fval, 0, pc);
            if (ins->op[0].reg < BD_REG_MAX) regs[ins->op[0].reg] = r;
        } else if (ins->mn == BD_MN_CMP) {
            flag_lhs = a64_get(ctx, regs, ins->op[0].reg, sz);
            flag_rhs = (ins->op[1].kind == BD_OPND_IMM) ? bd_val_const(ctx, (uint64_t)ins->op[1].disp, sz)
                     : a64_get(ctx, regs, ins->op[1].reg, sz);
            flag_sz = sz;
        } else if (ins->mn == BD_MN_TEST) {
            uint32_t a = a64_get(ctx, regs, ins->op[0].reg, sz);
            uint32_t b = a64_get(ctx, regs, ins->op[1].reg, sz);
            uint32_t t = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_AND, sz, t, a, b, BD_VAL_NONE, 0, pc);
            flag_lhs = t;
            flag_rhs = bd_val_const(ctx, 0, sz);
            flag_sz = sz;
        } else if (ins->mn == BD_MN_STP || ins->mn == BD_MN_LDP) {
            if (ins->op[2].reg == BD_A64_SP && (ins->arch_tag == 3 || ins->arch_tag == 1)) {
                sp_delta += (int32_t)ins->op[2].disp;
            }
            (void)sp_delta;
        } else if (ins->mn == BD_MN_CALL) {
            uint32_t out = bd_val_new(ctx, 8, 0);
            if (ins->op[0].kind == BD_OPND_REL) {
                bd_func_add_callee(ctx, (uint64_t)ins->op[0].disp);
                bd_op_new(ctx, bb_id, BD_IR_CALL, 8, out, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
            } else {
                uint32_t tgt = a64_get(ctx, regs, ins->op[0].reg, 8);
                bd_op_new(ctx, bb_id, BD_IR_CALLIND, 8, out, tgt, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            regs[0] = out;
        } else if (ins->mn == BD_MN_JCC) {
            uint32_t c = a64_cond_val(ctx, bb_id, ins->cond, flag_lhs, flag_rhs, flag_sz, pc);
            bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 0, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
        } else if (ins->mn == BD_MN_CBZ || ins->mn == BD_MN_CBNZ) {
            uint32_t a = a64_get(ctx, regs, ins->op[0].reg, sz);
            uint32_t c = bd_val_new(ctx, 1, BD_REG_NONE);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_CBZ ? BD_IR_EQ : BD_IR_NE, 1, c, a, bd_val_const(ctx, 0, sz), BD_VAL_NONE, 0, pc);
            bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 0, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[1].disp, pc);
        } else if (ins->mn == BD_MN_TBZ || ins->mn == BD_MN_TBNZ) {
            uint32_t a = a64_get(ctx, regs, ins->op[0].reg, sz);
            uint32_t mask = bd_val_const(ctx, 1ull << (ins->op[1].disp & 63), sz);
            uint32_t t = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_AND, sz, t, a, mask, BD_VAL_NONE, 0, pc);
            uint32_t c = bd_val_new(ctx, 1, BD_REG_NONE);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_TBZ ? BD_IR_EQ : BD_IR_NE, 1, c, t, bd_val_const(ctx, 0, sz), BD_VAL_NONE, 0, pc);
            bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 0, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[2].disp, pc);
        } else if (ins->mn == BD_MN_JMP && ins->op[0].kind == BD_OPND_REL) {
            bd_op_new(ctx, bb_id, BD_IR_BR, 0, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
        } else if (ins->mn == BD_MN_RET) {
            uint32_t rv = regs[0];
            bd_op_new(ctx, bb_id, BD_IR_RET, rv != BD_VAL_NONE ? ctx->func.vals[rv].size : 0, BD_VAL_NONE, rv, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
        }
    }
    if (bb_id < ctx->func.n_bbs) {
        memcpy(ctx->func.bbs[bb_id].exit_regs, regs, sizeof(ctx->func.bbs[bb_id].exit_regs));
    }
}
