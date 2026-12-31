#include "bd_core.h"

#include <string.h>

// -----------------------------------------------------------------------------
// Compact RV64IM (RISC-V 64) decoder, formatter, and micro-IR lifter
// -----------------------------------------------------------------------------

const char *bd_rv64_reg_name(uint16_t reg, uint8_t size) {
    (void)size;
    static const char *RN[32] = {
        "zero","ra","sp","gp","tp","t0","t1","t2",
        "s0","s1","a0","a1","a2","a3","a4","a5",
        "a6","a7","s2","s3","s4","s5","s6","s7",
        "s8","s9","s10","s11","t3","t4","t5","t6"
    };
    return (reg < 32) ? RN[reg] : "x?";
}

static inline int64_t rv_sext(uint64_t v, unsigned bits) {
    uint64_t m = 1ull << (bits - 1);
    return (int64_t)((v ^ m) - m);
}

static inline bd_opnd rv_reg(uint16_t r) {
    bd_opnd o = {BD_OPND_REG, 8, 0, 0, r, BD_REG_NONE, 0};
    return o;
}

static inline bd_opnd rv_imm(int64_t v) {
    bd_opnd o = {BD_OPND_IMM, 8, 0, 0, BD_REG_NONE, BD_REG_NONE, v};
    return o;
}

int bd_rv64_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    memset(out, 0, sizeof(*out));
    out->vaddr = vaddr;
    out->cond = BD_CC_NONE;
    if (!code || max_len < 2) return 0;

    // 16-bit RVC compressed instruction check
    if ((code[0] & 3u) != 3u) {
        uint16_t h = 0;
        memcpy(&h, code, 2);
        out->len = 2;
        if (h == 0x8082u) { // c.ret (c.jr ra)
            out->mn = BD_MN_RET;
            out->flags |= BD_INST_RET | BD_INST_TERM;
            return 1;
        }
        if (h == 0x0001u) { out->mn = BD_MN_NOP; return 1; }
        out->mn = BD_MN_SSE_MISC;
        return 1;
    }

    if (max_len < 4) return 0;
    uint32_t w = 0;
    memcpy(&w, code, 4);
    out->len = 4;

    uint32_t opc = w & 0x7Fu;
    uint16_t rd = (uint16_t)((w >> 7) & 31u);
    uint32_t f3 = (w >> 12) & 7u;
    uint16_t rs1 = (uint16_t)((w >> 15) & 31u);
    uint16_t rs2 = (uint16_t)((w >> 20) & 31u);
    uint32_t f7 = (w >> 25) & 0x7Fu;

    int64_t imm_i = rv_sext(w >> 20, 12);
    int64_t imm_s = rv_sext(((w >> 25) << 5) | ((w >> 7) & 31u), 12);
    int64_t imm_b = rv_sext((((w >> 31) & 1u) << 12) | (((w >> 7) & 1u) << 11) |
                            (((w >> 25) & 0x3Fu) << 5) | (((w >> 8) & 0xFu) << 1), 13);
    int64_t imm_j = rv_sext((((w >> 31) & 1u) << 20) | (((w >> 12) & 0xFFu) << 12) |
                            (((w >> 20) & 1u) << 11) | (((w >> 21) & 0x3FFu) << 1), 21);
    int64_t imm_u = rv_sext(w & 0xFFFFF000u, 32);

    if (opc == 0x13u || opc == 0x1Bu) { // OP-IMM / OP-IMM-32
        uint8_t sz = (opc == 0x1Bu) ? 4 : 8;
        if (rd == 0 && rs1 == 0 && imm_i == 0 && f3 == 0) { out->mn = BD_MN_NOP; return 1; }
        switch (f3) {
        case 0: out->mn = (imm_i == 0) ? BD_MN_MOV : BD_MN_ADD; break;
        case 1: out->mn = BD_MN_SHL; break;
        case 4: out->mn = BD_MN_XOR; break;
        case 5: out->mn = (f7 & 0x20u) ? BD_MN_SAR : BD_MN_SHR; break;
        case 6: out->mn = BD_MN_OR; break;
        case 7: out->mn = BD_MN_AND; break;
        default: out->mn = BD_MN_ADD; break;
        }
        out->op[0] = rv_reg(rd); out->op[0].size = sz;
        out->op[1] = rv_reg(rs1); out->op[1].size = sz;
        if (out->mn == BD_MN_MOV) { out->opnd_count = 2; }
        else { out->op[2] = rv_imm((f3 == 1 || f3 == 5) ? (imm_i & 63) : imm_i); out->opnd_count = 3; }
        return 1;
    }
    if (opc == 0x33u || opc == 0x3Bu) { // OP / OP-32
        uint8_t sz = (opc == 0x3Bu) ? 4 : 8;
        if (f7 == 1u) {
            out->mn = (f3 == 0) ? BD_MN_MUL : (f3 == 4 ? BD_MN_IDIV : BD_MN_DIV);
        } else {
            switch (f3) {
            case 0: out->mn = (f7 & 0x20u) ? BD_MN_SUB : BD_MN_ADD; break;
            case 1: out->mn = BD_MN_SHL; break;
            case 4: out->mn = BD_MN_XOR; break;
            case 5: out->mn = (f7 & 0x20u) ? BD_MN_SAR : BD_MN_SHR; break;
            case 6: out->mn = BD_MN_OR; break;
            case 7: out->mn = BD_MN_AND; break;
            default: out->mn = BD_MN_ADD; break;
            }
        }
        out->op[0] = rv_reg(rd); out->op[0].size = sz;
        out->op[1] = rv_reg(rs1); out->op[1].size = sz;
        out->op[2] = rv_reg(rs2); out->op[2].size = sz;
        out->opnd_count = 3;
        return 1;
    }
    if (opc == 0x37u) { // LUI
        out->mn = BD_MN_MOV;
        out->op[0] = rv_reg(rd);
        out->op[1] = rv_imm(imm_u);
        out->opnd_count = 2;
        return 1;
    }
    if (opc == 0x17u) { // AUIPC
        out->mn = BD_MN_MOV;
        out->op[0] = rv_reg(rd);
        out->op[1] = rv_imm((int64_t)(vaddr + imm_u));
        out->opnd_count = 2;
        return 1;
    }
    if (opc == 0x03u) { // LOAD
        uint8_t sz = (uint8_t)(1u << (f3 & 3u));
        bd_opnd mem = {BD_OPND_MEM, sz, 1, 0, rs1, BD_REG_NONE, imm_i};
        out->mn = BD_MN_MOV;
        out->op[0] = rv_reg(rd); out->op[0].size = sz;
        out->op[1] = mem;
        out->opnd_count = 2;
        return 1;
    }
    if (opc == 0x23u) { // STORE
        uint8_t sz = (uint8_t)(1u << (f3 & 3u));
        bd_opnd mem = {BD_OPND_MEM, sz, 1, 0, rs1, BD_REG_NONE, imm_s};
        out->mn = BD_MN_MOV;
        out->op[0] = mem;
        out->op[1] = rv_reg(rs2); out->op[1].size = sz;
        out->opnd_count = 2;
        return 1;
    }
    if (opc == 0x63u) { // BRANCH
        static const uint8_t BCC[8] = {BD_CC_E, BD_CC_NE, BD_CC_E, BD_CC_E, BD_CC_L, BD_CC_GE, BD_CC_B, BD_CC_AE};
        out->mn = BD_MN_JCC;
        out->cond = BCC[f3];
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0] = rv_reg(rs1);
        out->op[1] = rv_reg(rs2);
        out->op[2].kind = BD_OPND_REL;
        out->op[2].size = 8;
        out->op[2].disp = (int64_t)(vaddr + imm_b);
        out->opnd_count = 3;
        return 1;
    }
    if (opc == 0x6Fu) { // JAL
        if (rd == 0) {
            out->mn = BD_MN_JMP;
            out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        } else {
            out->mn = BD_MN_CALL;
            out->flags |= BD_INST_CALL;
        }
        out->op[0].kind = BD_OPND_REL;
        out->op[0].size = 8;
        out->op[0].disp = (int64_t)(vaddr + imm_j);
        out->opnd_count = 1;
        return 1;
    }
    if (opc == 0x67u) { // JALR
        if (rd == 0 && rs1 == 1 && imm_i == 0) {
            out->mn = BD_MN_RET;
            out->flags |= BD_INST_RET | BD_INST_TERM;
        } else if (rd == 0) {
            out->mn = BD_MN_JMP;
            out->flags |= BD_INST_BRANCH | BD_INST_TERM | BD_INST_INDIRECT;
            out->op[0] = rv_reg(rs1);
            out->opnd_count = 1;
        } else {
            out->mn = BD_MN_CALL;
            out->flags |= BD_INST_CALL | BD_INST_INDIRECT;
            out->op[0] = rv_reg(rs1);
            out->opnd_count = 1;
        }
        return 1;
    }
    if (opc == 0x73u) {
        out->mn = BD_MN_SYSCALL;
        return 1;
    }
    out->mn = BD_MN_INVALID;
    return 1;
}

void bd_rv64_format_inst(const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap) {
    (void)img;
    const char *m = "unimp";
    switch (ins->mn) {
    case BD_MN_NOP: m = "nop"; break;
    case BD_MN_RET: m = "ret"; break;
    case BD_MN_MOV: m = "mv"; break;
    case BD_MN_ADD: m = "add"; break;
    case BD_MN_SUB: m = "sub"; break;
    case BD_MN_MUL: m = "mul"; break;
    case BD_MN_DIV: m = "divu"; break;
    case BD_MN_IDIV: m = "div"; break;
    case BD_MN_AND: m = "and"; break;
    case BD_MN_OR: m = "or"; break;
    case BD_MN_XOR: m = "xor"; break;
    case BD_MN_SHL: m = "sll"; break;
    case BD_MN_SHR: m = "srl"; break;
    case BD_MN_SAR: m = "sra"; break;
    case BD_MN_CALL: m = (ins->flags & BD_INST_INDIRECT) ? "jalr" : "call"; break;
    case BD_MN_JMP: m = "j"; break;
    case BD_MN_JCC: m = "b.cond"; break;
    case BD_MN_SYSCALL: m = "ecall"; break;
    default: break;
    }
    bd_sb_append(sb, m, heap);
    for (uint8_t i = 0; i < ins->opnd_count; i++) {
        bd_sb_append(sb, i == 0 ? " " : ", ", heap);
        const bd_opnd *o = &ins->op[i];
        if (o->kind == BD_OPND_REG) bd_sb_append(sb, bd_rv64_reg_name(o->reg, o->size), heap);
        else if (o->kind == BD_OPND_IMM || o->kind == BD_OPND_REL) bd_sb_hex(sb, (uint64_t)o->disp, heap);
        else if (o->kind == BD_OPND_MEM) {
            bd_sb_i64(sb, o->disp, heap);
            bd_sb_putc(sb, '(', heap);
            bd_sb_append(sb, bd_rv64_reg_name(o->reg, 8), heap);
            bd_sb_putc(sb, ')', heap);
        }
    }
}

static uint32_t rv_get(bd_ctx *ctx, uint32_t *regs, uint16_t r, uint8_t sz) {
    if (r == 0) return bd_val_const(ctx, 0, sz);
    if (r >= BD_REG_MAX) return bd_val_const(ctx, 0, sz);
    if (regs[r] == BD_VAL_NONE) regs[r] = bd_val_new(ctx, sz, r);
    return regs[r];
}

void bd_rv64_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                        const bd_inst *insts, uint32_t start, uint32_t count) {
    (void)img;
    uint32_t regs[BD_REG_MAX];
    for (uint32_t i = 0; i < BD_REG_MAX; i++) regs[i] = BD_VAL_NONE;

    // RV64 ABI: a0..a7 = x10..x17
    if (bb_id == 0) {
        for (uint32_t p = 0; p < 8; p++) {
            uint16_t r = (uint16_t)(10 + p);
            uint32_t pv = bd_val_new(ctx, 8, r);
            ctx->func.vals[pv].flags |= BD_VAL_PARAM;
            ctx->func.vals[pv].param_idx = (uint16_t)p;
            bd_op_new(ctx, bb_id, BD_IR_ARG_IN, 8, pv, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, p, insts[start].vaddr);
            regs[r] = pv;
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        const bd_inst *ins = &insts[start + i];
        uint64_t pc = ins->vaddr;
        uint8_t sz = ins->op[0].size ? ins->op[0].size : 8;
        if (ins->mn == BD_MN_MOV) {
            uint32_t v = BD_VAL_NONE;
            if (ins->op[1].kind == BD_OPND_IMM) v = bd_val_const(ctx, (uint64_t)ins->op[1].disp, sz);
            else if (ins->op[1].kind == BD_OPND_REG) v = rv_get(ctx, regs, ins->op[1].reg, sz);
            else {
                uint32_t base = rv_get(ctx, regs, ins->op[1].reg, 8);
                uint32_t ea = ins->op[1].disp ? bd_val_new(ctx, 8, BD_REG_NONE) : base;
                if (ins->op[1].disp) bd_op_new(ctx, bb_id, BD_IR_ADD, 8, ea, base, bd_val_const(ctx, (uint64_t)ins->op[1].disp, 8), BD_VAL_NONE, 0, pc);
                v = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_LOAD, sz, v, ea, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            if (ins->op[0].kind == BD_OPND_REG && ins->op[0].reg > 0) regs[ins->op[0].reg] = v;
            else if (ins->op[0].kind == BD_OPND_MEM) {
                uint32_t base = rv_get(ctx, regs, ins->op[0].reg, 8);
                uint32_t ea = ins->op[0].disp ? bd_val_new(ctx, 8, BD_REG_NONE) : base;
                if (ins->op[0].disp) bd_op_new(ctx, bb_id, BD_IR_ADD, 8, ea, base, bd_val_const(ctx, (uint64_t)ins->op[0].disp, 8), BD_VAL_NONE, 0, pc);
                bd_op_new(ctx, bb_id, BD_IR_STORE, sz, BD_VAL_NONE, ea, v, BD_VAL_NONE, 0, pc);
            }
        } else if (ins->mn == BD_MN_ADD || ins->mn == BD_MN_SUB || ins->mn == BD_MN_MUL ||
                   ins->mn == BD_MN_DIV || ins->mn == BD_MN_IDIV || ins->mn == BD_MN_AND ||
                   ins->mn == BD_MN_OR || ins->mn == BD_MN_XOR || ins->mn == BD_MN_SHL ||
                   ins->mn == BD_MN_SHR || ins->mn == BD_MN_SAR) {
            uint32_t a = rv_get(ctx, regs, ins->op[1].reg, sz);
            uint32_t b = (ins->op[2].kind == BD_OPND_IMM) ? bd_val_const(ctx, (uint64_t)ins->op[2].disp, sz)
                       : rv_get(ctx, regs, ins->op[2].reg, sz);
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
            if (ins->op[0].reg > 0) regs[ins->op[0].reg] = r;
        } else if (ins->mn == BD_MN_CALL) {
            uint32_t out = bd_val_new(ctx, 8, 10);
            if (ins->op[0].kind == BD_OPND_REL) {
                bd_func_add_callee(ctx, (uint64_t)ins->op[0].disp);
                bd_op_new(ctx, bb_id, BD_IR_CALL, 8, out, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
            } else {
                uint32_t t = rv_get(ctx, regs, ins->op[0].reg, 8);
                bd_op_new(ctx, bb_id, BD_IR_CALLIND, 8, out, t, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            regs[10] = out;
        } else if (ins->mn == BD_MN_JCC) {
            uint32_t a = rv_get(ctx, regs, ins->op[0].reg, 8);
            uint32_t b = rv_get(ctx, regs, ins->op[1].reg, 8);
            uint8_t irk = ins->cond == BD_CC_E ? BD_IR_EQ : (ins->cond == BD_CC_NE ? BD_IR_NE : (ins->cond == BD_CC_L ? BD_IR_SLT : (ins->cond == BD_CC_B ? BD_IR_ULT : BD_IR_NE)));
            uint32_t c = bd_val_new(ctx, 1, BD_REG_NONE);
            bd_op_new(ctx, bb_id, irk, 1, c, a, b, BD_VAL_NONE, 0, pc);
            bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 0, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[2].disp, pc);
        } else if (ins->mn == BD_MN_JMP && ins->op[0].kind == BD_OPND_REL) {
            bd_op_new(ctx, bb_id, BD_IR_BR, 0, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
        } else if (ins->mn == BD_MN_RET) {
            uint32_t rv = regs[10];
            bd_op_new(ctx, bb_id, BD_IR_RET, rv != BD_VAL_NONE ? ctx->func.vals[rv].size : 0, BD_VAL_NONE, rv, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
        }
    }
    if (bb_id < ctx->func.n_bbs) {
        memcpy(ctx->func.bbs[bb_id].exit_regs, regs, sizeof(ctx->func.bbs[bb_id].exit_regs));
    }
}
