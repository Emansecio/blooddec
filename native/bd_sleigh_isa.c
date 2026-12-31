#include "bd_core.h"
#include "bd_sleigh_mips32.h"
#include "bd_sleigh_ppc32.h"
#include "bd_sleigh_arm32.h"

#include <stdio.h>
#include <string.h>

static inline uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint8_t arm32_cond_to_bd(uint32_t c) {
    switch (c) {
    case 0: return BD_CC_E;   // EQ
    case 1: return BD_CC_NE;  // NE
    case 2: return BD_CC_AE;  // CS/HS
    case 3: return BD_CC_B;   // CC/LO
    case 4: return BD_CC_S;   // MI
    case 5: return BD_CC_NS;  // PL
    case 6: return BD_CC_O;   // VS
    case 7: return BD_CC_NO;  // VC
    case 8: return BD_CC_A;   // HI
    case 9: return BD_CC_BE;  // LS
    case 10: return BD_CC_GE; // GE
    case 11: return BD_CC_L;  // LT
    case 12: return BD_CC_G;  // GT
    case 13: return BD_CC_LE; // LE
    default: return BD_CC_ALWAYS;
    }
}

const char *bd_sleigh_reg_name(uint32_t arch, uint16_t reg) {
    if (arch == BD_ARCH_MIPS32) {
        static const char *const MR[32] = {
            "$zero","$at","$v0","$v1","$a0","$a1","$a2","$a3",
            "$t0","$t1","$t2","$t3","$t4","$t5","$t6","$t7",
            "$s0","$s1","$s2","$s3","$s4","$s5","$s6","$s7",
            "$t8","$t9","$k0","$k1","$gp","$sp","$fp","$ra"
        };
        if (reg < 32) return MR[reg];
        return "$r?";
    }
    if (arch == BD_ARCH_PPC32) {
        static const char *const PR[33] = {
            "r0","r1","r2","r3","r4","r5","r6","r7",
            "r8","r9","r10","r11","r12","r13","r14","r15",
            "r16","r17","r18","r19","r20","r21","r22","r23",
            "r24","r25","r26","r27","r28","r29","r30","r31","lr"
        };
        if (reg < 33) return PR[reg];
        return "r?";
    }
    if (arch == BD_ARCH_ARM32) {
        static const char *const AR[16] = {
            "r0","r1","r2","r3","r4","r5","r6","r7",
            "r8","r9","r10","r11","r12","sp","lr","pc"
        };
        if (reg < 16) return AR[reg];
        return "r?";
    }
    return "r?";
}

static bd_opnd mk_reg(uint16_t r) {
    bd_opnd o = { BD_OPND_REG, 4, 0, 0, r, BD_REG_NONE, 0 };
    return o;
}

static bd_opnd mk_imm(int64_t v) {
    bd_opnd o = { BD_OPND_IMM, 4, 0, 0, BD_REG_NONE, BD_REG_NONE, v };
    return o;
}

static bd_opnd mk_rel(uint64_t tgt) {
    bd_opnd o = { BD_OPND_REL, 4, 0, 0, BD_REG_NONE, BD_REG_NONE, (int64_t)tgt };
    return o;
}

static bd_opnd mk_mem(uint16_t base, int64_t disp, uint8_t sz) {
    bd_opnd o = { BD_OPND_MEM, sz, 1, 0, base, BD_REG_NONE, disp };
    return o;
}

static uint16_t pcode_to_mn(uint16_t pop) {
    switch (pop) {
    case PC_NOP: return BD_MN_NOP;
    case PC_COPY: return BD_MN_MOV;
    case PC_ADD: return BD_MN_ADD;
    case PC_SUB: return BD_MN_SUB;
    case PC_RSUB: return BD_MN_RSB;
    case PC_MUL: return BD_MN_IMUL;
    case PC_SDIV: return BD_MN_IDIV;
    case PC_AND: return BD_MN_AND;
    case PC_OR: return BD_MN_OR;
    case PC_XOR: return BD_MN_XOR;
    case PC_NOR: return BD_MN_NOR;
    case PC_BIC: return BD_MN_BIC;
    case PC_NOT: return BD_MN_MVN;
    case PC_SHL: return BD_MN_SHL;
    case PC_SHR: return BD_MN_SHR;
    case PC_SAR: return BD_MN_SAR;
    case PC_SLT: return BD_MN_SLT;
    case PC_ULT: return BD_MN_SLTU;
    case PC_LUI: return BD_MN_LUI;
    case PC_LOAD1: case PC_LOAD2: case PC_LOAD4:
    case PC_STORE1: case PC_STORE2: case PC_STORE4:
        return BD_MN_MOV;
    case PC_CMP: return BD_MN_CMP;
    case PC_TST: return BD_MN_TEST;
    case PC_JMP: return BD_MN_JMP;
    case PC_JR: return BD_MN_JMP;
    case PC_CALL: return BD_MN_CALL;
    case PC_CALLIND: return BD_MN_CALL;
    case PC_RET: return BD_MN_RET;
    case PC_BEQ: case PC_BNE: case PC_BLT: case PC_BGE:
    case PC_BGT: case PC_BLE: case PC_BLTZ: case PC_BGEZ:
    case PC_BLEZ: case PC_BGTZ:
        return BD_MN_JCC;
    case PC_MFLR: return BD_MN_MFLR;
    case PC_MTLR: return BD_MN_MTLR;
    default: return BD_MN_INVALID;
    }
}

static uint8_t pcode_branch_cond(uint16_t pop) {
    switch (pop) {
    case PC_BEQ: return BD_CC_E;
    case PC_BNE: return BD_CC_NE;
    case PC_BLT: case PC_BLTZ: return BD_CC_L;
    case PC_BGE: case PC_BGEZ: return BD_CC_GE;
    case PC_BGT: case PC_BGTZ: return BD_CC_G;
    case PC_BLE: case PC_BLEZ: return BD_CC_LE;
    default: return BD_CC_NONE;
    }
}

static uint8_t mem_size_for_pc(uint16_t pop) {
    if (pop == PC_LOAD1 || pop == PC_STORE1) return 1;
    if (pop == PC_LOAD2 || pop == PC_STORE2) return 2;
    return 4;
}

static int decode_mips32(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    if (max_len < 4) return 0;
    uint32_t w = read_u32_be(code);
    const bd_mips32_rule *r = bd_mips32_decode_rule(w);
    if (!r) return 0;

    out->vaddr = vaddr;
    out->len = 4;
    out->arch_tag = r->pcode_op;
    out->mn = pcode_to_mn(r->pcode_op);
    out->cond = pcode_branch_cond(r->pcode_op);

    uint16_t rs = (uint16_t)bd_mips32_f_rs(w);
    uint16_t rt = (uint16_t)bd_mips32_f_rt(w);
    uint16_t rd = (uint16_t)bd_mips32_f_rd(w);
    uint32_t sh = bd_mips32_f_shamt(w);
    int32_t simm = bd_mips32_f_imm16(w);
    uint32_t uimm = bd_mips32_f_uimm(w);
    uint32_t jidx = bd_mips32_f_jidx(w);

    switch (r->fmt) {
    case FMT_NONE:
        out->opnd_count = 0;
        break;
    case FMT_R1: // jr rs (jr $ra -> ret)
        out->op[0] = mk_reg(rs);
        out->opnd_count = 1;
        if (rs == 31) {
            out->mn = BD_MN_RET;
            out->arch_tag = PC_RET;
            out->flags |= BD_INST_RET | BD_INST_TERM;
        } else {
            out->flags |= BD_INST_BRANCH | BD_INST_TERM | BD_INST_INDIRECT;
        }
        break;
    case FMT_JALR:
        out->op[0] = mk_reg(rd);
        out->op[1] = mk_reg(rs);
        out->opnd_count = 2;
        out->flags |= BD_INST_CALL | BD_INST_INDIRECT;
        break;
    case FMT_JUMP: {
        uint64_t tgt = ((vaddr + 4) & 0xF0000000ull) | ((uint64_t)jidx << 2);
        out->op[0] = mk_rel(tgt);
        out->opnd_count = 1;
        if (r->pcode_op == PC_CALL) out->flags |= BD_INST_CALL;
        else out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        break;
    }
    case FMT_BRANCH: {
        uint64_t tgt = (uint64_t)((int64_t)(vaddr + 4) + ((int64_t)simm << 2));
        out->op[0] = mk_reg(rs);
        out->op[1] = (r->pcode_op == PC_BEQ || r->pcode_op == PC_BNE) ? mk_reg(rt) : mk_imm(0);
        out->op[2] = mk_rel(tgt);
        out->opnd_count = 3;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        break;
    }
    case FMT_UIMM:
        out->op[0] = mk_reg(rt);
        out->op[1] = mk_imm((int64_t)uimm << 16);
        out->opnd_count = 2;
        break;
    case FMT_SHAMT:
        out->op[0] = mk_reg(rd);
        out->op[1] = mk_reg(rt);
        out->op[2] = mk_imm((int64_t)sh);
        out->opnd_count = 3;
        break;
    case FMT_IMM:
        out->op[0] = mk_reg(rt);
        out->op[1] = mk_reg(rs);
        out->op[2] = (r->pcode_op == PC_AND || r->pcode_op == PC_OR || r->pcode_op == PC_XOR)
                     ? mk_imm((int64_t)uimm) : mk_imm((int64_t)simm);
        out->opnd_count = 3;
        break;
    case FMT_MEM: {
        uint8_t sz = mem_size_for_pc(r->pcode_op);
        if (r->pcode_op >= PC_STORE1 && r->pcode_op <= PC_STORE4) {
            out->op[0] = mk_mem(rs, simm, sz);
            out->op[1] = mk_reg(rt);
        } else {
            out->op[0] = mk_reg(rt);
            out->op[1] = mk_mem(rs, simm, sz);
        }
        out->opnd_count = 2;
        break;
    }
    default: // FMT_R3
        out->op[0] = mk_reg(rd);
        out->op[1] = mk_reg(rs);
        out->op[2] = mk_reg(rt);
        out->opnd_count = 3;
        break;
    }
    return 4;
}

static int decode_ppc32(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    if (max_len < 4) return 0;
    uint32_t w = read_u32_be(code);
    const bd_ppc32_rule *r = bd_ppc32_decode_rule(w);
    if (!r) return 0;

    out->vaddr = vaddr;
    out->len = 4;
    out->arch_tag = r->pcode_op;
    out->mn = pcode_to_mn(r->pcode_op);
    out->cond = pcode_branch_cond(r->pcode_op);

    uint16_t rd = (uint16_t)bd_ppc32_f_rd(w);
    uint16_t ra = (uint16_t)bd_ppc32_f_ra(w);
    uint16_t rb = (uint16_t)bd_ppc32_f_rb(w);
    int32_t simm = bd_ppc32_f_simm(w);
    uint32_t uimm = bd_ppc32_f_uimm(w);

    switch (r->fmt) {
    case FMT_NONE:
        if (r->pcode_op == PC_RET) {
            out->opnd_count = 0;
            out->flags |= BD_INST_RET | BD_INST_TERM;
        } else if (r->pcode_op == PC_MFLR || r->pcode_op == PC_MTLR) {
            out->op[0] = mk_reg(rd);
            out->opnd_count = 1;
        } else {
            out->opnd_count = 0;
        }
        break;
    case FMT_JUMP: {
        int64_t off = (int64_t)bd_ppc32_f_li(w) << 2;
        uint64_t tgt = (uint64_t)((int64_t)vaddr + off);
        out->op[0] = mk_rel(tgt);
        out->opnd_count = 1;
        if (r->pcode_op == PC_CALL) out->flags |= BD_INST_CALL;
        else out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        break;
    }
    case FMT_BRANCH: {
        int64_t off = (int64_t)bd_ppc32_f_bd(w) << 2;
        uint64_t tgt = (uint64_t)((int64_t)vaddr + off);
        out->op[0] = mk_rel(tgt);
        out->opnd_count = 1;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        break;
    }
    case FMT_CMP_IMM:
        out->op[0] = mk_reg(ra);
        out->op[1] = mk_imm(r->mnem[3] == 'l' ? (int64_t)uimm : (int64_t)simm);
        out->opnd_count = 2;
        break;
    case FMT_UIMM: // addis rd, ra, simm
        out->op[0] = mk_reg(rd);
        out->op[1] = mk_reg(ra);
        out->op[2] = mk_imm((int64_t)simm << 16);
        out->opnd_count = 3;
        break;
    case FMT_IMM:
        if (r->pcode_op == PC_AND || r->pcode_op == PC_OR || r->pcode_op == PC_XOR) {
            out->op[0] = mk_reg(ra);
            out->op[1] = mk_reg(rd);
            out->op[2] = mk_imm((int64_t)uimm);
        } else {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_reg(ra);
            out->op[2] = mk_imm((int64_t)simm);
        }
        out->opnd_count = 3;
        break;
    case FMT_MEM: {
        uint8_t sz = mem_size_for_pc(r->pcode_op);
        if (r->pcode_op >= PC_STORE1 && r->pcode_op <= PC_STORE4) {
            out->op[0] = mk_mem(ra, simm, sz);
            out->op[1] = mk_reg(rd);
        } else {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_mem(ra, simm, sz);
        }
        out->opnd_count = 2;
        break;
    }
    default: // FMT_R3
        if (r->pcode_op == PC_AND || r->pcode_op == PC_OR || r->pcode_op == PC_XOR ||
            r->pcode_op == PC_SHL || r->pcode_op == PC_SHR || r->pcode_op == PC_SAR) {
            out->op[0] = mk_reg(ra);
            out->op[1] = mk_reg(rd);
            out->op[2] = mk_reg(rb);
        } else {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_reg(ra);
            out->op[2] = mk_reg(rb);
        }
        out->opnd_count = 3;
        break;
    }
    return 4;
}

static int decode_arm32(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    if (max_len < 4) return 0;
    uint32_t w = read_u32_le(code);
    const bd_arm32_rule *r = bd_arm32_decode_rule(w);
    if (!r) return 0;

    out->vaddr = vaddr;
    out->len = 4;
    out->arch_tag = r->pcode_op;
    out->mn = pcode_to_mn(r->pcode_op);
    uint32_t cc = bd_arm32_f_cond(w);
    out->cond = BD_CC_NONE;

    uint16_t rn = (uint16_t)bd_arm32_f_rn(w);
    uint16_t rd = (uint16_t)bd_arm32_f_rd(w);
    uint16_t rm = (uint16_t)bd_arm32_f_rm(w);
    uint32_t imm12 = bd_arm32_f_imm12(w);

    switch (r->fmt) {
    case FMT_NONE:
        out->opnd_count = 0;
        break;
    case FMT_R1: // bx rm (bx lr -> ret)
        out->op[0] = mk_reg(rm);
        out->opnd_count = 1;
        if (rm == 14) {
            out->mn = BD_MN_RET;
            out->arch_tag = PC_RET;
            out->flags |= BD_INST_RET | BD_INST_TERM;
        } else {
            out->flags |= BD_INST_BRANCH | BD_INST_TERM | BD_INST_INDIRECT;
        }
        break;
    case FMT_JUMP: {
        int64_t off = ((int64_t)bd_arm32_f_imm24(w) << 2) + 8;
        uint64_t tgt = (uint64_t)((int64_t)vaddr + off);
        out->op[0] = mk_rel(tgt);
        out->opnd_count = 1;
        if (r->pcode_op == PC_CALL) {
            out->flags |= BD_INST_CALL;
        } else if (cc < 14) {
            out->mn = BD_MN_JCC;
            out->cond = arm32_cond_to_bd(cc);
            out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        } else {
            out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        }
        break;
    }
    case FMT_CMP_REG:
        out->op[0] = mk_reg(rn);
        out->op[1] = mk_reg(rm);
        out->opnd_count = 2;
        break;
    case FMT_CMP_IMM:
        out->op[0] = mk_reg(rn);
        out->op[1] = mk_imm((int64_t)(imm12 & 0xFFu));
        out->opnd_count = 2;
        break;
    case FMT_R2:
        out->op[0] = mk_reg(rd);
        out->op[1] = mk_reg(rm);
        out->opnd_count = 2;
        break;
    case FMT_IMM: {
        // ARM rotated immediate: imm8 ror (rot*2)
        uint32_t imm8 = imm12 & 0xFFu;
        uint32_t rot = ((imm12 >> 8) & 0xFu) * 2u;
        uint32_t val = rot ? ((imm8 >> rot) | (imm8 << (32u - rot))) : imm8;
        if (r->pcode_op == PC_COPY) {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_imm((int64_t)val);
            out->opnd_count = 2;
        } else {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_reg(rn);
            out->op[2] = mk_imm((int64_t)val);
            out->opnd_count = 3;
        }
        break;
    }
    case FMT_MEM: {
        uint8_t sz = mem_size_for_pc(r->pcode_op);
        if (r->pcode_op >= PC_STORE1 && r->pcode_op <= PC_STORE4) {
            out->op[0] = mk_mem(rn, (int64_t)imm12, sz);
            out->op[1] = mk_reg(rd);
        } else {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_mem(rn, (int64_t)imm12, sz);
        }
        out->opnd_count = 2;
        break;
    }
    default: // FMT_R3 (mul uses Rd=rn, Rm=rm, Rs=(w>>8)&0xf)
        if (r->pcode_op == PC_MUL) {
            out->op[0] = mk_reg(rn);
            out->op[1] = mk_reg(rm);
            out->op[2] = mk_reg((uint16_t)((w >> 8) & 0xFu));
        } else {
            out->op[0] = mk_reg(rd);
            out->op[1] = mk_reg(rn);
            out->op[2] = mk_reg(rm);
        }
        out->opnd_count = 3;
        break;
    }
    return 4;
}

int bd_sleigh_decode_one(uint32_t arch, const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    memset(out, 0, sizeof(*out));
    out->cond = BD_CC_NONE;
    if (arch == BD_ARCH_MIPS32) return decode_mips32(code, max_len, vaddr, out);
    if (arch == BD_ARCH_PPC32) return decode_ppc32(code, max_len, vaddr, out);
    if (arch == BD_ARCH_ARM32) return decode_arm32(code, max_len, vaddr, out);
    return 0;
}

void bd_sleigh_format_inst(uint32_t arch, const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap) {
    (void)img;
    const char *m = "?";
    switch (ins->arch_tag) {
    case PC_NOP: m = "nop"; break;
    case PC_COPY: m = "mov"; break;
    case PC_ADD: m = "add"; break;
    case PC_SUB: m = "sub"; break;
    case PC_RSUB: m = (arch == BD_ARCH_PPC32) ? "subf" : "rsb"; break;
    case PC_MUL: m = (arch == BD_ARCH_PPC32) ? "mullw" : "mul"; break;
    case PC_SDIV: m = (arch == BD_ARCH_PPC32) ? "divw" : "div"; break;
    case PC_AND: m = "and"; break;
    case PC_OR: m = (arch == BD_ARCH_ARM32) ? "orr" : "or"; break;
    case PC_XOR: m = (arch == BD_ARCH_ARM32) ? "eor" : "xor"; break;
    case PC_NOR: m = "nor"; break;
    case PC_BIC: m = "bic"; break;
    case PC_NOT: m = "mvn"; break;
    case PC_SHL: m = (arch == BD_ARCH_PPC32) ? "slw" : "sll"; break;
    case PC_SHR: m = (arch == BD_ARCH_PPC32) ? "srw" : "srl"; break;
    case PC_SAR: m = (arch == BD_ARCH_PPC32) ? "sraw" : "sra"; break;
    case PC_SLT: m = "slt"; break;
    case PC_ULT: m = "sltu"; break;
    case PC_LUI: m = (arch == BD_ARCH_PPC32) ? "addis" : "lui"; break;
    case PC_LOAD1: m = (arch == BD_ARCH_ARM32) ? "ldrb" : (arch == BD_ARCH_PPC32 ? "lbz" : "lbu"); break;
    case PC_LOAD2: m = (arch == BD_ARCH_PPC32) ? "lhz" : "lhu"; break;
    case PC_LOAD4: m = (arch == BD_ARCH_ARM32) ? "ldr" : (arch == BD_ARCH_PPC32 ? "lwz" : "lw"); break;
    case PC_STORE1: m = (arch == BD_ARCH_ARM32) ? "strb" : (arch == BD_ARCH_PPC32 ? "stb" : "sb"); break;
    case PC_STORE2: m = (arch == BD_ARCH_PPC32) ? "sth" : "sh"; break;
    case PC_STORE4: m = (arch == BD_ARCH_ARM32) ? "str" : (arch == BD_ARCH_PPC32 ? "stw" : "sw"); break;
    case PC_CMP: m = (arch == BD_ARCH_PPC32) ? "cmpwi" : "cmp"; break;
    case PC_TST: m = "tst"; break;
    case PC_JMP: m = (arch == BD_ARCH_MIPS32) ? "j" : "b"; break;
    case PC_JR: m = (arch == BD_ARCH_ARM32) ? "bx" : "jr"; break;
    case PC_CALL: m = (arch == BD_ARCH_MIPS32) ? "jal" : "bl"; break;
    case PC_CALLIND: m = "jalr"; break;
    case PC_RET: m = (arch == BD_ARCH_PPC32) ? "blr" : (arch == BD_ARCH_ARM32 ? "bx lr" : "jr $ra"); break;
    case PC_BEQ: m = "beq"; break;
    case PC_BNE: m = "bne"; break;
    case PC_BLT: m = "blt"; break;
    case PC_BGE: m = "bge"; break;
    case PC_BGT: m = "bgt"; break;
    case PC_BLE: m = "ble"; break;
    case PC_BLTZ: m = "bltz"; break;
    case PC_BGEZ: m = "bgez"; break;
    case PC_BLEZ: m = "blez"; break;
    case PC_BGTZ: m = "bgtz"; break;
    case PC_MFLR: m = "mflr"; break;
    case PC_MTLR: m = "mtlr"; break;
    default: break;
    }
    bd_sb_append(sb, m, heap);
    for (uint8_t i = 0; i < ins->opnd_count; i++) {
        bd_sb_append(sb, i == 0 ? " " : ", ", heap);
        const bd_opnd *o = &ins->op[i];
        if (o->kind == BD_OPND_REG) {
            bd_sb_append(sb, bd_sleigh_reg_name(arch, o->reg), heap);
        } else if (o->kind == BD_OPND_IMM) {
            bd_sb_i64(sb, o->disp, heap);
        } else if (o->kind == BD_OPND_REL) {
            bd_sb_hex(sb, (uint64_t)o->disp, heap);
        } else if (o->kind == BD_OPND_MEM) {
            bd_sb_i64(sb, o->disp, heap);
            bd_sb_putc(sb, '(', heap);
            bd_sb_append(sb, bd_sleigh_reg_name(arch, o->reg), heap);
            bd_sb_putc(sb, ')', heap);
        }
    }
}

typedef struct sl_state {
    uint32_t regs[BD_REG_MAX];
    uint32_t cmp_lhs;
    uint32_t cmp_rhs;
} sl_state;

static uint32_t sl_get(bd_ctx *ctx, uint32_t arch, uint32_t bb_id, sl_state *st, uint16_t reg, uint64_t pc) {
    if (arch == BD_ARCH_MIPS32 && reg == 0) return bd_val_const(ctx, 0, 4);
    if (reg >= BD_REG_MAX) return bd_val_const(ctx, 0, 4);
    if (st->regs[reg] == BD_VAL_NONE) {
        uint32_t v = bd_val_new(ctx, 4, reg);
        bd_op_new(ctx, bb_id, BD_IR_ARG_IN, 4, v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, reg, pc);
        st->regs[reg] = v;
    }
    return st->regs[reg];
}

static uint32_t sl_load(bd_ctx *ctx, uint32_t arch, uint32_t bb_id, sl_state *st, const bd_opnd *o, uint64_t pc) {
    if (o->kind == BD_OPND_IMM) return bd_val_const(ctx, (uint64_t)o->disp, 4);
    if (o->kind == BD_OPND_REG) return sl_get(ctx, arch, bb_id, st, o->reg, pc);
    if (o->kind == BD_OPND_MEM) {
        uint32_t base = sl_get(ctx, arch, bb_id, st, o->reg, pc);
        uint32_t addr = base;
        if (o->disp != 0) {
            uint32_t off = bd_val_const(ctx, (uint64_t)o->disp, 4);
            addr = bd_val_new(ctx, 4, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_ADD, 4, addr, base, off, BD_VAL_NONE, 0, pc);
        }
        uint32_t out = bd_val_new(ctx, o->size ? o->size : 4, BD_REG_NONE);
        bd_op_new(ctx, bb_id, BD_IR_LOAD, o->size ? o->size : 4, out, addr, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
        return out;
    }
    return bd_val_const(ctx, 0, 4);
}

static void sl_set(bd_ctx *ctx, uint32_t arch, sl_state *st, uint16_t reg, uint32_t val) {
    if (arch == BD_ARCH_MIPS32 && reg == 0) return;
    if (reg < BD_REG_MAX) {
        if (ctx->func.vals[val].reg == BD_REG_NONE) ctx->func.vals[val].reg = reg;
        st->regs[reg] = val;
    }
}

static uint32_t emit_sl_cmp(bd_ctx *ctx, uint32_t bb_id, uint8_t cond, uint32_t lhs, uint32_t rhs, uint64_t pc) {
    uint8_t op = BD_IR_EQ;
    switch (cond) {
    case BD_CC_E: op = BD_IR_EQ; break;
    case BD_CC_NE: op = BD_IR_NE; break;
    case BD_CC_L: op = BD_IR_SLT; break;
    case BD_CC_LE: op = BD_IR_SLE; break;
    case BD_CC_B: op = BD_IR_ULT; break;
    case BD_CC_BE: op = BD_IR_ULE; break;
    case BD_CC_G: { uint32_t t = lhs; lhs = rhs; rhs = t; op = BD_IR_SLT; break; }
    case BD_CC_GE: { uint32_t t = lhs; lhs = rhs; rhs = t; op = BD_IR_SLE; break; }
    case BD_CC_A: { uint32_t t = lhs; lhs = rhs; rhs = t; op = BD_IR_ULT; break; }
    case BD_CC_AE: { uint32_t t = lhs; lhs = rhs; rhs = t; op = BD_IR_ULE; break; }
    default: break;
    }
    uint32_t r = bd_val_new(ctx, 1, BD_REG_NONE);
    bd_op_new(ctx, bb_id, op, 1, r, lhs, rhs, BD_VAL_NONE, 0, pc);
    return r;
}

void bd_sleigh_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                          const bd_inst *insts, uint32_t start, uint32_t count) {
    uint32_t arch = img->arch;
    sl_state st;
    for (uint32_t i = 0; i < BD_REG_MAX; i++) st.regs[i] = BD_VAL_NONE;
    st.cmp_lhs = BD_VAL_NONE;
    st.cmp_rhs = BD_VAL_NONE;

    uint16_t ret_reg = (arch == BD_ARCH_MIPS32) ? 2 : (arch == BD_ARCH_PPC32 ? 3 : 0);
    uint16_t lr_reg = (arch == BD_ARCH_MIPS32) ? 31 : (arch == BD_ARCH_PPC32 ? 32 : 14);
    uint16_t arg_base = (arch == BD_ARCH_MIPS32) ? 4 : (arch == BD_ARCH_PPC32 ? 3 : 0);
    uint32_t n_args = (arch == BD_ARCH_PPC32) ? 8 : 4;

    if (bb_id == 0) {
        for (uint32_t p = 0; p < n_args; p++) {
            uint16_t r = (uint16_t)(arg_base + p);
            uint32_t pv = bd_val_new(ctx, 4, r);
            ctx->func.vals[pv].flags |= BD_VAL_PARAM;
            ctx->func.vals[pv].param_idx = (uint16_t)p;
            st.regs[r] = pv;
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        const bd_inst *ins = &insts[start + i];
        uint64_t pc = ins->vaddr;
        uint16_t pop = ins->arch_tag;

        if (pop == PC_NOP) continue;

        if (pop == PC_MFLR) {
            uint32_t v = sl_get(ctx, arch, bb_id, &st, lr_reg, pc);
            sl_set(ctx, arch, &st, ins->op[0].reg, v);
            continue;
        }
        if (pop == PC_MTLR) {
            uint32_t v = sl_get(ctx, arch, bb_id, &st, ins->op[0].reg, pc);
            sl_set(ctx, arch, &st, lr_reg, v);
            continue;
        }
        if (pop == PC_RET) {
            uint32_t rv = (st.regs[ret_reg] != BD_VAL_NONE) ? st.regs[ret_reg] : BD_VAL_NONE;
            bd_op_new(ctx, bb_id, BD_IR_RET, 4, BD_VAL_NONE, rv, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            continue;
        }
        if (pop == PC_JMP || pop == PC_JR) {
            if (ins->op[0].kind == BD_OPND_REL) {
                uint8_t top_cc = ins->cond;
                if (ins->mn == BD_MN_JCC && top_cc != BD_CC_NONE && top_cc != BD_CC_ALWAYS &&
                    st.cmp_lhs != BD_VAL_NONE && st.cmp_rhs != BD_VAL_NONE) {
                    uint32_t c = emit_sl_cmp(ctx, bb_id, top_cc, st.cmp_lhs, st.cmp_rhs, pc);
                    bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 1, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
                } else {
                    bd_op_new(ctx, bb_id, BD_IR_BR, 0, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)ins->op[0].disp, pc);
                }
            } else {
                uint32_t tgt = sl_load(ctx, arch, bb_id, &st, &ins->op[0], pc);
                bd_op_new(ctx, bb_id, BD_IR_BR, 0, BD_VAL_NONE, tgt, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            continue;
        }
        if (pop == PC_CALL || pop == PC_CALLIND) {
            uint32_t args[4];
            uint32_t na = 0;
            for (uint32_t k = 0; k < 4; k++) {
                if (st.regs[arg_base + k] != BD_VAL_NONE) na = k + 1;
            }
            for (uint32_t k = 0; k < na; k++) args[k] = sl_get(ctx, arch, bb_id, &st, (uint16_t)(arg_base + k), pc);
            uint32_t out = bd_val_new(ctx, 4, ret_reg);
            uint32_t op_id;
            if (pop == PC_CALL && ins->op[0].kind == BD_OPND_REL) {
                uint64_t tgt = (uint64_t)ins->op[0].disp;
                bd_func_add_callee(ctx, tgt);
                op_id = bd_op_new(ctx, bb_id, BD_IR_CALL, 4, out, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, tgt, pc);
            } else {
                uint32_t tgt = sl_load(ctx, arch, bb_id, &st, ins->opnd_count >= 2 ? &ins->op[1] : &ins->op[0], pc);
                op_id = bd_op_new(ctx, bb_id, BD_IR_CALLIND, 4, out, tgt, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            ctx->func.ops[op_id].arg_start = bd_op_push_args(ctx, args, na);
            ctx->func.ops[op_id].arg_count = na;
            sl_set(ctx, arch, &st, ret_reg, out);
            continue;
        }
        if (pop >= PC_BEQ && pop <= PC_BGTZ) {
            uint32_t lhs = (ins->opnd_count == 3) ? sl_load(ctx, arch, bb_id, &st, &ins->op[0], pc) : st.cmp_lhs;
            uint32_t rhs = (ins->opnd_count == 3) ? sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc) : st.cmp_rhs;
            if (lhs == BD_VAL_NONE) lhs = bd_val_const(ctx, 0, 4);
            if (rhs == BD_VAL_NONE) rhs = bd_val_const(ctx, 0, 4);
            uint64_t tgt = (uint64_t)ins->op[ins->opnd_count == 3 ? 2 : 0].disp;
            uint32_t c = emit_sl_cmp(ctx, bb_id, ins->cond, lhs, rhs, pc);
            bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 1, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, tgt, pc);
            continue;
        }
        if (pop == PC_CMP || pop == PC_TST) {
            st.cmp_lhs = sl_load(ctx, arch, bb_id, &st, &ins->op[0], pc);
            st.cmp_rhs = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
            if (pop == PC_TST) {
                uint32_t r = bd_val_new(ctx, 4, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_AND, 4, r, st.cmp_lhs, st.cmp_rhs, BD_VAL_NONE, 0, pc);
                st.cmp_lhs = r;
                st.cmp_rhs = bd_val_const(ctx, 0, 4);
            }
            continue;
        }
        if (pop >= PC_STORE1 && pop <= PC_STORE4) {
            const bd_opnd *m = &ins->op[0];
            uint32_t base = sl_get(ctx, arch, bb_id, &st, m->reg, pc);
            uint32_t addr = base;
            if (m->disp != 0) {
                uint32_t off = bd_val_const(ctx, (uint64_t)m->disp, 4);
                addr = bd_val_new(ctx, 4, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_ADD, 4, addr, base, off, BD_VAL_NONE, 0, pc);
            }
            uint32_t val = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
            bd_op_new(ctx, bb_id, BD_IR_STORE, m->size ? m->size : 4, BD_VAL_NONE, addr, val, BD_VAL_NONE, 0, pc);
            continue;
        }
        if (pop >= PC_LOAD1 && pop <= PC_LOAD4) {
            uint32_t val = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
            sl_set(ctx, arch, &st, ins->op[0].reg, val);
            continue;
        }
        if (pop == PC_COPY) {
            uint32_t s = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
            sl_set(ctx, arch, &st, ins->op[0].reg, s);
            continue;
        }
        if (pop == PC_NOT) {
            uint32_t a = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
            uint32_t r = bd_val_new(ctx, 4, ins->op[0].reg);
            bd_op_new(ctx, bb_id, BD_IR_NOT, 4, r, a, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            sl_set(ctx, arch, &st, ins->op[0].reg, r);
            continue;
        }
        if (pop == PC_LUI) {
            if (ins->opnd_count == 2) {
                uint32_t v = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
                sl_set(ctx, arch, &st, ins->op[0].reg, v);
            } else {
                uint32_t a = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
                uint32_t b = sl_load(ctx, arch, bb_id, &st, &ins->op[2], pc);
                uint32_t r = bd_val_new(ctx, 4, ins->op[0].reg);
                bd_op_new(ctx, bb_id, BD_IR_ADD, 4, r, a, b, BD_VAL_NONE, 0, pc);
                sl_set(ctx, arch, &st, ins->op[0].reg, r);
            }
            continue;
        }
        if (ins->opnd_count >= 3) {
            uint32_t a = sl_load(ctx, arch, bb_id, &st, &ins->op[1], pc);
            uint32_t b = sl_load(ctx, arch, bb_id, &st, &ins->op[2], pc);
            uint32_t r = bd_val_new(ctx, 4, ins->op[0].reg);
            uint8_t ir = BD_IR_ADD;
            switch (pop) {
            case PC_ADD: ir = BD_IR_ADD; break;
            case PC_SUB: ir = BD_IR_SUB; break;
            case PC_RSUB: ir = BD_IR_SUB; { uint32_t t = a; a = b; b = t; } break;
            case PC_MUL: ir = BD_IR_MUL; break;
            case PC_SDIV: ir = BD_IR_SDIV; break;
            case PC_AND: ir = BD_IR_AND; break;
            case PC_OR: ir = BD_IR_OR; break;
            case PC_XOR: ir = BD_IR_XOR; break;
            case PC_SHL: ir = BD_IR_SHL; break;
            case PC_SHR: ir = BD_IR_SHR; break;
            case PC_SAR: ir = BD_IR_SAR; break;
            case PC_SLT: ir = BD_IR_SLT; break;
            case PC_ULT: ir = BD_IR_ULT; break;
            case PC_NOR: {
                uint32_t o = bd_val_new(ctx, 4, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_OR, 4, o, a, b, BD_VAL_NONE, 0, pc);
                bd_op_new(ctx, bb_id, BD_IR_NOT, 4, r, o, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                sl_set(ctx, arch, &st, ins->op[0].reg, r);
                continue;
            }
            case PC_BIC: {
                uint32_t nb = bd_val_new(ctx, 4, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_NOT, 4, nb, b, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                bd_op_new(ctx, bb_id, BD_IR_AND, 4, r, a, nb, BD_VAL_NONE, 0, pc);
                sl_set(ctx, arch, &st, ins->op[0].reg, r);
                continue;
            }
            default: break;
            }
            bd_op_new(ctx, bb_id, ir, 4, r, a, b, BD_VAL_NONE, 0, pc);
            sl_set(ctx, arch, &st, ins->op[0].reg, r);
        }
    }
}
