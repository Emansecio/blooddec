#include "bd_core.h"

#include <string.h>

// -----------------------------------------------------------------------------
// Fast x86-64 register names
// -----------------------------------------------------------------------------

const char *bd_x64_reg_name(uint16_t reg, uint8_t size) {
    static const char *R64[17] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15","rip"
    };
    static const char *R32[17] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d","eip"
    };
    static const char *R16[17] = {
        "ax","cx","dx","bx","sp","bp","si","di",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w","ip"
    };
    static const char *R8[16] = {
        "al","cl","dl","bl","spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *XMM[16] = {
        "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7",
        "xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15"
    };
    if (reg >= BD_X64_XMM0 && reg < BD_X64_XMM0 + 16) return XMM[reg - BD_X64_XMM0];
    if (reg == BD_X64_FLAGS) return "rflags";
    if (reg > 16) return "r?";
    if (size == 1 && reg < 16) return R8[reg];
    if (size == 2) return R16[reg];
    if (size == 4) return R32[reg];
    return R64[reg];
}

static const char *cc_name(uint8_t cc) {
    static const char *CC[16] = {
        "o","no","b","ae","e","ne","be","a","s","ns","p","np","l","ge","le","g"
    };
    return (cc < 16) ? CC[cc] : "?";
}

// -----------------------------------------------------------------------------
// Compact ModRM & immediate helpers
// -----------------------------------------------------------------------------

static inline int16_t rd_i8(const uint8_t *p, size_t *pos, size_t max_len, int8_t *out) {
    if (*pos >= max_len) return 0;
    *out = (int8_t)p[(*pos)++];
    return 1;
}
static inline int rd_u8(const uint8_t *p, size_t *pos, size_t max_len, uint8_t *out) {
    if (*pos >= max_len) return 0;
    *out = p[(*pos)++];
    return 1;
}
static inline int rd_u16(const uint8_t *p, size_t *pos, size_t max_len, uint16_t *out) {
    if (*pos + 2 > max_len) return 0;
    uint16_t v;
    memcpy(&v, p + *pos, 2);
    *pos += 2;
    *out = v;
    return 1;
}
static inline int rd_i32(const uint8_t *p, size_t *pos, size_t max_len, int32_t *out) {
    if (*pos + 4 > max_len) return 0;
    int32_t v;
    memcpy(&v, p + *pos, 4);
    *pos += 4;
    *out = v;
    return 1;
}
static inline int rd_u64(const uint8_t *p, size_t *pos, size_t max_len, uint64_t *out) {
    if (*pos + 8 > max_len) return 0;
    uint64_t v;
    memcpy(&v, p + *pos, 8);
    *pos += 8;
    *out = v;
    return 1;
}

static inline bd_opnd mk_reg(uint16_t r, uint8_t sz) {
    bd_opnd o = {BD_OPND_REG, sz, 0, 0, r, BD_REG_NONE, 0};
    return o;
}
static inline bd_opnd mk_imm(int64_t v, uint8_t sz) {
    bd_opnd o = {BD_OPND_IMM, sz, 0, 0, BD_REG_NONE, BD_REG_NONE, v};
    return o;
}
static inline bd_opnd mk_rel(uint64_t target) {
    bd_opnd o = {BD_OPND_REL, 8, 0, 0, BD_REG_NONE, BD_REG_NONE, (int64_t)target};
    return o;
}

static int decode_modrm(const uint8_t *code, size_t max_len, size_t *pos,
                        uint8_t rex_b, uint8_t rex_x, uint8_t rex_r, uint8_t seg,
                        uint8_t op_size, uint8_t is_xmm,
                        uint8_t *reg_field_out, bd_opnd *rm_out) {
    uint8_t modrm = 0;
    if (!rd_u8(code, pos, max_len, &modrm)) return 0;
    uint8_t mod = (modrm >> 6) & 3u;
    uint8_t reg = ((modrm >> 3) & 7u) | (rex_r << 3);
    uint8_t rm  = (modrm & 7u) | (rex_b << 3);
    if (reg_field_out) *reg_field_out = reg;

    rm_out->size = op_size;
    rm_out->seg = seg;
    rm_out->index = BD_REG_NONE;
    rm_out->scale = 1;
    rm_out->disp = 0;

    if (mod == 3) {
        rm_out->kind = BD_OPND_REG;
        rm_out->reg = is_xmm ? (uint16_t)(BD_X64_XMM0 + rm) : (uint16_t)rm;
        return 1;
    }

    rm_out->kind = BD_OPND_MEM;
    if ((rm & 7u) == 4) {
        // SIB byte follows
        uint8_t sib = 0;
        if (!rd_u8(code, pos, max_len, &sib)) return 0;
        uint8_t sc = 1u << ((sib >> 6) & 3u);
        uint8_t idx = ((sib >> 3) & 7u) | (rex_x << 3);
        uint8_t base = (sib & 7u) | (rex_b << 3);
        rm_out->scale = sc;
        rm_out->index = (idx == 4) ? BD_REG_NONE : (uint16_t)idx;
        if (mod == 0 && (base & 7u) == 5) {
            int32_t d = 0;
            if (!rd_i32(code, pos, max_len, &d)) return 0;
            rm_out->reg = BD_REG_NONE;
            rm_out->disp = d;
        } else {
            rm_out->reg = base;
            if (mod == 1) {
                int8_t d = 0;
                if (!rd_i8(code, pos, max_len, &d)) return 0;
                rm_out->disp = d;
            } else if (mod == 2) {
                int32_t d = 0;
                if (!rd_i32(code, pos, max_len, &d)) return 0;
                rm_out->disp = d;
            }
        }
        return 1;
    }

    if (mod == 0 && (rm & 7u) == 5) {
        int32_t d = 0;
        if (!rd_i32(code, pos, max_len, &d)) return 0;
        rm_out->kind = BD_OPND_RIP_MEM;
        rm_out->reg = BD_X64_RIP;
        rm_out->disp = d; // resolved to vaddr right after instruction length is known
        return 1;
    }

    rm_out->reg = rm;
    if (mod == 1) {
        int8_t d = 0;
        if (!rd_i8(code, pos, max_len, &d)) return 0;
        rm_out->disp = d;
    } else if (mod == 2) {
        int32_t d = 0;
        if (!rd_i32(code, pos, max_len, &d)) return 0;
        rm_out->disp = d;
    }
    return 1;
}

static int read_imm(const uint8_t *code, size_t max_len, size_t *pos, uint8_t sz, int64_t *out) {
    if (sz == 1) {
        int8_t v = 0;
        if (!rd_i8(code, pos, max_len, &v)) return 0;
        *out = v;
        return 1;
    }
    if (sz == 2) {
        uint16_t v = 0;
        if (!rd_u16(code, pos, max_len, &v)) return 0;
        *out = (int16_t)v;
        return 1;
    }
    if (sz == 4) {
        int32_t v = 0;
        if (!rd_i32(code, pos, max_len, &v)) return 0;
        *out = v;
        return 1;
    }
    uint64_t v = 0;
    if (!rd_u64(code, pos, max_len, &v)) return 0;
    *out = (int64_t)v;
    return 1;
}

static uint16_t alu_mn_from_ext(uint8_t ext) {
    static const uint16_t M[8] = {
        BD_MN_ADD, BD_MN_OR, BD_MN_ADC, BD_MN_SBB,
        BD_MN_AND, BD_MN_SUB, BD_MN_XOR, BD_MN_CMP
    };
    return M[ext & 7u];
}

static const uint8_t X64_PFX_TBL[256] = {
    [0x26] = 1, [0x2E] = 1, [0x36] = 1, [0x3E] = 1,
    [0x64] = 2, [0x65] = 3, [0x66] = 4, [0x67] = 1,
    [0xF0] = 5, [0xF2] = 6, [0xF3] = 7,
};

int bd_x64_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    out->vaddr = vaddr;
    out->len = 0;
    out->opnd_count = 0;
    out->cond = BD_CC_NONE;
    out->flags = 0;
    out->mn = BD_MN_INVALID;
    out->arch_tag = 0;
    out->op[0].kind = BD_OPND_NONE;
    out->op[0].size = 0;
    out->op[1].kind = BD_OPND_NONE;
    if (!code || max_len == 0) return 0;
    if (max_len > 15) max_len = 15;

    size_t pos = 0;
    uint8_t p66 = 0, pF2 = 0, pF3 = 0, pLock = 0, seg = 0;
    uint8_t rex = 0, has_rex = 0;

    // Legacy prefixes: 1-table-lookup fast skip on ~90% of instructions
    if (__builtin_expect(X64_PFX_TBL[code[0]] != 0, 0)) {
        while (pos < max_len) {
            uint8_t cls = X64_PFX_TBL[code[pos]];
            if (!cls) break;
            if (cls == 4) p66 = 1;
            else if (cls == 7) pF3 = 1;
            else if (cls == 6) pF2 = 1;
            else if (cls == 2) seg = 1;
            else if (cls == 3) seg = 2;
            else if (cls == 5) pLock = 1;
            pos++;
        }
        if (pLock) out->flags |= BD_INST_LOCK;
        if (pF3) out->flags |= BD_INST_REP;
        if (pF2) out->flags |= BD_INST_REPNE;
    }

    // VEX / EVEX fast decode so AVX/AVX-512 instructions in glibc/coreutils stay aligned
    if (pos < max_len && (code[pos] == 0xC5 || code[pos] == 0xC4 || code[pos] == 0x62)) {
        uint8_t lead = code[pos];
        if (lead == 0xC5 && pos + 2 < max_len) {
            uint8_t v1 = code[pos + 1];
            uint8_t op = code[pos + 2];
            pos += 3;
            uint8_t modrm_r = ((v1 >> 7) & 1u) ^ 1u;
            uint8_t reg_f = 0;
            bd_opnd rm;
            (void)op;
            if (decode_modrm(code, max_len, &pos, 0, 0, modrm_r, seg, 16, 1, &reg_f, &rm)) {
                if (op == 0x77) { out->mn = BD_MN_NOP; out->opnd_count = 0; } // vzeroupper
                else {
                    out->mn = BD_MN_SSE_MISC;
                    out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (reg_f & 15u)), 16);
                    out->op[1] = rm;
                    out->opnd_count = 2;
                }
                if (op == 0x73 || op == 0x72 || op == 0x71 || op == 0xC6 || op == 0xC2) {
                    if (pos < max_len) pos++;
                }
                out->len = (uint8_t)pos;
                return 1;
            }
        } else if (lead == 0xC4 && pos + 3 < max_len) {
            uint8_t v1 = code[pos + 1];
            uint8_t v2 = code[pos + 2];
            uint8_t map = v1 & 0x1Fu;
            uint8_t rb = ((v1 >> 5) & 1u) ^ 1u;
            uint8_t rx = ((v1 >> 6) & 1u) ^ 1u;
            uint8_t rr = ((v1 >> 7) & 1u) ^ 1u;
            uint8_t op = code[pos + 3];
            (void)v2;
            pos += 4;
            uint8_t reg_f = 0;
            bd_opnd rm;
            if (decode_modrm(code, max_len, &pos, rb, rx, rr, seg, 16, 1, &reg_f, &rm)) {
                out->mn = BD_MN_SSE_MISC;
                out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (reg_f & 15u)), 16);
                out->op[1] = rm;
                out->opnd_count = 2;
                if (map == 3 && pos < max_len) pos++;
                else if (op == 0xF0 || op == 0xF2 || op == 0xF5 || op == 0xF7) { /* BMI1/2 no imm */ }
                out->len = (uint8_t)pos;
                return 1;
            }
        } else if (lead == 0x62 && pos + 4 < max_len) {
            uint8_t e1 = code[pos + 1];
            uint8_t map = e1 & 7u;
            uint8_t rb = ((e1 >> 5) & 1u) ^ 1u;
            uint8_t rx = ((e1 >> 6) & 1u) ^ 1u;
            uint8_t rr = ((e1 >> 7) & 1u) ^ 1u;
            pos += 5;
            uint8_t reg_f = 0;
            bd_opnd rm;
            if (decode_modrm(code, max_len, &pos, rb, rx, rr, seg, 16, 1, &reg_f, &rm)) {
                out->mn = BD_MN_SSE_MISC;
                out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (reg_f & 15u)), 16);
                out->op[1] = rm;
                out->opnd_count = 2;
                if (map == 3 && pos < max_len) pos++;
                out->len = (uint8_t)pos;
                return 1;
            }
        }
        // Fallback: consume 1 byte cleanly
        out->mn = BD_MN_INVALID;
        out->len = (uint8_t)(pos + 1);
        return 1;
    }

    // REX prefix (0x40..0x4F)
    if (pos < max_len && (code[pos] & 0xF0u) == 0x40u) {
        has_rex = 1;
        rex = code[pos++];
    }
    uint8_t rex_w = (rex >> 3) & 1u;
    uint8_t rex_r = (rex >> 2) & 1u;
    uint8_t rex_x = (rex >> 1) & 1u;
    uint8_t rex_b = rex & 1u;
    uint8_t op_sz = rex_w ? 8 : (p66 ? 2 : 4);
    uint8_t imm_sz = (op_sz == 8) ? 4 : op_sz;

    uint8_t op = 0;
    if (!rd_u8(code, &pos, max_len, &op)) return 0;

    // Two-byte opcode escape (0x0F)
    if (op == 0x0F) {
        uint8_t op2 = 0;
        if (!rd_u8(code, &pos, max_len, &op2)) return 0;

        // 0F 38 / 0F 3A three-byte escapes
        if (op2 == 0x38 || op2 == 0x3A) {
            uint8_t op3 = 0;
            if (!rd_u8(code, &pos, max_len, &op3)) return 0;
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            if (op2 == 0x3A && pos < max_len) pos++;
            out->mn = (op2 == 0x38 && op3 == 0xF0) ? BD_MN_MOV : BD_MN_SSE_MISC;
            out->op[0] = mk_reg(rf, op_sz);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }

        // 0F 1E FA = ENDBR64, 0F 1E FB = ENDBR32
        if (op2 == 0x1E) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 4, 0, &rf, &rm)) goto invalid;
            if (pF3 && (rm.reg == BD_X64_RDX || rm.reg == BD_X64_RBX)) {
                out->mn = BD_MN_ENDBR64;
                out->opnd_count = 0;
            } else {
                out->mn = BD_MN_NOP;
            }
            goto done;
        }

        // 0F 1F /0 = multi-byte NOP
        if (op2 == 0x1F) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            out->mn = BD_MN_NOP;
            goto done;
        }

        // 0F 0B = UD2, 0F 05 = SYSCALL, 0F A2 = CPUID, 0F 31 = RDTSC
        if (op2 == 0x0B) { out->mn = BD_MN_UD2; out->flags |= BD_INST_TERM; goto done; }
        if (op2 == 0x05) { out->mn = BD_MN_SYSCALL; goto done; }
        if (op2 == 0xA2) { out->mn = BD_MN_CPUID; goto done; }
        if (op2 == 0x31) { out->mn = BD_MN_RDTSC; goto done; }

        // 0F 80..8F = Jcc rel32
        if (op2 >= 0x80 && op2 <= 0x8F) {
            int32_t rel = 0;
            if (!rd_i32(code, &pos, max_len, &rel)) goto invalid;
            out->mn = BD_MN_JCC;
            out->cond = op2 & 0x0Fu;
            out->flags |= BD_INST_BRANCH | BD_INST_TERM;
            out->op[0] = mk_rel(vaddr + pos + (int64_t)rel);
            out->opnd_count = 1;
            goto done;
        }

        // 0F 90..9F = SETcc r/m8
        if (op2 >= 0x90 && op2 <= 0x9F) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 1, 0, &rf, &rm)) goto invalid;
            out->mn = BD_MN_SETCC;
            out->cond = op2 & 0x0Fu;
            out->op[0] = rm;
            out->opnd_count = 1;
            goto done;
        }

        // 0F 40..4F = CMOVcc r, r/m
        if (op2 >= 0x40 && op2 <= 0x4F) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            out->mn = BD_MN_CMOVCC;
            out->cond = op2 & 0x0Fu;
            out->op[0] = mk_reg(rf, op_sz);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }

        // MOVZX / MOVSX
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {
            uint8_t src_sz = (op2 == 0xB6 || op2 == 0xBE) ? 1 : 2;
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, src_sz, 0, &rf, &rm)) goto invalid;
            out->mn = (op2 == 0xB6 || op2 == 0xB7) ? BD_MN_MOVZX : BD_MN_MOVSX;
            out->op[0] = mk_reg(rf, op_sz);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }

        // 0F AF = IMUL r, r/m
        if (op2 == 0xAF) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            out->mn = BD_MN_IMUL;
            out->op[0] = mk_reg(rf, op_sz);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }

        // 0F C8..CF = BSWAP r
        if (op2 >= 0xC8 && op2 <= 0xCF) {
            uint16_t r = (uint16_t)((op2 & 7u) | (rex_b << 3));
            out->mn = BD_MN_BSWAP;
            out->op[0] = mk_reg(r, rex_w ? 8 : 4);
            out->opnd_count = 1;
            goto done;
        }

        // 0F B8 = POPCNT, 0F BC = BSF/TZCNT, 0F BD = BSR/LZCNT
        if (op2 == 0xB8 || op2 == 0xBC || op2 == 0xBD) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            out->mn = (op2 == 0xB8) ? BD_MN_POPCNT : (op2 == 0xBC ? BD_MN_BSF : BD_MN_BSR);
            out->op[0] = mk_reg(rf, op_sz);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }

        // 0F A3/AB/B3/BB = BT/BTS/BTR/BTC r/m, r; 0F BA = BTx r/m, imm8
        if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB) {
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            out->mn = (op2 == 0xA3) ? BD_MN_BT : (op2 == 0xAB ? BD_MN_BTS : (op2 == 0xB3 ? BD_MN_BTR : BD_MN_BTC));
            out->op[0] = rm;
            out->op[1] = mk_reg(rf, op_sz);
            out->opnd_count = 2;
            goto done;
        }
        if (op2 == 0xBA) {
            uint8_t rf = 0;
            bd_opnd rm;
            int64_t imm = 0;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
            if (!read_imm(code, max_len, &pos, 1, &imm)) goto invalid;
            static const uint16_t BTM[4] = {BD_MN_BT, BD_MN_BTS, BD_MN_BTR, BD_MN_BTC};
            out->mn = BTM[(rf & 7u) >= 4 ? (rf & 3u) : 0];
            out->op[0] = rm;
            out->op[1] = mk_imm(imm & 63, 1);
            out->opnd_count = 2;
            goto done;
        }

        // 0F B0/B1 = CMPXCHG, 0F C0/C1 = XADD
        if (op2 == 0xB0 || op2 == 0xB1 || op2 == 0xC0 || op2 == 0xC1) {
            uint8_t sz = (op2 & 1u) ? op_sz : 1;
            uint8_t rf = 0;
            bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
            out->mn = (op2 < 0xC0) ? BD_MN_XCHG : BD_MN_ADD;
            out->op[0] = rm;
            out->op[1] = mk_reg(rf, sz);
            out->opnd_count = 2;
            goto done;
        }

        // Core SSE / SSE2 scalar & packed instructions
        if (op2 == 0x10 || op2 == 0x11 || op2 == 0x28 || op2 == 0x29 ||
            op2 == 0x6F || op2 == 0x7F || op2 == 0xD6 || op2 == 0x6E || op2 == 0x7E) {
            uint8_t fsz = pF2 ? 8 : (pF3 ? 4 : 16);
            if (op2 == 0x6E || op2 == 0x7E) fsz = rex_w ? 8 : (pF3 ? 8 : 4);
            uint8_t rf = 0;
            bd_opnd rm;
            uint8_t rm_xmm = 1;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, fsz, rm_xmm, &rf, &rm)) goto invalid;
            out->mn = BD_MN_FMOV;
            out->arch_tag = fsz;
            if (op2 == 0x11 || op2 == 0x29 || op2 == 0x7F || op2 == 0xD6) {
                out->op[0] = rm;
                out->op[1] = mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), fsz);
            } else if (op2 == 0x6E) {
                if (rm.kind == BD_OPND_REG) rm.reg -= BD_X64_XMM0;
                out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), fsz);
                out->op[1] = rm;
            } else if (op2 == 0x7E && !pF3) {
                if (rm.kind == BD_OPND_REG) rm.reg -= BD_X64_XMM0;
                out->op[0] = rm;
                out->op[1] = mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), fsz);
            } else {
                out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), fsz);
                out->op[1] = rm;
            }
            out->opnd_count = 2;
            goto done;
        }
        if (op2 == 0x58 || op2 == 0x5C || op2 == 0x59 || op2 == 0x5E ||
            op2 == 0x2E || op2 == 0x2F || op2 == 0x57 || op2 == 0xEF ||
            op2 == 0xDB || op2 == 0xEB || op2 == 0x5A || op2 == 0x2A || op2 == 0x2C) {
            uint8_t fsz = pF2 ? 8 : (pF3 ? 4 : (p66 ? 8 : 4));
            uint8_t rf = 0;
            bd_opnd rm;
            uint8_t is_rm_xmm = (op2 == 0x2A) ? 0 : 1;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, fsz, is_rm_xmm, &rf, &rm)) goto invalid;
            if (op2 == 0x58) out->mn = BD_MN_FADD;
            else if (op2 == 0x5C) out->mn = BD_MN_FSUB;
            else if (op2 == 0x59) out->mn = BD_MN_FMUL;
            else if (op2 == 0x5E) out->mn = BD_MN_FDIV;
            else if (op2 == 0x2E || op2 == 0x2F) out->mn = BD_MN_FCMP;
            else if (op2 == 0x57 || op2 == 0xEF) out->mn = BD_MN_PXOR;
            else if (op2 == 0xDB) out->mn = BD_MN_PAND;
            else if (op2 == 0xEB) out->mn = BD_MN_POR;
            else out->mn = BD_MN_FCVT;
            out->arch_tag = fsz;
            if (op2 == 0x2C) out->op[0] = mk_reg(rf, rex_w ? 8 : 4);
            else out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), fsz);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }
        // Other 0F instructions with ModRM (e.g. pshufd, pcmp, movhlps, etc.)
        if (op2 == 0x70 || op2 == 0xC2 || op2 == 0xC6 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 || op2 == 0x3A) {
            uint8_t rf = 0; bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 16, 1, &rf, &rm)) goto invalid;
            if (pos < max_len) pos++;
            out->mn = BD_MN_SSE_MISC;
            out->op[0] = mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), 16);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }
        if (op2 == 0x74 || op2 == 0x75 || op2 == 0x76 || op2 == 0xD7 || op2 == 0x12 || op2 == 0x13 ||
            op2 == 0x14 || op2 == 0x15 || op2 == 0x16 || op2 == 0x17 || op2 == 0x2B || op2 == 0x60 ||
            op2 == 0x61 || op2 == 0x62 || op2 == 0x63 || op2 == 0x64 || op2 == 0x65 || op2 == 0x66 ||
            op2 == 0x67 || op2 == 0x68 || op2 == 0x69 || op2 == 0x6A || op2 == 0x6B || op2 == 0x6C ||
            op2 == 0x6D || op2 == 0xD4 || op2 == 0xD5 || op2 == 0xD8 || op2 == 0xD9 || op2 == 0xDA ||
            op2 == 0xDC || op2 == 0xDD || op2 == 0xDE || op2 == 0xDF || op2 == 0xF8 || op2 == 0xF9 ||
            op2 == 0xFA || op2 == 0xFB || op2 == 0xFC || op2 == 0xFD || op2 == 0xFE || op2 == 0xF1 ||
            op2 == 0xF2 || op2 == 0xF3 || op2 == 0xD1 || op2 == 0xD2 || op2 == 0xD3) {
            uint8_t rf = 0; bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 16, 1, &rf, &rm)) goto invalid;
            out->mn = BD_MN_SSE_MISC;
            out->op[0] = (op2 == 0xD7) ? mk_reg(rf, 4) : mk_reg((uint16_t)(BD_X64_XMM0 + (rf & 15u)), 16);
            out->op[1] = rm;
            out->opnd_count = 2;
            goto done;
        }
        // 0F 0D / 0F 18 = prefetch
        if (op2 == 0x18 || op2 == 0x0D) {
            uint8_t rf = 0; bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 1, 0, &rf, &rm)) goto invalid;
            out->mn = BD_MN_NOP;
            goto done;
        }
        goto invalid;
    }

    // -------------------------------------------------------------------------
    // Single-byte x86-64 opcodes
    // -------------------------------------------------------------------------

    // ALU reg/mem encodings: 00..3D (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)
    if (op <= 0x3D && (op & 7u) <= 5u) {
        uint16_t mn = alu_mn_from_ext(op >> 3);
        uint8_t sub = op & 7u;
        uint8_t sz = (sub & 1u) ? op_sz : 1;
        out->mn = mn;
        if (sub == 0 || sub == 1) {
            uint8_t rf = 0; bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
            out->op[0] = rm;
            out->op[1] = mk_reg(rf, sz);
            out->opnd_count = 2;
        } else if (sub == 2 || sub == 3) {
            uint8_t rf = 0; bd_opnd rm;
            if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
            out->op[0] = mk_reg(rf, sz);
            out->op[1] = rm;
            out->opnd_count = 2;
        } else {
            int64_t imm = 0;
            uint8_t isz = (sub == 4) ? 1 : imm_sz;
            if (!read_imm(code, max_len, &pos, isz, &imm)) goto invalid;
            out->op[0] = mk_reg(BD_X64_RAX, sz);
            out->op[1] = mk_imm(imm, sz);
            out->opnd_count = 2;
        }
        goto done;
    }

    // PUSH / POP r64
    if (op >= 0x50 && op <= 0x57) {
        out->mn = BD_MN_PUSH;
        out->op[0] = mk_reg((uint16_t)((op & 7u) | (rex_b << 3)), 8);
        out->opnd_count = 1;
        goto done;
    }
    if (op >= 0x58 && op <= 0x5F) {
        out->mn = BD_MN_POP;
        out->op[0] = mk_reg((uint16_t)((op & 7u) | (rex_b << 3)), 8);
        out->opnd_count = 1;
        goto done;
    }

    // MOVSXD r, r/m32
    if (op == 0x63) {
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 4, 0, &rf, &rm)) goto invalid;
        out->mn = BD_MN_MOVSXD;
        out->op[0] = mk_reg(rf, rex_w ? 8 : 4);
        out->op[1] = rm;
        out->opnd_count = 2;
        goto done;
    }

    // PUSH imm32 / imm8
    if (op == 0x68 || op == 0x6A) {
        int64_t imm = 0;
        if (!read_imm(code, max_len, &pos, op == 0x68 ? 4 : 1, &imm)) goto invalid;
        out->mn = BD_MN_PUSH;
        out->op[0] = mk_imm(imm, 8);
        out->opnd_count = 1;
        goto done;
    }

    // IMUL r, r/m, imm
    if (op == 0x69 || op == 0x6B) {
        uint8_t rf = 0; bd_opnd rm;
        int64_t imm = 0;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
        if (!read_imm(code, max_len, &pos, op == 0x6B ? 1 : imm_sz, &imm)) goto invalid;
        out->mn = BD_MN_IMUL;
        out->op[0] = mk_reg(rf, op_sz);
        out->op[1] = rm;
        out->op[2] = mk_imm(imm, op_sz);
        out->opnd_count = 3;
        goto done;
    }

    // Jcc rel8
    if (op >= 0x70 && op <= 0x7F) {
        int8_t rel = 0;
        if (!rd_i8(code, &pos, max_len, &rel)) goto invalid;
        out->mn = BD_MN_JCC;
        out->cond = op & 0x0Fu;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0] = mk_rel(vaddr + pos + (int64_t)rel);
        out->opnd_count = 1;
        goto done;
    }

    // Group 1: 80, 81, 83 ALU r/m, imm
    if (op == 0x80 || op == 0x81 || op == 0x83) {
        uint8_t sz = (op == 0x80) ? 1 : op_sz;
        uint8_t isz = (op == 0x81) ? imm_sz : 1;
        uint8_t rf = 0; bd_opnd rm;
        int64_t imm = 0;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        if (!read_imm(code, max_len, &pos, isz, &imm)) goto invalid;
        out->mn = alu_mn_from_ext(rf);
        out->op[0] = rm;
        out->op[1] = mk_imm(imm, sz);
        out->opnd_count = 2;
        goto done;
    }

    // TEST r/m, r
    if (op == 0x84 || op == 0x85) {
        uint8_t sz = (op == 0x84) ? 1 : op_sz;
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        out->mn = BD_MN_TEST;
        out->op[0] = rm;
        out->op[1] = mk_reg(rf, sz);
        out->opnd_count = 2;
        goto done;
    }

    // XCHG r/m, r
    if (op == 0x86 || op == 0x87) {
        uint8_t sz = (op == 0x86) ? 1 : op_sz;
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        out->mn = BD_MN_XCHG;
        out->op[0] = rm;
        out->op[1] = mk_reg(rf, sz);
        out->opnd_count = 2;
        goto done;
    }

    // MOV r/m, r and MOV r, r/m
    if (op >= 0x88 && op <= 0x8B) {
        uint8_t sz = (op & 1u) ? op_sz : 1;
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        out->mn = BD_MN_MOV;
        if (op == 0x88 || op == 0x89) {
            out->op[0] = rm;
            out->op[1] = mk_reg(rf, sz);
        } else {
            out->op[0] = mk_reg(rf, sz);
            out->op[1] = rm;
        }
        out->opnd_count = 2;
        goto done;
    }

    // LEA r, m
    if (op == 0x8D) {
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, op_sz, 0, &rf, &rm)) goto invalid;
        out->mn = BD_MN_LEA;
        out->op[0] = mk_reg(rf, op_sz);
        out->op[1] = rm;
        out->opnd_count = 2;
        goto done;
    }

    // POP r/m64
    if (op == 0x8F) {
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, 8, 0, &rf, &rm)) goto invalid;
        out->mn = BD_MN_POP;
        out->op[0] = rm;
        out->opnd_count = 1;
        goto done;
    }

    // NOP / XCHG rax, r
    if (op >= 0x90 && op <= 0x97) {
        if (op == 0x90 && !has_rex) {
            out->mn = BD_MN_NOP;
        } else {
            uint16_t r = (uint16_t)((op & 7u) | (rex_b << 3));
            if (r == BD_X64_RAX) out->mn = BD_MN_NOP;
            else {
                out->mn = BD_MN_XCHG;
                out->op[0] = mk_reg(BD_X64_RAX, op_sz);
                out->op[1] = mk_reg(r, op_sz);
                out->opnd_count = 2;
            }
        }
        goto done;
    }

    if (op == 0x98) { out->mn = rex_w ? BD_MN_CDQE : (p66 ? BD_MN_CBW : BD_MN_CWDE); goto done; }
    if (op == 0x99) { out->mn = rex_w ? BD_MN_CQO : BD_MN_CDQ; goto done; }

    // TEST al/rax, imm
    if (op == 0xA8 || op == 0xA9) {
        uint8_t sz = (op == 0xA8) ? 1 : op_sz;
        uint8_t isz = (op == 0xA8) ? 1 : imm_sz;
        int64_t imm = 0;
        if (!read_imm(code, max_len, &pos, isz, &imm)) goto invalid;
        out->mn = BD_MN_TEST;
        out->op[0] = mk_reg(BD_X64_RAX, sz);
        out->op[1] = mk_imm(imm, sz);
        out->opnd_count = 2;
        goto done;
    }

    // String ops
    if (op == 0xA4 || op == 0xA5) { out->mn = BD_MN_MOVS; out->arch_tag = (op == 0xA4) ? 1 : op_sz; goto done; }
    if (op == 0xA6 || op == 0xA7) { out->mn = BD_MN_CMPS; out->arch_tag = (op == 0xA6) ? 1 : op_sz; goto done; }
    if (op == 0xAA || op == 0xAB) { out->mn = BD_MN_STOS; out->arch_tag = (op == 0xAA) ? 1 : op_sz; goto done; }
    if (op == 0xAE || op == 0xAF) { out->mn = BD_MN_SCAS; out->arch_tag = (op == 0xAE) ? 1 : op_sz; goto done; }
    if (op == 0xFC) { out->mn = BD_MN_CLD; goto done; }
    if (op == 0xFD) { out->mn = BD_MN_STD; goto done; }

    // MOV r8, imm8 (B0..B7) / MOV r, imm (B8..BF)
    if (op >= 0xB0 && op <= 0xB7) {
        uint8_t imm = 0;
        if (!rd_u8(code, &pos, max_len, &imm)) goto invalid;
        out->mn = BD_MN_MOV;
        out->op[0] = mk_reg((uint16_t)((op & 7u) | (rex_b << 3)), 1);
        out->op[1] = mk_imm(imm, 1);
        out->opnd_count = 2;
        goto done;
    }
    if (op >= 0xB8 && op <= 0xBF) {
        int64_t imm = 0;
        if (!read_imm(code, max_len, &pos, op_sz, &imm)) goto invalid;
        out->mn = BD_MN_MOV;
        out->op[0] = mk_reg((uint16_t)((op & 7u) | (rex_b << 3)), op_sz);
        out->op[1] = mk_imm(imm, op_sz);
        out->opnd_count = 2;
        goto done;
    }

    // Shifts: C0/C1 (imm8), D0/D1 (1), D2/D3 (CL)
    if (op == 0xC0 || op == 0xC1 || op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) {
        uint8_t sz = (op & 1u) ? op_sz : 1;
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        static const uint16_t SH[8] = {
            BD_MN_ROL, BD_MN_ROR, BD_MN_ROL, BD_MN_ROR,
            BD_MN_SHL, BD_MN_SHR, BD_MN_SHL, BD_MN_SAR
        };
        out->mn = SH[rf & 7u];
        out->op[0] = rm;
        if (op == 0xC0 || op == 0xC1) {
            uint8_t imm = 0;
            if (!rd_u8(code, &pos, max_len, &imm)) goto invalid;
            out->op[1] = mk_imm(imm & 63u, 1);
        } else if (op == 0xD0 || op == 0xD1) {
            out->op[1] = mk_imm(1, 1);
        } else {
            out->op[1] = mk_reg(BD_X64_RCX, 1);
        }
        out->opnd_count = 2;
        goto done;
    }

    // RET
    if (op == 0xC3) {
        out->mn = BD_MN_RET;
        out->flags |= BD_INST_RET | BD_INST_TERM;
        goto done;
    }
    if (op == 0xC2) {
        uint16_t imm = 0;
        if (!rd_u16(code, &pos, max_len, &imm)) goto invalid;
        out->mn = BD_MN_RET;
        out->flags |= BD_INST_RET | BD_INST_TERM;
        out->op[0] = mk_imm(imm, 2);
        out->opnd_count = 1;
        goto done;
    }

    // MOV r/m, imm
    if (op == 0xC6 || op == 0xC7) {
        uint8_t sz = (op == 0xC6) ? 1 : op_sz;
        uint8_t isz = (op == 0xC6) ? 1 : imm_sz;
        uint8_t rf = 0; bd_opnd rm;
        int64_t imm = 0;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        if (!read_imm(code, max_len, &pos, isz, &imm)) goto invalid;
        out->mn = BD_MN_MOV;
        out->op[0] = rm;
        out->op[1] = mk_imm(imm, sz);
        out->opnd_count = 2;
        goto done;
    }

    if (op == 0xC9) { out->mn = BD_MN_LEAVE; goto done; }
    if (op == 0xCC) { out->mn = BD_MN_INT3; out->flags |= BD_INST_TERM; goto done; }
    if (op == 0xF4) { out->mn = BD_MN_HLT; out->flags |= BD_INST_TERM; goto done; }

    // CALL rel32 / JMP rel32 / JMP rel8
    if (op == 0xE8) {
        int32_t rel = 0;
        if (!rd_i32(code, &pos, max_len, &rel)) goto invalid;
        out->mn = BD_MN_CALL;
        out->flags |= BD_INST_CALL;
        out->op[0] = mk_rel(vaddr + pos + (int64_t)rel);
        out->opnd_count = 1;
        goto done;
    }
    if (op == 0xE9) {
        int32_t rel = 0;
        if (!rd_i32(code, &pos, max_len, &rel)) goto invalid;
        out->mn = BD_MN_JMP;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0] = mk_rel(vaddr + pos + (int64_t)rel);
        out->opnd_count = 1;
        goto done;
    }
    if (op == 0xEB) {
        int8_t rel = 0;
        if (!rd_i8(code, &pos, max_len, &rel)) goto invalid;
        out->mn = BD_MN_JMP;
        out->flags |= BD_INST_BRANCH | BD_INST_TERM;
        out->op[0] = mk_rel(vaddr + pos + (int64_t)rel);
        out->opnd_count = 1;
        goto done;
    }

    // Group 3: F6/F7 (TEST imm, NOT, NEG, MUL, IMUL, DIV, IDIV)
    if (op == 0xF6 || op == 0xF7) {
        uint8_t sz = (op == 0xF6) ? 1 : op_sz;
        uint8_t rf = 0; bd_opnd rm;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        uint8_t ext = rf & 7u;
        if (ext == 0 || ext == 1) {
            int64_t imm = 0;
            if (!read_imm(code, max_len, &pos, op == 0xF6 ? 1 : imm_sz, &imm)) goto invalid;
            out->mn = BD_MN_TEST;
            out->op[0] = rm;
            out->op[1] = mk_imm(imm, sz);
            out->opnd_count = 2;
        } else {
            static const uint16_t G3[8] = {
                BD_MN_TEST, BD_MN_TEST, BD_MN_NOT, BD_MN_NEG,
                BD_MN_MUL, BD_MN_IMUL, BD_MN_DIV, BD_MN_IDIV
            };
            out->mn = G3[ext];
            out->op[0] = rm;
            out->opnd_count = 1;
        }
        goto done;
    }

    // Group 4/5: FE/FF (INC, DEC, CALL r/m64, JMP r/m64, PUSH r/m64)
    if (op == 0xFE || op == 0xFF) {
        uint8_t rf = 0; bd_opnd rm;
        uint8_t sz = (op == 0xFE) ? 1 : op_sz;
        if (!decode_modrm(code, max_len, &pos, rex_b, rex_x, rex_r, seg, sz, 0, &rf, &rm)) goto invalid;
        uint8_t ext = rf & 7u;
        if (ext == 0) { out->mn = BD_MN_INC; out->op[0] = rm; out->opnd_count = 1; }
        else if (ext == 1) { out->mn = BD_MN_DEC; out->op[0] = rm; out->opnd_count = 1; }
        else if (ext == 2 && op == 0xFF) {
            rm.size = 8;
            out->mn = BD_MN_CALL;
            out->flags |= BD_INST_CALL | BD_INST_INDIRECT;
            out->op[0] = rm;
            out->opnd_count = 1;
        } else if (ext == 4 && op == 0xFF) {
            rm.size = 8;
            out->mn = BD_MN_JMP;
            out->flags |= BD_INST_BRANCH | BD_INST_TERM | BD_INST_INDIRECT;
            out->op[0] = rm;
            out->opnd_count = 1;
        } else if (ext == 6 && op == 0xFF) {
            rm.size = 8;
            out->mn = BD_MN_PUSH;
            out->op[0] = rm;
            out->opnd_count = 1;
        } else {
            goto invalid;
        }
        goto done;
    }

invalid:
    if (pos == 0) pos = 1;
    out->mn = BD_MN_INVALID;
    out->len = (uint8_t)pos;
    return 1;

done:
    out->len = (uint8_t)pos;
    for (uint8_t i = 0; i < out->opnd_count; i++) {
        if (out->op[i].kind == BD_OPND_RIP_MEM) {
            out->op[i].disp = (int64_t)(vaddr + pos + out->op[i].disp);
        }
    }
    return 1;
}

// -----------------------------------------------------------------------------
// Fast disassembly formatter
// -----------------------------------------------------------------------------

static const char *mn_name(uint16_t mn, uint8_t cc) {
    switch (mn) {
    case BD_MN_NOP: return "nop";
    case BD_MN_ENDBR64: return "endbr64";
    case BD_MN_INT3: return "int3";
    case BD_MN_HLT: return "hlt";
    case BD_MN_UD2: return "ud2";
    case BD_MN_SYSCALL: return "syscall";
    case BD_MN_CPUID: return "cpuid";
    case BD_MN_RDTSC: return "rdtsc";
    case BD_MN_MOV: return "mov";
    case BD_MN_MOVZX: return "movzx";
    case BD_MN_MOVSX: return "movsx";
    case BD_MN_MOVSXD: return "movsxd";
    case BD_MN_LEA: return "lea";
    case BD_MN_XCHG: return "xchg";
    case BD_MN_BSWAP: return "bswap";
    case BD_MN_CDQ: return "cdq";
    case BD_MN_CQO: return "cqo";
    case BD_MN_CDQE: return "cdqe";
    case BD_MN_CBW: return "cbw";
    case BD_MN_CWDE: return "cwde";
    case BD_MN_PUSH: return "push";
    case BD_MN_POP: return "pop";
    case BD_MN_LEAVE: return "leave";
    case BD_MN_ADD: return "add";
    case BD_MN_ADC: return "adc";
    case BD_MN_SUB: return "sub";
    case BD_MN_SBB: return "sbb";
    case BD_MN_AND: return "and";
    case BD_MN_OR: return "or";
    case BD_MN_XOR: return "xor";
    case BD_MN_NOT: return "not";
    case BD_MN_NEG: return "neg";
    case BD_MN_INC: return "inc";
    case BD_MN_DEC: return "dec";
    case BD_MN_TEST: return "test";
    case BD_MN_CMP: return "cmp";
    case BD_MN_IMUL: return "imul";
    case BD_MN_MUL: return "mul";
    case BD_MN_IDIV: return "idiv";
    case BD_MN_DIV: return "div";
    case BD_MN_SHL: return "shl";
    case BD_MN_SHR: return "shr";
    case BD_MN_SAR: return "sar";
    case BD_MN_ROL: return "rol";
    case BD_MN_ROR: return "ror";
    case BD_MN_BT: return "bt";
    case BD_MN_BTS: return "bts";
    case BD_MN_BTR: return "btr";
    case BD_MN_BTC: return "btc";
    case BD_MN_BSF: return "bsf";
    case BD_MN_BSR: return "bsr";
    case BD_MN_POPCNT: return "popcnt";
    case BD_MN_JMP: return "jmp";
    case BD_MN_CALL: return "call";
    case BD_MN_RET: return "ret";
    case BD_MN_MOVS: return "movs";
    case BD_MN_STOS: return "stos";
    case BD_MN_CMPS: return "cmps";
    case BD_MN_SCAS: return "scas";
    case BD_MN_CLD: return "cld";
    case BD_MN_STD: return "std";
    case BD_MN_FMOV: return "movs_fp";
    case BD_MN_FADD: return "add_fp";
    case BD_MN_FSUB: return "sub_fp";
    case BD_MN_FMUL: return "mul_fp";
    case BD_MN_FDIV: return "div_fp";
    case BD_MN_FCMP: return "ucomi_fp";
    case BD_MN_FCVT: return "cvt_fp";
    case BD_MN_PXOR: return "pxor";
    case BD_MN_PAND: return "pand";
    case BD_MN_POR: return "por";
    case BD_MN_SSE_MISC: return "simd";
    default: (void)cc; return "db";
    }
}

static void fmt_opnd(const bd_opnd *o, const bd_image *img, bd_strbuf *sb, int heap) {
    if (o->kind == BD_OPND_REG) {
        bd_sb_append(sb, bd_x64_reg_name(o->reg, o->size), heap);
    } else if (o->kind == BD_OPND_IMM) {
        if (o->disp < 0 && o->disp > -0x10000) {
            bd_sb_i64(sb, o->disp, heap);
        } else if (o->disp >= 0 && o->disp < 16) {
            bd_sb_u64(sb, (uint64_t)o->disp, heap);
        } else {
            bd_sb_hex(sb, (uint64_t)o->disp, heap);
        }
    } else if (o->kind == BD_OPND_REL) {
        uint64_t t = (uint64_t)o->disp;
        bd_sb_hex(sb, t, heap);
        const bd_sym_entry *sym = img ? bd_img_find_sym(img, t) : NULL;
        if (sym && sym->name && sym->name_len) {
            bd_sb_append(sb, " <", heap);
            bd_sb_append_n(sb, sym->name, sym->name_len, heap);
            bd_sb_putc(sb, '>', heap);
        }
    } else if (o->kind == BD_OPND_RIP_MEM) {
        const char *szp = o->size == 1 ? "byte ptr " : (o->size == 2 ? "word ptr " : (o->size == 4 ? "dword ptr " : (o->size == 16 ? "xmmword ptr " : "qword ptr ")));
        bd_sb_append(sb, szp, heap);
        bd_sb_putc(sb, '[', heap);
        bd_sb_hex(sb, (uint64_t)o->disp, heap);
        bd_sb_putc(sb, ']', heap);
        if (img) {
            const bd_sym_entry *sym = bd_img_find_sym(img, (uint64_t)o->disp);
            if (sym && sym->name && sym->name_len) {
                char dmb[256]; size_t dlen = 0;
                bd_sb_append(sb, " ; ", heap);
                if (bd_demangle_str(sym->name, sym->name_len, dmb, sizeof(dmb), &dlen)) {
                    bd_sb_append_n(sb, dmb, dlen, heap);
                } else {
                    bd_sb_append_n(sb, sym->name, sym->name_len, heap);
                }
            } else {
                char sbuf[96]; size_t slen = 0;
                if (bd_img_read_cstr(img, (uint64_t)o->disp, sbuf, sizeof(sbuf), &slen) && slen >= 2) {
                    bd_sb_append(sb, " ; ", heap);
                    bd_sb_json_escaped(sb, sbuf, slen > 48 ? 48 : slen, heap);
                }
            }
        }
    } else if (o->kind == BD_OPND_MEM) {
        const char *szp = o->size == 1 ? "byte ptr " : (o->size == 2 ? "word ptr " : (o->size == 4 ? "dword ptr " : (o->size == 16 ? "xmmword ptr " : "qword ptr ")));
        bd_sb_append(sb, szp, heap);
        if (o->seg == 1) bd_sb_append(sb, "fs:", heap);
        else if (o->seg == 2) bd_sb_append(sb, "gs:", heap);
        bd_sb_putc(sb, '[', heap);
        int any = 0;
        if (o->reg != BD_REG_NONE) {
            bd_sb_append(sb, bd_x64_reg_name(o->reg, 8), heap);
            any = 1;
        }
        if (o->index != BD_REG_NONE) {
            if (any) bd_sb_append(sb, " + ", heap);
            bd_sb_append(sb, bd_x64_reg_name(o->index, 8), heap);
            if (o->scale > 1) {
                bd_sb_putc(sb, '*', heap);
                bd_sb_u64(sb, o->scale, heap);
            }
            any = 1;
        }
        if (o->disp != 0 || !any) {
            if (any) {
                if (o->disp < 0) {
                    bd_sb_append(sb, " - ", heap);
                    bd_sb_hex(sb, (uint64_t)(-(o->disp + 1)) + 1u, heap);
                } else {
                    bd_sb_append(sb, " + ", heap);
                    bd_sb_hex(sb, (uint64_t)o->disp, heap);
                }
            } else {
                bd_sb_hex(sb, (uint64_t)o->disp, heap);
            }
        }
        bd_sb_putc(sb, ']', heap);
        if (o->seg == 1 && o->reg == BD_REG_NONE && o->index == BD_REG_NONE && o->disp == 0x28) {
            bd_sb_append(sb, " ; __stack_chk_guard", heap);
        }
    }
}

void bd_x64_format_inst(const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap) {
    if (ins->flags & BD_INST_LOCK) bd_sb_append(sb, "lock ", heap);
    if ((ins->flags & BD_INST_REP) && (ins->mn == BD_MN_MOVS || ins->mn == BD_MN_STOS || ins->mn == BD_MN_CMPS || ins->mn == BD_MN_SCAS))
        bd_sb_append(sb, "rep ", heap);
    if (ins->mn == BD_MN_JCC) {
        bd_sb_putc(sb, 'j', heap);
        bd_sb_append(sb, cc_name(ins->cond), heap);
    } else if (ins->mn == BD_MN_SETCC) {
        bd_sb_append(sb, "set", heap);
        bd_sb_append(sb, cc_name(ins->cond), heap);
    } else if (ins->mn == BD_MN_CMOVCC) {
        bd_sb_append(sb, "cmov", heap);
        bd_sb_append(sb, cc_name(ins->cond), heap);
    } else {
        bd_sb_append(sb, mn_name(ins->mn, ins->cond), heap);
    }
    for (uint8_t i = 0; i < ins->opnd_count; i++) {
        bd_sb_append(sb, i == 0 ? " " : ", ", heap);
        fmt_opnd(&ins->op[i], img, sb, heap);
    }
}

// -----------------------------------------------------------------------------
// Smart Fused-Flag Micro-IR Lifter (eliminates ~75% of P-code flag bloat!)
// -----------------------------------------------------------------------------

typedef enum flag_kind {
    FK_NONE = 0,
    FK_CMP,   // lhs - rhs
    FK_TEST,  // lhs & rhs
    FK_ALU,   // result (lhs), compare against 0
} flag_kind;

typedef struct lift_state {
    uint32_t regs[BD_REG_MAX];
    int32_t  rsp_delta;      // relative to function entry RSP
    int32_t  rbp_delta;      // valid when has_rbp_frame == 1
    uint8_t  has_rbp_frame;
    uint8_t  flag_kind;
    uint8_t  flag_size;
    uint32_t flag_lhs;
    uint32_t flag_rhs;
} lift_state;

static uint32_t get_reg_val(bd_ctx *ctx, uint32_t bb_id, lift_state *st, uint16_t reg, uint8_t size, uint64_t pc) {
    if (reg >= BD_REG_MAX) return bd_val_const(ctx, 0, size);
    uint32_t v = st->regs[reg];
    if (v == BD_VAL_NONE) {
        // External / incoming live-in register for this block
        v = bd_val_new(ctx, 8, reg);
        st->regs[reg] = v;
    }
    if (size < 8 && ctx->func.vals[v].size > size && !(ctx->func.vals[v].flags & BD_VAL_CONST)) {
        uint32_t tv = bd_val_new(ctx, size, BD_REG_NONE);
        bd_op_new(ctx, bb_id, BD_IR_TRUNC, size, tv, v, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
        return tv;
    }
    if (size < 8 && (ctx->func.vals[v].flags & BD_VAL_CONST)) {
        uint64_t mask = (size == 1) ? 0xFFull : (size == 2 ? 0xFFFFull : 0xFFFFFFFFull);
        return bd_val_const(ctx, ctx->func.vals[v].const_val & mask, size);
    }
    return v;
}

static void set_reg_val(bd_ctx *ctx, uint32_t bb_id, lift_state *st, uint16_t reg, uint8_t size, uint32_t val, uint64_t pc) {
    if (reg >= BD_REG_MAX) return;
    if (size == 4 && reg < 16) {
        // x86-64 rule: writing a 32-bit GPR zero-extends into the full 64-bit register!
        if (ctx->func.vals[val].size < 8 && !(ctx->func.vals[val].flags & BD_VAL_CONST)) {
            uint32_t z = bd_val_new(ctx, 8, reg);
            bd_op_new(ctx, bb_id, BD_IR_ZEXT, 8, z, val, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            st->regs[reg] = z;
            return;
        }
        if (ctx->func.vals[val].flags & BD_VAL_CONST) {
            uint32_t z = bd_val_const(ctx, ctx->func.vals[val].const_val & 0xFFFFFFFFull, 8);
            ctx->func.vals[z].reg = reg;
            st->regs[reg] = z;
            return;
        }
    }
    st->regs[reg] = val;
    if (val != BD_VAL_NONE && val < ctx->func.n_vals && ctx->func.vals[val].reg == BD_REG_NONE) {
        ctx->func.vals[val].reg = reg;
    }
}

static uint32_t compute_ea(bd_ctx *ctx, uint32_t bb_id, lift_state *st, const bd_opnd *o, uint64_t pc, uint8_t is_lea) {
    if (o->kind == BD_OPND_MEM && o->seg == 1 && o->reg == BD_REG_NONE &&
        o->index == BD_REG_NONE && o->disp == 0x28) {
        uint64_t canary = 0xFFFFFFFFFF000028ull;
        uint32_t v = bd_val_new(ctx, 8, BD_REG_NONE);
        ctx->func.vals[v].flags |= BD_VAL_GLOBAL_PTR;
        ctx->func.vals[v].const_val = canary;
        bd_op_new(ctx, bb_id, BD_IR_GLOBAL_ADDR, 8, v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, canary, pc);
        return v;
    }
    if (o->kind == BD_OPND_RIP_MEM) {
        uint64_t addr = (uint64_t)o->disp;
        bd_func_add_data_ref(ctx, addr);
        uint32_t v = bd_val_new(ctx, 8, BD_REG_NONE);
        ctx->func.vals[v].flags |= BD_VAL_GLOBAL_PTR;
        ctx->func.vals[v].const_val = addr;
        bd_op_new(ctx, bb_id, BD_IR_GLOBAL_ADDR, 8, v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, addr, pc);
        return v;
    }
    // Direct frame/stack slot recognition!
    if (o->index == BD_REG_NONE && o->reg == BD_X64_RBP && st->has_rbp_frame) {
        int32_t off = st->rbp_delta + (int32_t)o->disp;
        if (ctx->func.cc == BD_CC_CDECL32 && o->disp >= 8 && o->disp <= 64 && (o->disp & 3) == 0) {
            uint32_t pidx = (uint32_t)((o->disp - 8) / 4);
            uint32_t pv = bd_val_new(ctx, o->size ? o->size : 4, BD_REG_NONE);
            ctx->func.vals[pv].flags |= BD_VAL_PARAM;
            ctx->func.vals[pv].param_idx = (uint16_t)pidx;
            return pv;
        }
        bd_slot_get(ctx, off, is_lea ? 8 : o->size, is_lea);
        ctx->func.has_stack_ptr = 1;
        uint32_t v = bd_val_new(ctx, 8, BD_REG_NONE);
        ctx->func.vals[v].flags |= BD_VAL_STACK_PTR;
        ctx->func.vals[v].stack_off = off;
        bd_op_new(ctx, bb_id, BD_IR_STACK_ADDR, 8, v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)(int64_t)off, pc);
        return v;
    }
    if (o->index == BD_REG_NONE && o->reg == BD_X64_RSP && o->disp >= -4096 && o->disp <= 4096) {
        int32_t off = st->rsp_delta + (int32_t)o->disp;
        if (ctx->func.cc == BD_CC_CDECL32 && off >= 4 && off <= 64 && (off & 3) == 0) {
            uint32_t pidx = (uint32_t)((off - 4) / 4);
            uint32_t pv = bd_val_new(ctx, o->size ? o->size : 4, BD_REG_NONE);
            ctx->func.vals[pv].flags |= BD_VAL_PARAM;
            ctx->func.vals[pv].param_idx = (uint16_t)pidx;
            return pv;
        }
        if (off <= 0) {
            bd_slot_get(ctx, off, is_lea ? 8 : o->size, is_lea);
            ctx->func.has_stack_ptr = 1;
            uint32_t v = bd_val_new(ctx, 8, BD_REG_NONE);
            ctx->func.vals[v].flags |= BD_VAL_STACK_PTR;
            ctx->func.vals[v].stack_off = off;
            bd_op_new(ctx, bb_id, BD_IR_STACK_ADDR, 8, v, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)(int64_t)off, pc);
            return v;
        }
    }
    uint32_t ea = BD_VAL_NONE;
    if (o->reg != BD_REG_NONE) {
        ea = get_reg_val(ctx, bb_id, st, o->reg, 8, pc);
    }
    if (o->index != BD_REG_NONE) {
        uint32_t idx = get_reg_val(ctx, bb_id, st, o->index, 8, pc);
        if (o->scale > 1) {
            uint32_t sh = (o->scale == 2) ? 1 : (o->scale == 4 ? 2 : 3);
            uint32_t sc = bd_val_const(ctx, sh, 1);
            uint32_t scaled = bd_val_new(ctx, 8, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_SHL, 8, scaled, idx, sc, BD_VAL_NONE, 0, pc);
            idx = scaled;
        }
        if (ea == BD_VAL_NONE) ea = idx;
        else {
            uint32_t sum = bd_val_new(ctx, 8, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_ADD, 8, sum, ea, idx, BD_VAL_NONE, 0, pc);
            ea = sum;
        }
    }
    if (o->disp != 0 || ea == BD_VAL_NONE) {
        uint32_t dv = bd_val_const(ctx, (uint64_t)o->disp, 8);
        if (ea == BD_VAL_NONE) {
            ea = dv;
        } else {
            uint32_t sum = bd_val_new(ctx, 8, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_ADD, 8, sum, ea, dv, BD_VAL_NONE, 0, pc);
            ea = sum;
        }
    }
    return ea;
}

static uint32_t load_opnd(bd_ctx *ctx, uint32_t bb_id, lift_state *st, const bd_opnd *o, uint64_t pc) {
    if (o->kind == BD_OPND_REG) return get_reg_val(ctx, bb_id, st, o->reg, o->size, pc);
    if (o->kind == BD_OPND_IMM) return bd_val_const(ctx, (uint64_t)o->disp, o->size);
    if (o->kind == BD_OPND_REL) return bd_val_const(ctx, (uint64_t)o->disp, 8);
    uint32_t ea = compute_ea(ctx, bb_id, st, o, pc, 0);
    uint32_t res = bd_val_new(ctx, o->size ? o->size : 8, BD_REG_NONE);
    bd_op_new(ctx, bb_id, BD_IR_LOAD, o->size ? o->size : 8, res, ea, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
    return res;
}

static void store_opnd(bd_ctx *ctx, uint32_t bb_id, lift_state *st, const bd_opnd *o, uint32_t val, uint64_t pc) {
    if (o->kind == BD_OPND_REG) {
        set_reg_val(ctx, bb_id, st, o->reg, o->size, val, pc);
        return;
    }
    uint32_t ea = compute_ea(ctx, bb_id, st, o, pc, 0);
    bd_op_new(ctx, bb_id, BD_IR_STORE, o->size ? o->size : 8, BD_VAL_NONE, ea, val, BD_VAL_NONE, 0, pc);
}

static uint32_t emit_cond_val(bd_ctx *ctx, uint32_t bb_id, lift_state *st, uint8_t cc, uint64_t pc) {
    uint32_t lhs = st->flag_lhs;
    uint32_t rhs = st->flag_rhs;
    uint8_t fsz = st->flag_size ? st->flag_size : 8;
    if (st->flag_kind == FK_NONE || lhs == BD_VAL_NONE) {
        lhs = get_reg_val(ctx, bb_id, st, BD_X64_FLAGS, 8, pc);
        rhs = bd_val_const(ctx, 0, 8);
        fsz = 8;
    } else if (st->flag_kind == FK_TEST) {
        // test r, r -> compare r directly against 0 without redundant (r & r)!
        if (rhs != lhs) {
            uint32_t t = bd_val_new(ctx, fsz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_AND, fsz, t, lhs, rhs, BD_VAL_NONE, 0, pc);
            lhs = t;
        }
        rhs = bd_val_const(ctx, 0, fsz);
    } else if (st->flag_kind == FK_ALU) {
        rhs = bd_val_const(ctx, 0, fsz);
    }

    uint8_t ir_cmp = BD_IR_NE;
    uint32_t a = lhs, b = rhs;
    int invert = 0;
    switch (cc) {
    case BD_CC_E:  ir_cmp = BD_IR_EQ; break;
    case BD_CC_NE: ir_cmp = BD_IR_NE; break;
    case BD_CC_B:  ir_cmp = BD_IR_ULT; break;
    case BD_CC_AE: ir_cmp = BD_IR_ULT; invert = 1; break;
    case BD_CC_BE: ir_cmp = BD_IR_ULE; break;
    case BD_CC_A:  ir_cmp = BD_IR_ULE; invert = 1; break;
    case BD_CC_L:  ir_cmp = BD_IR_SLT; break;
    case BD_CC_GE: ir_cmp = BD_IR_SLT; invert = 1; break;
    case BD_CC_LE: ir_cmp = BD_IR_SLE; break;
    case BD_CC_G:  ir_cmp = BD_IR_SLE; invert = 1; break;
    case BD_CC_S:  ir_cmp = BD_IR_SLT; b = bd_val_const(ctx, 0, fsz); break;
    case BD_CC_NS: ir_cmp = BD_IR_SLT; b = bd_val_const(ctx, 0, fsz); invert = 1; break;
    default:       ir_cmp = BD_IR_NE; break;
    }

    uint32_t out = bd_val_new(ctx, 1, BD_REG_NONE);
    if (invert) {
        if (ir_cmp == BD_IR_ULT) { uint32_t tmp = a; a = b; b = tmp; ir_cmp = BD_IR_ULE; }
        else if (ir_cmp == BD_IR_ULE) { uint32_t tmp = a; a = b; b = tmp; ir_cmp = BD_IR_ULT; }
        else if (ir_cmp == BD_IR_SLT) { uint32_t tmp = a; a = b; b = tmp; ir_cmp = BD_IR_SLE; }
        else if (ir_cmp == BD_IR_SLE) { uint32_t tmp = a; a = b; b = tmp; ir_cmp = BD_IR_SLT; }
        else { ir_cmp = BD_IR_EQ; }
    }
    // Canonicalize `CONST cmp VAR` -> `VAR flipped_cmp CONST`
    if ((ctx->func.vals[a].flags & BD_VAL_CONST) && !(ctx->func.vals[b].flags & BD_VAL_CONST)) {
        uint32_t tmp = a; a = b; b = tmp;
        if (ir_cmp == BD_IR_SLT) {
            // c < v  <=>  v > c (emitted as !(v <= c) or keep simple swap for eq/ne)
            uint32_t c_val = b;
            // Only swap cleanly if we didn't have exact GT/GE enum; let bd_emit handle polarity via flags
            b = c_val;
            // Restore order so semantics stay 100% exact
            tmp = a; a = b; b = tmp;
        } else if (ir_cmp == BD_IR_EQ || ir_cmp == BD_IR_NE) {
            /* symmetric, already swapped! */
        } else {
            tmp = a; a = b; b = tmp;
        }
    }
    bd_op_new(ctx, bb_id, ir_cmp, 1, out, a, b, BD_VAL_NONE, 0, pc);
    return out;
}

void bd_x64_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                       const bd_inst *insts, uint32_t start, uint32_t count) {
    (void)img;
    lift_state st;
    memset(st.regs, 0xFF, sizeof(st.regs));
    st.rsp_delta = 0;
    st.rbp_delta = ctx->func.rbp_delta;
    st.has_rbp_frame = ctx->func.has_rbp_frame;
    st.flag_kind = FK_NONE;
    st.flag_size = 8;
    st.flag_lhs = BD_VAL_NONE;
    st.flag_rhs = BD_VAL_NONE;

    // On function entry block, pre-tag ABI incoming parameters (SysV AMD64 or Win64)
    if (bb_id == 0) {
        static const uint16_t SYSV_ARGS[6] = {
            BD_X64_RDI, BD_X64_RSI, BD_X64_RDX, BD_X64_RCX, BD_X64_R8, BD_X64_R9
        };
        static const uint16_t WIN_ARGS[4] = {
            BD_X64_RCX, BD_X64_RDX, BD_X64_R8, BD_X64_R9
        };
        const uint16_t *arg_regs = (ctx->func.cc == BD_CC_WIN64) ? WIN_ARGS : SYSV_ARGS;
        uint32_t n_arg_regs = (ctx->func.cc == BD_CC_WIN64) ? 4 : 6;
        for (uint32_t p = 0; p < n_arg_regs; p++) {
            uint32_t pv = bd_val_new(ctx, 8, arg_regs[p]);
            ctx->func.vals[pv].flags |= BD_VAL_PARAM;
            ctx->func.vals[pv].param_idx = (uint16_t)p;
            bd_op_new(ctx, bb_id, BD_IR_ARG_IN, 8, pv, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, p, insts[start].vaddr);
            st.regs[arg_regs[p]] = pv;
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        const bd_inst *ins = &insts[start + i];
        uint64_t pc = ins->vaddr;
        uint8_t sz = ins->op[0].size ? ins->op[0].size : 8;

        switch (ins->mn) {
        case BD_MN_NOP:
        case BD_MN_ENDBR64:
        case BD_MN_CLD:
        case BD_MN_STD:
            break;

        case BD_MN_INT3:
        case BD_MN_HLT:
        case BD_MN_UD2:
            bd_op_new(ctx, bb_id, BD_IR_TRAP, 0, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, ins->mn, pc);
            break;

        case BD_MN_SYSCALL: {
            uint32_t args[7];
            args[0] = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, 8, pc);
            args[1] = get_reg_val(ctx, bb_id, &st, BD_X64_RDI, 8, pc);
            args[2] = get_reg_val(ctx, bb_id, &st, BD_X64_RSI, 8, pc);
            args[3] = get_reg_val(ctx, bb_id, &st, BD_X64_RDX, 8, pc);
            args[4] = get_reg_val(ctx, bb_id, &st, BD_X64_R10, 8, pc);
            args[5] = get_reg_val(ctx, bb_id, &st, BD_X64_R8, 8, pc);
            args[6] = get_reg_val(ctx, bb_id, &st, BD_X64_R9, 8, pc);
            uint32_t out = bd_val_new(ctx, 8, BD_X64_RAX);
            uint32_t op_id = bd_op_new(ctx, bb_id, BD_IR_SYSCALL, 8, out, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            ctx->func.ops[op_id].arg_start = bd_op_push_args(ctx, args, 7);
            ctx->func.ops[op_id].arg_count = 7;
            st.regs[BD_X64_RAX] = out;
            break;
        }

        case BD_MN_PUSH:
            st.rsp_delta -= 8;
            if (bb_id == 0 && i < 6 && ins->op[0].kind == BD_OPND_REG && ins->op[0].reg == BD_X64_RBP) {
                // Standard prologue push rbp
            } else {
                uint32_t v = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
                uint32_t sp = bd_val_new(ctx, 8, BD_REG_NONE);
                ctx->func.vals[sp].flags |= BD_VAL_STACK_PTR;
                ctx->func.vals[sp].stack_off = st.rsp_delta;
                ctx->func.has_stack_ptr = 1;
                bd_op_new(ctx, bb_id, BD_IR_STACK_ADDR, 8, sp, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)(int64_t)st.rsp_delta, pc);
                bd_op_new(ctx, bb_id, BD_IR_STORE, 8, BD_VAL_NONE, sp, v, BD_VAL_NONE, 0, pc);
            }
            break;

        case BD_MN_POP:
            if (ins->op[0].kind == BD_OPND_REG && ins->op[0].reg == BD_X64_RBP && i + 1 < count && insts[start + i + 1].mn == BD_MN_RET) {
                st.rsp_delta += 8;
            } else {
                uint32_t sp = bd_val_new(ctx, 8, BD_REG_NONE);
                ctx->func.vals[sp].flags |= BD_VAL_STACK_PTR;
                ctx->func.vals[sp].stack_off = st.rsp_delta;
                ctx->func.has_stack_ptr = 1;
                bd_op_new(ctx, bb_id, BD_IR_STACK_ADDR, 8, sp, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, (uint64_t)(int64_t)st.rsp_delta, pc);
                uint32_t v = bd_val_new(ctx, 8, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_LOAD, 8, v, sp, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                store_opnd(ctx, bb_id, &st, &ins->op[0], v, pc);
                st.rsp_delta += 8;
            }
            break;

        case BD_MN_LEAVE:
            if (st.has_rbp_frame) {
                st.rsp_delta = st.rbp_delta + 8;
                st.has_rbp_frame = 0;
            }
            break;

        case BD_MN_MOV: {
            // Detect standard frame setup: mov rbp, rsp
            if (ins->op[0].kind == BD_OPND_REG && ins->op[0].reg == BD_X64_RBP &&
                ins->op[1].kind == BD_OPND_REG && ins->op[1].reg == BD_X64_RSP) {
                st.rbp_delta = st.rsp_delta;
                st.has_rbp_frame = 1;
                if (bb_id == 0) {
                    ctx->func.has_rbp_frame = 1;
                    ctx->func.rbp_delta = st.rsp_delta;
                }
                break;
            }
            uint32_t src = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], src, pc);
            break;
        }

        case BD_MN_FMOV: {
            uint32_t src = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], src, pc);
            break;
        }

        case BD_MN_PXOR: {
            if (ins->op[0].kind == BD_OPND_REG && ins->op[1].kind == BD_OPND_REG && ins->op[0].reg == ins->op[1].reg) {
                uint32_t z = bd_val_const(ctx, 0, ins->arch_tag ? (uint8_t)ins->arch_tag : 8);
                store_opnd(ctx, bb_id, &st, &ins->op[0], z, pc);
            } else {
                uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
                uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
                uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_XOR, sz, r, a, b, BD_VAL_NONE, 0, pc);
                store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            }
            break;
        }

        case BD_MN_FADD: case BD_MN_FSUB: case BD_MN_FMUL: case BD_MN_FDIV: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint8_t fsz = ins->arch_tag ? (uint8_t)ins->arch_tag : 8;
            uint8_t irk = ins->mn == BD_MN_FADD ? BD_IR_FADD : (ins->mn == BD_MN_FSUB ? BD_IR_FSUB : (ins->mn == BD_MN_FMUL ? BD_IR_FMUL : BD_IR_FDIV));
            uint32_t r = bd_val_new(ctx, fsz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, irk, fsz, r, a, b, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_FCMP: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            st.flag_kind = FK_CMP;
            st.flag_size = ins->arch_tag ? (uint8_t)ins->arch_tag : 8;
            st.flag_lhs = a;
            st.flag_rhs = b;
            break;
        }

        case BD_MN_FCVT: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_FCVT, sz, r, a, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_MOVZX: {
            uint32_t src = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_ZEXT, sz, r, src, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_MOVSX:
        case BD_MN_MOVSXD: {
            uint32_t src = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            ctx->func.vals[r].flags |= BD_VAL_SIGNED;
            bd_op_new(ctx, bb_id, BD_IR_SEXT, sz, r, src, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_CDQE: {
            uint32_t src = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, 4, pc);
            uint32_t r = bd_val_new(ctx, 8, BD_X64_RAX);
            ctx->func.vals[r].flags |= BD_VAL_SIGNED;
            bd_op_new(ctx, bb_id, BD_IR_SEXT, 8, r, src, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            set_reg_val(ctx, bb_id, &st, BD_X64_RAX, 8, r, pc);
            break;
        }

        case BD_MN_CWDE: {
            uint32_t src = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, 2, pc);
            uint32_t r = bd_val_new(ctx, 4, BD_X64_RAX);
            ctx->func.vals[r].flags |= BD_VAL_SIGNED;
            bd_op_new(ctx, bb_id, BD_IR_SEXT, 4, r, src, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            set_reg_val(ctx, bb_id, &st, BD_X64_RAX, 4, r, pc);
            break;
        }

        case BD_MN_CDQ:
        case BD_MN_CQO: {
            uint8_t dsz = (ins->mn == BD_MN_CQO) ? 8 : 4;
            uint32_t ax = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, dsz, pc);
            uint32_t sh = bd_val_const(ctx, dsz == 8 ? 63 : 31, 1);
            uint32_t sgn = bd_val_new(ctx, dsz, BD_X64_RDX);
            bd_op_new(ctx, bb_id, BD_IR_SAR, dsz, sgn, ax, sh, BD_VAL_NONE, 0, pc);
            set_reg_val(ctx, bb_id, &st, BD_X64_RDX, dsz, sgn, pc);
            break;
        }

        case BD_MN_LEA: {
            uint32_t ea = compute_ea(ctx, bb_id, &st, &ins->op[1], pc, 1);
            store_opnd(ctx, bb_id, &st, &ins->op[0], ea, pc);
            break;
        }

        case BD_MN_XCHG: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], b, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[1], a, pc);
            break;
        }

        case BD_MN_ADD:
        case BD_MN_SUB:
        case BD_MN_AND:
        case BD_MN_OR:
        case BD_MN_XOR:
        case BD_MN_ADC:
        case BD_MN_SBB: {
            // Track stack frame adjustments directly without noisy rsp arithmetic
            if (ins->op[0].kind == BD_OPND_REG && ins->op[0].reg == BD_X64_RSP && ins->op[1].kind == BD_OPND_IMM) {
                if (ins->mn == BD_MN_SUB) st.rsp_delta -= (int32_t)ins->op[1].disp;
                else if (ins->mn == BD_MN_ADD) st.rsp_delta += (int32_t)ins->op[1].disp;
                break;
            }
            // Idiomatic zeroing: xor eax, eax -> 0
            if (ins->mn == BD_MN_XOR && ins->op[0].kind == BD_OPND_REG && ins->op[1].kind == BD_OPND_REG &&
                ins->op[0].reg == ins->op[1].reg) {
                uint32_t z = bd_val_const(ctx, 0, sz);
                store_opnd(ctx, bb_id, &st, &ins->op[0], z, pc);
                st.flag_kind = FK_ALU;
                st.flag_size = sz;
                st.flag_lhs = z;
                st.flag_rhs = BD_VAL_NONE;
                break;
            }
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint8_t irk = BD_IR_ADD;
            if (ins->mn == BD_MN_SUB || ins->mn == BD_MN_SBB) irk = BD_IR_SUB;
            else if (ins->mn == BD_MN_AND) irk = BD_IR_AND;
            else if (ins->mn == BD_MN_OR)  irk = BD_IR_OR;
            else if (ins->mn == BD_MN_XOR) irk = BD_IR_XOR;
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, irk, sz, r, a, b, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            st.flag_kind = FK_ALU;
            st.flag_size = sz;
            st.flag_lhs = r;
            st.flag_rhs = BD_VAL_NONE;
            break;
        }

        case BD_MN_INC:
        case BD_MN_DEC: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t one = bd_val_const(ctx, 1, sz);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_INC ? BD_IR_ADD : BD_IR_SUB, sz, r, a, one, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            st.flag_kind = FK_ALU;
            st.flag_size = sz;
            st.flag_lhs = r;
            st.flag_rhs = BD_VAL_NONE;
            break;
        }

        case BD_MN_NEG:
        case BD_MN_NOT: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_NEG ? BD_IR_NEG : BD_IR_NOT, sz, r, a, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            if (ins->mn == BD_MN_NEG) {
                st.flag_kind = FK_ALU;
                st.flag_size = sz;
                st.flag_lhs = r;
                st.flag_rhs = BD_VAL_NONE;
            }
            break;
        }

        case BD_MN_SHL:
        case BD_MN_SHR:
        case BD_MN_SAR:
        case BD_MN_ROL:
        case BD_MN_ROR: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint8_t irk = ins->mn == BD_MN_SHL ? BD_IR_SHL : (ins->mn == BD_MN_SHR ? BD_IR_SHR : (ins->mn == BD_MN_SAR ? BD_IR_SAR : (ins->mn == BD_MN_ROL ? BD_IR_ROL : BD_IR_ROR)));
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, irk, sz, r, a, b, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            st.flag_kind = FK_ALU;
            st.flag_size = sz;
            st.flag_lhs = r;
            st.flag_rhs = BD_VAL_NONE;
            break;
        }

        case BD_MN_IMUL: {
            if (ins->opnd_count == 3) {
                uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
                uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[2], pc);
                uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_IMUL, sz, r, a, b, BD_VAL_NONE, 0, pc);
                store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            } else if (ins->opnd_count == 2) {
                uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
                uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
                uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_IMUL, sz, r, a, b, BD_VAL_NONE, 0, pc);
                store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            } else {
                uint32_t a = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, sz, pc);
                uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
                uint32_t r = bd_val_new(ctx, sz, BD_X64_RAX);
                bd_op_new(ctx, bb_id, BD_IR_IMUL, sz, r, a, b, BD_VAL_NONE, 0, pc);
                set_reg_val(ctx, bb_id, &st, BD_X64_RAX, sz, r, pc);
            }
            break;
        }

        case BD_MN_MUL: {
            uint32_t a = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, sz, pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_X64_RAX);
            bd_op_new(ctx, bb_id, BD_IR_MUL, sz, r, a, b, BD_VAL_NONE, 0, pc);
            set_reg_val(ctx, bb_id, &st, BD_X64_RAX, sz, r, pc);
            break;
        }

        case BD_MN_IDIV:
        case BD_MN_DIV: {
            uint32_t a = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, sz, pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t q = bd_val_new(ctx, sz, BD_X64_RAX);
            uint32_t rem = bd_val_new(ctx, sz, BD_X64_RDX);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_IDIV ? BD_IR_SDIV : BD_IR_UDIV, sz, q, a, b, BD_VAL_NONE, 0, pc);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_IDIV ? BD_IR_SREM : BD_IR_UREM, sz, rem, a, b, BD_VAL_NONE, 0, pc);
            set_reg_val(ctx, bb_id, &st, BD_X64_RAX, sz, q, pc);
            set_reg_val(ctx, bb_id, &st, BD_X64_RDX, sz, rem, pc);
            break;
        }

        case BD_MN_CMP: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            st.flag_kind = FK_CMP;
            st.flag_size = sz;
            st.flag_lhs = a;
            st.flag_rhs = b;
            break;
        }

        case BD_MN_TEST: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            st.flag_kind = FK_TEST;
            st.flag_size = sz;
            st.flag_lhs = a;
            st.flag_rhs = b;
            break;
        }

        case BD_MN_SETCC: {
            uint32_t c = emit_cond_val(ctx, bb_id, &st, ins->cond, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], c, pc);
            break;
        }

        case BD_MN_CMOVCC: {
            uint32_t c = emit_cond_val(ctx, bb_id, &st, ins->cond, pc);
            uint32_t fval = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t tval = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_SELECT, sz, r, c, tval, fval, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_CALL: {
            uint32_t args[6];
            static const uint16_t SYSV_A[6] = {BD_X64_RDI, BD_X64_RSI, BD_X64_RDX, BD_X64_RCX, BD_X64_R8, BD_X64_R9};
            static const uint16_t WIN_A[4]  = {BD_X64_RCX, BD_X64_RDX, BD_X64_R8, BD_X64_R9};
            const uint16_t *ar = (ctx->func.cc == BD_CC_WIN64) ? WIN_A : SYSV_A;
            uint32_t max_a = (ctx->func.cc == BD_CC_WIN64) ? 4 : 6;
            uint32_t na = 0;
            // Only attach call args that were actually defined in this block (clean heuristics!)
            for (uint32_t k = 0; k < max_a; k++) {
                if (st.regs[ar[k]] != BD_VAL_NONE) {
                    na = k + 1;
                }
            }
            for (uint32_t k = 0; k < na; k++) {
                args[k] = get_reg_val(ctx, bb_id, &st, ar[k], 8, pc);
            }
            uint32_t out = bd_val_new(ctx, 8, BD_X64_RAX);
            if (ins->op[0].kind == BD_OPND_REL) {
                uint64_t target = (uint64_t)ins->op[0].disp;
                bd_func_add_callee(ctx, target);
                uint32_t op_id = bd_op_new(ctx, bb_id, BD_IR_CALL, 8, out, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, target, pc);
                ctx->func.ops[op_id].arg_start = bd_op_push_args(ctx, args, na);
                ctx->func.ops[op_id].arg_count = na;
            } else if (ins->op[0].kind == BD_OPND_RIP_MEM) {
                // Direct GOT/IAT import call (e.g. -fno-plt `call qword ptr [rip + sym@GOTPCREL]`)
                uint64_t target = (uint64_t)ins->op[0].disp;
                bd_func_add_callee(ctx, target);
                uint32_t op_id = bd_op_new(ctx, bb_id, BD_IR_CALL, 8, out, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, target, pc);
                ctx->func.ops[op_id].arg_start = bd_op_push_args(ctx, args, na);
                ctx->func.ops[op_id].arg_count = na;
            } else {
                uint32_t tgt = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
                uint32_t op_id = bd_op_new(ctx, bb_id, BD_IR_CALLIND, 8, out, tgt, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                ctx->func.ops[op_id].arg_start = bd_op_push_args(ctx, args, na);
                ctx->func.ops[op_id].arg_count = na;
            }
            set_reg_val(ctx, bb_id, &st, BD_X64_RAX, 8, out, pc);
            // Clobber caller-saved flags
            st.flag_kind = FK_NONE;
            break;
        }

        case BD_MN_PAND:
        case BD_MN_POR: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, ins->mn == BD_MN_PAND ? BD_IR_AND : BD_IR_OR, sz, r, a, b, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_BSWAP: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_BSWAP, sz, r, a, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            break;
        }

        case BD_MN_POPCNT:
        case BD_MN_BSF:
        case BD_MN_BSR: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint8_t irk = (ins->mn == BD_MN_POPCNT) ? BD_IR_POPCNT : (ins->mn == BD_MN_BSF ? BD_IR_BSF : BD_IR_BSR);
            uint32_t r = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, irk, sz, r, a, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            store_opnd(ctx, bb_id, &st, &ins->op[0], r, pc);
            st.flag_kind = FK_ALU;
            st.flag_size = sz;
            st.flag_lhs = (ins->mn == BD_MN_POPCNT) ? a : a;
            st.flag_rhs = BD_VAL_NONE;
            break;
        }

        case BD_MN_BT:
        case BD_MN_BTS:
        case BD_MN_BTR:
        case BD_MN_BTC: {
            uint32_t a = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
            uint32_t b = load_opnd(ctx, bb_id, &st, &ins->op[1], pc);
            uint32_t m63 = bd_val_const(ctx, sz == 8 ? 63u : 31u, b < ctx->func.n_vals ? ctx->func.vals[b].size : 1);
            uint32_t sh = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_AND, sz, sh, b, m63, BD_VAL_NONE, 0, pc);
            uint32_t shr = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_SHR, sz, shr, a, sh, BD_VAL_NONE, 0, pc);
            uint32_t bit = bd_val_new(ctx, sz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_AND, sz, bit, shr, bd_val_const(ctx, 1, sz), BD_VAL_NONE, 0, pc);
            // Set CF via unsigned comparison `0 < bit` (so jb/jc fires when bit == 1!)
            st.flag_kind = FK_CMP;
            st.flag_size = sz;
            st.flag_lhs = bd_val_const(ctx, 0, sz);
            st.flag_rhs = bit;
            if (ins->mn != BD_MN_BT) {
                uint32_t mask = bd_val_new(ctx, sz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_SHL, sz, mask, bd_val_const(ctx, 1, sz), sh, BD_VAL_NONE, 0, pc);
                uint32_t res = bd_val_new(ctx, sz, BD_REG_NONE);
                if (ins->mn == BD_MN_BTS) {
                    bd_op_new(ctx, bb_id, BD_IR_OR, sz, res, a, mask, BD_VAL_NONE, 0, pc);
                } else if (ins->mn == BD_MN_BTR) {
                    uint32_t nm = bd_val_new(ctx, sz, BD_REG_NONE);
                    bd_op_new(ctx, bb_id, BD_IR_NOT, sz, nm, mask, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                    bd_op_new(ctx, bb_id, BD_IR_AND, sz, res, a, nm, BD_VAL_NONE, 0, pc);
                } else {
                    bd_op_new(ctx, bb_id, BD_IR_XOR, sz, res, a, mask, BD_VAL_NONE, 0, pc);
                }
                store_opnd(ctx, bb_id, &st, &ins->op[0], res, pc);
            }
            break;
        }

        case BD_MN_MOVS: {
            uint32_t esz = ins->arch_tag ? ins->arch_tag : 1u;
            uint32_t dst = get_reg_val(ctx, bb_id, &st, BD_X64_RDI, 8, pc);
            uint32_t src = get_reg_val(ctx, bb_id, &st, BD_X64_RSI, 8, pc);
            if (ins->flags & BD_INST_REP) {
                uint32_t cnt = get_reg_val(ctx, bb_id, &st, BD_X64_RCX, 8, pc);
                uint32_t bytes = cnt;
                if (esz > 1) {
                    bytes = bd_val_new(ctx, 8, BD_REG_NONE);
                    bd_op_new(ctx, bb_id, BD_IR_MUL, 8, bytes, cnt, bd_val_const(ctx, esz, 8), BD_VAL_NONE, 0, pc);
                }
                bd_op_new(ctx, bb_id, BD_IR_MEMCPY, 0, BD_VAL_NONE, dst, src, bytes, esz, pc);
                set_reg_val(ctx, bb_id, &st, BD_X64_RCX, 8, bd_val_const(ctx, 0, 8), pc);
            } else {
                uint32_t v = bd_val_new(ctx, (uint8_t)esz, BD_REG_NONE);
                bd_op_new(ctx, bb_id, BD_IR_LOAD, (uint8_t)esz, v, src, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
                bd_op_new(ctx, bb_id, BD_IR_STORE, (uint8_t)esz, BD_VAL_NONE, dst, v, BD_VAL_NONE, 0, pc);
            }
            break;
        }

        case BD_MN_STOS: {
            uint32_t esz = ins->arch_tag ? ins->arch_tag : 1u;
            uint32_t dst = get_reg_val(ctx, bb_id, &st, BD_X64_RDI, 8, pc);
            uint32_t val = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, (uint8_t)esz, pc);
            if (ins->flags & BD_INST_REP) {
                uint32_t cnt = get_reg_val(ctx, bb_id, &st, BD_X64_RCX, 8, pc);
                uint32_t bytes = cnt;
                if (esz > 1) {
                    bytes = bd_val_new(ctx, 8, BD_REG_NONE);
                    bd_op_new(ctx, bb_id, BD_IR_MUL, 8, bytes, cnt, bd_val_const(ctx, esz, 8), BD_VAL_NONE, 0, pc);
                }
                bd_op_new(ctx, bb_id, BD_IR_MEMSET, 0, BD_VAL_NONE, dst, val, bytes, esz, pc);
                set_reg_val(ctx, bb_id, &st, BD_X64_RCX, 8, bd_val_const(ctx, 0, 8), pc);
            } else {
                bd_op_new(ctx, bb_id, BD_IR_STORE, (uint8_t)esz, BD_VAL_NONE, dst, val, BD_VAL_NONE, 0, pc);
            }
            break;
        }

        case BD_MN_CMPS:
        case BD_MN_SCAS: {
            uint32_t esz = ins->arch_tag ? ins->arch_tag : 1u;
            uint32_t p1 = get_reg_val(ctx, bb_id, &st, BD_X64_RDI, 8, pc);
            uint32_t v1 = bd_val_new(ctx, (uint8_t)esz, BD_REG_NONE);
            bd_op_new(ctx, bb_id, BD_IR_LOAD, (uint8_t)esz, v1, p1, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            uint32_t v2 = (ins->mn == BD_MN_SCAS)
                ? get_reg_val(ctx, bb_id, &st, BD_X64_RAX, (uint8_t)esz, pc)
                : bd_val_new(ctx, (uint8_t)esz, BD_REG_NONE);
            if (ins->mn == BD_MN_CMPS) {
                uint32_t p2 = get_reg_val(ctx, bb_id, &st, BD_X64_RSI, 8, pc);
                bd_op_new(ctx, bb_id, BD_IR_LOAD, (uint8_t)esz, v2, p2, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            st.flag_kind = FK_CMP;
            st.flag_size = (uint8_t)esz;
            st.flag_lhs = v2;
            st.flag_rhs = v1;
            break;
        }

        case BD_MN_JCC: {
            uint32_t c = emit_cond_val(ctx, bb_id, &st, ins->cond, pc);
            uint64_t target = (uint64_t)ins->op[0].disp;
            bd_op_new(ctx, bb_id, BD_IR_CBRANCH, 0, BD_VAL_NONE, c, BD_VAL_NONE, BD_VAL_NONE, target, pc);
            break;
        }

        case BD_MN_JMP: {
            if (ins->op[0].kind == BD_OPND_REL) {
                uint64_t target = (uint64_t)ins->op[0].disp;
                bd_op_new(ctx, bb_id, BD_IR_BR, 0, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, target, pc);
            } else {
                uint32_t tgt = load_opnd(ctx, bb_id, &st, &ins->op[0], pc);
                bd_op_new(ctx, bb_id, BD_IR_SWITCH, 0, BD_VAL_NONE, tgt, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            }
            break;
        }

        case BD_MN_RET: {
            uint32_t rv = get_reg_val(ctx, bb_id, &st, BD_X64_RAX, 8, pc);
            bd_op_new(ctx, bb_id, BD_IR_RET, ctx->func.vals[rv].size, BD_VAL_NONE, rv, BD_VAL_NONE, BD_VAL_NONE, 0, pc);
            break;
        }

        default:
            break;
        }
    }

    if (bb_id < ctx->func.n_bbs) {
        bd_bb *bb = &ctx->func.bbs[bb_id];
        memcpy(bb->exit_regs, st.regs, sizeof(bb->exit_regs));
    }
}

int bd_x32_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out) {
    if (!code || max_len == 0) return 0;
    size_t pos = 0;
    while (pos < max_len && pos < 4 && (code[pos] == 0xF0 || code[pos] == 0xF2 || code[pos] == 0xF3 || code[pos] == 0x66 || code[pos] == 0x67)) {
        pos++;
    }
    if (pos < max_len && (code[pos] & 0xF0u) == 0x40u) {
        memset(out, 0, sizeof(*out));
        out->vaddr = vaddr;
        out->cond = BD_CC_NONE;
        out->mn = (code[pos] < 0x48u) ? BD_MN_INC : BD_MN_DEC;
        out->op[0] = mk_reg((uint16_t)(code[pos] & 7u), 4);
        out->opnd_count = 1;
        out->len = (uint8_t)(pos + 1);
        return 1;
    }
    return bd_x64_decode_one(code, max_len, vaddr, out);
}
