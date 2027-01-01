#ifndef BD_CORE_H
#define BD_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// -----------------------------------------------------------------------------
// Architecture & ABI constants
// -----------------------------------------------------------------------------

typedef enum bd_arch_kind {
    BD_ARCH_X86_64  = 1,
    BD_ARCH_AARCH64 = 2,
    BD_ARCH_RV64    = 3,
    BD_ARCH_X86_32  = 4,
    BD_ARCH_MIPS32  = 5,
    BD_ARCH_ARM32   = 6,
    BD_ARCH_PPC32   = 7,
} bd_arch_kind;

typedef enum bd_cc_kind {
    BD_CC_SYSV_AMD64 = 1,
    BD_CC_WIN64      = 2,
    BD_CC_AAPCS64    = 3,
    BD_CC_RV64       = 4,
    BD_CC_CDECL32    = 5,
    BD_CC_MIPS32     = 6,
    BD_CC_AAPCS32    = 7,
    BD_CC_PPC32      = 8,
} bd_cc_kind;

typedef enum bd_status {
    BD_OK             = 0,
    BD_ERR_INVALID    = 1,
    BD_ERR_OOM        = 2,
    BD_ERR_BUF_SMALL  = 3,
    BD_ERR_NOT_FOUND  = 4,
    BD_ERR_ARCH       = 5,
    BD_ERR_DECODE     = 6,
} bd_status;

// Canonical virtual register space (unified across x86-64 & AArch64)
// 0..31: GPRs; 32..63: SIMD/FP; 64: FLAGS; 65..: temps/virtuals
#define BD_REG_NONE   UINT16_MAX
#define BD_REG_MAX    68u

// x86-64 register indices
enum {
    BD_X64_RAX = 0,  BD_X64_RCX = 1,  BD_X64_RDX = 2,  BD_X64_RBX = 3,
    BD_X64_RSP = 4,  BD_X64_RBP = 5,  BD_X64_RSI = 6,  BD_X64_RDI = 7,
    BD_X64_R8  = 8,  BD_X64_R9  = 9,  BD_X64_R10 = 10, BD_X64_R11 = 11,
    BD_X64_R12 = 12, BD_X64_R13 = 13, BD_X64_R14 = 14, BD_X64_R15 = 15,
    BD_X64_RIP = 16,
    BD_X64_XMM0 = 32,
    BD_X64_FLAGS = 64,
};

// AArch64 register indices
enum {
    BD_A64_X0 = 0,
    BD_A64_X29 = 29, // FP
    BD_A64_X30 = 30, // LR
    BD_A64_SP = 31,
    BD_A64_V0 = 32,
    BD_A64_FLAGS = 64,
    BD_A64_XZR = 65,
};

// Condition codes (matches x86 cc encoding 0..15)
typedef enum bd_cond {
    BD_CC_O  = 0,  BD_CC_NO = 1,
    BD_CC_B  = 2,  BD_CC_AE = 3,  // unsigned <, >=
    BD_CC_E  = 4,  BD_CC_NE = 5,  // ==, !=
    BD_CC_BE = 6,  BD_CC_A  = 7,  // unsigned <=, >
    BD_CC_S  = 8,  BD_CC_NS = 9,  // < 0, >= 0
    BD_CC_P  = 10, BD_CC_NP = 11,
    BD_CC_L  = 12, BD_CC_GE = 13, // signed <, >=
    BD_CC_LE = 14, BD_CC_G  = 15, // signed <=, >
    BD_CC_ALWAYS = 16,
    BD_CC_NONE = 255,
} bd_cond;

// -----------------------------------------------------------------------------
// Arena allocator (O(1) per-function reset, zero malloc churn)
// -----------------------------------------------------------------------------

typedef struct bd_arena_slab {
    struct bd_arena_slab *next;
    size_t cap;
    size_t used;
    uint8_t data[];
} bd_arena_slab;

typedef struct bd_arena {
    bd_arena_slab *head;
    bd_arena_slab *current;
    size_t default_cap;
    size_t total_allocated;
    size_t peak_allocated;
} bd_arena;

void bd_arena_init(bd_arena *a, size_t initial_cap);
void bd_arena_reset(bd_arena *a);
void bd_arena_free(bd_arena *a);
void *bd_arena_alloc(bd_arena *a, size_t size, size_t align);
void *bd_arena_calloc(bd_arena *a, size_t count, size_t size, size_t align);
char *bd_arena_strdup_n(bd_arena *a, const char *s, size_t n);

typedef struct bd_arena_mark {
    bd_arena_slab *slab;
    size_t used;
} bd_arena_mark;

static inline bd_arena_mark bd_arena_save(const bd_arena *a) {
    bd_arena_mark m = { a->current, a->current ? a->current->used : 0 };
    return m;
}

static inline void bd_arena_restore(bd_arena *a, bd_arena_mark m) {
    if (!m.slab) return;
    m.slab->used = m.used;
    for (bd_arena_slab *s = m.slab->next; s; s = s->next) s->used = 0;
    a->current = m.slab;
}

// Fast growable byte buffer (arena or caller-backed)
typedef struct bd_strbuf {
    char *data;
    size_t len;
    size_t cap;
    int overflow;
} bd_strbuf;

void bd_sb_init_fixed(bd_strbuf *sb, char *buf, size_t cap);
void bd_sb_init_heap(bd_strbuf *sb, size_t cap);
void bd_sb_free_heap(bd_strbuf *sb);
void bd_sb_reset(bd_strbuf *sb);
void bd_sb_reserve(bd_strbuf *sb, size_t extra, int heap);
void bd_sb_append_n(bd_strbuf *sb, const char *s, size_t n, int heap);
void bd_sb_append(bd_strbuf *sb, const char *s, int heap);
void bd_sb_putc(bd_strbuf *sb, char c, int heap);
void bd_sb_u64(bd_strbuf *sb, uint64_t v, int heap);
void bd_sb_i64(bd_strbuf *sb, int64_t v, int heap);
void bd_sb_hex(bd_strbuf *sb, uint64_t v, int heap);
void bd_sb_json_escaped(bd_strbuf *sb, const char *s, size_t n, int heap);
void bd_sb_printf(bd_strbuf *sb, int heap, const char *fmt, ...);
void bd_sb_shrink_if_large(bd_strbuf *sb, size_t max_keep, size_t shrink_to);

static inline void bd_sb_putc_fast(bd_strbuf *sb, char c, int heap) {
    if (__builtin_expect(!sb->overflow && sb->len + 2u <= sb->cap, 1)) {
        sb->data[sb->len++] = c;
        sb->data[sb->len] = '\0';
    } else {
        bd_sb_putc(sb, c, heap);
    }
}

static inline void bd_sb_append_n_fast(bd_strbuf *sb, const char *s, size_t n, int heap) {
    if (__builtin_expect(n > 0 && !sb->overflow && n + 1u <= sb->cap - sb->len, 1)) {
        __builtin_memcpy(sb->data + sb->len, s, n);
        sb->len += n;
        sb->data[sb->len] = '\0';
    } else {
        bd_sb_append_n(sb, s, n, heap);
    }
}

#define bd_sb_lit(sb, lit, heap) bd_sb_append_n_fast((sb), (lit), sizeof(lit) - 1u, (heap))

static inline void bd_sb_putc_raw(bd_strbuf *sb, char c, int heap) {
    if (__builtin_expect(!sb->overflow && sb->len + 2u <= sb->cap, 1)) {
        sb->data[sb->len++] = c;
    } else {
        bd_sb_putc(sb, c, heap);
    }
}

static inline void bd_sb_append_n_raw(bd_strbuf *sb, const char *s, size_t n, int heap) {
    if (__builtin_expect(n > 0 && !sb->overflow && n + 1u <= sb->cap - sb->len, 1)) {
        __builtin_memcpy(sb->data + sb->len, s, n);
        sb->len += n;
    } else {
        bd_sb_append_n(sb, s, n, heap);
    }
}

#define bd_sb_lit_raw(sb, lit, heap) bd_sb_append_n_raw((sb), (lit), sizeof(lit) - 1u, (heap))

static inline void bd_sb_terminate(bd_strbuf *sb) {
    if (sb->data && sb->len < sb->cap) sb->data[sb->len] = '\0';
}

// -----------------------------------------------------------------------------
// Compact decoded instruction (32 bytes, cache-line friendly)
// -----------------------------------------------------------------------------

typedef enum bd_opnd_kind {
    BD_OPND_NONE = 0,
    BD_OPND_REG  = 1,
    BD_OPND_IMM  = 2,
    BD_OPND_MEM  = 3,
    BD_OPND_REL  = 4,
    BD_OPND_RIP_MEM = 5,
} bd_opnd_kind;

typedef struct bd_opnd {
    uint8_t kind;     // bd_opnd_kind
    uint8_t size;     // byte size: 1, 2, 4, 8, 16
    uint8_t scale;    // 1, 2, 4, 8
    uint8_t seg;      // 0=default, 1=fs, 2=gs
    uint16_t reg;     // base reg or reg operand
    uint16_t index;   // index reg (BD_REG_NONE if absent)
    int64_t disp;     // displacement or immediate or absolute target
} bd_opnd;

typedef enum bd_mnemonic {
    BD_MN_INVALID = 0,
    BD_MN_NOP, BD_MN_ENDBR64, BD_MN_INT3, BD_MN_HLT, BD_MN_UD2, BD_MN_SYSCALL,
    BD_MN_CPUID, BD_MN_RDTSC,
    BD_MN_MOV, BD_MN_MOVZX, BD_MN_MOVSX, BD_MN_MOVSXD, BD_MN_LEA, BD_MN_XCHG,
    BD_MN_BSWAP, BD_MN_CDQ, BD_MN_CQO, BD_MN_CDQE, BD_MN_CBW, BD_MN_CWDE,
    BD_MN_PUSH, BD_MN_POP, BD_MN_LEAVE,
    BD_MN_ADD, BD_MN_ADC, BD_MN_SUB, BD_MN_SBB,
    BD_MN_AND, BD_MN_OR, BD_MN_XOR, BD_MN_NOT, BD_MN_NEG,
    BD_MN_INC, BD_MN_DEC, BD_MN_TEST, BD_MN_CMP,
    BD_MN_IMUL, BD_MN_MUL, BD_MN_IDIV, BD_MN_DIV,
    BD_MN_SHL, BD_MN_SHR, BD_MN_SAR, BD_MN_ROL, BD_MN_ROR,
    BD_MN_BT, BD_MN_BTS, BD_MN_BTR, BD_MN_BTC, BD_MN_BSF, BD_MN_BSR, BD_MN_POPCNT,
    BD_MN_SETCC, BD_MN_CMOVCC, BD_MN_JCC,
    BD_MN_JMP, BD_MN_CALL, BD_MN_RET,
    BD_MN_MOVS, BD_MN_STOS, BD_MN_CMPS, BD_MN_SCAS, BD_MN_CLD, BD_MN_STD,
    // FP / SIMD essentials
    BD_MN_FMOV, BD_MN_FADD, BD_MN_FSUB, BD_MN_FMUL, BD_MN_FDIV, BD_MN_FCMP,
    BD_MN_FNEG, BD_MN_FCVT, BD_MN_PXOR, BD_MN_PAND, BD_MN_POR,
    BD_MN_SSE_MISC,
    // AArch64-specific conveniences
    BD_MN_LDP, BD_MN_STP, BD_MN_ADRP, BD_MN_UBFM, BD_MN_SBFM, BD_MN_MADD,
    BD_MN_CSINC, BD_MN_CBZ, BD_MN_CBNZ, BD_MN_TBZ, BD_MN_TBNZ, BD_MN_BL, BD_MN_BR,
    BD_MN_BLR, BD_MN_SVC, BD_MN_MOVK, BD_MN_MOVZ, BD_MN_MOVN,
    // SLEIGH-driven multi-ISA essentials (MIPS32 / PPC32 / ARM32)
    BD_MN_NOR, BD_MN_BIC, BD_MN_RSB, BD_MN_LUI, BD_MN_SLT, BD_MN_SLTU,
    BD_MN_MFLR, BD_MN_MTLR, BD_MN_MVN,
} bd_mnemonic;

typedef struct bd_inst {
    uint64_t vaddr;
    uint8_t  len;
    uint8_t  opnd_count;
    uint8_t  cond;     // bd_cond or BD_CC_NONE
    uint8_t  flags;    // bit 0: rep, bit 1: repne, bit 2: lock, bit 3: is_term, bit 4: is_call, bit 5: is_indirect, bit 6: is_branch, bit 7: is_ret
    uint16_t mn;       // bd_mnemonic
    uint16_t arch_tag; // optional sub-variant (e.g. byte width / float double / packed 4th operand)
    bd_opnd  op[3];
} bd_inst;
_Static_assert(sizeof(bd_inst) == 64, "bd_inst must fit in one 64-byte cache line");

#define BD_INST_REP      (1u << 0)
#define BD_INST_REPNE    (1u << 1)
#define BD_INST_LOCK     (1u << 2)
#define BD_INST_TERM     (1u << 3)
#define BD_INST_CALL     (1u << 4)
#define BD_INST_INDIRECT (1u << 5)
#define BD_INST_BRANCH   (1u << 6)
#define BD_INST_RET      (1u << 7)

// -----------------------------------------------------------------------------
// Architecture-agnostic Micro-IR (P-code-inspired RTL, flat SoA / arena)
// -----------------------------------------------------------------------------

typedef enum bd_ir_op {
    BD_IR_NOP = 0,
    BD_IR_COPY,
    BD_IR_CONST,
    BD_IR_LOAD,
    BD_IR_STORE,
    BD_IR_ZEXT,
    BD_IR_SEXT,
    BD_IR_TRUNC,
    BD_IR_ADD,
    BD_IR_SUB,
    BD_IR_MUL,
    BD_IR_IMUL,
    BD_IR_UDIV,
    BD_IR_SDIV,
    BD_IR_UREM,
    BD_IR_SREM,
    BD_IR_AND,
    BD_IR_OR,
    BD_IR_XOR,
    BD_IR_NOT,
    BD_IR_NEG,
    BD_IR_SHL,
    BD_IR_SHR,
    BD_IR_SAR,
    BD_IR_ROL,
    BD_IR_ROR,
    BD_IR_EQ,
    BD_IR_NE,
    BD_IR_SLT,
    BD_IR_SLE,
    BD_IR_ULT,
    BD_IR_ULE,
    BD_IR_SELECT,     // cond ? a : b
    BD_IR_FADD,
    BD_IR_FSUB,
    BD_IR_FMUL,
    BD_IR_FDIV,
    BD_IR_FCMP_LT,
    BD_IR_FCMP_EQ,
    BD_IR_FNEG,
    BD_IR_FCVT,
    BD_IR_PHI,
    BD_IR_CALL,       // target (val or imm), args stored in call_args
    BD_IR_CALLIND,    // indirect call target val
    BD_IR_BR,         // unconditional branch to target block id (imm)
    BD_IR_CBRANCH,    // conditional branch: in[0]=cond, true_bb=imm_lo, false_bb=imm_hi
    BD_IR_SWITCH,     // indirect jump / switch table: in[0]=idx, table_id=imm
    BD_IR_RET,        // return optional in[0]
    BD_IR_TRAP,       // ud2/hlt/syscall
    BD_IR_SYSCALL,
    BD_IR_STACK_ADDR, // address of stack local slot (imm = signed offset from entry RSP)
    BD_IR_GLOBAL_ADDR,// address of global / string / symbol (imm = vaddr)
    BD_IR_ARG_IN,     // incoming parameter i (imm = param index)
    BD_IR_BSWAP,
    BD_IR_POPCNT,
    BD_IR_BSF,
    BD_IR_BSR,
    BD_IR_MEMCPY,
    BD_IR_MEMSET,
} bd_ir_op;

#define BD_VAL_NONE UINT32_MAX

// Lightweight recovered type representation
typedef enum bd_type_kind {
    BD_TY_UNKNOWN = 0,
    BD_TY_VOID,
    BD_TY_BOOL,
    BD_TY_INT,     // signed
    BD_TY_UINT,    // unsigned
    BD_TY_FLOAT,   // 4=float, 8=double
    BD_TY_PTR,     // pointee = sub
    BD_TY_STR,     // const char *
    BD_TY_VEC,     // SIMD vector
} bd_type_kind;

typedef struct bd_type {
    uint8_t kind;   // bd_type_kind
    uint8_t size;   // bytes
    uint16_t sub;   // pointee type index
} bd_type;

typedef struct bd_val {
    uint32_t def_op;      // index into func->ops (BD_VAL_NONE if external/undef)
    uint32_t use_count;   // exact live use count updated by SSA passes
    uint16_t reg;         // architectural reg or BD_REG_NONE
    uint16_t type_id;     // index into func->types
    uint8_t  size;        // byte width: 1, 2, 4, 8, 16
    uint8_t  flags;       // bit 0: is_const, bit 1: is_param, bit 2: is_stack_ptr, bit 3: is_global_ptr, bit 4: is_phi, bit 5: is_local_named, bit 6: is_signed
    uint16_t param_idx;   // if is_param
    int32_t  stack_off;   // valid when is_stack_ptr
    uint32_t var_id;      // merged local variable id (for clean C emission)
    uint64_t const_val;   // valid when is_const
} bd_val;

#define BD_VAL_CONST      (1u << 0)
#define BD_VAL_PARAM      (1u << 1)
#define BD_VAL_STACK_PTR  (1u << 2)
#define BD_VAL_GLOBAL_PTR (1u << 3)
#define BD_VAL_PHI        (1u << 4)
#define BD_VAL_NAMED      (1u << 5)
#define BD_VAL_SIGNED     (1u << 6)
#define BD_VAL_NO_INLINE  (1u << 7)

// Each IR op is flat and small. Phi / call args live in func->arg_pool.
typedef struct bd_op {
    uint8_t  kind;       // bd_ir_op
    uint8_t  size;       // operand/result byte size
    uint8_t  flags;      // bit 0: dead, bit 1: has_side_effect, bit 2: folded, bit 3: pinned, bit 4: signed_hint
    uint8_t  n_in;       // number of inputs (inline in0..in2 or pool)
    uint32_t bb;         // owning basic block id
    uint32_t out;        // output bd_val id or BD_VAL_NONE
    uint32_t in[3];      // inline operand val ids (BD_VAL_NONE if unused)
    uint32_t arg_start;  // slice start in func->arg_pool (for PHI/CALL)
    uint32_t arg_count;  // slice count in func->arg_pool (for PHI/CALL)
    uint64_t imm;        // constant value / target vaddr / branch packed (true|(false<<32)) / switch table idx
    uint64_t src_vaddr;  // provenance instruction address
} bd_op;

#define BD_OP_DEAD       (1u << 0)
#define BD_OP_SIDEEFFECT (1u << 1)
#define BD_OP_FOLDED     (1u << 2)
#define BD_OP_PINNED     (1u << 3)
#define BD_OP_SIGNED     (1u << 4)

typedef struct bd_switch_case {
    int64_t  value;
    uint32_t target_bb;
    uint32_t pad;
} bd_switch_case;

typedef struct bd_switch_table {
    uint64_t table_vaddr;
    uint32_t default_bb;
    uint32_t n_cases;
    bd_switch_case *cases;
} bd_switch_table;

#define BD_EXIT_REGS 16u

typedef struct bd_bb {
    uint64_t start_vaddr;
    uint64_t end_vaddr;
    uint32_t *ops;         // dense array of op indices inside this block (arena-backed)
    uint32_t *preds;
    uint32_t *succs;
    uint32_t *dom_children;
    uint32_t *phi_dst;     // out-of-SSA assignments emitted at end of this block before branch
    uint32_t *phi_src;
    uint32_t id;
    uint32_t op_count;
    uint32_t ops_cap;
    uint32_t n_preds;
    uint32_t preds_cap;
    uint32_t n_succs;
    uint32_t succs_cap;
    uint32_t n_dom_children;
    uint32_t n_phi_copies;
    uint32_t phi_copies_cap;
    int32_t  idom;         // immediate dominator (-1 for entry/unreachable)
    int32_t  rpo;          // reverse post-order index (-1 if unreachable)
    int32_t  loop_hdr;     // enclosing loop header block id (-1 if none)
    uint16_t dom_depth;
    uint8_t  flags;        // bit 0: is_loop_hdr, bit 1: is_ret, bit 2: is_switch, bit 3: visited, bit 4: has_indirect
    uint8_t  pad_b;
    uint32_t exit_regs[BD_EXIT_REGS];
} bd_bb;

#define BD_BB_LOOP_HDR   (1u << 0)
#define BD_BB_IS_RET     (1u << 1)
#define BD_BB_IS_SWITCH  (1u << 2)
#define BD_BB_VISITED    (1u << 3)
#define BD_BB_INDIRECT   (1u << 4)

typedef struct bd_stack_slot {
    int32_t  offset;     // negative offset from entry RSP (e.g. -8, -16)
    uint8_t  size;
    uint8_t  flags;      // bit 0: addr_taken, bit 1: is_array, bit 2: promoted
    uint16_t type_id;
    uint32_t var_id;
    uint32_t accesses;
} bd_stack_slot;

// -----------------------------------------------------------------------------
// Symbol / string / overlay lookup callback types (zero-copy from Blood!)
// -----------------------------------------------------------------------------

typedef struct bd_sym_entry {
    uint64_t vaddr;
    uint64_t size;
    const char *name;
    uint32_t name_len;
    uint8_t kind;   // 0=func, 1=data, 2=import, 3=string
    uint8_t flags;
    uint16_t pad;
} bd_sym_entry;

typedef struct bd_comment_entry {
    uint64_t vaddr;
    const char *text;
    uint32_t text_len;
    uint32_t pad;
} bd_comment_entry;

typedef struct bd_mem_seg {
    uint64_t vaddr;
    uint64_t size;
    const uint8_t *data;
    uint32_t flags; // 1=R, 2=W, 4=X
    uint32_t pad;
} bd_mem_seg;

typedef struct bd_struct_field_entry {
    const char *name;
    uint32_t name_len;
    const char *type;
    uint32_t type_len;
    uint32_t offset;
    uint32_t size;
} bd_struct_field_entry;

typedef struct bd_struct_entry {
    const char *name;
    uint32_t name_len;
    uint32_t size;
    const bd_struct_field_entry *fields;
    uint32_t n_fields;
    uint32_t pad;
} bd_struct_entry;

// Caller-provided image view passed into bd_ctx (immutable -> lock-free parallel reads!)
typedef struct bd_image {
    uint32_t arch;             // bd_arch_kind
    uint32_t cc;               // bd_cc_kind
    const bd_mem_seg *segs;
    uint32_t n_segs;
    const bd_sym_entry *syms;  // sorted by vaddr for O(log N) lookup!
    uint32_t n_syms;
    const bd_comment_entry *comments; // sorted by vaddr
    uint32_t n_comments;
    // Optional overrides from overlay (sorted by vaddr)
    const bd_sym_entry *rename_syms;
    uint32_t n_renames;
    const bd_comment_entry *sig_overrides;
    uint32_t n_sig_overrides;
    // Optional user/agent-defined struct layouts from overlay
    const bd_struct_entry *structs;
    uint32_t n_structs;
} bd_image;

// Per-function structured AST node (arena-allocated)
typedef enum bd_stmt_kind {
    BD_ST_SEQ = 0,
    BD_ST_BLOCK,      // basic block ops emitted as C statements
    BD_ST_IF,         // if (cond) then_s else else_s
    BD_ST_WHILE,      // while (cond) body
    BD_ST_DO_WHILE,   // do { body } while (cond);
    BD_ST_LOOP,       // while (1) { body }
    BD_ST_SWITCH,     // switch (expr) { cases... }
    BD_ST_BREAK,
    BD_ST_CONTINUE,
    BD_ST_RETURN,
    BD_ST_GOTO,
    BD_ST_LABEL,
} bd_stmt_kind;

typedef struct bd_stmt bd_stmt;
struct bd_stmt {
    uint8_t  kind;
    uint8_t  invert_cond; // 1 = emit !(cond)
    uint16_t pad;
    uint32_t bb;          // associated basic block
    uint32_t cond_val;    // SSA condition value (or BD_VAL_NONE)
    uint32_t switch_idx;  // index into func->switches
    bd_stmt *a;           // then / body / first
    bd_stmt *b;           // else / second
    bd_stmt *next;        // sibling in sequence
};

typedef struct bd_local_var {
    uint32_t id;
    uint32_t def_val;
    int32_t  stack_off;   // 0 if register-based temp
    uint8_t  size;
    uint8_t  is_param;
    uint8_t  is_stack;
    uint8_t  is_used;
    uint16_t type_id;
    uint16_t param_idx;
    char name[31];
    uint8_t name_len;
} bd_local_var;

// Complete analyzed function state inside reusable bd_ctx
typedef struct bd_func {
    uint64_t entry_vaddr;
    uint64_t end_vaddr;
    uint32_t code_bytes;
    uint32_t arch;
    uint32_t cc;
    const char *name;
    uint32_t name_len;
    const char *sig_override;
    uint32_t sig_override_len;

    // Decoded instructions
    bd_inst *insts;
    uint32_t n_insts;
    uint32_t insts_cap;

    // Micro-IR / SSA ops (flat pool)
    bd_op *ops;
    uint32_t n_ops;
    uint32_t ops_cap;

    // Operand pool for PHI and CALL ops
    uint32_t *arg_pool;
    uint32_t n_args;
    uint32_t args_cap;

    // Values
    bd_val *vals;
    uint32_t n_vals;
    uint32_t vals_cap;

    // Basic blocks
    bd_bb *bbs;
    uint32_t n_bbs;
    uint32_t bbs_cap;

    // RPO order
    uint32_t *rpo;
    uint32_t n_rpo;

    // Switch / jump tables
    bd_switch_table *switches;
    uint32_t n_switches;
    uint32_t switches_cap;

    // Types
    bd_type *types;
    uint32_t n_types;
    uint32_t types_cap;

    // Stack slots
    bd_stack_slot *slots;
    uint32_t n_slots;
    uint32_t slots_cap;

    // Local variables & recovered parameters
    bd_local_var *vars;
    uint32_t n_vars;
    uint32_t vars_cap;
    uint32_t n_params;
    uint8_t  has_return_val;
    uint8_t  ret_size;
    uint8_t  is_noreturn;
    uint8_t  has_irreducible;
    uint8_t  has_rbp_frame;
    uint8_t  has_stack_ptr;
    uint8_t  has_phis;
    uint8_t  has_stack_store;
    int32_t  rbp_delta;

    // Callees (direct call targets)
    uint64_t *callees;
    uint32_t n_callees;
    uint32_t callees_cap;

    // Referenced data/string addresses
    uint64_t *data_refs;
    uint32_t n_data_refs;
    uint32_t data_refs_cap;

    // Structured AST root
    bd_stmt *ast;

    // Stats / telemetry (returned to AI agents!)
    uint32_t opt_iters;
    uint32_t ops_raw;
    uint32_t ops_live;
    uint64_t elapsed_ns;
} bd_func;

#define BD_ARITY_CACHE_SZ 1024u

// Reusable per-worker decompiler context (zero globals -> parallel safe!)
typedef struct bd_ctx {
    bd_arena arena;
    bd_func  func;
    // Persistent scratch buffers reused across functions (O(1) reset, zero churn)
    uint64_t *wl;
    uint32_t  wl_cap;
    uint32_t  bb_iarr_cap;
    uint64_t *leaders;
    uint32_t  leaders_cap;
    uint32_t *bb_inst_start;
    uint32_t *bb_inst_count;
    uint32_t *alias_parent;
    uint32_t  alias_cap;
    uint8_t  *used_vars;
    uint32_t  used_vars_cap;
    uint8_t  *goto_targets;
    uint32_t  goto_targets_cap;
    uint8_t  *emitted;
    uint32_t  emitted_cap;
    uint8_t  *in_loop;
    uint32_t *loop_stk;
    uint32_t  loop_cap;
    uint8_t  *dse_state;
    int32_t  *dse_keys;
    uint32_t  dse_cap;
    uint64_t *aset_keys;
    uint8_t  *aset_used;
    uint32_t  aset_cap;
    uint64_t *lset_keys;
    uint8_t  *lset_used;
    uint32_t  lset_cap;
    uint64_t *cfg_seen_bits;
    uint64_t *cfg_lead_bits;
    uint32_t  cfg_bits_words_cap;
    uint32_t *slot_ht_idx;
    uint32_t  slot_ht_cap;
    uint32_t *reach_regs;
    uint32_t  reach_cap;
    uint8_t  *dom_vis;
    uint32_t *dom_post;
    uint32_t *dom_stk_bb;
    uint32_t *dom_stk_si;
    uint32_t  dom_cap;
    uint8_t   skip_pool_trim;
    bd_strbuf sb_body;
    bd_strbuf sb_code;
    bd_strbuf sb_sig;
    bd_strbuf sb_line;
    bd_strbuf sb_name;
    // Direct-mapped per-worker callee arity cache (avoids re-decoding callees)
    const bd_mem_seg *arity_segs_ptr;
    uint32_t  arity_arch;
    uint32_t  arity_cc;
    uint64_t  arity_keys[BD_ARITY_CACHE_SZ];
    int8_t    arity_vals[BD_ARITY_CACHE_SZ];
    uint64_t total_funcs;
    uint64_t total_bytes;
    uint64_t total_ns;
} bd_ctx;

void bd_ctx_release_pools(bd_ctx *ctx);
void bd_func_reset_keep_pools(bd_ctx *ctx);

// -----------------------------------------------------------------------------
// Architecture-specific hooks
// -----------------------------------------------------------------------------

int bd_x64_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out);
void bd_x64_format_inst(const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap);
const char *bd_x64_reg_name(uint16_t reg, uint8_t size);
void bd_x64_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                       const bd_inst *insts, uint32_t start, uint32_t count);

int bd_a64_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out);
void bd_a64_format_inst(const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap);
const char *bd_a64_reg_name(uint16_t reg, uint8_t size);
void bd_a64_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                       const bd_inst *insts, uint32_t start, uint32_t count);

// -----------------------------------------------------------------------------
// Memory / symbol lookup helpers
// -----------------------------------------------------------------------------

const uint8_t *bd_img_read(const bd_image *img, uint64_t vaddr, size_t need, size_t *avail_out);
const uint8_t *bd_img_read_exec(const bd_image *img, uint64_t vaddr, size_t need, size_t *avail_out);
const bd_sym_entry *bd_img_find_sym(const bd_image *img, uint64_t vaddr);
const bd_sym_entry *bd_img_find_rename(const bd_image *img, uint64_t vaddr);
const bd_comment_entry *bd_img_find_comment(const bd_image *img, uint64_t vaddr);
const bd_comment_entry *bd_img_find_sig(const bd_image *img, uint64_t vaddr);
int bd_img_read_cstr(const bd_image *img, uint64_t vaddr, char *out, size_t cap, size_t *len_out);

// -----------------------------------------------------------------------------
// IR / SSA / Optimization / Structuring / Emission helpers
// -----------------------------------------------------------------------------

void bd_vals_grow(bd_func *f);
void bd_ops_grow(bd_func *f);
void bd_bb_ops_grow(bd_arena *a, bd_bb *bb);

static inline uint32_t bd_val_new(bd_ctx *ctx, uint8_t size, uint16_t reg) {
    bd_func *f = &ctx->func;
    if (__builtin_expect(f->n_vals >= f->vals_cap, 0)) bd_vals_grow(f);
    uint32_t id = f->n_vals++;
    bd_val *v = &f->vals[id];
    v->def_op = BD_VAL_NONE;
    v->use_count = 0;
    v->reg = reg;
    v->type_id = 0;
    v->size = size ? size : 8;
    v->flags = 0;
    v->param_idx = 0;
    v->stack_off = 0;
    v->var_id = BD_VAL_NONE;
    v->const_val = 0;
    return id;
}

static inline uint32_t bd_val_const(bd_ctx *ctx, uint64_t imm, uint8_t size) {
    bd_func *f = &ctx->func;
    if (__builtin_expect(f->n_vals >= f->vals_cap, 0)) bd_vals_grow(f);
    uint32_t id = f->n_vals++;
    bd_val *v = &f->vals[id];
    v->def_op = BD_VAL_NONE;
    v->use_count = 0;
    v->reg = BD_REG_NONE;
    v->type_id = 0;
    v->size = size ? size : 8;
    v->flags = BD_VAL_CONST;
    v->param_idx = 0;
    v->stack_off = 0;
    v->var_id = BD_VAL_NONE;
    v->const_val = imm;
    return id;
}

static inline uint32_t bd_op_new(bd_ctx *ctx, uint32_t bb_id, uint8_t kind, uint8_t size,
                                 uint32_t out, uint32_t in0, uint32_t in1, uint32_t in2,
                                 uint64_t imm, uint64_t src_vaddr) {
    bd_func *f = &ctx->func;
    if (__builtin_expect(f->n_ops >= f->ops_cap, 0)) bd_ops_grow(f);
    uint32_t id = f->n_ops++;
    bd_op *op = &f->ops[id];
    op->kind = kind;
    op->size = size ? size : 8;
    op->flags = (kind == BD_IR_STORE || kind == BD_IR_CALL || kind == BD_IR_CALLIND ||
                 kind == BD_IR_BR || kind == BD_IR_CBRANCH || kind == BD_IR_SWITCH ||
                 kind == BD_IR_RET || kind == BD_IR_TRAP || kind == BD_IR_SYSCALL)
                ? BD_OP_SIDEEFFECT : 0;
    uint8_t n_in = (in2 != BD_VAL_NONE) ? 3u : ((in1 != BD_VAL_NONE) ? 2u : ((in0 != BD_VAL_NONE) ? 1u : 0u));
    op->n_in = n_in;
    op->bb = bb_id;
    op->out = out;
    op->in[0] = in0;
    op->in[1] = in1;
    op->in[2] = in2;
    op->arg_start = 0;
    op->arg_count = 0;
    op->imm = imm;
    op->src_vaddr = src_vaddr;
    if (out != BD_VAL_NONE && out < f->n_vals) {
        f->vals[out].def_op = id;
    }
    if (__builtin_expect(bb_id < f->n_bbs, 1)) {
        bd_bb *bb = &f->bbs[bb_id];
        if (__builtin_expect(bb->op_count >= bb->ops_cap, 0)) bd_bb_ops_grow(&ctx->arena, bb);
        bb->ops[bb->op_count++] = id;
    }
    return id;
}

uint32_t bd_op_push_args(bd_ctx *ctx, const uint32_t *args, uint32_t n);
uint32_t bd_bb_new(bd_ctx *ctx, uint64_t start_vaddr);
void bd_bb_add_edge(bd_ctx *ctx, uint32_t from, uint32_t to);
void bd_func_add_callee(bd_ctx *ctx, uint64_t target);
void bd_func_add_data_ref(bd_ctx *ctx, uint64_t target);
uint32_t bd_type_new(bd_ctx *ctx, uint8_t kind, uint8_t size, uint16_t sub);
uint32_t bd_slot_get(bd_ctx *ctx, int32_t offset, uint8_t size, uint8_t addr_taken);
void bd_bb_insert_op_front(bd_ctx *ctx, uint32_t bb_id, uint32_t op_id);

bd_status bd_analyze_func(bd_ctx *ctx, const bd_image *img, uint64_t entry_vaddr,
                          uint64_t max_end_vaddr, int do_optimize, int do_structure);
bd_status bd_analyze_func_ex(bd_ctx *ctx, const bd_image *img, uint64_t entry_vaddr,
                             uint64_t max_end_vaddr, int do_optimize, int do_structure, int keep_insts);
void bd_ssa_build_and_optimize(bd_ctx *ctx, const bd_image *img);
void bd_structure_cfg(bd_ctx *ctx);
void bd_assign_vars_and_types(bd_ctx *ctx);

void bd_emit_c(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int emit_json_meta);
size_t bd_emit_c_split(bd_ctx *ctx, const bd_image *img, bd_strbuf *hdr_sb, int heap,
                       const char **out_body, size_t *out_body_len);
void bd_emit_ir(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int as_json);
void bd_emit_cfg(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int as_json);
void bd_emit_disasm(bd_ctx *ctx, const bd_image *img, bd_strbuf *sb, int heap, int as_json);

// -----------------------------------------------------------------------------
// Flat C11 FFI API exposed to Blood (`extern service`)
// -----------------------------------------------------------------------------

typedef struct bd_stats_c {
    uint64_t entry_vaddr;
    uint64_t end_vaddr;
    uint64_t elapsed_ns;
    uint32_t n_insts;
    uint32_t n_bbs;
    uint32_t ops_raw;
    uint32_t ops_live;
    uint32_t n_params;
    uint32_t n_vars;
    uint32_t n_callees;
    uint32_t n_switches;
    uint32_t opt_iters;
    uint32_t code_bytes;
    uint8_t  has_ret;
    uint8_t  is_noreturn;
    uint8_t  has_irreducible;
    uint8_t  status;
} bd_stats_c;

// Opaque handle represented as u64 across Blood FFI
uint64_t bd_api_ctx_new(void);
void     bd_api_ctx_free(uint64_t h);
void     bd_api_ctx_reset(uint64_t h);

// Returns BD_OK or error code. Writes NUL-terminated or exact length bytes into out_buf.
// mode: 0=decompile C, 1=decompile JSON envelope, 2=disasm text, 3=disasm JSON,
//       4=IR text (opt), 5=IR raw text, 6=IR JSON, 7=CFG text, 8=CFG JSON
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
);

// Fast native function discovery scan (call targets + prologue patterns + padding boundaries)
// Writes discovered start vaddrs into out_addrs up to out_cap. Returns count written.
uint64_t bd_api_discover_funcs(
    uint32_t arch,
    const uint8_t *code, size_t code_len,
    uint64_t base_vaddr,
    uint64_t *out_addrs, size_t out_cap
);

// Fast SIMD-friendly printable ASCII string scan on a read-only section
// Writes (offset, len) pairs packed into out_offsets / out_lens. Returns count found.
uint64_t bd_api_scan_strings(
    const uint8_t *data, size_t data_len,
    uint64_t base_vaddr,
    uint32_t min_len,
    uint64_t *out_vaddrs, size_t vaddrs_cap,
    uint32_t *out_lens, size_t lens_cap
);

// Multi-threaded batch decompilation across all provided function entries using pthreads!
// Returns total functions succeeded, fills aggregate timing/bytes/op stats.
typedef struct bd_batch_stats_c {
    uint64_t funcs_ok;
    uint64_t funcs_err;
    uint64_t total_insts;
    uint64_t total_bbs;
    uint64_t total_ops_raw;
    uint64_t total_ops_live;
    uint64_t total_code_bytes;
    uint64_t total_out_bytes;
    uint64_t wall_ns;
} bd_batch_stats_c;

int32_t bd_api_batch_decompile(
    uint32_t arch, uint32_t cc, uint32_t threads,
    const bd_mem_seg *segs, size_t n_segs,
    const bd_sym_entry *syms, size_t n_syms,
    const uint64_t *entries, const uint64_t *ends, size_t n_funcs,
    const char *out_dir, size_t out_dir_len,
    bd_batch_stats_c *out_stats
);

// Zero-Unsafe flat descriptor ABI for safe Blood FFI (offsets into bin_data / str_blob)
typedef struct bd_seg_desc {
    uint64_t vaddr;
    uint64_t file_off;
    uint64_t size;
    uint32_t flags;
    uint32_t pad;
} bd_seg_desc;

typedef struct bd_sym_desc {
    uint64_t vaddr;
    uint64_t size;
    uint32_t name_off;
    uint32_t name_len;
    uint8_t  kind;
    uint8_t  flags;
    uint16_t pad;
} bd_sym_desc;

typedef struct bd_comment_desc {
    uint64_t vaddr;
    uint32_t text_off;
    uint32_t text_len;
} bd_comment_desc;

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
);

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
);

int bd_rv64_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out);
void bd_rv64_format_inst(const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap);
const char *bd_rv64_reg_name(uint16_t reg, uint8_t size);
void bd_rv64_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                        const bd_inst *insts, uint32_t start, uint32_t count);

// Wave 1: .eh_frame CFI function bounds, Itanium C++ demangler, global xrefs, AOB wildcard search
typedef struct bd_eh_func {
    uint64_t start;
    uint64_t end;
} bd_eh_func;

// kind: 0=call, 1=jmp/tail, 2=data_rip_ref, 3=got_call_ind
typedef struct bd_xref_c {
    uint64_t from_vaddr;
    uint64_t to_vaddr;
    uint32_t kind;
    uint32_t pad;
} bd_xref_c;

uint64_t bd_api_parse_eh_frame(
    const uint8_t *eh_data, size_t eh_len,
    uint64_t eh_vaddr,
    bd_eh_func *out_funcs, size_t out_cap
);

int32_t bd_api_demangle(
    const uint8_t *name, size_t name_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

uint64_t bd_api_build_xrefs(
    uint32_t arch,
    const uint8_t *code, size_t code_len,
    uint64_t base_vaddr,
    bd_xref_c *out_xrefs, size_t out_cap
);

uint64_t bd_api_search_bytes(
    const uint8_t *haystack, size_t hay_len,
    uint64_t base_vaddr,
    const uint8_t *pattern, size_t pat_len,
    const uint8_t *mask, size_t mask_len,
    uint64_t *out_vaddrs, size_t out_cap
);

// Helper: clean demangle into strbuf (returns 1 if demangled, 0 otherwise)
int bd_demangle_str(const char *s, size_t len, char *out, size_t cap, size_t *out_len);

// Wave 4: struct descriptor ABI + DWARF v2-v5 .debug_line lookup
typedef struct bd_struct_field_desc {
    uint32_t name_off;
    uint32_t name_len;
    uint32_t type_off;
    uint32_t type_len;
    uint32_t offset;
    uint32_t size;
} bd_struct_field_desc;

typedef struct bd_struct_desc {
    uint32_t name_off;
    uint32_t name_len;
    uint32_t size;
    uint32_t field_start;
    uint32_t field_count;
    uint32_t pad;
} bd_struct_desc;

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
);

int32_t bd_api_dwarf_line_lookup(
    const uint8_t *dl_data, size_t dl_len,
    const uint8_t *line_str_data, size_t line_str_len,
    uint64_t target_vaddr,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

// Wave 5: SLEIGH-driven ISA decoder/formatter/lifter (MIPS32, PPC32, ARM32)
int bd_sleigh_decode_one(uint32_t arch, const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out);
void bd_sleigh_format_inst(uint32_t arch, const bd_inst *ins, const bd_image *img, bd_strbuf *sb, int heap);
const char *bd_sleigh_reg_name(uint32_t arch, uint16_t reg);
void bd_sleigh_lift_block(bd_ctx *ctx, const bd_image *img, uint32_t bb_id,
                          const bd_inst *insts, uint32_t start, uint32_t count);

// Wave 5: DWARF .debug_info / .debug_abbrev / .debug_str type & signature extraction -> JSON
int32_t bd_api_parse_dwarf_types(
    const uint8_t *info_data, size_t info_len,
    const uint8_t *abbrev_data, size_t abbrev_len,
    const uint8_t *str_data, size_t str_len,
    const uint8_t *line_str_data, size_t line_str_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int bd_x32_decode_one(const uint8_t *code, size_t max_len, uint64_t vaddr, bd_inst *out);

// Wave 6: Windows PDB (MSF v7.00 + CodeView S_PUB32 / S_GPROC32 / S_LPROC32) symbol extractor -> JSON
int32_t bd_api_parse_pdb(
    const uint8_t *pdb_data, size_t pdb_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

// Wave 7 (REA-parity+): Host tool check, container inspector/extractor, C verifier, read-only ptrace snapshotter
int32_t bd_api_check_tool(
    const uint8_t *name, size_t name_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_inspect_container(
    const uint8_t *data, size_t len,
    const uint8_t *extract_member, size_t extract_len,
    const uint8_t *out_path, size_t out_path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_verify_c(
    const uint8_t *c_file, size_t c_file_len,
    const uint8_t *harness_file, size_t harness_file_len,
    uint32_t timeout_ms,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_trace_run(
    const uint8_t *bin_path, size_t bin_path_len,
    const uint8_t *args_nul, size_t args_nul_len,
    const uint64_t *bp_vaddrs, size_t n_bps,
    uint32_t is_pie,
    uint64_t read_mem_addr, uint32_t read_mem_len,
    uint32_t max_hits, uint32_t timeout_ms,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

// Wave 8 (Full-spectrum static artifact & JS/Electron analyzers)
int32_t bd_api_analyze_artifact(
    const uint8_t *data, size_t len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_analyze_js(
    const uint8_t *data, size_t len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_inspect_container_file(
    const uint8_t *path, size_t path_len,
    const uint8_t *extract_member, size_t extract_len,
    const uint8_t *out_path, size_t out_path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_analyze_artifact_file(
    const uint8_t *path, size_t path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

int32_t bd_api_analyze_js_file(
    const uint8_t *path, size_t path_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif // BD_CORE_H
