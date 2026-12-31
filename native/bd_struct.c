#include "bd_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// -----------------------------------------------------------------------------
// Structural CFG Recovery (if/else, while/do-while/loop, switch, break/continue,
// minimal goto fallback for irreducible graphs)
// -----------------------------------------------------------------------------

static inline bd_stmt *stmt_new(bd_ctx *ctx, uint8_t kind, uint32_t bb) {
    bd_stmt *s = (bd_stmt *)bd_arena_alloc(&ctx->arena, sizeof(bd_stmt), _Alignof(bd_stmt));
    s->kind = kind;
    s->invert_cond = 0;
    s->pad = 0;
    s->bb = bb;
    s->cond_val = BD_VAL_NONE;
    s->switch_idx = 0;
    s->a = NULL;
    s->b = NULL;
    s->next = NULL;
    return s;
}

static inline void stmt_append(bd_stmt **head, bd_stmt **tail, bd_stmt *n) {
    if (!n) return;
    if (!*head) { *head = n; *tail = n; }
    else { (*tail)->next = n; *tail = n; }
}

static inline int bit_test(const uint64_t *bits, uint32_t idx) {
    return (bits[idx >> 6] & (1ull << (idx & 63u))) != 0;
}

static inline void bit_set(uint64_t *bits, uint32_t idx) {
    bits[idx >> 6] |= (1ull << (idx & 63u));
}

static int bb_dominates(const bd_func *f, uint32_t a, uint32_t b) {
    if (a >= f->n_bbs || b >= f->n_bbs) return 0;
    if (f->bbs[b].rpo < 0 || f->bbs[a].rpo < 0) return 0;
    int32_t cur = (int32_t)b;
    while (cur >= 0) {
        if ((uint32_t)cur == a) return 1;
        if (cur == f->bbs[cur].idom) break;
        cur = f->bbs[cur].idom;
    }
    return 0;
}

static uint32_t get_bb_cbranch_cond(const bd_func *f, uint32_t bb, uint32_t *tbb, uint32_t *fbb) {
    const bd_bb *b = &f->bbs[bb];
    for (int i = (int)b->op_count - 1; i >= 0; i--) {
        const bd_op *op = &f->ops[b->ops[i]];
        if (op->flags & BD_OP_DEAD) continue;
        if (op->kind == BD_IR_CBRANCH) {
            if (tbb) *tbb = (uint32_t)(op->imm & 0xFFFFFFFFu);
            if (fbb) *fbb = (uint32_t)(op->imm >> 32);
            return op->in[0];
        }
        break;
    }
    return BD_VAL_NONE;
}

// Find natural loop body via BFS queue so loop_stk[0..count-1] holds exact body blocks
// (making find_loop_exit O(loop_size) instead of O(n_bbs)!)
static uint32_t find_loop_body(bd_ctx *ctx, const bd_func *f, uint32_t hdr, uint64_t *in_loop, uint32_t nw) {
    uint32_t n = f->n_bbs;
    memset(in_loop, 0, (size_t)nw * sizeof(uint64_t));
    if (ctx->loop_cap < n + 1u) {
        uint32_t nc = ctx->loop_cap ? ctx->loop_cap : 64u;
        while (nc < n + 1u) nc *= 2u;
        uint32_t *nls = (uint32_t *)realloc(ctx->loop_stk, (size_t)nc * sizeof(uint32_t));
        if (!nls) return 0;
        ctx->loop_stk = nls;
        ctx->loop_cap = nc;
    }
    uint32_t *q = ctx->loop_stk;
    uint32_t q_tail = 0;
    int has_back = 0;
    bit_set(in_loop, hdr);
    q[q_tail++] = hdr;
    for (uint32_t p = 0; p < f->bbs[hdr].n_preds; p++) {
        uint32_t pr = f->bbs[hdr].preds[p];
        if (pr < n && bb_dominates(f, hdr, pr)) {
            has_back = 1;
            if (!bit_test(in_loop, pr)) {
                bit_set(in_loop, pr);
                q[q_tail++] = pr;
            }
        }
    }
    if (!has_back) return 0;
    uint32_t q_head = 1; // skip hdr at index 0
    while (q_head < q_tail) {
        uint32_t cur = q[q_head++];
        const bd_bb *cb = &f->bbs[cur];
        for (uint32_t p = 0; p < cb->n_preds; p++) {
            uint32_t pr = cb->preds[p];
            if (pr < n && !bit_test(in_loop, pr)) {
                bit_set(in_loop, pr);
                q[q_tail++] = pr;
            }
        }
    }
    return q_tail;
}

static uint32_t find_loop_exit(const bd_func *f, const uint32_t *body, uint32_t body_cnt, const uint64_t *in_loop) {
    uint32_t n = f->n_bbs;
    for (uint32_t i = 0; i < body_cnt; i++) {
        const bd_bb *bb = &f->bbs[body[i]];
        for (uint32_t s = 0; s < bb->n_succs; s++) {
            uint32_t v = bb->succs[s];
            if (v < n && !bit_test(in_loop, v)) return v;
        }
    }
    return BD_VAL_NONE;
}

static bd_stmt *struct_region(bd_ctx *ctx, uint32_t start_bb, uint32_t stop_bb,
                              uint32_t loop_hdr, uint32_t loop_exit,
                              uint8_t *emitted, int depth) {
    bd_func *f = &ctx->func;
    bd_stmt *head = NULL, *tail = NULL;
    if (depth > 48) return NULL;

    uint32_t cur = start_bb;
    uint32_t guard = 0;
    while (cur != BD_VAL_NONE && cur < f->n_bbs && cur != stop_bb && guard++ < f->n_bbs + 8) {
        if (cur == loop_hdr && emitted[cur]) {
            stmt_append(&head, &tail, stmt_new(ctx, BD_ST_CONTINUE, cur));
            break;
        }
        if (cur == loop_exit && stop_bb != loop_exit) {
            stmt_append(&head, &tail, stmt_new(ctx, BD_ST_BREAK, cur));
            break;
        }
        if (emitted[cur]) {
            f->has_irreducible = 1;
            stmt_append(&head, &tail, stmt_new(ctx, BD_ST_GOTO, cur));
            break;
        }

        bd_bb *bb = &f->bbs[cur];

        // Natural loop header detection!
        if ((bb->flags & BD_BB_LOOP_HDR) && cur != loop_hdr) {
            uint32_t nw = (f->n_bbs + 63u) >> 6;
            uint64_t in_loop_stk[4];
            uint64_t *in_loop = (nw <= 4u) ? in_loop_stk
                                           : (uint64_t *)bd_arena_alloc(&ctx->arena, (size_t)nw * sizeof(uint64_t), _Alignof(uint64_t));
            uint32_t lc = in_loop ? find_loop_body(ctx, f, cur, in_loop, nw) : 0;
            if (lc > 0) {
                uint32_t lexit = find_loop_exit(f, ctx->loop_stk, lc, in_loop);
                emitted[cur] = 1;

                uint32_t tbb = BD_VAL_NONE, fbb = BD_VAL_NONE;
                uint32_t cond = get_bb_cbranch_cond(f, cur, &tbb, &fbb);
                bd_stmt *loop_s = NULL;

                if (cond != BD_VAL_NONE && (tbb == lexit || fbb == lexit)) {
                    int inv = (tbb == lexit);
                    uint32_t body_bb = inv ? fbb : tbb;
                    int hdr_has_body = 0;
                    for (uint32_t oi = 0; oi < bb->op_count; oi++) {
                        const bd_op *op = &f->ops[bb->ops[oi]];
                        if (op->flags & BD_OP_DEAD) continue;
                        if (op->kind == BD_IR_STORE || op->kind == BD_IR_CALL || op->kind == BD_IR_CALLIND ||
                            op->kind == BD_IR_SYSCALL || op->kind == BD_IR_SDIV || op->kind == BD_IR_UDIV ||
                            op->kind == BD_IR_SREM || op->kind == BD_IR_UREM || op->kind == BD_IR_ADD ||
                            op->kind == BD_IR_SUB || op->kind == BD_IR_MUL || op->kind == BD_IR_IMUL) {
                            hdr_has_body = 1;
                            break;
                        }
                    }
                    if (body_bb == cur || hdr_has_body || bb->n_phi_copies > 0) {
                        loop_s = stmt_new(ctx, BD_ST_DO_WHILE, cur);
                        loop_s->cond_val = cond;
                        loop_s->invert_cond = (uint8_t)inv;
                        bd_stmt *bh = NULL, *bt = NULL;
                        stmt_append(&bh, &bt, stmt_new(ctx, BD_ST_BLOCK, cur));
                        if (body_bb != cur && body_bb < f->n_bbs && bit_test(in_loop, body_bb)) {
                            stmt_append(&bh, &bt, struct_region(ctx, body_bb, lexit, cur, lexit, emitted, depth + 1));
                        }
                        loop_s->a = bh;
                    } else {
                        loop_s = stmt_new(ctx, BD_ST_WHILE, cur);
                        loop_s->cond_val = cond;
                        loop_s->invert_cond = (uint8_t)inv;
                        if (body_bb < f->n_bbs && bit_test(in_loop, body_bb)) {
                            loop_s->a = struct_region(ctx, body_bb, lexit, cur, lexit, emitted, depth + 1);
                        }
                    }
                } else {
                    loop_s = stmt_new(ctx, BD_ST_LOOP, cur);
                    bd_stmt *bh = NULL, *bt = NULL;
                    stmt_append(&bh, &bt, stmt_new(ctx, BD_ST_BLOCK, cur));
                    if (cond != BD_VAL_NONE) {
                        bd_stmt *ifs = stmt_new(ctx, BD_ST_IF, cur);
                        ifs->cond_val = cond;
                        int t_in = (tbb < f->n_bbs && bit_test(in_loop, tbb));
                        int f_in = (fbb < f->n_bbs && bit_test(in_loop, fbb));
                        if (t_in) {
                            ifs->a = struct_region(ctx, tbb, lexit, cur, lexit, emitted, depth + 1);
                        }
                        if (f_in) {
                            ifs->b = struct_region(ctx, fbb, lexit, cur, lexit, emitted, depth + 1);
                        }
                        stmt_append(&bh, &bt, ifs);
                    } else if (bb->n_succs == 1 && bb->succs[0] != cur && bb->succs[0] < f->n_bbs && bit_test(in_loop, bb->succs[0])) {
                        stmt_append(&bh, &bt, struct_region(ctx, bb->succs[0], lexit, cur, lexit, emitted, depth + 1));
                    }
                    loop_s->a = bh;
                }
                stmt_append(&head, &tail, loop_s);
                cur = (lexit != BD_VAL_NONE && lexit != cur) ? lexit : BD_VAL_NONE;
                continue;
            }
        }

        emitted[cur] = 1;
        stmt_append(&head, &tail, stmt_new(ctx, BD_ST_BLOCK, cur));

        if (bb->flags & BD_BB_IS_SWITCH) {
            uint32_t sw_idx = 0;
            for (int i = (int)bb->op_count - 1; i >= 0; i--) {
                const bd_op *op = &f->ops[bb->ops[i]];
                if (!(op->flags & BD_OP_DEAD) && op->kind == BD_IR_SWITCH) {
                    sw_idx = (uint32_t)op->imm;
                    break;
                }
            }
            if (sw_idx < f->n_switches) {
                bd_stmt *sws = stmt_new(ctx, BD_ST_SWITCH, cur);
                sws->switch_idx = sw_idx;
                stmt_append(&head, &tail, sws);
                const bd_switch_table *sw = &f->switches[sw_idx];
                for (uint32_t k = 0; k < sw->n_cases; k++) {
                    uint32_t tb = sw->cases[k].target_bb;
                    if (tb < f->n_bbs) {
                        const bd_bb *cb = &f->bbs[tb];
                        if (cb->n_preds == 1 && !(cb->flags & BD_BB_LOOP_HDR) &&
                            (cb->n_succs == 0 || (cb->n_succs == 1 && f->bbs[cb->succs[0]].n_preds >= 2))) {
                            emitted[tb] = 1;
                        }
                    }
                }
                break;
            }
        }

        if (bb->n_succs == 0) {
            break;
        }
        if (bb->n_succs == 1) {
            uint32_t nxt = bb->succs[0];
            cur = nxt;
            continue;
        }

        uint32_t tbb = BD_VAL_NONE, fbb = BD_VAL_NONE;
        uint32_t cond = get_bb_cbranch_cond(f, cur, &tbb, &fbb);
        if (cond == BD_VAL_NONE || tbb >= f->n_bbs || fbb >= f->n_bbs) {
            break;
        }

        uint32_t merge = stop_bb;
        if (bb->n_succs == 2) {
            if (f->bbs[tbb].n_succs == 1 && f->bbs[tbb].succs[0] == fbb) merge = fbb;
            else if (f->bbs[fbb].n_succs == 1 && f->bbs[fbb].succs[0] == tbb) merge = tbb;
            else if (f->bbs[tbb].n_succs == 1 && f->bbs[fbb].n_succs == 1 &&
                     f->bbs[tbb].succs[0] == f->bbs[fbb].succs[0]) {
                merge = f->bbs[tbb].succs[0];
            } else {
                for (uint32_t c = 0; c < bb->n_dom_children; c++) {
                    uint32_t ch = bb->dom_children[c];
                    if (ch != tbb && ch != fbb && f->bbs[ch].n_preds >= 2) {
                        merge = ch;
                        break;
                    }
                }
            }
        }

        bd_stmt *ifs = stmt_new(ctx, BD_ST_IF, cur);
        ifs->cond_val = cond;

        if (tbb == merge) {
            ifs->invert_cond = 1;
            if (fbb != merge) {
                ifs->a = struct_region(ctx, fbb, merge, loop_hdr, loop_exit, emitted, depth + 1);
            }
        } else {
            ifs->a = struct_region(ctx, tbb, merge, loop_hdr, loop_exit, emitted, depth + 1);
            if (fbb != merge) {
                ifs->b = struct_region(ctx, fbb, merge, loop_hdr, loop_exit, emitted, depth + 1);
            }
        }
        stmt_append(&head, &tail, ifs);
        cur = (merge != stop_bb) ? merge : BD_VAL_NONE;
    }

    return head;
}

void bd_structure_cfg(bd_ctx *ctx) {
    bd_func *f = &ctx->func;
    if (f->n_bbs == 0) return;
    if (ctx->emitted_cap < f->n_bbs) {
        uint32_t nc = ctx->emitted_cap ? ctx->emitted_cap : 64u;
        while (nc < f->n_bbs) nc *= 2u;
        uint8_t *ne = (uint8_t *)realloc(ctx->emitted, nc);
        if (!ne) return;
        ctx->emitted = ne;
        ctx->emitted_cap = nc;
    }
    uint8_t *emitted = ctx->emitted;
    memset(emitted, 0, f->n_bbs);
    f->ast = struct_region(ctx, 0, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, emitted, 0);

    bd_stmt *tail = f->ast;
    while (tail && tail->next) tail = tail->next;
    for (uint32_t i = 0; i < f->n_rpo; i++) {
        uint32_t b = f->rpo[i];
        if (!emitted[b]) {
            f->has_irreducible = 1;
            bd_stmt *lbl = stmt_new(ctx, BD_ST_LABEL, b);
            bd_stmt *rest = struct_region(ctx, b, BD_VAL_NONE, BD_VAL_NONE, BD_VAL_NONE, emitted, 1);
            lbl->next = rest;
            if (!f->ast) f->ast = lbl;
            else tail->next = lbl;
            while (tail && tail->next) tail = tail->next;
        }
    }
}

// -----------------------------------------------------------------------------
// Lightweight type inference & clean local variable naming
// -----------------------------------------------------------------------------

static inline size_t fmt_prefix_u32(char out[32], const char *pfx, size_t plen, uint32_t v) {
    memcpy(out, pfx, plen);
    char tmp[16];
    size_t i = 0;
    if (v == 0) {
        out[plen] = '0';
        out[plen + 1] = '\0';
        return plen + 1u;
    }
    while (v > 0) {
        tmp[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (size_t j = 0; j < i; j++) out[plen + j] = tmp[i - 1 - j];
    out[plen + i] = '\0';
    return plen + i;
}

static inline size_t fmt_prefix_hex(char out[32], const char *pfx, size_t plen, uint32_t v) {
    static const char HEX[] = "0123456789abcdef";
    memcpy(out, pfx, plen);
    char tmp[16];
    size_t i = 0;
    if (v == 0) {
        out[plen] = '0';
        out[plen + 1] = '\0';
        return plen + 1u;
    }
    while (v > 0) {
        tmp[i++] = HEX[v & 0xFu];
        v >>= 4;
    }
    for (size_t j = 0; j < i; j++) out[plen + j] = tmp[i - 1 - j];
    out[plen + i] = '\0';
    return plen + i;
}

static inline uint32_t add_var(bd_ctx *ctx, uint32_t def_val, int32_t stack_off, uint8_t size,
                               uint8_t is_param, uint8_t is_stack, uint16_t param_idx,
                               const char *name, size_t nlen) {
    bd_func *f = &ctx->func;
    if (__builtin_expect(f->n_vars >= f->vars_cap, 0)) {
        uint32_t nc = f->vars_cap ? (f->vars_cap >= 512u ? f->vars_cap + (f->vars_cap >> 1) : f->vars_cap * 2u) : 32u;
        bd_local_var *nv = (bd_local_var *)realloc(f->vars, (size_t)nc * sizeof(bd_local_var));
        if (!nv) return 0;
        f->vars = nv;
        f->vars_cap = nc;
    }
    uint32_t id = f->n_vars++;
    bd_local_var *lv = &f->vars[id];
    lv->id = id;
    lv->def_val = def_val;
    lv->stack_off = stack_off;
    lv->size = size ? size : 8;
    lv->is_param = is_param;
    lv->is_stack = is_stack;
    lv->is_used = 1;
    lv->type_id = 0;
    lv->param_idx = param_idx;
    if (nlen >= sizeof(lv->name)) nlen = sizeof(lv->name) - 1;
    memcpy(lv->name, name, nlen);
    lv->name[nlen] = '\0';
    lv->name_len = (uint8_t)nlen;
    return id;
}

void bd_assign_vars_and_types(bd_ctx *ctx) {
    bd_func *f = &ctx->func;

    // Seed common scalar types in O(1) when empty
    uint16_t ty_u8, ty_i32, ty_u64, ty_ptr;
    if (f->n_types == 0) {
        if (f->types_cap < 16u) {
            bd_type *nt = (bd_type *)realloc(f->types, 16u * sizeof(bd_type));
            if (nt) { f->types = nt; f->types_cap = 16u; }
        }
        if (f->types_cap >= 5u) {
            f->types[0] = (bd_type){ BD_TY_UINT, 1, 0 };
            f->types[1] = (bd_type){ BD_TY_UINT, 2, 0 };
            f->types[2] = (bd_type){ BD_TY_INT,  4, 0 };
            f->types[3] = (bd_type){ BD_TY_UINT, 8, 0 };
            f->types[4] = (bd_type){ BD_TY_PTR,  8, 0 };
            f->n_types = 5;
            ty_u8 = 0; ty_i32 = 2; ty_u64 = 3; ty_ptr = 4;
        } else {
            ty_u8 = ty_i32 = ty_u64 = ty_ptr = 0;
        }
    } else {
        ty_u8  = (uint16_t)bd_type_new(ctx, BD_TY_UINT, 1, 0);
        (void)bd_type_new(ctx, BD_TY_UINT, 2, 0);
        ty_i32 = (uint16_t)bd_type_new(ctx, BD_TY_INT, 4, 0);
        ty_u64 = (uint16_t)bd_type_new(ctx, BD_TY_UINT, 8, 0);
        ty_ptr = (uint16_t)bd_type_new(ctx, BD_TY_PTR, 8, ty_u8);
    }

    uint32_t max_param_used = 0;
    int any_param = 0;
    uint8_t ret_sz = 0;
    int has_ret = 0;
    int has_load = 0;
    int has_mem_clobber = 0;

    // O(n_ops) single pass: discover params, return size, AND live stack slots
    // reusing ctx->slot_ht_idx directly (zero arena hash rebuild!)
    int check_slots = (f->has_stack_ptr && f->n_slots > 0);
    uint8_t slot_used_stack[128];
    uint8_t *slot_used = NULL;
    if (check_slots) {
        if (f->n_slots > 128u) {
            slot_used = (uint8_t *)bd_arena_calloc(&ctx->arena, f->n_slots, 1, 1);
        } else {
            slot_used = slot_used_stack;
            memset(slot_used_stack, 0, f->n_slots);
        }
        if (!slot_used) check_slots = 0;
    }
    const uint32_t *sht = (check_slots && f->n_slots >= 8u && ctx->slot_ht_idx && ctx->slot_ht_cap > 0)
                        ? ctx->slot_ht_idx : NULL;
    uint32_t sht_mask = sht ? (ctx->slot_ht_cap - 1u) : 0;

    const bd_op *ops = f->ops;
    const bd_val *vals = f->vals;
    uint32_t no = f->n_ops, nv = f->n_vals;
    const uint32_t *ap = f->arg_pool;
    int use_exact_uses = (f->opt_iters > 0);

    for (uint32_t i = 0; i < no; i++) {
        const bd_op *op = &ops[i];
        if (op->flags & BD_OP_DEAD) continue;
        uint8_t kind = op->kind;
        if (kind == BD_IR_LOAD) has_load = 1;
        else if (kind == BD_IR_STORE || kind == BD_IR_CALL || kind == BD_IR_CALLIND ||
                 kind == BD_IR_SYSCALL || kind == BD_IR_MEMCPY || kind == BD_IR_MEMSET) has_mem_clobber = 1;
        if (kind == BD_IR_RET && op->in[0] != BD_VAL_NONE) {
            has_ret = 1;
            if (vals[op->in[0]].size > ret_sz) ret_sz = vals[op->in[0]].size;
        }
        if (check_slots) {
            int32_t soff = 0;
            int hit = 0;
            if ((kind == BD_IR_LOAD || kind == BD_IR_STORE) &&
                op->in[0] != BD_VAL_NONE && (vals[op->in[0]].flags & BD_VAL_STACK_PTR)) {
                soff = vals[op->in[0]].stack_off;
                hit = 1;
            } else if (kind == BD_IR_STACK_ADDR && op->out != BD_VAL_NONE && vals[op->out].use_count > 0) {
                soff = (int32_t)op->imm;
                hit = 1;
            }
            if (hit) {
                if (sht) {
                    uint32_t h = ((uint32_t)soff * 2654435761u) & sht_mask;
                    uint32_t ent;
                    while ((ent = sht[h]) != 0) {
                        uint32_t idx = ent - 1u;
                        if (f->slots[idx].offset == soff) { slot_used[idx] = 1; break; }
                        h = (h + 1u) & sht_mask;
                    }
                } else {
                    for (uint32_t s = 0; s < f->n_slots; s++) {
                        if (f->slots[s].offset == soff) { slot_used[s] = 1; break; }
                    }
                }
            }
        }
        if (!use_exact_uses) {
            uint32_t nin = op->n_in;
            if (nin > 0) {
                uint32_t v0 = op->in[0];
                if (v0 < nv && (vals[v0].flags & BD_VAL_PARAM)) {
                    any_param = 1;
                    uint32_t px = (uint32_t)vals[v0].param_idx + 1u;
                    if (px > max_param_used) max_param_used = px;
                }
                if (nin > 1) {
                    uint32_t v1 = op->in[1];
                    if (v1 < nv && (vals[v1].flags & BD_VAL_PARAM)) {
                        any_param = 1;
                        uint32_t px = (uint32_t)vals[v1].param_idx + 1u;
                        if (px > max_param_used) max_param_used = px;
                    }
                    if (nin > 2) {
                        uint32_t v2 = op->in[2];
                        if (v2 < nv && (vals[v2].flags & BD_VAL_PARAM)) {
                            any_param = 1;
                            uint32_t px = (uint32_t)vals[v2].param_idx + 1u;
                            if (px > max_param_used) max_param_used = px;
                        }
                    }
                }
            }
            uint32_t ac = op->arg_count;
            if (ac > 0 && ap) {
                const uint32_t *p = ap + op->arg_start;
                for (uint32_t k = 0; k < ac; k++) {
                    uint32_t v = p[k];
                    if (v < nv && (vals[v].flags & BD_VAL_PARAM)) {
                        any_param = 1;
                        uint32_t px = (uint32_t)vals[v].param_idx + 1u;
                        if (px > max_param_used) max_param_used = px;
                    }
                }
            }
        }
    }

    f->has_return_val = (uint8_t)has_ret;
    f->ret_size = has_ret ? (ret_sz ? ret_sz : 8) : 0;

    char nm[32];
    uint32_t param_vals_stk[16];
    uint32_t *param_vals = param_vals_stk;
    uint32_t n_pv = 0, pv_cap = 16u;
    bd_val *wvals = f->vals;
    for (uint32_t i = 0; i < nv; i++) {
        bd_val *v = &wvals[i];
        uint8_t fl = v->flags;
        if (fl & BD_VAL_PARAM) {
            if (use_exact_uses && v->use_count > 0) {
                any_param = 1;
                uint32_t px = (uint32_t)v->param_idx + 1u;
                if (px > max_param_used) max_param_used = px;
            }
            if (n_pv >= pv_cap) {
                uint32_t nc = pv_cap * 2u;
                uint32_t *np = (uint32_t *)bd_arena_alloc(&ctx->arena, (size_t)nc * sizeof(uint32_t), 4);
                if (np) {
                    memcpy(np, param_vals, (size_t)n_pv * sizeof(uint32_t));
                    param_vals = np;
                    pv_cap = nc;
                }
            }
            if (n_pv < pv_cap) param_vals[n_pv++] = i;
            v->type_id = ty_u64;
        } else if (fl & (BD_VAL_GLOBAL_PTR | BD_VAL_STACK_PTR)) {
            v->type_id = ty_ptr;
        } else if (v->size == 4) {
            v->type_id = ty_i32;
        } else {
            v->type_id = ty_u64;
        }
    }
    f->n_params = any_param ? max_param_used : 0;
    for (uint32_t k = 0; k < n_pv; k++) {
        uint32_t vi = param_vals[k];
        bd_val *v = &wvals[vi];
        if (v->param_idx < f->n_params) {
            size_t nl = fmt_prefix_u32(nm, "arg", 3, (uint32_t)v->param_idx);
            v->var_id = add_var(ctx, vi, 0, v->size, 1, 0, v->param_idx, nm, nl);
        }
    }

    if (check_slots) {
        for (uint32_t i = 0; i < f->n_slots; i++) {
            if (!slot_used[i]) continue;
            bd_stack_slot *sl = &f->slots[i];
            uint32_t mag = sl->offset < 0 ? (uint32_t)(-(sl->offset + 1)) + 1u : (uint32_t)sl->offset;
            size_t nl = fmt_prefix_hex(nm, "local_", 6, mag);
            sl->var_id = add_var(ctx, BD_VAL_NONE, sl->offset, sl->size, 0, 1, 0, nm, nl);
        }
    }

    // Prevent inlining any LOAD-derived expression past an intervening STORE/CALL/MEMCPY/MEMSET
    // or basic block boundary (fixes stale stack/memory reads when single-use loads cross writes).
    if (has_load && has_mem_clobber && nv > 0) {
        uint32_t ep_stk[256];
        bd_arena_mark mk = bd_arena_save(&ctx->arena);
        int on_arena = (nv > 256u);
        uint32_t *val_ep = on_arena
                         ? (uint32_t *)bd_arena_alloc(&ctx->arena, (size_t)nv * sizeof(uint32_t), 4)
                         : ep_stk;
        if (val_ep) {
            memset(val_ep, 0xFF, (size_t)nv * sizeof(uint32_t));
            uint32_t cur_ep = 0;
            for (uint32_t b = 0; b < f->n_bbs; b++) {
                const bd_bb *bb = &f->bbs[b];
                cur_ep++;
                const uint32_t *bops = bb->ops;
                uint32_t bop_cnt = bb->op_count;
                for (uint32_t j = 0; j < bop_cnt; j++) {
                    const bd_op *op = &ops[bops[j]];
                    if (op->flags & BD_OP_DEAD) continue;
                    uint8_t k = op->kind;
                    if (k == BD_IR_ARG_IN || k == BD_IR_PHI) continue;
                    uint32_t min_ep = UINT32_MAX;
                    uint32_t nin = op->n_in;
                    for (uint32_t ii = 0; ii < nin; ii++) {
                        uint32_t iv = op->in[ii];
                        if (iv >= nv) continue;
                        uint32_t iep = val_ep[iv];
                        if (iep < cur_ep) wvals[iv].flags |= BD_VAL_NO_INLINE;
                        else if (iep < min_ep) min_ep = iep;
                    }
                    uint32_t ac = op->arg_count;
                    if (ac > 0 && ap) {
                        const uint32_t *p = ap + op->arg_start;
                        for (uint32_t ii = 0; ii < ac; ii++) {
                            uint32_t iv = p[ii];
                            if (iv >= nv) continue;
                            uint32_t iep = val_ep[iv];
                            if (iep < cur_ep) wvals[iv].flags |= BD_VAL_NO_INLINE;
                            else if (iep < min_ep) min_ep = iep;
                        }
                    }
                    if (k == BD_IR_LOAD && op->out < nv) {
                        val_ep[op->out] = cur_ep;
                    } else if (k == BD_IR_STORE || k == BD_IR_CALL || k == BD_IR_CALLIND ||
                               k == BD_IR_SYSCALL || k == BD_IR_MEMCPY || k == BD_IR_MEMSET) {
                        cur_ep++;
                    } else if (op->out < nv) {
                        val_ep[op->out] = min_ep;
                    }
                }
                if (f->has_phis) {
                    for (uint32_t kk = 0; kk < bb->n_phi_copies; kk++) {
                        uint32_t sv = bb->phi_src[kk];
                        if (sv < nv && val_ep[sv] < cur_ep) wvals[sv].flags |= BD_VAL_NO_INLINE;
                    }
                }
            }
        }
        if (on_arena) bd_arena_restore(&ctx->arena, mk);
    }

    uint32_t tmp_idx = 0;
    for (uint32_t i = 0; i < no; i++) {
        const bd_op *op = &ops[i];
        if ((op->flags & BD_OP_DEAD) || op->out == BD_VAL_NONE) continue;
        bd_val *v = &wvals[op->out];
        if (v->var_id != BD_VAL_NONE || (v->flags & (BD_VAL_CONST | BD_VAL_PARAM | BD_VAL_STACK_PTR | BD_VAL_GLOBAL_PTR))) {
            continue;
        }
        uint8_t k = op->kind;
        int needs_var = (k == BD_IR_PHI) || (k == BD_IR_CALL) ||
                        (k == BD_IR_CALLIND) || (k == BD_IR_SYSCALL) ||
                        (v->use_count > 1) || ((v->flags & BD_VAL_NO_INLINE) != 0);
        if (k == BD_IR_COPY && v->use_count <= 2 && !(v->flags & BD_VAL_NO_INLINE)) needs_var = 0;
        if (needs_var) {
            size_t nl = fmt_prefix_u32(nm, "v", 1, tmp_idx++);
            v->var_id = add_var(ctx, op->out, 0, v->size, 0, 0, 0, nm, nl);
        }
    }
}
