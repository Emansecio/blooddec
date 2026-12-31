#include "bd_core.h"
#include "bd_sleigh_mips32.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Hand-assembled x86-64 test functions
// 1) add_two(int a, int b) { return a + b; }
static const uint8_t FN_ADD[] = {
    0x8d, 0x04, 0x37,       // lea eax, [rdi + rsi]
    0xc3                    // ret
};

// 2) abs_val(int x) { if (x < 0) return -x; return x; }
static const uint8_t FN_ABS[] = {
    0x89, 0xf8,             // mov eax, edi
    0x85, 0xc0,             // test eax, eax
    0x79, 0x02,             // jns +2
    0xf7, 0xd8,             // neg eax
    0xc3                    // ret
};

// 3) sum_to_n(int n) { int s=0, i=0; while (i < n) { s += i; i++; } return s; }
static const uint8_t FN_SUM[] = {
    0x31, 0xc0,             // xor eax, eax
    0x31, 0xc9,             // xor ecx, ecx
    0x39, 0xf9,             // cmp ecx, edi   (loop hdr @ +4)
    0x7d, 0x06,             // jge +6 (exit @ +14)
    0x01, 0xc8,             // add eax, ecx
    0xff, 0xc1,             // inc ecx
    0xeb, 0xf6,             // jmp -10 (back to +4)
    0xc3                    // ret (@ +14)
};

// 4) -O0 frame-pointer function with stack locals
static const uint8_t FN_FRAME[] = {
    0x55,                         // push rbp
    0x48, 0x89, 0xe5,             // mov rbp, rsp
    0x89, 0x7d, 0xfc,             // mov [rbp-4], edi
    0x89, 0x75, 0xf8,             // mov [rbp-8], esi
    0x8b, 0x55, 0xfc,             // mov edx, [rbp-4]
    0x8b, 0x45, 0xf8,             // mov eax, [rbp-8]
    0x01, 0xd0,                   // add eax, edx
    0x83, 0xc0, 0x0a,             // add eax, 10
    0x5d,                         // pop rbp
    0xc3                          // ret
};

// 5) AArch64: add_a64(x0, x1) { return x0 + x1; }
static const uint8_t FN_A64_ADD[] = {
    0x00, 0x00, 0x01, 0x8b,       // add x0, x0, x1
    0xc0, 0x03, 0x5f, 0xd6        // ret
};

// 6) RV64IM: add_rv64(a0, a1) { return a0 + a1; }
static const uint8_t FN_RV64_ADD[] = {
    0x33, 0x05, 0xb5, 0x00,       // add a0, a0, a1
    0x67, 0x80, 0x00, 0x00        // jalr x0, ra, 0 (ret)
};

// 7) AArch64 expanded: mul_a64(x0, x1) { return x0 * x1; }
static const uint8_t FN_A64_MUL[] = {
    0x00, 0x7c, 0x01, 0x9b,       // mul x0, x0, x1
    0xc0, 0x03, 0x5f, 0xd6        // ret
};

// 8) x86-64 bswap + popcnt
static const uint8_t FN_BITOPS[] = {
    0x89, 0xf8,                   // mov eax, edi
    0x0f, 0xc8,                   // bswap eax
    0xf3, 0x0f, 0xb8, 0xc0,       // popcnt eax, eax
    0xc3                          // ret
};

// 9) x86-64 rep movsb
static const uint8_t FN_REPMOVS[] = {
    0xf3, 0xa4,                   // rep movsb
    0xc3                          // ret
};

static void test_fn(uint64_t ctx, const char *label, uint32_t arch, const uint8_t *code, size_t len, const char *expect) {
    bd_mem_seg seg = { 0x401000, len, code, 5, 0 };
    bd_sym_entry sym = { 0x401000, len, label, (uint32_t)strlen(label), 0, 0, 0 };
    uint8_t out[16384];
    uint64_t out_len = 0;
    bd_stats_c st;
    uint32_t cc = (arch == BD_ARCH_AARCH64) ? BD_CC_AAPCS64 : (arch == BD_ARCH_RV64 ? BD_CC_RV64 : BD_CC_SYSV_AMD64);
    int32_t rc = bd_api_run_single(ctx, code, len, arch, cc,
                                   &seg, 1, &sym, 1, NULL, 0, NULL, 0, NULL, 0,
                                   0x401000, 0x401000 + len, 0, out, sizeof(out), &out_len, &st);
    assert(rc == BD_OK);
    assert(out_len > 0);
    printf("=== %s (insts=%u bbs=%u ir=%u->%u time=%lluns) ===\n%.*s\n",
           label, st.n_insts, st.n_bbs, st.ops_raw, st.ops_live,
           (unsigned long long)st.elapsed_ns, (int)out_len, (char *)out);
    if (expect) {
        assert(strstr((char *)out, expect) != NULL);
    }

    // Also verify JSON envelope parses cleanly structurally (starts with { and ends with }\n)
    rc = bd_api_run_single(ctx, code, len, arch, cc,
                           &seg, 1, &sym, 1, NULL, 0, NULL, 0, NULL, 0,
                           0x401000, 0x401000 + len, 1, out, sizeof(out), &out_len, &st);
    assert(rc == BD_OK && out[0] == '{' && out[out_len - 2] == '}');
}

int main(void) {
    uint64_t ctx = bd_api_ctx_new();
    assert(ctx != 0);

    test_fn(ctx, "add_two", BD_ARCH_X86_64, FN_ADD, sizeof(FN_ADD), "arg0 + arg1");
    test_fn(ctx, "abs_val", BD_ARCH_X86_64, FN_ABS, sizeof(FN_ABS), "if (");
    test_fn(ctx, "sum_to_n", BD_ARCH_X86_64, FN_SUM, sizeof(FN_SUM), "while (");
    test_fn(ctx, "frame_add10", BD_ARCH_X86_64, FN_FRAME, sizeof(FN_FRAME), "10");
    test_fn(ctx, "add_a64", BD_ARCH_AARCH64, FN_A64_ADD, sizeof(FN_A64_ADD), "arg0 + arg1");
    test_fn(ctx, "mul_a64", BD_ARCH_AARCH64, FN_A64_MUL, sizeof(FN_A64_MUL), "arg0 * arg1");
    test_fn(ctx, "add_rv64", BD_ARCH_RV64, FN_RV64_ADD, sizeof(FN_RV64_ADD), "arg0 + arg1");
    test_fn(ctx, "bitops", BD_ARCH_X86_64, FN_BITOPS, sizeof(FN_BITOPS), "__builtin_popcount");
    test_fn(ctx, "repmovs", BD_ARCH_X86_64, FN_REPMOVS, sizeof(FN_REPMOVS), "memcpy(");

    // Demangler test
    uint8_t dm_out[256];
    uint64_t dm_len = 0;
    const char *mangled = "_ZN3foo3barEii";
    assert(bd_api_demangle((const uint8_t *)mangled, strlen(mangled), dm_out, sizeof(dm_out), &dm_len) == BD_OK);
    printf("DEMANGLE: %s -> %.*s\n", mangled, (int)dm_len, (char *)dm_out);
    assert(strncmp((char *)dm_out, "foo::bar(int, int)", dm_len) == 0);

    // AOB wildcard search test
    static const uint8_t HAY[] = { 0x00, 0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0xc3 };
    static const uint8_t PAT[] = { 0xf3, 0x0f, 0x00, 0xfa };
    static const uint8_t MSK[] = { 1, 1, 0, 1 };
    uint64_t hits[4];
    uint64_t nh = bd_api_search_bytes(HAY, sizeof(HAY), 0x401000, PAT, sizeof(PAT), MSK, sizeof(MSK), hits, 4);
    assert(nh == 1 && hits[0] == 0x401001);

    // Xrefs test: call rel32 at 0x401000 -> 0x401020
    static const uint8_t XCODE[] = { 0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3 };
    bd_xref_c xrs[4];
    uint64_t nx = bd_api_build_xrefs(BD_ARCH_X86_64, XCODE, sizeof(XCODE), 0x401000, xrs, 4);
    assert(nx == 1 && xrs[0].from_vaddr == 0x401000 && xrs[0].to_vaddr == 0x401020 && xrs[0].kind == 0);

    // Struct overlay field recovery test: mov eax, [rdi]; add eax, [rdi+4]; ret
    static const uint8_t FN_PKT[] = { 0x8b, 0x07, 0x03, 0x47, 0x04, 0xc3 };
    const char *blob = "Packetmagiclenuint32_tuint32_t read_pkt(Packet *pkt)";
    bd_seg_desc pseg = { 0x402000, 0, sizeof(FN_PKT), 5, 0 };
    bd_comment_desc psig = { 0x402000, 22, 30 }; // "uint32_t read_pkt(Packet *pkt)"
    bd_struct_field_desc pflds[2] = {
        { 6, 5, 14, 8, 0, 4 },   // magic: uint32_t @ 0
        { 11, 3, 14, 8, 4, 4 },  // len: uint32_t @ 4
    };
    bd_struct_desc pstruct = { 0, 6, 8, 0, 2, 0 };
    uint8_t pk_out[4096];
    uint64_t pk_len = 0;
    bd_stats_c pk_st;
    assert(bd_api_run_desc_ex(ctx, FN_PKT, sizeof(FN_PKT), (const uint8_t *)blob, strlen(blob),
                              BD_ARCH_X86_64, BD_CC_SYSV_AMD64, &pseg, 1, NULL, 0, NULL, 0,
                              NULL, 0, &psig, 1, &pstruct, 1, pflds, 2,
                              0x402000, 0x402000 + sizeof(FN_PKT), 0, pk_out, sizeof(pk_out), &pk_len, &pk_st) == BD_OK);
    printf("=== struct_overlay ===\n%.*s\n", (int)pk_len, (char *)pk_out);
    assert(strstr((char *)pk_out, "arg0->magic") != NULL && strstr((char *)pk_out, "arg0->len") != NULL);

    // SLEIGH-generated multi-ISA decoder & full decompilation tests (MIPS32, PPC32, ARM32)
    assert(strcmp(bd_mips32_decode_mnem(0x00000000u), "nop") == 0);
    assert(strcmp(bd_mips32_decode_mnem(0x03e00008u), "jr") == 0);
    assert(strcmp(bd_mips32_decode_mnem(0x00851020u), "add") == 0);
    assert(strcmp(bd_mips32_decode_mnem(0x8c820004u), "lw") == 0);
    assert(strcmp(bd_mips32_decode_mnem(0x0c100400u), "jal") == 0);
    assert(bd_mips32_f_rs(0x00851020u) == 4 && bd_mips32_f_rt(0x00851020u) == 5 && bd_mips32_f_rd(0x00851020u) == 2);

    static const uint8_t FN_MIPS32[] = {
        0x00, 0x85, 0x10, 0x21, // addu $v0, $a0, $a1
        0x03, 0xe0, 0x00, 0x08, // jr $ra
        0x00, 0x00, 0x00, 0x00  // nop
    };
    static const uint8_t FN_PPC32[] = {
        0x7c, 0x63, 0x22, 0x14, // add r3, r3, r4
        0x4e, 0x80, 0x00, 0x20  // blr
    };
    static const uint8_t FN_ARM32[] = {
        0x01, 0x00, 0x80, 0xe0, // add r0, r0, r1
        0x1e, 0xff, 0x2f, 0xe1  // bx lr
    };
    test_fn(ctx, "add_mips32", BD_ARCH_MIPS32, FN_MIPS32, sizeof(FN_MIPS32), "arg0 + arg1");
    test_fn(ctx, "add_ppc32",  BD_ARCH_PPC32,  FN_PPC32,  sizeof(FN_PPC32),  "arg0 + arg1");
    test_fn(ctx, "add_arm32",  BD_ARCH_ARM32,  FN_ARM32,  sizeof(FN_ARM32),  "arg0 + arg1");
    printf("SLEIGH MIPS32/PPC32/ARM32 DECOMPILERS: OK!\n");

    // x86-32 decoder check (0x40 = inc eax, 0x48 = dec eax, not REX!)
    static const uint8_t X32_INCDEC[] = { 0x40, 0x48, 0xc3 };
    bd_inst xi;
    assert(bd_x32_decode_one(X32_INCDEC, sizeof(X32_INCDEC), 0x1000, &xi) == 1 && xi.mn == BD_MN_INC && xi.len == 1);
    assert(bd_x32_decode_one(X32_INCDEC + 1, 2, 0x1001, &xi) == 1 && xi.mn == BD_MN_DEC && xi.len == 1);
    printf("X86-32 DECODER (inc/dec): OK!\n");

    // PDB MSF v7.00 S_PUB32 test
    uint8_t pdb[512 * 8];
    memset(pdb, 0, sizeof(pdb));
    memcpy(pdb, "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0\0", 32);
    uint32_t p_bsz = 512, p_dsz = 40, p_map = 1;
    memcpy(pdb + 32, &p_bsz, 4);
    memcpy(pdb + 44, &p_dsz, 4);
    memcpy(pdb + 52, &p_map, 4);
    uint32_t dir_blk = 2;
    memcpy(pdb + 512, &dir_blk, 4); // BlockMap -> dir @ block 2
    uint32_t nst = 5, s_zero = 0, s4_sz = 24, s4_blk = 3;
    memcpy(pdb + 1024, &nst, 4);
    for (int k = 0; k < 4; k++) memcpy(pdb + 1028 + k * 4, &s_zero, 4);
    memcpy(pdb + 1044, &s4_sz, 4);
    memcpy(pdb + 1048, &s4_blk, 4);
    // Stream 4 @ block 3 (1536): S_PUB32 (0x110E) "pdb_hello"
    uint16_t rlen = 22, rtyp = 0x110E, rseg = 1;
    uint32_t roff = 0x1234;
    memcpy(pdb + 1536, &rlen, 2);
    memcpy(pdb + 1538, &rtyp, 2);
    memcpy(pdb + 1544, &roff, 4);
    memcpy(pdb + 1548, &rseg, 2);
    memcpy(pdb + 1550, "pdb_hello\0", 10);
    uint8_t pdb_out[1024];
    uint64_t pdb_olen = 0;
    assert(bd_api_parse_pdb(pdb, sizeof(pdb), pdb_out, sizeof(pdb_out), &pdb_olen) == BD_OK);
    assert(strstr((char *)pdb_out, "pdb_hello") != NULL && strstr((char *)pdb_out, "0x1234") != NULL);
    printf("PDB MSF v7.00 PARSER: OK! %.*s", (int)pdb_olen, (char *)pdb_out);

    // Performance smoke: 10,000 decompilations of FN_SUM on single thread
    bd_mem_seg seg = { 0x401000, sizeof(FN_SUM), FN_SUM, 5, 0 };
    uint8_t out[4096];
    uint64_t out_len = 0;
    bd_stats_c st;
    uint64_t sum_ns = 0;
    for (int i = 0; i < 10000; i++) {
        int32_t rc = bd_api_run_single(ctx, FN_SUM, sizeof(FN_SUM), BD_ARCH_X86_64, BD_CC_SYSV_AMD64,
                                       &seg, 1, NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                                       0x401000, 0x401000 + sizeof(FN_SUM), 0, out, sizeof(out), &out_len, &st);
        assert(rc == BD_OK);
        sum_ns += st.elapsed_ns;
    }
    printf("BENCH 10000x sum_to_n: total=%.2f ms, avg=%.2f us/func, %.0f funcs/sec\n",
           sum_ns / 1e6, (sum_ns / 1e4) / 1000.0, 10000.0 / (sum_ns / 1e9));

    // Verify batch parallel API
    uint64_t entries[64], ends[64];
    for (int i = 0; i < 64; i++) { entries[i] = 0x401000; ends[i] = 0x401000 + sizeof(FN_SUM); }
    bd_batch_stats_c bs;
    int32_t brc = bd_api_batch_decompile(BD_ARCH_X86_64, BD_CC_SYSV_AMD64, 4, &seg, 1, NULL, 0, entries, ends, 64, NULL, 0, &bs);
    assert(brc == BD_OK && bs.funcs_ok == 64 && bs.funcs_err == 0);
    printf("BATCH 64x4 threads: wall=%.2f us (%.0f funcs/sec)\n",
           bs.wall_ns / 1000.0, 64.0 / (bs.wall_ns / 1e9));

    bd_api_ctx_free(ctx);
    printf("ALL NATIVE TESTS PASSED!\n");
    return 0;
}
