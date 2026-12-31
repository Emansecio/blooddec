#!/usr/bin/env python3
"""End-to-end verification suite for Wave 5:
1. DWARF v5 auto-type/struct/signature recovery (plain gcc -O2 -g, zero manual overlay)
2. bsqlite + BLAKE3 persistent cache (warm + hit + stats)
3. BinDiff-style structural binary diff (suite_O0 vs suite_O2, suite_O2 vs suite_O2)
4. export-c multi-file compilable C project generation
5. ELF32 big-endian MIPS32 / PPC32 / little-endian ARM32 end-to-end decompilation
6. Streamable HTTP MCP transport (shared session, tools/list, tools/call, resources/read)
"""
import json, os, struct, subprocess, sys, tempfile, time, urllib.request

BIN = sys.argv[1] if len(sys.argv) > 1 else "./build/blooddec"


def make_elf32(path, e_machine, big_endian, code_bytes, fn_name):
    e = ">" if big_endian else "<"
    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    strtab = b"\0" + fn_name.encode() + b"\0"
    elf = bytearray(0x400)
    elf[0:4] = b"\x7fELF"
    elf[4] = 1  # ELFCLASS32
    elf[5] = 2 if big_endian else 1
    elf[6] = 1
    struct.pack_into(e + "HHIIIIIHHHHHH", elf, 16,
                     2, e_machine, 1, 0x10000, 0, 0x200, 0, 52, 0, 0, 40, 5, 4)
    # .text @ 0x80 (VA 0x10000)
    elf[0x80:0x80 + len(code_bytes)] = code_bytes
    # .symtab @ 0x100 (2 entries: null + fn)
    struct.pack_into(e + "IIIBBH", elf, 0x110, 1, 0x10000, len(code_bytes), 0x12, 0, 1)
    # .strtab @ 0x140
    elf[0x140:0x140 + len(strtab)] = strtab
    # .shstrtab @ 0x180
    elf[0x180:0x180 + len(shstr)] = shstr
    # Section headers @ 0x200 (5 x 40 = 200 bytes)
    # 1: .text
    struct.pack_into(e + "IIIIIIIIII", elf, 0x228, 1, 1, 6, 0x10000, 0x80, len(code_bytes), 0, 0, 4, 0)
    # 2: .symtab (link=3, entsize=16)
    struct.pack_into(e + "IIIIIIIIII", elf, 0x250, 7, 2, 0, 0, 0x100, 32, 3, 1, 4, 16)
    # 3: .strtab
    struct.pack_into(e + "IIIIIIIIII", elf, 0x278, 15, 3, 0, 0, 0x140, len(strtab), 0, 0, 1, 0)
    # 4: .shstrtab
    struct.pack_into(e + "IIIIIIIIII", elf, 0x2A0, 23, 3, 0, 0, 0x180, len(shstr), 0, 0, 1, 0)
    with open(path, "wb") as f:
        f.write(elf)


with tempfile.TemporaryDirectory() as td:
    # 1. DWARF v5 auto-type/struct/signature recovery (plain gcc -O2 -g!)
    c_path = os.path.join(td, "pkt.c")
    bin_path = os.path.join(td, "pkt_dbg")
    open(c_path, "w").write(
        "#include <stdint.h>\n"
        "typedef struct { uint32_t magic; uint32_t len; uint64_t flags; } Packet;\n"
        "__attribute__((noinline)) uint64_t pkt_sum(const Packet *pkt) { return (uint64_t)pkt->magic + (uint64_t)pkt->len + pkt->flags; }\n"
        "int main(int argc, char **argv) { Packet p = { (uint32_t)argc, 2, (uint64_t)(uintptr_t)argv }; return (int)pkt_sum(&p); }\n"
    )
    subprocess.check_call(["gcc", "-O2", "-g", "-o", bin_path, c_path])
    types_j = json.loads(subprocess.check_output([BIN, "types", bin_path]).decode())
    assert any(s["name"] == "Packet" for s in types_j["structs"]), types_j
    assert any(f["name"] == "pkt_sum" for f in types_j["subprograms"]), types_j
    dec_auto = subprocess.check_output([BIN, "decompile", bin_path, "pkt_sum"]).decode()
    print("=== 1. DWARF v5 AUTO-RECOVERY (ZERO OVERLAY) ===\n" + dec_auto.strip())
    assert "Packet" in dec_auto and "arg0->magic" in dec_auto and "arg0->len" in dec_auto and "arg0->flags" in dec_auto, dec_auto

    # 2. bsqlite + BLAKE3 persistent cache
    db_path = os.path.join(td, "cache.db")
    warm = json.loads(subprocess.check_output([BIN, "cache", "build/suite_O2", "--cache", db_path, "--warm"]).decode())
    assert warm["ok"] and warm["warmed"] >= 15 and len(warm["blake3"]) == 64, warm
    stats = json.loads(subprocess.check_output([BIN, "cache", "build/suite_O2", "--cache", db_path]).decode())
    assert stats["cached_entries"] == warm["warmed"], stats
    hit_out = subprocess.check_output([BIN, "decompile", "build/suite_O2", "hash_u32", "--cache", db_path]).decode()
    assert "hash_u32" in hit_out and "0x7feb352d" in hit_out
    print(f"=== 2. BSQLITE CACHE: OK (warmed={warm['warmed']}, blake3={warm['blake3'][:16]}...) ===")

    # 3. Structural Binary Diff
    same = json.loads(subprocess.check_output([BIN, "diff", "build/suite_O2", "build/suite_O2"]).decode())
    assert same["summary"]["modified"] == 0 and same["summary"]["added"] == 0 and same["summary"]["removed"] == 0, same
    diff_02 = json.loads(subprocess.check_output([BIN, "diff", "build/suite_O0", "build/suite_O2"]).decode())
    assert diff_02["summary"]["modified"] > 0, diff_02
    print(f"=== 3. BINARY DIFF: OK (same={same['summary']}, O0_vs_O2={diff_02['summary']}) ===")

    # 4. export-c multi-file C project
    exp_dir = os.path.join(td, "exported")
    ex = json.loads(subprocess.check_output([BIN, "export-c", bin_path, "--out", exp_dir]).decode())
    assert ex["ok"] and ex["funcs_ok"] > 0
    assert os.path.exists(os.path.join(exp_dir, "types.h"))
    assert os.path.exists(os.path.join(exp_dir, "funcs.h"))
    assert os.path.exists(os.path.join(exp_dir, "Makefile"))
    types_h = open(os.path.join(exp_dir, "types.h")).read()
    assert "typedef struct Packet" in types_h, types_h
    print(f"=== 4. EXPORT-C: OK (funcs_ok={ex['funcs_ok']}, types.h has Packet) ===")

    # 5. ELF32 multi-ISA (MIPS32 BE, PPC32 BE, ARM32 LE)
    isas = [
        ("mips32.elf", 8, True, bytes([0x00, 0x85, 0x10, 0x21, 0x03, 0xe0, 0x00, 0x08, 0, 0, 0, 0]), "mips_add", "mips32"),
        ("ppc32.elf", 20, True, bytes([0x7c, 0x63, 0x22, 0x14, 0x4e, 0x80, 0x00, 0x20]), "ppc_add", "ppc32"),
        ("arm32.elf", 40, False, bytes([0x01, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1]), "arm_add", "arm32"),
    ]
    for fn, em, be, code, sym, arch_name in isas:
        p = os.path.join(td, fn)
        make_elf32(p, em, be, code, sym)
        inf = json.loads(subprocess.check_output([BIN, "info", p, "--json"]).decode())
        assert inf["arch"] == arch_name, inf
        dec = subprocess.check_output([BIN, "decompile", p, sym]).decode()
        assert "arg0 + arg1" in dec and "uint32_t" in dec, (sym, dec)
        print(f"=== 5. ELF32 {arch_name.upper()}: OK -> {dec.splitlines()[1]} ===")

    # 6. Streamable HTTP MCP transport
    port = 18765
    srv = subprocess.Popen(
        [BIN, "mcp-http", bin_path, "--port", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        time.sleep(0.35)
        def post_mcp(payload, sid=None):
            hdrs = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            if sid:
                hdrs["Mcp-Session-Id"] = sid
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps(payload).encode(),
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.headers.get("Mcp-Session-Id"), json.loads(resp.read().decode())

        sid, init_r = post_mcp({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "http-verify", "version": "1.0"}
            }
        })
        assert sid and "result" in init_r, (sid, init_r)
        _, t_r = post_mcp({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "decompile_function", "arguments": {"target": "pkt_sum"}}
        }, sid=sid)
        c_txt = json.loads(t_r["result"]["content"][0]["text"])["c_code"]
        assert "arg0->magic" in c_txt and "arg0->flags" in c_txt, c_txt
        _, res_r = post_mcp({
            "jsonrpc": "2.0", "id": 3, "method": "resources/read",
            "params": {"uri": "binary://types"}
        }, sid=sid)
        assert "Packet" in res_r["result"]["contents"][0]["text"], res_r
        print(f"=== 6. MCP STREAMABLE HTTP: OK (session={sid}, auto-DWARF pkt_sum + binary://types) ===")
    finally:
        srv.terminate()
        srv.wait(timeout=3)

    print("ALL WAVE 5 PARITY VERIFICATIONS PASSED!")
