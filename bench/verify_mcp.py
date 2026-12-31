#!/usr/bin/env python3
import json, os, subprocess, sys, tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./build/blooddec"
TARGET = sys.argv[2] if len(sys.argv) > 2 else "./build/suite_O2"

with tempfile.TemporaryDirectory() as td:
    ov_path = os.path.join(td, "overlay.json")
    proc = subprocess.Popen(
        [BIN, "mcp", TARGET, "--overlay", ov_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    def rpc(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            err = proc.stderr.read()
            raise RuntimeError(f"MCP EOF. stderr={err}")
        return json.loads(line)

    r_init = rpc({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "verify", "version": "2.0"}
        }
    })
    assert "result" in r_init, r_init
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    proc.stdin.flush()

    r_tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = [t["name"] for t in r_tools["result"]["tools"]]
    print(f"MCP tools ({len(tool_names)}): {tool_names}")
    assert len(tool_names) == 25, f"expected 25 tools, got {len(tool_names)}"

    def call(cid, name, args):
        r = rpc({"jsonrpc": "2.0", "id": cid, "method": "tools/call", "params": {"name": name, "arguments": args}})
        assert not r["result"].get("isError", False), (name, r)
        return json.loads(r["result"]["content"][0]["text"])

    info = call(3, "binary_info", {})
    print(f"MCP binary_info: {info}")
    assert info["format"] == "ELF64" and info["eh_funcs"] > 0 and len(info["blake3"]) == 64

    secs = call(4, "list_sections", {})
    assert any(s["name"] == ".text" for s in secs["sections"]), secs
    text_va = [s["vaddr"] for s in secs["sections"] if s["name"] == ".text"][0]

    imps = call(5, "list_imports", {})
    print(f"MCP list_imports ({imps['total']}): {[i['name'] for i in imps['imports'][:6]]}")
    assert imps["total"] > 0

    exps = call(6, "list_exports", {})
    print(f"MCP list_exports ({exps['total']})")

    funcs = call(7, "list_functions", {"filter": "hash"})
    assert any("hash_u32" in f["name"] for f in funcs["functions"]), funcs
    hash_addr = [f["addr"] for f in funcs["functions"] if f["name"] == "hash_u32"][0]

    dec = call(8, "decompile_function", {"target": "hash_u32"})
    assert "c_code" in dec and "stats" in dec, dec
    print(f"MCP decompile hash_u32 ({dec['stats']['elapsed_ns']/1000:.1f} us):\n{dec['c_code']}")

    call(9, "rename_symbol", {"addr": hash_addr, "name": "murmur_mix32"})
    call(10, "set_comment", {"addr": hash_addr, "comment": "agent-verified 32-bit avalanche"})
    call(11, "set_signature", {"addr": hash_addr, "signature": "uint32_t murmur_mix32(uint32_t x)"})
    call(12, "define_struct", {"name": "Packet", "fields": "magic:uint32_t:0,len:uint32_t:4"})

    dec2 = call(13, "decompile_function", {"target": "murmur_mix32"})
    assert "uint32_t murmur_mix32(uint32_t x)" in dec2["c_code"], dec2
    assert "agent-verified 32-bit avalanche" in dec2["c_code"], dec2
    print("MCP overlay rename + comment + signature + struct LIVE verification: OK!")

    for cid, (tn, args) in enumerate([
        ("disassemble", {"target": "gcd_iter"}),
        ("get_ir", {"target": "add_mul"}),
        ("get_cfg", {"target": "abs_i32"}),
        ("get_xrefs", {"target": "fib_rec"}),
        ("get_callgraph", {"filter": "fib", "limit": 20}),
        ("get_strings", {"min_len": 8, "limit": 20}),
        ("read_bytes", {"addr": text_va, "len": 16}),
        ("search_bytes", {"pattern": "f3 0f 1e fa", "limit": 10}),
        ("find_constants", {"value": "0x7feb352d", "width": 4, "limit": 10}),
        ("batch_decompile", {"threads": 4}),
        ("get_dwarf_types", {}),
        ("get_rtti_vtables", {}),
        ("apply_patch", {"addr": text_va, "bytes": "90 90"}),
        ("undo_overlay", {}),
        ("export_overlay", {}),
    ], start=14):
        payload = call(cid, tn, args)
        print(f"MCP {tn}: OK (keys={list(payload.keys())})")
        if tn == "find_constants":
            assert payload["count"] >= 1, payload
        if tn == "get_xrefs":
            assert len(payload["to"]) >= 1 or len(payload["from"]) >= 1, payload
        if tn == "batch_decompile":
            assert payload["funcs_ok"] >= 15 and payload["funcs_err"] == 0, payload
        if tn == "apply_patch":
            assert payload["ok"] and payload["patches"] == 1, payload
        if tn == "undo_overlay":
            assert payload["ok"], payload
        if tn == "export_overlay":
            assert len(payload["structs"]) == 1 and len(payload["patches"]) == 0, payload

    r_res = rpc({"jsonrpc": "2.0", "id": 30, "method": "resources/list", "params": {}})
    uris = [x["uri"] for x in r_res["result"]["resources"]]
    print(f"MCP resources ({len(uris)}): {uris}")
    assert len(uris) == 4, uris
    r_read = rpc({"jsonrpc": "2.0", "id": 31, "method": "resources/read", "params": {"uri": "binary://info"}})
    ri = json.loads(r_read["result"]["contents"][0]["text"])
    assert ri["blake3"] == info["blake3"], ri

    proc.stdin.close()
    proc.wait(timeout=5)
    assert os.path.exists(ov_path)
    print("ALL 25 MCP STDIO TOOLS + 4 RESOURCES VERIFIED END-TO-END!")
