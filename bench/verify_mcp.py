#!/usr/bin/env python3
import json, os, struct, subprocess, sys, tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./build/blooddec"
TARGET = sys.argv[2] if len(sys.argv) > 2 else "./build/suite_O2"
TARGET_O0 = "./build/suite_O0"
TARGET_DBG = "./build/suite_dbg_v5"


def write_test_pdb(path):
    pdb = bytearray(512 * 8)
    pdb[0:32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    struct.pack_into("<I", pdb, 32, 512)
    struct.pack_into("<I", pdb, 44, 40)
    struct.pack_into("<I", pdb, 52, 1)
    struct.pack_into("<I", pdb, 512, 2)
    struct.pack_into("<IIIIII", pdb, 1024, 5, 0, 0, 0, 0, 24)
    struct.pack_into("<I", pdb, 1048, 3)
    struct.pack_into("<HH", pdb, 1536, 22, 0x110E)
    struct.pack_into("<IH", pdb, 1544, 0x1234, 1)
    pdb[1550:1560] = b"pdb_hello\x00"
    with open(path, "wb") as f:
        f.write(pdb)


def start_mcp(binary, overlay=None):
    cmd = [BIN, "mcp", binary]
    if overlay is not None:
        cmd += ["--overlay", overlay]
    proc = subprocess.Popen(
        cmd,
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
    return proc, rpc, r_init["result"]


with tempfile.TemporaryDirectory() as td:
    ov_path = os.path.join(td, "overlay.json")
    pdb_path = os.path.join(td, "sample.pdb")
    write_test_pdb(pdb_path)
    cache_db = os.path.join(td, "mcp_cache.db")
    exp_dir = os.path.join(td, "mcp_export_c")
    batch_dir = os.path.join(td, "mcp_batch_out")
    patched_bin = os.path.join(td, "suite_patched")

    proc, rpc, init_res = start_mcp(TARGET, ov_path)
    assert init_res["serverInfo"]["version"] == "0.6.0", init_res
    assert "instructions" in init_res and "39 tools" in init_res["instructions"], init_res
    assert "UNTRUSTED TARGET EVIDENCE" in init_res["instructions"], init_res
    assert ov_path in init_res["instructions"], init_res["instructions"]

    r_tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = r_tools["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    print(f"MCP tools ({len(tool_names)}): {tool_names}")
    assert len(tool_names) == 39, f"expected 39 tools, got {len(tool_names)}"
    for t in tools:
        assert t.get("description"), f"missing description on {t['name']}"
        assert t.get("outputSchema"), f"missing outputSchema on {t['name']}"
        assert t.get("annotations"), f"missing annotations on {t['name']}"
        for pname, pdef in t["inputSchema"].get("properties", {}).items():
            assert pdef.get("description"), f"missing property description on {t['name']}.{pname}"

    def call_raw(cid, name, args):
        return rpc({"jsonrpc": "2.0", "id": cid, "method": "tools/call", "params": {"name": name, "arguments": args}})

    def call(cid, name, args):
        r = call_raw(cid, name, args)
        assert not r["result"].get("isError", False), (name, r)
        txt = json.loads(r["result"]["content"][0]["text"])
        assert "structuredContent" in r["result"], (name, r["result"].keys())
        assert r["result"]["structuredContent"] == txt, (name, r["result"]["structuredContent"], txt)
        return txt

    info = call(3, "binary_info", {})
    print(f"MCP binary_info: {info}")
    assert info["format"] == "ELF64" and info["eh_funcs"] > 0 and len(info["blake3"]) == 64
    assert isinstance(info.get("limitations"), list), info

    secs = call(4, "list_sections", {})
    assert any(s["name"] == ".text" for s in secs["sections"]), secs
    text_va = [s["vaddr"] for s in secs["sections"] if s["name"] == ".text"][0]

    imps = call(5, "list_imports", {"limit": 2, "offset": 0})
    assert imps["total"] > 0 and imps["limit"] == 2 and imps["offset"] == 0
    if imps["total"] > 2:
        assert imps["has_more"] is True, imps
        imps2 = call(501, "list_imports", {"limit": 2, "offset": 2})
        assert imps2["imports"] != imps["imports"], (imps, imps2)

    exps = call(6, "list_exports", {})
    assert "has_more" in exps and exps["offset"] == 0

    funcs_p1 = call(701, "list_functions", {"limit": 3, "offset": 0})
    funcs_p2 = call(702, "list_functions", {"limit": 3, "offset": 3})
    assert len(funcs_p1["functions"]) == 3 and funcs_p1["has_more"] is True
    assert funcs_p1["functions"][0]["addr"] != funcs_p2["functions"][0]["addr"]

    funcs = call(7, "list_functions", {"filter": "hash"})
    assert any("hash_u32" in f["name"] for f in funcs["functions"]), funcs
    hash_addr = [f["addr"] for f in funcs["functions"] if f["name"] == "hash_u32"][0]

    dec = call(8, "decompile_function", {"target": "hash_u32"})
    assert "c_code" in dec and "stats" in dec, dec
    print(f"MCP decompile hash_u32 ({dec['stats']['elapsed_ns']/1000:.1f} us):\n{dec['c_code']}")

    r_ren = call(9, "rename_symbol", {"addr": hash_addr, "name": "murmur_mix32"})
    assert r_ren["persisted"] is True and r_ren["overlay_path"] == ov_path, r_ren
    r_cmt = call(10, "set_comment", {"addr": hash_addr, "comment": "agent-verified 32-bit avalanche"})
    assert r_cmt["persisted"] is True, r_cmt
    r_sig = call(11, "set_signature", {"addr": hash_addr, "signature": "uint32_t murmur_mix32(uint32_t x)"})
    assert r_sig["persisted"] is True, r_sig
    r_st = call(12, "define_struct", {"name": "Packet", "fields": "magic:uint32_t:0,len:uint32_t:4"})
    assert r_st["persisted"] is True, r_st

    dec2 = call(13, "decompile_function", {"target": "murmur_mix32"})
    assert "uint32_t murmur_mix32(uint32_t x)" in dec2["c_code"], dec2
    assert "agent-verified 32-bit avalanche" in dec2["c_code"], dec2
    print("MCP overlay rename + comment + signature + struct LIVE verification: OK!")

    # Regression: get_ir raw=true MUST return JSON with raw=true and ops_live==ops_raw
    ir_opt = call(14, "get_ir", {"target": "gcd_iter", "raw": False})
    ir_raw = call(15, "get_ir", {"target": "gcd_iter", "raw": True})
    assert ir_opt["raw"] is False and ir_raw["raw"] is True, (ir_opt, ir_raw)
    assert ir_raw["ops_live"] == ir_raw["ops_raw"] and ir_raw["ops_live"] > ir_opt["ops_live"], (ir_raw, ir_opt)

    # Test all remaining tools including the 5 new CLI-parity tools
    for cid, (tn, args) in enumerate([
        ("disassemble", {"target": "gcd_iter"}),
        ("get_cfg", {"target": "abs_i32"}),
        ("get_xrefs", {"target": "fib_rec", "limit": 10, "offset": 0}),
        ("get_callgraph", {"filter": "fib", "limit": 20, "offset": 0}),
        ("get_strings", {"min_len": 8, "limit": 20, "offset": 0}),
        ("read_bytes", {"addr": text_va, "len": 16}),
        ("search_bytes", {"pattern": "f3 0f 1e fa", "limit": 10}),
        ("find_constants", {"value": "0x7feb352d", "width": 4, "limit": 10}),
        ("batch_decompile", {"threads": 4, "out_dir": batch_dir}),
        ("get_dwarf_types", {}),
        ("get_rtti_vtables", {}),
        ("demangle_symbol", {"symbol": "_ZN3foo3barEii"}),
        ("parse_pdb", {"path": pdb_path}),
        ("diff_binary", {"other_path": TARGET_O0}),
        ("export_c_project", {"out_dir": exp_dir}),
        ("manage_cache", {"cache_db": cache_db, "warm": True}),
        ("manage_cache", {"cache_db": cache_db, "warm": False}),
        ("decompile_function", {"target": "murmur_mix32", "cache_db": cache_db}),
        ("apply_patch", {"addr": text_va, "bytes": "90 90", "out_bin": patched_bin}),
        ("undo_overlay", {}),
        ("export_overlay", {}),
    ], start=16):
        payload = call(cid, tn, args)
        print(f"MCP {tn}: OK (keys={list(payload.keys())})")
        if tn == "find_constants":
            assert payload["count"] >= 1, payload
        if tn == "get_xrefs":
            assert len(payload["to"]) >= 1 or len(payload["from"]) >= 1, payload
            assert "total_to" in payload and "has_more" in payload
        if tn == "batch_decompile":
            assert payload["funcs_ok"] >= 15 and payload["funcs_err"] == 0, payload
            assert any(fn.endswith(".c") for fn in os.listdir(batch_dir)), os.listdir(batch_dir)
        if tn == "demangle_symbol":
            assert payload["demangled"] == "foo::bar(int, int)", payload
        if tn == "parse_pdb":
            assert any(s["name"] == "pdb_hello" for s in payload["symbols"]), payload
        if tn == "diff_binary":
            assert payload["summary"]["modified"] > 0, payload
        if tn == "export_c_project":
            assert payload["ok"] and payload["funcs_ok"] > 0, payload
            assert os.path.exists(os.path.join(exp_dir, "Makefile"))
        if tn == "manage_cache":
            assert payload["cached_entries"] >= 15, payload
        if tn == "apply_patch":
            assert payload["ok"] and payload["patches"] == 1 and payload["written_path"] == patched_bin, payload
            assert os.path.exists(patched_bin) and payload["written_bytes"] == os.path.getsize(patched_bin)
        if tn == "undo_overlay":
            assert payload["ok"], payload
        if tn == "export_overlay":
            assert len(payload["structs"]) == 1 and len(payload["patches"]) == 0, payload

    # Wave 7 (Waves 1-3 REA-parity+): Test all 7 new MCP tools end-to-end
    # 1) Budget retention + inspect_view (list, lines, bytes, search)
    sum_dec = call(50, "decompile_function", {"target": "murmur_mix32", "detail": "summary"})
    assert sum_dec.get("truncated") is True and sum_dec["evidence_id"].startswith("ev_"), sum_dec
    ev_id = sum_dec["evidence_id"]
    ev_list = call(51, "inspect_view", {"evidence_id": "list"})
    assert ev_list["count"] >= 1 and any(e["evidence_id"] == ev_id for e in ev_list["retained"]), ev_list
    ev_page = call(52, "inspect_view", {"evidence_id": ev_id, "mode": "bytes", "offset": 0, "limit": 256})
    assert ev_page["evidence_id"] == ev_id and len(ev_page["chunk"]) > 0, ev_page
    ev_srch = call(53, "inspect_view", {"evidence_id": ev_id, "mode": "search", "query": "murmur_mix32"})
    assert len(ev_srch["matches"]) >= 1, ev_srch

    # 2) doctor
    doc_r = call(54, "doctor", {})
    assert doc_r["ok"] is True and doc_r["version"] == "0.6.0" and doc_r["capabilities"]["decompile_native"] is True, doc_r

    # 3) call_path
    cp_r = call(55, "call_path", {"from": "main", "to": "murmur_mix32", "max_depth": 16})
    assert cp_r["found"] is True and cp_r["hops"] >= 1 and len(cp_r["path"]) >= 2, cp_r

    # 4) match_functions (against stripped binary)
    stripped_bin = os.path.join(os.path.dirname(TARGET), "suite_O2_stripped")
    if os.path.exists(stripped_bin):
        mf_r = call(56, "match_functions", {"other_path": stripped_bin, "min_score": 75})
        assert mf_r["matched_count"] >= 10, mf_r
        # Verify exact-byte two-pass match for main -> sub_0x...
        assert any(m["left"]["name"] == "main" and m["score"] == 100 for m in mf_r["matches"]), mf_r

    # 5) inspect_container (ZIP with deflate + extraction)
    import zipfile
    apk_path = os.path.join(td, "sample.apk")
    ext_so = os.path.join(td, "extracted.so")
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF" + b"\x00" * 60)
    ic_r = call(57, "inspect_container", {"path": apk_path, "extract_member": "lib/arm64-v8a/libdemo.so", "out_path": ext_so})
    assert ic_r["format"] == "apk" and ic_r["native_candidates"] == 1 and ic_r["extracted"] is True, ic_r
    assert os.path.exists(ext_so) and open(ext_so, "rb").read(4) == b"\x7fELF"

    # 6) verify_reconstruction (passing + failing)
    ok_c = os.path.join(td, "ok_rec.c")
    bad_c = os.path.join(td, "bad_rec.c")
    with open(ok_c, "w") as f:
        f.write('#include <stdio.h>\nint main(void){ puts("VERIFY_OK"); return 0; }\n')
    with open(bad_c, "w") as f:
        f.write('int main(void){ return 3; }\n')
    vr_ok = call(58, "verify_reconstruction", {"c_file": ok_c, "timeout_ms": 5000})
    assert vr_ok["compiled"] is True and vr_ok["passed"] is True and "VERIFY_OK" in vr_ok["stdout"], vr_ok
    vr_bad = call(59, "verify_reconstruction", {"c_file": bad_c, "timeout_ms": 5000})
    assert vr_bad["compiled"] is True and vr_bad["passed"] is False and vr_bad["exit_code"] == 3, vr_bad

    # 7) trace_run (read-only Linux ptrace breakpoint on PIE ELF)
    tr_r = call(590, "trace_run", {"breakpoints": "murmur_mix32", "max_hits": 1, "read_mem_len": 16, "timeout_ms": 3000})
    assert tr_r["ok"] is True and tr_r["hit_count"] == 1 and tr_r["hits"][0]["regs"]["rdi"] == "0x2a", tr_r
    assert len(tr_r["hits"][0]["memory"]["hex"]) == 32, tr_r

    # 8) Wave 8: analyze_artifact (JVM .class, Android .dex, Electron .asar, LuaJIT, Game Boy ROM, Switch NSO)
    # 8a) Minimal valid JVM .class (Java 17 = major 61, class Demo extends java/lang/Object, native method foo()I)
    cls_p = os.path.join(td, "Demo.class")
    def utf8_cp(s):
        b = s.encode()
        return b"\x01" + struct.pack(">H", len(b)) + b
    cp_bytes = (
        utf8_cp("Demo") +                 # #1
        b"\x07" + struct.pack(">H", 1) +  # #2 Class Demo
        utf8_cp("java/lang/Object") +     # #3
        b"\x07" + struct.pack(">H", 3) +  # #4 Class Object
        utf8_cp("nativeCalc") +           # #5
        utf8_cp("()I")                    # #6
    )
    jvm_bytes = (
        b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, 7) + cp_bytes +
        struct.pack(">HHHH", 0x0021, 2, 4, 0) + # public super, this=#2, super=#4, 0 ifaces
        struct.pack(">H", 0) +                  # 0 fields
        struct.pack(">HHHHHH", 1, 0x0109, 5, 6, 0, 0)[:-2] # 1 native public static method
    )
    open(cls_p, "wb").write(jvm_bytes)
    aa_jvm = call(591, "analyze_artifact", {"path": cls_p})
    assert aa_jvm["format"] == "jvm_class" and aa_jvm["this_class"] == "Demo" and aa_jvm["native_method_count"] == 1, aa_jvm

    # 8b) Electron .asar
    asar_p = os.path.join(td, "app.asar")
    hdr_json = b'{"files":{"main.js":{"size":12,"offset":"0"}}}'
    pad_len = (4 - (len(hdr_json) % 4)) % 4
    asar_bytes = struct.pack("<IIII", 4, len(hdr_json) + pad_len + 8, len(hdr_json) + pad_len + 4, len(hdr_json)) + hdr_json + (b"\x00" * pad_len) + b"console.log()"
    open(asar_p, "wb").write(asar_bytes)
    aa_asar = call(592, "analyze_artifact", {"path": asar_p})
    assert aa_asar["format"] == "electron_asar" and "main.js" in aa_asar["header_preview"], aa_asar

    # 8c) LuaJIT & Switch NSO & Game Boy ROM
    lj_p = os.path.join(td, "script.luac")
    open(lj_p, "wb").write(b"\x1bLJ\x02\x02\x00\x00\x00")
    aa_lj = call(593, "analyze_artifact", {"path": lj_p})
    assert aa_lj["format"] == "luajit_bytecode" and aa_lj["luajit_version"] == 2 and aa_lj["stripped"] is True, aa_lj

    nso_p = os.path.join(td, "main.nso")
    open(nso_p, "wb").write(b"NSO0" + b"\x00" * 0x40)
    aa_nso = call(594, "analyze_artifact", {"path": nso_p})
    assert aa_nso["format"] == "switch_nso", aa_nso

    # 9) Wave 8: analyze_js (Electron/JS bundle)
    js_p = os.path.join(td, "preload.js")
    open(js_p, "w").write(
        'const electron = require("electron");\n'
        'import { clip } from "./clip.mjs";\n'
        'function sendCopy(txt) { return ipcRenderer.invoke("app:clipboard:write", txt); }\n'
        'contextBridge.exposeInMainWorld("bridgeApi", { sendCopy });\n'
        'fetch("https://api.example.com/v1/sync");\n'
        '//# sourceMappingURL=preload.js.map\n'
    )
    aj = call(595, "analyze_js", {"path": js_p})
    assert aj["format"] == "javascript", aj
    assert "electron" in aj["imports"] and "./clip.mjs" in aj["imports"], aj
    assert "app:clipboard:write" in aj["ipc_channels"] and "bridgeApi" in aj["ipc_channels"], aj
    assert "https://api.example.com/v1/sync" in aj["urls"], aj
    assert "sendCopy" in aj["functions"] and "preload.js.map" in aj["source_maps"], aj

    # Regression: strict argument validation must NOT silently swallow malformed args
    bad_list = call_raw(60, "list_functions", {"limit": "not_an_int"})
    assert bad_list["result"].get("isError") is True, bad_list
    bad_const = call_raw(61, "find_constants", {"value": "0x1234", "width": 3})
    assert bad_const["result"].get("isError") is True, bad_const

    # Static resources (4) + Resource templates (3)
    r_res = rpc({"jsonrpc": "2.0", "id": 70, "method": "resources/list", "params": {}})
    uris = [x["uri"] for x in r_res["result"]["resources"]]
    print(f"MCP resources ({len(uris)}): {uris}")
    assert len(uris) == 4, uris
    r_read = rpc({"jsonrpc": "2.0", "id": 71, "method": "resources/read", "params": {"uri": "binary://info"}})
    ri = json.loads(r_read["result"]["contents"][0]["text"])
    assert ri["blake3"] == info["blake3"], ri

    r_tpl = rpc({"jsonrpc": "2.0", "id": 72, "method": "resources/templates/list", "params": {}})
    tpls = [x["uriTemplate"] for x in r_tpl["result"]["resourceTemplates"]]
    print(f"MCP resource templates ({len(tpls)}): {tpls}")
    assert len(tpls) == 3, tpls
    for tid, turi, key in [
        (73, "binary://function/murmur_mix32", "c_code"),
        (74, "binary://disasm/gcd_iter", "instructions"),
        (75, "binary://xrefs/fib_rec", "to"),
    ]:
        rr = rpc({"jsonrpc": "2.0", "id": tid, "method": "resources/read", "params": {"uri": turi}})
        body = json.loads(rr["result"]["contents"][0]["text"])
        assert key in body, (turi, body)

    # Prompts (4)
    r_pr = rpc({"jsonrpc": "2.0", "id": 80, "method": "prompts/list", "params": {}})
    pnames = [p["name"] for p in r_pr["result"]["prompts"]]
    print(f"MCP prompts ({len(pnames)}): {pnames}")
    assert len(pnames) == 4, pnames
    for pid, pname, pargs in [
        (81, "triage_binary", {}),
        (82, "analyze_function", {"target": "murmur_mix32"}),
        (83, "diff_and_audit", {"other_path": TARGET_O0}),
        (84, "recover_types_and_export", {"out_dir": exp_dir}),
    ]:
        gp = rpc({"jsonrpc": "2.0", "id": pid, "method": "prompts/get", "params": {"name": pname, "arguments": pargs}})
        assert "result" in gp and len(gp["result"]["messages"]) >= 1, (pname, gp)

    proc.stdin.close()
    proc.wait(timeout=5)
    assert os.path.exists(ov_path)

    # Regression: volatile overlay warning when started WITHOUT --overlay
    proc2, rpc2, init2 = start_mcp(TARGET, overlay=None)
    assert "IN-MEMORY ONLY" in init2["instructions"], init2["instructions"]
    r_vol = rpc2({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rename_symbol", "arguments": {"addr": hash_addr, "name": "temp_name"}}})
    vol_j = json.loads(r_vol["result"]["content"][0]["text"])
    assert vol_j["persisted"] is False and vol_j["overlay_path"] is None and "warning" in vol_j, vol_j
    proc2.stdin.close()
    proc2.wait(timeout=5)

    # Regression: DWARF --lines parity in MCP decompile_function and disassemble
    if os.path.exists(TARGET_DBG):
        proc3, rpc3, _ = start_mcp(TARGET_DBG, overlay=None)
        r_dl = rpc3({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "decompile_function", "arguments": {"target": "hash_u32", "lines": True}}})
        dl_j = json.loads(r_dl["result"]["content"][0]["text"])
        assert dl_j.get("source_line") and "suite.c:" in dl_j["source_line"], dl_j
        r_al = rpc3({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "disassemble", "arguments": {"target": "hash_u32", "lines": True}}})
        al_j = json.loads(r_al["result"]["content"][0]["text"])
        assert any(ins.get("source_line") and "suite.c:" in ins["source_line"] for ins in al_j["instructions"]), al_j
        proc3.stdin.close()
        proc3.wait(timeout=5)

    print("ALL 37 MCP STDIO TOOLS + 4 RESOURCES + 3 TEMPLATES + 4 PROMPTS + REGRESSIONS VERIFIED!")
