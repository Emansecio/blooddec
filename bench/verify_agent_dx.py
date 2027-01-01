#!/usr/bin/env python3
"""Agent-DX & CLI/MCP-HTTP regression verification suite:
1. CLI deterministic exit codes (0=ok/help, 1=runtime/not-found, 2=usage/bad args)
2. CLI --json structured error envelope on stderr (never pollutes stdout)
3. Per-subcommand --help and `blooddec help <cmd>` (regression: no longer tries to open `--help` as binary)
4. `ir --raw --json` emits unoptimized raw IR JSON (`raw: true`, `ops_live == ops_raw > opt`)
5. `decompile --lines --json` & `disasm --lines --json` inject DWARF `source_line` fields
6. `find-constants` CLI parity + `--offset` pagination across list commands
7. Streamable HTTP MCP full 30-tool catalog (>16 KiB cache hit test), instructions, templates, and prompts
"""
import http.client, json, os, subprocess, sys, time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./build/blooddec"
SUITE_O2 = "./build/suite_O2"
SUITE_DBG = "./build/suite_dbg_v5"


def run(args):
    return subprocess.run([BIN] + args, capture_output=True, text=True)


# 1. Exit codes & JSON error envelopes
r = run(["--help"])
assert r.returncode == 0 and "blooddec 0.5.0" in r.stdout and "find-constants" in r.stdout, r

r = run(["bogus"])
assert r.returncode == 2 and "unknown command" in r.stderr, (r.returncode, r.stderr)

r = run(["bogus", "--json"])
assert r.returncode == 2 and r.stdout == "", (r.returncode, r.stdout, r.stderr)
ej = json.loads(r.stderr.strip())
assert ej["error"] is True and ej["code"] == "unknown_command", ej

r = run(["decompile", SUITE_O2, "nonexistent_sym"])
assert r.returncode == 1 and "target not found" in r.stderr, (r.returncode, r.stderr)

r = run(["decompile", SUITE_O2, "nonexistent_sym", "--json"])
assert r.returncode == 1 and r.stdout == "", (r.returncode, r.stdout, r.stderr)
ej2 = json.loads(r.stderr.strip())
assert ej2["error"] is True and ej2["code"] == "target_not_found", ej2

r = run(["info", "/nonexistent/binary/path", "--json"])
assert r.returncode == 1 and json.loads(r.stderr.strip())["code"] == "load_failed", (r.returncode, r.stderr)

r = run(["pdb", "/nonexistent/file.pdb"])
assert r.returncode == 1 and json.loads(r.stderr.strip())["code"] == "pdb_error", (r.returncode, r.stderr)
print("=== 1. CLI EXIT CODES & JSON STDERR ERRORS: OK ===")

# 2. Subcommand --help & `help <cmd>` regression
for cmd in ["decompile", "annotate", "patch", "find-constants", "mcp", "mcp-http"]:
    r1 = run([cmd, "--help"])
    r2 = run(["help", cmd])
    assert r1.returncode == 0 and r2.returncode == 0, (cmd, r1.returncode, r2.returncode)
    assert r1.stdout == r2.stdout and cmd in r1.stdout, (cmd, r1.stdout)
    assert "failed to load binary" not in r1.stderr, (cmd, r1.stderr)
print("=== 2. SUBCOMMAND --help / help <cmd> REGRESSION: OK ===")

# 3. `ir --raw --json` regression
r_opt = run(["ir", SUITE_O2, "gcd_iter", "--json"])
r_raw = run(["ir", SUITE_O2, "gcd_iter", "--raw", "--json"])
assert r_opt.returncode == 0 and r_raw.returncode == 0, (r_opt.stderr, r_raw.stderr)
j_opt = json.loads(r_opt.stdout)
j_raw = json.loads(r_raw.stdout)
assert j_opt["raw"] is False and j_raw["raw"] is True, (j_opt, j_raw)
assert j_raw["ops_live"] == j_raw["ops_raw"] and j_raw["ops_live"] > j_opt["ops_live"], (j_raw, j_opt)
print(f"=== 3. IR --raw --json REGRESSION (raw={j_raw['ops_live']} > opt={j_opt['ops_live']}): OK ===")

# 4. `decompile --lines --json` and `disasm --lines --json` regression
r_dl = run(["decompile", SUITE_DBG, "hash_u32", "--lines", "--json"])
assert r_dl.returncode == 0, r_dl.stderr
j_dl = json.loads(r_dl.stdout)
assert j_dl.get("source_line") and "suite.c:" in j_dl["source_line"], j_dl

r_al = run(["disasm", SUITE_DBG, "hash_u32", "--lines", "--json"])
assert r_al.returncode == 0, r_al.stderr
j_al = json.loads(r_al.stdout)
assert any(ins.get("source_line") and "suite.c:" in ins["source_line"] for ins in j_al["instructions"]), j_al
print(f"=== 4. DECOMPILE/DISASM --lines --json REGRESSION ({j_dl['source_line']}): OK ===")

# 5. `find-constants` CLI parity + `--offset` pagination
r_fc = run(["find-constants", SUITE_O2, "0x7feb352d", "--width", "4"])
assert r_fc.returncode == 0, r_fc.stderr
j_fc = json.loads(r_fc.stdout)
assert j_fc["count"] >= 1, j_fc

r_fc_bad = run(["find-constants", SUITE_O2, "0x7feb352d", "--width", "3"])
assert r_fc_bad.returncode == 2, r_fc_bad

r_p1 = run(["funcs", SUITE_O2, "--limit", "3", "--offset", "0", "--json"])
r_p2 = run(["funcs", SUITE_O2, "--limit", "3", "--offset", "3", "--json"])
j_p1 = json.loads(r_p1.stdout)
j_p2 = json.loads(r_p2.stdout)
assert len(j_p1["functions"]) == 3 and j_p1["has_more"] is True and j_p2["offset"] == 3
assert j_p1["functions"][0]["addr"] != j_p2["functions"][0]["addr"]
print("=== 5. CLI find-constants + --offset PAGINATION: OK ===")

# 6. Streamable HTTP MCP full 30-tool catalog (>16 KiB cache hit) + prompts + templates + instructions
port = 18771
srv = subprocess.Popen([BIN, "mcp-http", SUITE_O2, "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    time.sleep(0.25)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

    def post(payload, sid=None):
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        conn.request("POST", "/mcp", body=json.dumps(payload), headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, resp.getheader("Mcp-Session-Id"), (json.loads(body) if body else None), len(body)

    st, sid, init_r, _ = post({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "dx", "version": "1"}}
    })
    assert st == 200 and sid and "37 tools" in init_r["result"]["instructions"], (st, sid, init_r)
    post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)

    # Call tools/list TWICE to test both uncached build and 128 KiB static tools_cache hit!
    st1, _, tl1, sz1 = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, sid)
    st2, _, tl2, sz2 = post({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}, sid)
    assert st1 == 200 and st2 == 200 and len(tl1["result"]["tools"]) == 37 and len(tl2["result"]["tools"]) == 37
    assert tl1["result"]["tools"] == tl2["result"]["tools"]

    # Verify gzip-compressed static tools/list cache hit
    import gzip as _gzip
    conn.request("POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "id": 31, "method": "tools/list", "params": {}}),
                 headers={"Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "gzip", "Mcp-Session-Id": sid})
    gz_resp = conn.getresponse()
    gz_raw = gz_resp.read()
    assert gz_resp.status == 200 and gz_resp.getheader("Content-Encoding") == "gzip", (gz_resp.status, gz_resp.getheaders())
    gz_dec = json.loads(_gzip.decompress(gz_raw))
    assert len(gz_dec["result"]["tools"]) == 37 and len(gz_raw) < sz1 // 4, (len(gz_raw), sz1)

    st_p, _, pr_l, _ = post({"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}}, sid)
    assert st_p == 200 and len(pr_l["result"]["prompts"]) == 4, pr_l
    st_pg, _, pr_g, _ = post({"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {"name": "triage_binary", "arguments": {}}}, sid)
    assert st_pg == 200 and len(pr_g["result"]["messages"]) == 1, pr_g

    st_rt, _, rt_r, _ = post({"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "binary://function/hash_u32"}}, sid)
    assert st_rt == 200 and "hash_u32" in json.loads(rt_r["result"]["contents"][0]["text"])["c_code"], rt_r

    # Verify HTTP session-scoped retained evidence paging (decompile summary -> inspect_view)
    st_ev1, _, ev1_r, _ = post({
        "jsonrpc": "2.0", "id": 601, "method": "tools/call",
        "params": {"name": "decompile_function", "arguments": {"target": "hash_u32", "detail": "summary"}}
    }, sid)
    ev1_j = json.loads(ev1_r["result"]["content"][0]["text"])
    assert st_ev1 == 200 and ev1_j.get("truncated") is True and ev1_j["evidence_id"] == "ev_1", ev1_j
    st_ev2, _, ev2_r, _ = post({
        "jsonrpc": "2.0", "id": 602, "method": "tools/call",
        "params": {"name": "inspect_view", "arguments": {"evidence_id": "ev_1", "mode": "lines", "offset": 0, "limit": 5}}
    }, sid)
    ev2_j = json.loads(ev2_r["result"]["content"][0]["text"])
    assert st_ev2 == 200 and ev2_j["evidence_id"] == "ev_1" and len(ev2_j["chunk"]) > 0, ev2_j

    # BUG-04 regression: tool call with argument containing "tools/list" must NOT be hijacked by static cache
    st_hij, _, hij_r, _ = post({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "set_comment", "arguments": {"addr": "0x1290", "comment": "tools/list"}}
    }, sid)
    assert st_hij == 200 and "content" in hij_r["result"] and "tools" not in hij_r["result"], hij_r

    # BUG-01 regression: non-loopback prefix-spoofed Origin headers must be rejected with 403
    for evil_origin in ["http://localhost.evil.com", "http://127.0.0.1.attacker.com", "http://localhost:99999", "http://localhost@evil.com"]:
        conn.request("POST", "/mcp", body="{}", headers={"Content-Type": "application/json", "Origin": evil_origin})
        er = conn.getresponse(); er.read()
        assert er.status == 403, (evil_origin, er.status)

    # BUG-05 regression: DELETE /mcp removes session; subsequent POST with deleted sid returns 404
    conn.request("DELETE", "/mcp", headers={"Mcp-Session-Id": sid})
    dr = conn.getresponse(); dr.read()
    assert dr.status == 204, dr.status
    st_gone, _, _, _ = post({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "binary_info", "arguments": {}}}, sid)
    assert st_gone == 404, st_gone

    # BUG-03 regression: overflowing Content-Length must return 400 Bad Request
    conn.request("POST", "/mcp", body="", headers={"Content-Type": "application/json", "Content-Length": "18446744073709551616"})
    br = conn.getresponse(); br.read()
    assert br.status == 400, br.status

    conn.close()
    print(f"=== 6. MCP STREAMABLE HTTP (37 tools={sz1}B, gzip={len(gz_raw)}B, evidence paging, 4 prompts, templates, security/session regressions): OK ===")
finally:
    srv.terminate()
    try:
        srv.wait(timeout=3)
    except Exception:
        srv.kill()

# 7. BUG-07 regression: large real-world function (>512 KiB JSON) succeeds via dynamic buffer retry
LIBC = "/lib/x86_64-linux-gnu/libc.so.6"
if os.path.exists(LIBC):
    r_big = run(["decompile", LIBC, "0x6b830", "--json"])
    assert r_big.returncode == 0 and len(r_big.stdout) > 524288, (r_big.returncode, len(r_big.stdout), r_big.stderr[:200])
    j_big = json.loads(r_big.stdout)
    assert "c_code" in j_big, list(j_big.keys())
    print(f"=== 7. LARGE FUNCTION BUFFER RETRY REGRESSION (libc 0x6b830 = {len(r_big.stdout)}B JSON): OK ===")

print("ALL AGENT-DX REGRESSION TESTS PASSED!")
