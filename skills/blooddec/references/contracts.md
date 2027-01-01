# blooddec Complete Tool, Resource, Prompt & CLI Contracts (v0.4.2)

This reference enumerates every MCP tool (30), static resource (4), resource template (3), prompt (4), and CLI subcommand (27), with exact inputs, defaults, annotations, and JSON return shapes.

---

## 1. MCP Tools (30)

All tools return valid JSON in both `result.content[0].text` and `result.structuredContent`. On error, MCP returns `result.isError: true` and `result.content[0].text` containing the error message.

### Triage & Discovery (Read-Only, Idempotent)

| Tool | Input Schema (required in **bold**) | Output JSON Keys |
| --- | --- | --- |
| `binary_info` | `{}` | `{path, format, arch, entry, size_bytes, sections, symbols, imports, exports, eh_funcs, has_dwarf_line, has_dwarf_types, blake3, functions}` |
| `list_sections` | `{}` | `{sections: [{name, vaddr, file_off, size, flags}]}` |
| `list_imports` | `{filter="", limit=200, offset=0}` | `{imports: [{name, got, plt}], total, offset, limit, has_more}` |
| `list_exports` | `{filter="", limit=200, offset=0}` | `{exports: [{name, demangled, addr, size}], total, offset, limit, has_more}` |
| `list_functions` | `{filter="", limit=200, offset=0}` | `{functions: [{addr, size, name, demangled?, sym}], total, offset, limit, has_more}` |
| `get_dwarf_types` | `{}` | `{structs, subprograms, types_count}` |
| `get_rtti_vtables` | `{}` | `{vtables, count}` |

### Function Analysis & Cross-References (Read-Only, Idempotent)

| Tool | Input Schema (required in **bold**) | Output JSON Keys |
| --- | --- | --- |
| `decompile_function` | `{**target**, lines=false, cache_db=""}` | `{entry, end, name, signature, c_code, callees, data_refs, stats: {insts, bbs, ops_raw, ops_live, opt_iters, params, locals, switches, code_bytes, irreducible, elapsed_ns}, source_line?}` (`source_line` added when `lines=true`: string or `null`) |
| `disassemble` | `{**target**, lines=false, cache_db=""}` | `{entry, instructions: [{addr, len, text, source_line?}]}` (`source_line` added per instruction when `lines=true`) |
| `get_ir` | `{**target**, raw=false, cache_db=""}` | `{entry, raw, ops_raw, ops_live, ops: [{bb, op, size, out, pc}]}` |
| `get_cfg` | `{**target**, cache_db=""}` | `{entry, blocks: [{id, start, end, idom, rpo, loop_hdr, succs, preds}]}` |
| `get_xrefs` | `{**target**, limit=512, offset=0}` | `{target, to: [{from, kind, func}], from: [{from, to, kind, target_name}], total_to, total_from, offset, limit, has_more}` |
| `get_callgraph` | `{filter="", limit=200, offset=0}` | `{edges: [{caller, callee, site, target}], offset, limit, has_more}` |

### Search, Bytes, Symbols & Diffing (Read-Only, Idempotent)

| Tool | Input Schema (required in **bold**) | Output JSON Keys |
| --- | --- | --- |
| `get_strings` | `{min_len=4, limit=200, offset=0}` | `{strings: [{addr, len, section, text}], offset, limit, has_more}` |
| `read_bytes` | `{**addr**, len=64}` (`len` clamped `1..4096`) | `{addr, len, hex, ascii}` |
| `search_bytes` | `{**pattern**, limit=100}` (`pattern` e.g. `"f3 0f ?? fa"`) | `{query, matches: ["0x..."], count}` |
| `find_constants` | `{**value**, width=4, limit=100}` (`width` must be `4` or `8`) | `{query, matches: ["0x..."], count}` |
| `demangle_symbol` | `{**symbol**}` | `{raw, demangled}` |
| `parse_pdb` | `{**path**}` | `{msf_version, block_size, streams, symbols: [{kind, seg, offset, name}]}` |
| `diff_binary` | `{**other_path**, other_overlay=""}` | `{a_blake3, b_blake3, changes: [{status, name, a_addr?, b_addr?, a_bytes?, b_bytes?}], summary: {identical, modified, added, removed}}` |

### Non-Destructive Overlay, Patching & Project Scale (Mutating)

Overlay mutation tools include `persisted` (`bool`), `overlay_path` (`string|null`), and `warning` (present when `persisted == false`).

| Tool | Input Schema (required in **bold**) | Annotations | Output JSON Keys |
| --- | --- | --- | --- |
| `rename_symbol` | `{**addr**, **name**}` | idempotent, non-destructive | `{ok, addr, persisted, overlay_path, warning?}` |
| `set_comment` | `{**addr**, **comment**}` | idempotent, non-destructive | `{ok, addr, persisted, overlay_path, warning?}` |
| `set_signature` | `{**addr**, **signature**}` | idempotent, non-destructive | `{ok, addr, persisted, overlay_path, warning?}` |
| `define_struct` | `{**name**, fields="", size=0}` | idempotent, non-destructive | `{ok, struct, persisted, overlay_path, warning?}` |
| `export_overlay` | `{}` | read-only, idempotent | `{version, entries, structs, patches, history}` |
| `undo_overlay` | `{}` | non-idempotent, non-destructive | `{ok, persisted, overlay_path, warning?}` |
| `apply_patch` | `{addr="", bytes="", out_bin=""}` (need `addr`+`bytes` and/or `out_bin`) | non-idempotent, destructive (writes `out_bin` if set) | `{ok, addr, patches, written_path, written_bytes, persisted, overlay_path, warning?}` |
| `batch_decompile` | `{threads=4, out_dir=""}` | idempotent, non-destructive | `{funcs_ok, funcs_err, insts, bbs, ops_raw, ops_live, code_bytes, out_bytes, wall_ns, threads, out_dir}` |
| `export_c_project` | `{**out_dir**}` | idempotent, non-destructive | `{ok, out_dir, funcs_ok, funcs_err}` |
| `manage_cache` | `{**cache_db**, warm=false}` | idempotent, non-destructive | `{ok?, enabled, path, blake3, warmed?, cached_entries}` |

---

## 2. MCP Resources & Templates

### Static Resources (4)
- `binary://info` — Binary metadata, counts, DWARF flags, BLAKE3 (`application/json`)
- `binary://functions` — First 500 discovered functions with overlay renames (`application/json`)
- `binary://types` — Embedded DWARF v4/v5 struct types and subprograms (`application/json`)
- `binary://overlay` — Current overlay entries, structs, patches, and history (`application/json`)

### Resource Templates (3)
- `binary://function/{target}` — Decompiled C JSON for any symbol or `0xADDR`
- `binary://disasm/{target}` — Disassembly JSON for any symbol or `0xADDR`
- `binary://xrefs/{target}` — Incoming and outgoing xrefs JSON for any symbol or `0xADDR`

---

## 3. MCP Prompts (4)

- `triage_binary` (`[]`) — Initial reconnaissance playbook
- `analyze_function` (`[target*]`) — Deep-dive decompile → xrefs → overlay → verify playbook
- `diff_and_audit` (`[other_path*]`) — Structural diff and security audit playbook
- `recover_types_and_export` (`[out_dir?]`) — Type/struct recovery and `export_c_project` playbook

---

## 4. CLI Subcommands (27)

Exit codes: `0` = success/help, `1` = runtime/IO/not-found/engine error, `2` = usage/invalid argument error.
With `--json`, errors are written to stderr as `{"error":true,"code":"...","message":"..."}`.

| CLI Command | MCP Equivalent | Output Mode |
| --- | --- | --- |
| `blooddec help [CMD]` / `blooddec <cmd> --help` | `tools/list` + `initialize.instructions` | Text |
| `blooddec info <bin> [--json]` | `binary_info` / `binary://info` | Text or JSON |
| `blooddec sections <bin> [--json]` | `list_sections` | Text or JSON |
| `blooddec imports <bin> [--filter S] [--limit N] [--offset N] [--json]` | `list_imports` | Text or JSON |
| `blooddec exports <bin> [--filter S] [--limit N] [--offset N] [--json]` | `list_exports` | Text or JSON |
| `blooddec funcs <bin> [--overlay P] [--filter S] [--limit N] [--offset N] [--json]` | `list_functions` / `binary://functions` | Text or JSON |
| `blooddec types <bin>` | `get_dwarf_types` / `binary://types` | Always JSON |
| `blooddec rtti <bin>` | `get_rtti_vtables` | Always JSON |
| `blooddec pdb <file.pdb>` | `parse_pdb` | Always JSON |
| `blooddec decompile <bin> <target> [--overlay P] [--cache DB] [--lines] [--json]` | `decompile_function` / `binary://function/{target}` | Text or JSON |
| `blooddec disasm <bin> <target> [--overlay P] [--cache DB] [--lines] [--json]` | `disassemble` / `binary://disasm/{target}` | Text or JSON |
| `blooddec ir <bin> <target> [--overlay P] [--raw] [--cache DB] [--json]` | `get_ir` | Text or JSON |
| `blooddec cfg <bin> <target> [--overlay P] [--cache DB] [--json]` | `get_cfg` | Mermaid or JSON |
| `blooddec xrefs <bin> <target> [--overlay P] [--limit N] [--offset N] [--json]` | `get_xrefs` / `binary://xrefs/{target}` | Always JSON |
| `blooddec callgraph <bin> [--overlay P] [--filter S] [--limit N] [--offset N] [--json]` | `get_callgraph` | Always JSON |
| `blooddec strings <bin> [--min-len N] [--limit N] [--offset N] [--json]` | `get_strings` | Text or JSON |
| `blooddec hexdump <bin> <0xADDR> [LEN] [--json]` | `read_bytes` | Text or JSON |
| `blooddec search <bin> <HEX_PATTERN> [--limit N] [--json]` | `search_bytes` | Always JSON |
| `blooddec find-constants <bin> <VALUE> [--width 4\|8] [--limit N] [--json]` | `find_constants` | Always JSON |
| `blooddec demangle <SYM> [--json]` | `demangle_symbol` | Text or JSON |
| `blooddec diff <binA> <binB> [--overlay P]` | `diff_binary` | Always JSON |
| `blooddec export-c <bin> --out DIR [--overlay P]` | `export_c_project` | Always JSON |
| `blooddec cache <bin> --cache DB [--warm] [--overlay P]` | `manage_cache` | Always JSON |
| `blooddec batch <bin> [--jobs N] [--out DIR] [--json]` | `batch_decompile` | Text or JSON |
| `blooddec annotate <bin> --overlay P [...]` | `rename_symbol` / `set_comment` / `set_signature` / `define_struct` / `undo_overlay` | JSON |
| `blooddec patch <bin> --overlay P [--addr A --bytes H] [--out OUT]` | `apply_patch` | JSON |
| `blooddec mcp <bin> [--overlay P]` | MCP stdio server | JSON-RPC 2.0 |
| `blooddec mcp-http <bin> [--port N] [--overlay P]` | MCP Streamable HTTP server | HTTP + JSON-RPC 2.0 |

---

## Wave 7 Additions (v0.5.0 — 7 New MCP Tools ↔ 7 New CLI Commands)

| # | MCP Tool | CLI Equivalent | Key Inputs | Key JSON Outputs |
| --: | --- | --- | --- | --- |
| 31 | `inspect_view` | *(MCP session paging)* | `evidence_id?` (`"list"` or `"ev_N"`), `mode?` (`"lines"\|"bytes"\|"search"`), `offset?`, `limit?`, `query?` | `retained[]`/`count` or `evidence_id`, `chunk`/`matches[]`, `has_more` |
| 32 | `doctor` | `blooddec doctor [--json]` | `{}` | `ok`, `version`, `binary_path`, `tools{clang,gcc,gdb,blood}`, `capabilities{}`, `clients[]` |
| 33 | `call_path` | `blooddec call-path <bin> <from> <to> [--max-depth N]` | `from`, `to`, `max_depth?` (default `16`) | `found`, `hops`, `path[{name, addr, call_site}]`, `visited_nodes`, `limitations[]` |
| 34 | `match_functions` | `blooddec match-funcs <binA> <binB> [--min-score N] [--limit N]` | `other_path`, `other_overlay?`, `min_score?` (default `70`), `limit?` | `left_binary`, `right_binary`, `matches[{left, right, score, reason}]`, `matched_count`, `unmatched_left`, `unmatched_right`, `limitations[]` |
| 35 | `inspect_container` | `blooddec inspect-container <archive> [--extract M --out P]` | `path`, `extract_member?`, `out_path?` | `format`, `members[{name, size, compressed_size, method, kind}]`, `total_members`, `native_candidates`, `extracted?`, `limitations[]` |
| 36 | `verify_reconstruction` | `blooddec verify <c_file> [--harness H] [--timeout MS]` | `c_file`, `harness_file?`, `timeout_ms?` (default `5000`) | `compiled`, `passed`, `compiler`, `exit_code`, `timed_out`, `stdout`, `stderr`, `elapsed_ms`, `limitations[]` |
| 37 | `trace_run` | `blooddec trace <bin> --bp SYM\|0xADDR [--args S] [--read-mem 0xA --mem-len N] [--max-hits N] [--timeout MS]` | `breakpoints`, `args?`, `read_mem_addr?`, `read_mem_len?`, `max_hits?`, `timeout_ms?` | `ok`, `load_base`, `hits[{hit, vaddr, runtime_addr, regs, memory?}]`, `hit_count`, `exited`, `exit_code`, `timed_out`, `limitations[]` |
| — | *(CLI client installer)* | `blooddec setup [--client claude\|cursor\|codex\|antigravity\|all] [--target BIN] [--overlay PATH] [--dry-run] [--json]` | `--client`, `--target`, `--overlay`, `--dry-run` | `ok`, `dry_run`, `actions[{client, config_path, status, backup_path}]` |

### Agent Result Budget Contract (`v0.5.0`)
- `decompile_function`, `disassemble`, `get_ir`, and `get_cfg` accept optional `detail: "auto" | "summary" | "complete"` and `max_bytes` (default `32768`).
- Any output exceeding `max_bytes` (or requested with `detail: "summary"`) is retained in-session under `evidence_id` (`ev_N`) and returns `{truncated: true, evidence_id, total_bytes, total_lines, returned_bytes, preview, next: {tool: "inspect_view", arguments: {...}}, limitations: [...]}`.

---

## Wave 8 Additions (v0.6.0 — Full-Spectrum Non-Native Artifacts & JS/Electron)

| # | MCP Tool | CLI Equivalent | Key Inputs | Key JSON Outputs |
| --: | --- | --- | --- | --- |
| 38 | `analyze_artifact` | `blooddec analyze-artifact <file>` | `path` | `format` (`jvm_class`, `android_dex`, `dotnet_clr`, `electron_asar`, `lua_bytecode`, `luajit_bytecode`, `gameboy_rom`, `gba_rom`, `nds_rom`, `n64_rom`, `mega_drive_rom`, `psx_exe`, `switch_nso`, `switch_nro`), format-specific metadata (`methods[]`, `classes[]`, `jni_hints[]`, `streams[]`, `symbols_sample[]`, `segments`, checksums), `limitations[]` |
| 39 | `analyze_js` | `blooddec analyze-js <file.js>` | `path` | `format`, `size_bytes`, `lines`, `imports[]`, `urls[]`, `ipc_channels[]`, `functions[]`, `source_maps[]`, `limitations[]` |
