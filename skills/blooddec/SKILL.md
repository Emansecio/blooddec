---
name: blooddec
description: Use blooddec — the ultra-fast native binary decompiler (Blood + C11) — via MCP (stdio/HTTP) or CLI for reverse engineering, disassembly, SSA/IR, CFG, xrefs, callgraphs, DWARF/RTTI/PDB recovery, binary diffing, non-destructive overlays, byte patching, and C project export. Trigger whenever analyzing ELF/PE/Mach-O binaries, decompiling functions, triaging executables, recovering structs/signatures, or operating blooddec CLI/MCP tools.
---

# blooddec — Agent Reverse-Engineering Playbook

`blooddec` (`0.4.2`) is a zero-JVM, zero-Docker native decompiler in **Blood + C11** supporting 7 architectures (`x86-64`, `x86-32`, `AArch64`, `RV64IM`, `MIPS32`, `PPC32`, `ARM32`) and 4 binary formats (`ELF64`, `ELF32 LE/BE`, `PE32/PE32+`, `Mach-O 64`).

**CLI and MCP have 100% functional parity** (30 MCP tools, 4 static resources, 3 resource templates, 4 prompts ↔ 27 CLI commands). Never guess tool parameters or JSON shapes: read [references/contracts.md](references/contracts.md) or query MCP `tools/list` (which includes full `inputSchema`, `outputSchema`, `annotations`, and `initialize.instructions`).

## 1. Choose the Right Transport

| Situation | Use | Why |
| --- | --- | --- |
| Iterative analysis of one binary (>= 2 calls) | **MCP stdio** (`blooddec mcp <bin> --overlay <ov.json>`) | **15–23× faster** per call (`0.08–0.48 ms/call`), keeps binary + DWARF + overlay warm in memory |
| Multiple concurrent/HTTP local clients | **MCP HTTP** (`blooddec mcp-http <bin> --port 8765 --overlay <ov.json>`) | Loopback-only `POST http://127.0.0.1:<port>/mcp`, keep-alive + gzip/deflate, cached static catalog |
| Single one-shot query or shell script | **CLI** (`blooddec <cmd> ... --json`) | Zero handshake overhead (`~1.8–7.3 ms`), deterministic exit codes (`0=ok`, `1=runtime/not-found`, `2=usage`) |

> **Important:** Always pass `--overlay <path.json>` when starting `blooddec mcp` or `blooddec mcp-http` if you intend to rename symbols, comment, set signatures, define structs, or patch bytes. Without `--overlay`, edits stay **in-memory only** (every mutation tool returns `"persisted": false` + `"warning"` so you can save via `export_overlay`).

## 2. Canonical Workflows

### A. Initial Binary Triage
1. `binary_info` (`blooddec info <bin> --json`) — check `format`, `arch`, `entry`, `functions`, `has_dwarf_line`, `has_dwarf_types`, `blake3`.
2. `list_sections` — identify `.text`, `.rodata`, `.plt`, RWX anomalies.
3. `list_imports` + `list_exports` — map external API surface (use `filter`, `limit`, `offset`).
4. `get_strings(min_len=6, limit=100)` — find URLs, error messages, format strings, crypto labels.
5. `get_dwarf_types` + `get_rtti_vtables` — harvest embedded structs, signatures, and C++ vtables (DWARF types are auto-merged into the decompiler overlay).
6. `list_functions(limit=50, offset=0)` — paginate via `offset` while `has_more == true`.

### B. Deep-Dive Function Recovery
1. `decompile_function(target, lines=true)` — accepts symbol name, overlay alias, or `"0xADDR"`. Set `lines=true` to include DWARF `source_line`.
2. `get_xrefs(target)` — trace callers (`to`) and callees/data refs (`from`).
3. If assembly or branches look subtle: `disassemble(target, lines=true)`, `get_cfg(target)`, or `get_ir(target, raw=true)` (unoptimized IR JSON with `raw: true`).
4. Record discoveries in the non-destructive overlay:
   - `define_struct(name, fields, size?)` — **`fields` syntax:** comma-separated `name:type:offset`, e.g. `"magic:uint32_t:0,len:uint32_t:4,flags:uint64_t:8"` (`type` defaults to `uint64_t`; `offset` auto-advances if omitted; `size=0` auto-computes).
   - `set_signature(addr, signature)` — full C prototype, e.g. `"uint64_t parse_pkt(Packet *pkt, uint32_t n)"` (enables `arg0->magic` field emission!).
   - `rename_symbol(addr, name)` and `set_comment(addr, comment)`.
   - `undo_overlay()` reverts the last edit.
5. Re-call `decompile_function(target)` to verify clean typed C output.

### C. Search, Patching, Diffing, & Export
- **Byte / constant hunting:** `search_bytes(pattern="f3 0f ?? fa")` (`??` wildcards) and `find_constants(value="0x7feb352d", width=4)` (`width` must be `4` or `8`).
- **Symbol & PDB helpers:** `demangle_symbol(symbol="_ZN3foo3barEii")` and `parse_pdb(path="/path/to/app.pdb")`.
- **Binary diffing:** `diff_binary(other_path="/path/to/binB", other_overlay?)` returns `changes` (`modified`/`added`/`removed`) and `summary`.
- **Non-destructive patching:** `apply_patch(addr="0x...", bytes="90 90", out_bin="/tmp/patched.bin")` records the patch in the overlay AND writes a patched binary copy (original binary is never modified in place).
- **Large-scale export & cache:**
  - `export_c_project(out_dir)` generates `types.h`, `funcs.h`, `fn_*.c`, and `Makefile`.
  - `batch_decompile(threads=4, out_dir?)` decompiles every function in parallel (writes `.c` files when `out_dir` is non-empty).
  - `manage_cache(cache_db, warm=true)` warms a persistent BLAKE3+SQLite cache; pass `cache_db` to `decompile_function`/`disassemble`/`get_ir`/`get_cfg` (or `--cache DB` in CLI) to reuse cached outputs.

## 3. Operational Rules & Pitfalls

- **Targets:** Every function-scoped tool/command accepts a symbol name, an overlay renamed symbol, or a hex/decimal address (`"0x401000"`).
- **Pagination:** `list_functions`, `list_imports`, `list_exports`, `get_strings`, `get_callgraph`, and `get_xrefs` return `offset`, `limit`, and `has_more`. Never assume a single call returned everything when `has_more` is `true` (and note `binary://functions` static resource caps at 500 functions).
- **Structured output:** Every MCP tool returns valid JSON in BOTH `content[0].text` and `structuredContent`. Every MCP error returns `isError: true` with a diagnostic message.
- **CLI errors & help:** CLI returns exit code `0` (success/help), `1` (runtime/IO/not-found), or `2` (usage/invalid arg). With `--json`, CLI errors are emitted on stderr as `{"error":true,"code":"...","message":"..."}`. Run `blooddec <cmd> --help` or `blooddec help <cmd>` for exact per-command flags and JSON keys.
- **Full I/O schemas:** See [references/contracts.md](references/contracts.md) for all 30 MCP tools, 4 static resources, 3 resource templates, 4 prompts, and 27 CLI commands.
