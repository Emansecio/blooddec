# blooddec (`0.4.2`)

Ultra-fast, zero-JVM, zero-Docker, **agent-first** native binary decompiler written in **Blood (`v0.0.28`)** and **C11**.

- **Tiny native binary:** `~1 MiB` (`build/blooddec`), cold start `< 2 ms`, peak RSS `3–15 MB` even on `libc.so.6` across 4 threads.
- **7 architectures:** `x86-64`, `x86-32` (`cdecl32`), `AArch64`, `RV64IM` (+ basic RVC), `MIPS32`, `PPC32`, `ARM32` (SLEIGH `.slaspec` compiler + native decoders).
- **4 binary formats:** `ELF64`, `ELF32 (LE/BE)`, `PE32/PE32+`, `Mach-O 64` + DWARF v2–v5 `.debug_line`/`.debug_info` auto-recovery, Itanium C++ ABI demangling & RTTI/vtables, Windows PDB MSF v7.00 parser.
- **100% CLI ↔ MCP parity:** **30** self-describing MCP tools (`inputSchema`, `outputSchema`, `annotations`, `structuredContent`, `initialize.instructions`), **4** static resources, **3** resource templates, **4** built-in prompts, and **27** CLI subcommands with deterministic exit codes.
- **Bundled Agent Skill:** ready-to-use [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md) and [`skills/blooddec/references/contracts.md`](skills/blooddec/references/contracts.md).

---

## Build & Verify

Requirements: Blood `v0.0.28` (`~/.local/blood/blood`), `clang` (or `gcc`), `libsqlite3-dev`, `zlib1g-dev`, `python3`.

```bash
make check          # Fast Blood type/borrow check
make test           # C11 native unit tests (-Wall -Wextra -Werror) + Blood tests
make build          # Optimized native binary -> build/blooddec
make roundtrip      # Decompile suite_O0 & suite_O2 -> recompile C -> assert exact output
make mcp-verify     # Verify all 30 MCP tools, 4 resources, 3 templates, 4 prompts, schemas & errors
make agent-verify   # Verify CLI exit codes, JSON errors, subcommand --help, --raw/--lines --json, MCP HTTP
python3 bench/verify_wave5.py build/blooddec
make bench          # Latency, throughput, parallel scaling & peak RSS benchmarks
```

---

## How Agents Communicate (CLI vs. MCP)

| Channel | Command | Latency (`libc.so.6` `atoi`) | Best For |
| --- | --- | ---: | --- |
| **MCP stdio** | `blooddec mcp <bin> --overlay <ov.json>` | **`0.48 ms/call`** (`15–23×` faster than CLI) | Interactive reverse-engineering sessions on one binary |
| **MCP Streamable HTTP** | `blooddec mcp-http <bin> --port 8765 --overlay <ov.json>` | **`0.74 ms/call`** (keep-alive + gzip) | Shared local HTTP MCP clients (`POST http://127.0.0.1:8765/mcp`) |
| **CLI** | `blooddec <cmd> ... --json` | `7.30 ms/call` (`1.84 ms` on small bins) | Shell scripts and single one-shot queries |

### `.mcp.json` Examples

**MCP stdio (recommended for coding/RE agents):**
```json
{
  "mcpServers": {
    "blooddec": {
      "command": "/path/to/blooddec/build/blooddec",
      "args": ["mcp", "/path/to/target.bin", "--overlay", "/path/to/target.overlay.json"]
    }
  }
}
```

**MCP Streamable HTTP (loopback-only):**
```bash
./build/blooddec mcp-http /path/to/target.bin --port 8765 --overlay /path/to/target.overlay.json
```
```json
{
  "mcpServers": {
    "blooddec": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

---

## Self-Discovery & Contract Guarantees

1. **MCP `initialize`:** returns `serverInfo.version = "0.4.2"` and `instructions` summarizing the loaded binary, overlay persistence mode, canonical workflows, `define_struct` syntax, and conventions.
2. **MCP `tools/list`:** all **30** tools declare `title`, detailed `description`, property-level `description` + `default`, `outputSchema`, and MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
3. **MCP `tools/call`:** every successful call returns valid JSON in **both** `content[0].text` and `structuredContent`. Invalid arguments return `isError: true` (never silently ignored). Overlay mutations always return `persisted: true|false`, `overlay_path`, and a `warning` when running without `--overlay PATH`.
4. **MCP Resources & Prompts:** `resources/list` (4 static `binary://*`), `resources/templates/list` (3 parameterized templates: `binary://function/{target}`, `binary://disasm/{target}`, `binary://xrefs/{target}`), and `prompts/list` + `prompts/get` (4 workflows: `triage_binary`, `analyze_function`, `diff_and_audit`, `recover_types_and_export`).
5. **CLI:** exit codes `0` (success/help), `1` (runtime/IO/not-found/engine error), `2` (usage/invalid arg). With `--json`, errors print `{"error":true,"code":"...","message":"..."}` on stderr. Every command supports `blooddec <cmd> --help` and `blooddec help <cmd>`.

---

## Quick CLI Examples

```bash
# Binary triage
./build/blooddec info ./build/suite_O2 --json
./build/blooddec funcs ./build/suite_O2 --limit 20 --offset 0 --json
./build/blooddec find-constants ./build/suite_O2 0x7feb352d --width 4

# Decompile, disassemble, raw IR, CFG with DWARF lines and SQLite cache
./build/blooddec decompile ./build/suite_dbg_v5 hash_u32 --lines --json
./build/blooddec disasm ./build/suite_dbg_v5 hash_u32 --lines --json
./build/blooddec ir ./build/suite_O2 hash_u32 --raw --json
./build/blooddec cfg ./build/suite_O2 abs_i32 --json

# Non-destructive overlay (structs, signatures, renames, patches, undo)
./build/blooddec annotate ./build/suite_O2 --overlay ov.json --struct Packet --fields "magic:uint32_t:0,len:uint32_t:4"
./build/blooddec annotate ./build/suite_O2 --overlay ov.json --addr 0x1290 --name murmur_mix32 --sig "uint32_t murmur_mix32(uint32_t x)"
./build/blooddec patch ./build/suite_O2 --overlay ov.json --addr 0x1290 --bytes "90 90" --out /tmp/patched_suite

# Diff, export compilable C project, parallel batch, SQLite cache
./build/blooddec diff ./build/suite_O0 ./build/suite_O2
./build/blooddec export-c ./build/suite_dbg_v5 --out /tmp/exported_c
./build/blooddec batch /lib/x86_64-linux-gnu/libc.so.6 --jobs 4 --json
./build/blooddec cache ./build/suite_O2 --cache /tmp/bd.db --warm
```

For the full 30-tool + 27-command I/O contract table, see [`skills/blooddec/references/contracts.md`](skills/blooddec/references/contracts.md). For internal design and contributor rules, see [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`AGENTS.md`](AGENTS.md).
