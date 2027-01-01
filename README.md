<p align="center">
  <img src="docs/images/logo.png" width="176" alt="blooddec Godzilla emblem" />
</p>

<h1 align="center">blooddec</h1>

<p align="center">
  <strong>The 1 MiB kaiju native decompiler — built in Blood + C11 for AI agents and humans who refuse to wait for a JVM.</strong>
</p>

<p align="center">
  English · <a href="README.pt-BR.md">Ler em Português (BR)</a>
</p>

---

## Why blooddec

Most reverse-engineering pipelines stall before the first function even prints: a ~520 MiB Java distribution, multi-second JVM startup, hundreds of megabytes of heap, and brittle headless scripting bolted on as an afterthought.

**blooddec** (`0.4.2`) replaces that stack with a single **`1.05 MiB`** native binary compiled from **Blood (`v0.0.28`)** and **C11**:

- **Zero JVM, zero Docker, zero runtime dependencies** — cold-starts in **`1.84 ms`** and decompiles all **3,788 functions** of `libc.so.6` in **`74.35 ms`** across 4 threads at **`15.02 MB`** peak RSS.
- **Agent-first by design** — **100% CLI ↔ MCP parity** (`30` self-describing MCP tools with `outputSchema` & `annotations`, `4` resources, `3` resource templates, `4` built-in prompts, `27` CLI commands) plus a bundled [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md).
- **Sub-millisecond warm agent loop** — **`0.08–0.48 ms/call`** over MCP stdio (`15–23×` faster than spawning the CLI) and **`0.28–0.74 ms/call`** over loopback MCP Streamable HTTP.
- **Multi-arch & multi-format** — `7` architectures, `4` binary formats, DWARF v2–v5 auto-recovery, Itanium C++ demangling & RTTI/vtables, Windows PDB MSF v7.00, non-destructive JSON overlays, binary patching, and SQLite caching.

---

## blooddec vs. Ghidra

<p align="center">
  <img src="docs/images/vs-ghidra-metrics.svg" alt="blooddec vs Ghidra performance and footprint metrics" width="100%" />
</p>

| Metric | **blooddec `0.4.2`** | **Ghidra `12.2` (Headless)** |
| --- | --- | --- |
| **Distribution Size** | **`1.05 MiB`** single native binary (`1,100,232 B`) | `~520+ MiB` + JDK 21 runtime |
| **Cold Start (1 function)** | **`1.84 ms`** (`suite_O2`) · **`7.30 ms`** (`libc.so.6`) | `~3,000–8,000 ms` (JVM + project init) |
| **Warm Agent Call (MCP)** | **`0.080 ms/call`** (`suite_O2`) · **`0.479 ms/call`** (`libc`) | External bridge / HTTP wrapper |
| **Full `libc.so.6` Batch (3,788 funcs)** | **`74.35 ms`** median (4T, `68.85 ms` min) | Tens of seconds to minutes |
| **Peak Memory (RSS)** | **`3.00 MB`** (`ls`, 1T) · **`15.02 MB`** (`libc`, 4T) | `500 MB–2+ GB` JVM heap |
| **Core Single-Thread Throughput** | **`~430k–480k funcs/sec`** (`~2.1–2.3 µs/func`) | Not designed for sub-ms per-call loops |
| **AI Agent Protocol** | Native **MCP stdio + Streamable HTTP** + **Skill** | Third-party plugins required |
| **Runtime Dependencies** | None (native ELF, `libsqlite3`, `zlib`) | JDK 21 + Gradle/GUI stack |

---

## How It Works

<p align="center">
  <img src="docs/images/architecture-flow.svg" alt="blooddec architecture pipeline" width="100%" />
</p>

1. **Binary Ingestion (`binary.blood`, `native/bd_ext.c`)** — Parses `ELF64`, `ELF32 (LE/BE)`, `PE32/PE32+`, and `Mach-O 64` directly from memory; auto-recovers DWARF v2–v5 lines/types, Itanium C++ RTTI/vtables, and Windows PDB MSF v7.00 symbols.
2. **Memory-Safe Control Plane (`*.blood`)** — Blood owns CLI dispatch, JSON serialization, non-destructive overlays (`overlay.blood` with undo/redo), SQLite cache management (`cache.blood`), and both MCP servers (`mcp_server.blood`, `mcp_http.blood`).
3. **Zero-Overhead C11 Arena Engine (`native/`)** — Per-function bump arena (`bd_arena.c`) lifts machine code (`x86-64/32`, `AArch64`, `RV64IM`, and SLEIGH-compiled `ARM32`/`MIPS32`/`PPC32`) through SSA construction + optimization (`bd_ssa.c`), control-flow structuring (`bd_struct.c`), and clean C emission (`bd_emit.c`).
4. **Agent & Developer Surfaces** — Identical capabilities across CLI (`--json`), MCP stdio, and loopback MCP Streamable HTTP (`127.0.0.1`), with deterministic exit codes and strict schema contracts.

---

## Agent-First: 100% MCP & CLI Parity

Every operation available on the CLI has a 1:1 typed MCP tool — agents never have to guess flags, scrape prose, or drop down to shell hacks.

| Channel | Command | Latency (`libc.so.6` `atoi`) | Best For |
| --- | --- | ---: | --- |
| **MCP stdio** | `blooddec mcp <bin> --overlay <ov.json>` | **`0.48 ms/call`** (`15–23×` faster than CLI) | Interactive AI reverse-engineering sessions |
| **MCP Streamable HTTP** | `blooddec mcp-http <bin> --port 8765 --overlay <ov.json>` | **`0.74 ms/call`** (keep-alive + gzip) | Shared local HTTP MCP clients (`POST /mcp`) |
| **CLI** | `blooddec <cmd> ... --json` | `7.30 ms/call` (`1.84 ms` on small bins) | Shell pipelines and one-shot queries |

### `.mcp.json` Configuration

**MCP stdio (recommended for coding and RE agents):**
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

### Self-Discovery & Contract Guarantees

- **`initialize.instructions`** returns `serverInfo.version = "0.4.2"`, loaded binary metadata, overlay persistence status, canonical workflows, and `define_struct` syntax.
- **`tools/list` (30 tools)** declares `title`, property-level `description` + `default`, `outputSchema`, and MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
- **`tools/call`** returns valid JSON in both `content[0].text` and `structuredContent`. Invalid args always return `isError: true`.
- **Resources & Prompts** expose `4` static `binary://*` resources, `3` parameterized templates (`binary://function/{target}`, `binary://disasm/{target}`, `binary://xrefs/{target}`), and `4` prompts (`triage_binary`, `analyze_function`, `diff_and_audit`, `recover_types_and_export`).
- **Bundled Skill & Contracts:** see [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md) and [`skills/blooddec/references/contracts.md`](skills/blooddec/references/contracts.md).

---

## Supported Targets

| Category | Support |
| --- | --- |
| **Architectures (7)** | `x86-64`, `x86-32` (`cdecl32`), `AArch64`, `RV64IM` (+ basic RVC), `MIPS32`, `PPC32`, `ARM32` |
| **Binary Formats (4)** | `ELF64`, `ELF32 (LE/BE)`, `PE32 / PE32+`, `Mach-O 64` |
| **Debug & Metadata** | DWARF v2–v5 (`.debug_line`, `.debug_info`), Itanium C++ demangling & RTTI/vtables, Windows PDB MSF v7.00 |
| **Reverse-Engineering Workflows** | Decompile, Disasm, Raw/Opt IR, CFG, Callgraph, Xrefs, Strings, Constant Search, Binary Diff, Non-Destructive Overlays (renames, signatures, structs, comments, undo/redo), Byte Patching, Export Compilable C Project, Parallel Batch, SQLite Cache |

---

## Build & Verify

Requirements: Blood `v0.0.28` (`~/.local/blood/blood`), `clang` (or `gcc`), `libsqlite3-dev`, `zlib1g-dev`, `python3`.

```bash
make check          # Fast Blood type/borrow check
make test           # C11 native unit tests (-Wall -Wextra -Werror) + Blood tests
make build          # Optimized native binary -> build/blooddec (~1.05 MiB)
make roundtrip      # Decompile suite_O0 & suite_O2 -> recompile C -> assert exact output
make mcp-verify     # Verify all 30 MCP tools, 4 resources, 3 templates, 4 prompts, schemas & errors
make agent-verify   # Verify CLI exit codes, JSON errors, subcommand --help, MCP HTTP
make bench          # Latency, throughput, parallel scaling & peak RSS benchmarks
```

### Quick CLI Examples

```bash
# Binary triage
./build/blooddec info ./build/suite_O2 --json
./build/blooddec funcs ./build/suite_O2 --limit 20 --offset 0 --json
./build/blooddec find-constants ./build/suite_O2 0x7feb352d --width 4

# Decompile, disassemble, raw IR, CFG with DWARF lines
./build/blooddec decompile ./build/suite_dbg_v5 hash_u32 --lines --json
./build/blooddec disasm ./build/suite_dbg_v5 hash_u32 --lines --json
./build/blooddec ir ./build/suite_O2 hash_u32 --raw --json
./build/blooddec cfg ./build/suite_O2 abs_i32 --json

# Non-destructive overlay (structs, signatures, renames, byte patches)
./build/blooddec annotate ./build/suite_O2 --overlay ov.json --struct Packet --fields "magic:uint32_t:0,len:uint32_t:4"
./build/blooddec annotate ./build/suite_O2 --overlay ov.json --addr 0x1290 --name murmur_mix32 --sig "uint32_t murmur_mix32(uint32_t x)"
./build/blooddec patch ./build/suite_O2 --overlay ov.json --addr 0x1290 --bytes "90 90" --out /tmp/patched_suite

# Diff, export compilable C project, parallel batch, SQLite cache
./build/blooddec diff ./build/suite_O0 ./build/suite_O2
./build/blooddec export-c ./build/suite_dbg_v5 --out /tmp/exported_c
./build/blooddec batch /lib/x86_64-linux-gnu/libc.so.6 --jobs 4 --json
./build/blooddec cache ./build/suite_O2 --cache /tmp/bd.db --warm
```

---

## Code Structure

```text
blooddec/
├── main.blood                  # CLI entrypoint (27 subcommands, exit codes 0/1/2)
├── engine.blood                # Blood <-> C11 FFI bridge and batch orchestration
├── binary.blood                # ELF/PE/Mach-O loader, symbol table & disassembly routing
├── overlay.blood               # Non-destructive JSON overlays (structs, renames, patches, undo)
├── cache.blood                 # SQLite decompilation cache
├── mcp_server.blood            # MCP stdio JSON-RPC server (30 tools, resources, prompts)
├── mcp_http.blood              # Loopback MCP Streamable HTTP server (keep-alive + gzip)
├── native/                     # C11 arena engine (decoders, SSA, structuring, C emitter, HTTP)
├── skills/blooddec/            # Bundled AI agent skill + full 30-tool/27-cmd contracts
├── bench/                      # Roundtrip, MCP, Agent-DX, Wave 5 & performance benchmarks
└── docs/images/                # Godzilla emblem and architecture/benchmark SVG banners
```

For internal architecture details and contributor rules, see [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`AGENTS.md`](AGENTS.md).
