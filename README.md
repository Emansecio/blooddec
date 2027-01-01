<p align="center">
  <img src="docs/images/logo.png" width="176" alt="blooddec Godzilla emblem" />
</p>

<h1 align="center">blooddec</h1>

<p align="center">
  <strong>The 1.2 MiB kaiju native decompiler — built in Blood + C11 for AI agents and humans who refuse to wait for a JVM or Node.js wrapper.</strong>
</p>

<p align="center">
  English · <a href="README.pt-BR.md">Ler em Português (BR)</a>
</p>

---

## Why blooddec

Most reverse-engineering stacks either drag a ~520 MiB JVM + multi-second boot time (**Ghidra**) or wrap Ghidra/IDA/Hopper inside a heavy Node.js orchestrator (**REA**).

**blooddec** (`0.6.0`) puts the entire native decompiler, container unpacker, non-native artifact & JS/Electron analyzer, structural matcher, reconstruction verifier, read-only Linux `ptrace` tracer, and MCP server into a single **`~1.2 MiB`** native binary compiled from **Blood (`v0.0.28`)** and **C11**:

- **Zero JVM, zero Node.js, zero Docker** — cold-starts in **`1.84 ms`**, decompiles all **3,788 functions** of `libc.so.6` in **`74.35 ms`** across 4 threads at **`15.02 MB`** peak RSS.
- **Agent-first with 100% CLI ↔ MCP parity** — **39** self-describing MCP tools (`outputSchema`, `annotations`, `initialize.instructions`), **32 KiB agent result budget** with session-retained `evidence_id` paging (`inspect_view`), explicit `limitations` metadata, anti-prompt-injection hygiene, **1-command `blooddec setup` & `blooddec doctor`**, and marketplace manifests for Claude Code, Cursor, and Codex.
- **Sub-millisecond warm agent loop** — **`0.08–0.48 ms/call`** over MCP stdio (`15–23×` faster than CLI) and **`0.28–0.74 ms/call`** over loopback MCP Streamable HTTP.
- **Full-spectrum static & dynamic study workflow** — 7 native ISAs, 4 native formats, DWARF v2–v5, Itanium C++ RTTI/vtables, Windows PDB MSF v7.00, static ZIP/APK/JAR/IPA/`ar` + Electron `.asar` + JS/Electron bundles (`analyze_js`) + JVM `.class` + Android `.dex` (with JNI hints) + `.NET` CLR PE + Lua/LuaJIT + Console ROMs (`analyze_artifact`), shortest `call_path` BFS, two-pass stripped `match_functions`, `verify_reconstruction`, and PIE-aware read-only `trace_run`.

---

## blooddec vs. Ghidra vs. REA

<p align="center">
  <img src="docs/images/vs-ghidra-metrics.svg" alt="blooddec vs Ghidra performance and footprint metrics" width="100%" />
</p>

| Capability / Metric | **blooddec `0.6.0`** | **Ghidra `12.2` (Headless)** | **REA (`morluto/rea`)** |
| --- | --- | --- | --- |
| **Native Decompiler Built-In** | **Yes** (Blood + C11 arena engine) | Yes (Java + C++ SLEIGH) | **No** (requires Ghidra / IDA / Hopper / Binja) |
| **Distribution Size** | **`~1.2 MiB`** single native binary | `~520+ MiB` + JDK 21 | Node.js 22–26 + npm + external decompiler |
| **Cold Start (1 function)** | **`1.84 ms`** (`suite_O2`) · **`7.30 ms`** (`libc`) | `~3,000–8,000 ms` | Node startup + provider cold start |
| **Warm Agent Call (MCP)** | **`0.080 ms`** (`suite_O2`) · **`0.479 ms`** (`libc`) | External bridge required | Wrapper overhead + provider latency |
| **Full `libc.so.6` Batch (3,788 funcs)** | **`74.35 ms`** median (4T) | Tens of seconds to minutes | Depends on external provider |
| **Peak Memory (RSS)** | **`3.00 MB`** (`ls`, 1T) · **`15.02 MB`** (`libc`, 4T) | `500 MB–2+ GB` JVM heap | Node heap + provider heap |
| **Agent Budget & Retained Paging** | **Built-in** (`32 KiB` budget + `inspect_view`) | No | Built-in (`inspect_analysis_view`) |
| **Call-Path & Stripped Matching** | **Built-in** (`call_path`, `match_functions`) | Scripting required | Built-in (delegated to provider) |
| **Containers & Non-Native Formats** | **Built-in C11** (ZIP/APK/JAR/IPA/`ar`, ASAR, JS, JVM, DEX, .NET, Lua, ROMs) | Limited | Built-in (Node.js) |
| **Read-Only Dynamic Trace** | **Built-in Linux `ptrace`** (`~3 ms`, zero GDB/Frida) | External debugger | External GDB / Frida / Rizin |
| **One-Command Setup & Plugins** | **`blooddec setup` + `doctor`** + Claude/Cursor/Codex | Manual | `npx rea-agents setup` + plugins |

---

## How It Works

<p align="center">
  <img src="docs/images/architecture-flow.svg" alt="blooddec architecture pipeline" width="100%" />
</p>

1. **Container, Non-Native & Binary Ingestion (`native/bd_study.c`, `native/bd_formats.c`, `binary.blood`, `native/bd_ext.c`)** — Unpacks ZIP/APK/JAR/IPA/`ar` archives and analyzes JVM `.class`, Android `.dex`, `.NET` CLR PE, Electron `.asar`/JS, Lua/LuaJIT, and Console ROMs via zero-copy `mmap`, parses `ELF64`, `ELF32 (LE/BE)`, `PE32/PE32+`, and `Mach-O 64` from memory, and auto-recovers DWARF v2–v5, Itanium C++ RTTI/vtables, and Windows PDB MSF v7.00.
2. **Memory-Safe Control Plane (`*.blood`)** — Blood manages CLI dispatch (`36` subcommands + `help`), non-destructive overlays (`overlay.blood`), SQLite caching (`cache.blood`), session-retained evidence paging (`evidence.blood`), call-path/matching/setup (`study.blood`), and both MCP servers (`mcp_server.blood`, `mcp_http.blood`).
3. **Zero-Overhead C11 Arena Engine (`native/`)** — Per-function bump arena (`bd_arena.c`) lifts machine code (`x86-64/32`, `AArch64`, `RV64IM`, and SLEIGH `ARM32`/`MIPS32`/`PPC32`) through SSA optimization (`bd_ssa.c`), control-flow structuring (`bd_struct.c`), and clean C emission (`bd_emit.c`).
4. **Verify & Observe (`native/bd_study.c`)** — Compiles and tests reconstructed C (`verify_reconstruction`) and captures PIE-aware read-only `ptrace` register/memory snapshots (`trace_run`) with `PR_SET_NO_NEW_PRIVS` and strict wall-clock timeouts.

---

## Educational Showcases

- **[Showcase 1: Reconstruct & Verify a Stripped `-O2` Hash Function](docs/showcases/hash_reconstruction.md)** — `find-constants` → `decompile` → `verify` → `trace` (`3 ms` live register capture).
- **[Showcase 2: Call-Path Tracing, Stripped Matching & APK/Archive Unpacking](docs/showcases/call_path_and_matching.md)** — `call-path` BFS, two-pass `match-funcs` on `-O2 -s`, and `inspect-container`.

---

## Agent-First: 100% MCP & CLI Parity

| Channel | Command | Latency (`libc.so.6` `atoi`) | Best For |
| --- | --- | ---: | --- |
| **MCP stdio** | `blooddec mcp <bin> --overlay <ov.json>` | **`0.48 ms/call`** (`15–23×` faster than CLI) | Interactive AI reverse-engineering sessions |
| **MCP Streamable HTTP** | `blooddec mcp-http <bin> --port 8765 --overlay <ov.json>` | **`0.74 ms/call`** (keep-alive + gzip) | Shared local HTTP MCP clients (`POST /mcp`) |
| **CLI** | `blooddec <cmd> ... --json` | `7.30 ms/call` (`1.84 ms` on small bins) | Shell pipelines, setup, and one-shot queries |

### One-Command Setup & Host Doctor

```bash
# Check compiler/debugger readiness and installed AI client configs
./build/blooddec doctor

# Preview registration (no files modified)
./build/blooddec setup --client all --target /path/to/target.bin --dry-run

# Register with automatic .bak backup for Claude Code, Cursor, Codex, or Antigravity
./build/blooddec setup --client claude --target /path/to/target.bin --overlay /path/to/target.overlay.json
```

Bundled skill & full 39-tool / 36-command I/O contracts: [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md) and [`skills/blooddec/references/contracts.md`](skills/blooddec/references/contracts.md).

---

## Supported Targets

| Category | Support |
| --- | --- |
| **Architectures (7)** | `x86-64`, `x86-32` (`cdecl32`), `AArch64`, `RV64IM` (+ basic RVC), `MIPS32`, `PPC32`, `ARM32` |
| **Binary Formats (4)** | `ELF64`, `ELF32 (LE/BE)`, `PE32 / PE32+`, `Mach-O 64` |
| **Containers (Static)** | `ZIP`, `APK`, `JAR`, `IPA`, `MSIX`, Unix `ar` (`.a`), Electron `.asar` with member extraction |
| **Non-Native & Managed** | JVM `.class`, Android `.dex` (with JNI hints), `.NET` CLR PE, JS/Electron (`analyze_js`), Lua/LuaJIT bytecode, Console ROMs (GB/GBA/NDS/N64/Mega Drive/PSX/Switch) |
| **Debug & Metadata** | DWARF v2–v5 (`.debug_line`, `.debug_info`), Itanium C++ demangling & RTTI/vtables, Windows PDB MSF v7.00 |
| **Study & Verification** | Decompile, Disasm, Raw/Opt IR, CFG, Callgraph, Call-Path BFS, Xrefs, Strings, Constant Search, Binary Diff, Stripped Function Matching, Overlays + Patching, Export C Project, Verify Reconstructed C, Read-Only `ptrace` Trace, Parallel Batch, SQLite Cache |

---

## Build & Verify

Requirements: Blood `v0.0.28` (`~/.local/blood/blood`), `clang` (or `gcc`), `libsqlite3-dev`, `zlib1g-dev`, `python3`. Auto-parallel `Makefile` (`-j$(nproc)`, `-pipe`, `--offline`, incremental targets).

```bash
make check          # Fast Blood type/borrow check
make test           # C11 native unit tests (-Wall -Wextra -Werror) + Blood tests
make build          # Optimized native binary -> build/blooddec (~1.22 MiB; ~1.5s warm clean, 14 ms no-op)
make roundtrip      # Decompile suite_O0 & suite_O2 -> recompile C -> assert exact output
make mcp-verify     # Verify all 39 MCP tools, 4 resources, 3 templates, 4 prompts, budget paging & errors
make agent-verify   # Verify CLI exit codes, JSON errors, subcommand --help, Waves 1-8 & MCP HTTP
make bench          # Latency, throughput, parallel scaling & peak RSS benchmarks
```

---

## Code Structure

```text
blooddec/
├── main.blood                  # CLI entrypoint (36 subcommands + help, exit codes 0/1/2)
├── engine.blood                # Blood <-> C11 FFI bridge and batch orchestration
├── binary.blood                # ELF/PE/Mach-O loader, symbol table & disassembly routing
├── overlay.blood               # Non-destructive JSON overlays (structs, renames, patches, undo)
├── cache.blood                 # SQLite decompilation cache
├── evidence.blood              # 32 KiB agent budgeter, retained evidence paging & limitations
├── study.blood                 # doctor, setup, call-path BFS, two-pass match-funcs, container, formats, verify, trace
├── mcp_server.blood            # MCP stdio JSON-RPC server (39 tools, resources, prompts)
├── mcp_http.blood              # Loopback MCP Streamable HTTP server (keep-alive + gzip)
├── native/                     # C11 arena engine (decoders, SSA, structuring, C emitter, HTTP, study/ptrace, formats)
├── skills/blooddec/            # Bundled AI agent skill + full 39-tool/36-cmd contracts
├── .claude-plugin/             # Claude Code marketplace plugin manifest
├── .cursor-plugin/             # Cursor marketplace plugin manifest
├── .codex-plugin/              # Codex marketplace plugin manifest
├── bench/                      # Roundtrip, MCP, Agent-DX & performance benchmarks
└── docs/                       # Godzilla emblem, SVG banners & reproducible educational showcases
```

For internal architecture details and contributor rules, see [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`AGENTS.md`](AGENTS.md).
