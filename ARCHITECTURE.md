# blooddec Architecture (Pstack Design)

`blooddec` (v0.4.0) is a zero-JVM, zero-Docker, agent-first native binary decompiler written in **Blood (`v0.0.28`)** and **C11**.

## Design Principles (Pstack)
- **Foundational data structures first:** flat, arena-allocated micro-IR arrays (`bd_inst`, `bd_op`, `bd_val`, `bd_bb`) with `O(1)` per-function reset (`bd_arena_reset`). Zero heap churn inside the inner analysis loop.
- **Boundary discipline:** Blood owns safe container parsing (`pkg/binfmt`: ELF64, ELF32 LE/BE, PE32/PE32+ imports/exports, Mach-O 64 `LC_SYMTAB`/`LC_MAIN`, DWARF v2–v4 `.debug_line`), BLAKE3 content-addressed SQLite caching (`pkg/bsqlite` + `std.hash.blake3`), structural binary diffing, multi-file C project export, CLI JSON formatting, non-destructive overlay storage (`overlay.blood`), and dual-era MCP stdio + Streamable HTTP serving (`pkg/mcp`, `pkg/mcp.stdio`, `pkg/mcp.http`). C11 (`native/`) owns the hot path through a flat, zero-`std.Unsafe` offset-descriptor ABI (`bd_api_run_desc`, `bd_api_run_desc_ex`, `bd_api_batch_desc`, `bd_api_parse_eh_frame`, `bd_api_demangle`, `bd_api_build_xrefs`, `bd_api_search_bytes`, `bd_api_dwarf_line_lookup`, `bd_api_parse_dwarf_types`).
- **Separate before serializing shared state:** the loaded binary image is immutable; every parallel worker owns a private `bd_ctx` + `bd_arena` + output buffer (lock-free work-stealing via `stdatomic`, `_Thread_local` emitter scratch state). Output is deterministic across 1T and N-T runs. Agent annotations live in a separate JSON overlay file and never mutate the binary.
- **O(N) passes everywhere:** fused-flag lifting eliminates ~75% of P-code-style flag ops before SSA starts. Value substitutions use a path-compressed union-find table (`val_alias`) flushed once per pass. Dead stack-store elimination uses an open-addressed slot hash set.

## Module Map
- `main.blood` — CLI shell (`info`, `sections`, `imports`, `exports`, `funcs`, `types`, `decompile [--lines] [--cache]`, `disasm [--lines] [--cache]`, `ir [--raw] [--cache]`, `cfg [--cache]`, `xrefs`, `callgraph`, `strings`, `hexdump`, `search`, `demangle`, `diff`, `export-c`, `cache [--warm]`, `batch`, `annotate [--struct/--fields/--sig/--undo]`, `patch [--out]`, `mcp`, `mcp-http`).
- `binary.blood` — `pkg/binfmt` loader + `ELF32` LE/BE (`EM_386`, `EM_ARM`, `EM_MIPS`, `EM_PPC`), `ELF64` (`x86-64`, `aarch64`, `riscv64`) `.symtab`/`.dynsym`/`.rela.plt`/`.rela.dyn`/`.plt`/`.eh_frame`, `PE32/PE32+` imports/exports, `Mach-O64` `CPU_TYPE_X86_64`/`ARM64` + `LC_MAIN` + `LC_SYMTAB`, DWARF `.debug_line`+`.debug_line_str`+`.debug_info`+`.debug_abbrev`+`.debug_str` auto-merge, BLAKE3 binary digest, xrefs/callgraph, AOB & constant scanners, hexdump reader, patch export.
- `cache.blood` — persistent content-addressed `bsqlite` cache keyed by `(blake3, addr, mode, overlay_hash)`.
- `project.blood` — BinDiff-style structural binary diff (`diff_binaries_json`) + multi-file compilable C project exporter (`export_c_project`: `types.h`, `funcs.h`, `fn_*.c`, `Makefile`).
- `overlay.blood` — non-destructive JSON overlay (`entries`, `structs`, `patches`, `history` with undo) + `overlay_pack_structs`.
- `engine.blood` — safe Blood `shareable extern service BdNative` bindings (including `run_desc_ex`, `dwarf_line_lookup`, `parse_dwarf_types`).
- `mcp_server.blood` — **25** native MCP tools (`binary_info`, `list_sections`, `list_imports`, `list_exports`, `list_functions`, `decompile_function`, `disassemble`, `get_ir`, `get_cfg`, `get_xrefs`, `get_callgraph`, `get_strings`, `read_bytes`, `search_bytes`, `find_constants`, `rename_symbol`, `set_comment`, `set_signature`, `define_struct`, `export_overlay`, `batch_decompile`, `get_dwarf_types`, `get_rtti_vtables`, `apply_patch`, `undo_overlay`) + **4** static MCP Resources (`binary://info`, `binary://functions`, `binary://types`, `binary://overlay`).
- `mcp_http.blood` — Streamable HTTP MCP transport (`blooddec mcp-http`, shared sessions, dual-era `mcp.http.Server`, loopback-only origin policy).
- `tools/sleigh_compile.py` + `tools/specs/{mips32,ppc32,arm32}_mini.slaspec` — SLEIGH `.slaspec` → compact static C11 decoder & P-code semantic table compiler (generates `native/bd_sleigh_{mips32,ppc32,arm32}.h`).
- `native/bd_sleigh_isa.c` — SLEIGH-driven decoder, formatter, and P-code → micro-IR lifter wired into CFG/SSA/C emission for **MIPS32**, **PPC32**, and **ARM32** (7 active architectures total with x86-64, x86-32, AArch64, RV64IM).
- `native/bd_core.h` — IR/SSA/AST/ABI structs (`bd_struct_desc`, `bd_struct_field_desc`) and public FFI declarations.
- `native/bd_arena.c` — geometric bump arena, string buffer, binary-search image/overlay lookups.
- `native/bd_x86_64.c` — x86-64 + `bd_x32_decode_one` (`0x40..0x4F` `inc`/`dec r32`, `cdecl32` `[ebp+8]`/`[esp+4]` stack params) decoder/formatter/fused-flag lifter (REX/VEX/EVEX/ModRM/SIB/RIP-rel/SSE2, `BSWAP`, `POPCNT`, `BSF`/`BSR`, `BT*`, `REP *`, `PAND`/`POR`, GOT direct calls, `fs:[0x28]` canary).
- `native/bd_aarch64.c` — AArch64 decoder/formatter/lifter.
- `native/bd_riscv64.c` — RV64IM (+ basic RVC) decoder/formatter/lifter.
- `native/bd_ext.c` — DWARF CFI `.eh_frame` parser, bounded DWARF v2–v5 `.debug_line` lookup, bounded DWARF v4/v5 `.debug_info`/`.debug_abbrev`/`.debug_str` type & subprogram recovery (`bd_api_parse_dwarf_types`), Windows PDB MSF v7.00 `S_PUB32`/`S_GPROC32`/`S_LPROC32` parser (`bd_api_parse_pdb`), zero-dep Itanium C++ ABI (`_Z...`) demangler, global xref builder (6 ISAs + x86-32), AOB wildcard scanner.
- `native/bd_ssa.c` — worklist CFG builder (dynamically grown `bb_inst_start`/`bb_inst_count`), PIC int32 + non-PIC uint64 jump-table recovery, iterative CHK dominators, loop-carried SSA PHI insertion, union-find optimizer, mem2reg, DCE.
- `native/bd_struct.c` — natural loop (`while`/`do-while`), `if`/`else`, `switch` (inlineable single-pred cases), `break`/`continue`, irreducible `goto` fallback, local/param naming.
- `native/bd_emit.c` — expression-inlining C emitter (demangler, `&&` folding, `else if` chains, inline `switch` cases, `x + -N` -> `x - N`, redundant cast peeling, `__builtin_*` intrinsics, `memcpy`/`memset`, `__stack_chk_guard`, zero unused locals, thread-local goto labels, inter-procedural x86-64 callee arity trimming, 32-bit `uint32_t` default params, `overlay.structs`/DWARF field access emission).
- `native/bd_api.c` — caller-owned `bd_ctx` API, function discovery, string scanner, parallel batch engine, zero-Unsafe descriptor wrappers.

## Completed Milestones (Agent-First Core Complete)
1. SLEIGH `.slaspec` compiler + wired multi-ISA P-code→micro-IR pipelines (`MIPS32`, `PPC32`, `ARM32`) + native `x86-64`, `x86-32` (`cdecl32`), `AArch64`, `RV64IM`.
2. Auto-ingested DWARF v4/v5 types/structs/signatures + inter-procedural callee arity trimming + `overlay.structs` field access emission + C++ RTTI/vtable recovery (`_ZTV*`/`_ZTI*`) + Windows PDB MSF v7.00 public symbol reader.
3. `else if` chain structuring + DWARF v5 `.debug_line` + deterministic dynamic BB tables.
4. Persistent content-addressed `bsqlite` + BLAKE3 cache + `diff` + `export-c` + `ELF64`/`ELF32`/`PE32+`/`Mach-O64` loaders.
5. Streamable HTTP MCP transport + **25** tools + **4** static `binary://` resources (stdio & HTTP).
