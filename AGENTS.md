# AGENTS.md — blooddec

## Build & Verify Commands
- `make check` — fast incremental Blood check (`blood check --all-errors`).
- `make sleigh` — compiles `.slaspec` specs (`tools/sleigh_compile.py`) into static C11 decoder & P-code headers (`native/bd_sleigh_{mips32,ppc32,arm32}.h`).
- `make test` — C11 native unit tests (`-Wall -Wextra -Werror`, x86-64/AArch64/RV64/MIPS32/PPC32/ARM32/demangler/AOB/xrefs/structs) + Blood unit tests.
- `make build` — optimized native binary (`BLOOD_CPU=native blood build --opt 3 -o build/blooddec`).
- `make roundtrip` — decompiles `suite_O0` and `suite_O2`, recompiles emitted C with `gcc`, asserts exact output equivalence.
- `make mcp-verify` — verifies all **25** MCP stdio tools + **4** static `binary://` resources + live overlay updates end-to-end.
- `python3 bench/verify_wave5.py build/blooddec` — verifies DWARF v5 auto-types, `bsqlite` + BLAKE3 cache, `diff`, `export-c`, ELF32 multi-ISA, and live Streamable HTTP MCP.
- `make bench` — benchmarks cold-start, throughput, parallel scaling, Peak RSS, and `objdump -d` ratio.

## Rules
- Keep Blood code zero-`std.Unsafe` (only the single `provide { std.Unsafe, BdNative }` in `main.blood`). Pass flat `@repr(C)` descriptors + byte slices (`(ptr, len)` ABI) to C11.
- Never add `malloc`/`free` inside per-function inner loops in `native/`; use `bd_arena_alloc`.
- Never use mutable globals in `native/` hot paths; use `_Thread_local` or per-worker `bd_ctx`.
- Never reintroduce `O(N^2)` scans in `native/bd_ssa.c`; use `val_alias` and flush once per pass.
- In Blood v0.0.28: `//` comments only, no `let mut`, use `"${...}"` string interpolation (no `+` on `str`), `s[a..b]` for string slicing, close linear values (`bsqlite.Database`, `std.os.Fd`) on every exit path.
- Every change to `native/` must pass `make test`, `make roundtrip`, `make mcp-verify`, `verify_wave5.py`, and `make bench`.
