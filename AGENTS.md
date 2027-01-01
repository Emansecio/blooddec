# AGENTS.md — blooddec

## Build & Verify Commands
- `make check` — fast incremental Blood check (`blood check --all-errors`).
- `make sleigh` — compiles `.slaspec` specs (`tools/sleigh_compile.py`) into static C11 decoder & P-code headers (`native/bd_sleigh_{mips32,ppc32,arm32}.h`).
- `make test` — C11 native unit tests (`-Wall -Wextra -Werror`, x86-64/AArch64/RV64/MIPS32/PPC32/ARM32/demangler/AOB/xrefs/structs) + Blood unit tests.
- `make build` — optimized native binary (`BLOOD_CPU=<host> blood build --opt z -o build/blooddec`).
- `make roundtrip` — decompiles `suite_O0` and `suite_O2`, recompiles emitted C with `gcc`, asserts exact output equivalence.
- `make mcp-verify` — verifies all **30** MCP stdio tools (schemas, `outputSchema`, `annotations`, `structuredContent`, pagination, error handling, volatile overlay warning) + **4** static resources + **3** resource templates + **4** prompts end-to-end.
- `make agent-verify` — verifies CLI exit codes (`0`/`1`/`2`), `--json` stderr errors, subcommand `--help`, `--raw --json`, `--lines --json`, `find-constants`, `--offset`, and full Streamable HTTP MCP catalog/prompts/templates.
- `python3 bench/verify_wave5.py build/blooddec` — verifies DWARF v5 auto-types, `bsqlite` + BLAKE3 cache, `diff`, `export-c`, ELF32 multi-ISA, and live Streamable HTTP MCP.
- `make bench` — benchmarks cold-start, throughput, parallel scaling, Peak RSS, and `objdump -d` ratio.

## Agent Usage & Skill
- Usage docs: `README.md`.
- Bundled agent skill: `skills/blooddec/SKILL.md` and `skills/blooddec/references/contracts.md`.

## Rules
- Keep Blood code zero-`std.Unsafe` (only the single `provide { std.Unsafe, BdNative }` in `main.blood`). Pass flat `@repr(C)` descriptors + byte slices (`(ptr, len)` ABI) to C11.
- Never add `malloc`/`free` inside per-function inner loops in `native/`; use `bd_arena_alloc`.
- Never use mutable globals in `native/` hot paths; use `_Thread_local` or per-worker `bd_ctx`.
- Never reintroduce `O(N^2)` scans in `native/bd_ssa.c`; use `val_alias` and flush once per pass.
- Always retry fixed FFI output buffers in Blood (`binary.blood`) on `BD_ERR_BUF_SMALL` (`rc == 3`) up to a safe cap (`32 MiB`); never fail hard on a single `512 KiB` allocation.
- Never use blind prefix or substring matching (`strncasecmp` without host delimiter, `memmem` on raw JSON) for HTTP security checks or JSON-RPC method routing in `native/bd_http.c`.
- In Blood v0.0.28: `//` comments only, no `let mut`, use `"${...}"` string interpolation (no `+` on `str`), `s[a..b]` for string slicing, close linear values (`bsqlite.Database`, `std.os.Fd`) on every exit path.
- Every change to `native/` or MCP/CLI must pass `make test`, `make roundtrip`, `make mcp-verify`, `make agent-verify`, `verify_wave5.py`, and `make bench`.
