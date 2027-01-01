# Showcase 1: Reconstruct & Verify a Stripped `-O2` Hash Function

> **Goal:** Start from an optimized, stripped x86-64 binary (`build/suite_O2_stripped`), locate a Murmur-style 32-bit hash function by its mixing constant, decompile it, verify a clean C reconstruction, and confirm live register values with read-only `ptrace` — all in milliseconds with zero JVM.

## 1. Locate the function by constant (`find-constants`)

```bash
./build/blooddec find-constants ./build/suite_O2 0x7feb352d --width 4
```

`blooddec` scans executable and read-only sections for the little-endian 32-bit constant `0x7feb352d` and immediately returns the exact virtual address inside `hash_u32`.

## 2. Decompile in `< 2 ms`

```bash
./build/blooddec decompile ./build/suite_O2 hash_u32 --json
```

Even at `-O2`, `blooddec`'s SSA + structuring engine recovers the exact shift-xor-multiply bit-mixing pipeline:

```c
uint32_t hash_u32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}
```

## 3. Verify your C reconstruction (`verify`)

Write your reconstructed function and a small test harness asserting expected outputs, then run `blooddec verify` (compiles with `clang`/`gcc`, executes with `PR_SET_NO_NEW_PRIVS` and a strict wall-clock timeout):

```bash
./build/blooddec verify /tmp/hash_reconstructed.c --harness /tmp/hash_harness.c --timeout 5000
```

Returns deterministic JSON:
```json
{"compiled":true,"passed":true,"compiler":"/usr/bin/clang","exit_code":0,"timed_out":false,"stdout":"ALL 1000 CASES MATCH\n","elapsed_ms":42}
```

## 4. Confirm live registers at runtime (`trace`)

Verify what arguments are actually passed into `hash_u32` at runtime on Linux without installing GDB or Frida:

```bash
./build/blooddec trace ./build/suite_O2 --bp hash_u32 --max-hits 1 --timeout 3000
```

`blooddec` resolves the PIE load base from `/proc/<pid>/maps`, sets a read-only software breakpoint, snapshots all general-purpose registers (`rdi`, `rax`, `rip`, `rsp`, ...) and terminates the tracee cleanly.
