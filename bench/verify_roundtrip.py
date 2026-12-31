#!/usr/bin/env python3
"""Round-trip semantic verification: decompile real compiled functions,
recompile the emitted C with gcc, and verify identical numerical output
against the original native binary."""
import os, re, subprocess, sys, tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./build/blooddec"
TARGETS = sys.argv[2:] or ["./build/suite_O0", "./build/suite_O2"]

# Pure scalar functions tested via round-trip C compilation
FUNCS = ["add_mul", "abs_i32", "clamp_i32", "sum_loop", "hash_u32", "gcd_iter", "fib_rec"]

def decompile_fn(binary, fn):
    out = subprocess.check_output([BIN, "decompile", binary, fn], text=True)
    return out

HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

{code}

int main(void) {{
    printf("%d %d %d %d %u %d %d\n",
           (int)add_mul(2, 3, 4),
           (int)abs_i32(-9),
           (int)clamp_i32(50, 0, 10),
           (int)sum_loop(10),
           (unsigned)hash_u32(42u),
           (int)gcd_iter(48, 18),
           (int)fib_rec(7));
    return 0;
}}
"""

all_ok = True
for tgt in TARGETS:
    orig_out = subprocess.check_output([tgt], text=True).strip().split()
    expected = " ".join([orig_out[0], orig_out[1], orig_out[2], orig_out[3], orig_out[4], orig_out[6], orig_out[7]])
    parts = []
    for fn in FUNCS:
        c = decompile_fn(tgt, fn)
        parts.append(c)
    src = HARNESS.format(code="\n".join(parts))
    with tempfile.TemporaryDirectory() as td:
        c_path = os.path.join(td, "rt.c")
        exe_path = os.path.join(td, "rt")
        with open(c_path, "w") as f:
            f.write(src)
        res = subprocess.run(["gcc", "-O1", "-w", c_path, "-o", exe_path], capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[FAIL] {tgt}: gcc compile failed:\n{res.stderr}\n--- SOURCE ---\n{src}")
            all_ok = False
            continue
        got = subprocess.check_output([exe_path], text=True).strip()
        if got != expected:
            print(f"[FAIL] {tgt}: expected={expected!r}, got={got!r}\n--- SOURCE ---\n{src}")
            all_ok = False
        else:
            print(f"[PASS] {tgt}: round-trip output EXACT MATCH -> {got}")

if not all_ok:
    sys.exit(1)
print("ALL ROUND-TRIP SEMANTIC VERIFICATIONS PASSED!")
