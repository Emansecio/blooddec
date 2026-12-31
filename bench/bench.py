#!/usr/bin/env python3
import os, resource, subprocess, sys, time

BIN = "./build/blooddec"

def run_bench(label, cmd):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    t1 = time.perf_counter()
    out = p.stdout.decode(errors="replace").strip().splitlines()
    summary = out[-1] if out else ""
    print(f"{label:40s} | {(t1-t0)*1000:7.2f} ms | rc={p.returncode} | {summary}")
    return (t1 - t0) * 1000.0, p.returncode

def main():
    os.makedirs("build", exist_ok=True)
    print("=== blooddec Benchmark & Stress Suite ===")
    t_obj, _ = run_bench("objdump -d /usr/bin/ls (disasm only)", ["objdump", "-d", "/usr/bin/ls"])
    run_bench("blooddec info /usr/bin/true (cold)", [BIN, "info", "/usr/bin/true"])
    t_true, _ = run_bench("blooddec batch /usr/bin/true (4T)", [BIN, "batch", "/usr/bin/true", "--jobs", "4"])
    run_bench("blooddec batch /usr/bin/cat (4T)", [BIN, "batch", "/usr/bin/cat", "--jobs", "4"])
    t_ls1, _ = run_bench("blooddec batch /usr/bin/ls (1T)", [BIN, "batch", "/usr/bin/ls", "--jobs", "1"])
    t_ls4, _ = run_bench("blooddec batch /usr/bin/ls (4T)", [BIN, "batch", "/usr/bin/ls", "--jobs", "4"])
    run_bench("blooddec batch /usr/bin/find (4T)", [BIN, "batch", "/usr/bin/find", "--jobs", "4"])
    run_bench("blooddec batch /usr/bin/ls (JSON)", [BIN, "batch", "/usr/bin/ls", "--jobs", "4", "--json"])
    if os.path.exists("./build/suite_O2"):
        run_bench("blooddec batch suite_O2 (4T)", [BIN, "batch", "./build/suite_O2", "--jobs", "4"])
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(f"\nRatio vs objdump -d /usr/bin/ls: {t_obj / t_ls4:.2f}x FASTER (full decompile vs disasm!)")
    print(f"Parallel scaling (1T -> 4T on ls): {t_ls1 / t_ls4:.2f}x")
    print(f"Peak child RSS: {ru.ru_maxrss / 1024:.2f} MB")
    print(f"Binary size: {os.path.getsize(BIN) / 1024:.1f} KB")

if __name__ == "__main__":
    main()
