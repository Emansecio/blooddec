# Showcase 2: Call-Path Tracing & Stripped Binary Matching

> **Goal:** Answer two classic study questions in milliseconds:
> 1. *"How does `main` reach `hash_u32`?"* (`call-path`)
> 2. *"Which functions in a stripped `-O2 -s` binary correspond to our unstripped `-O2` build?"* (`match-funcs`)

## 1. Shortest Call Path (`call-path`)

```bash
./build/blooddec call-path ./build/suite_O2 main hash_u32 --max-depth 16
```

`blooddec` builds a CSR call graph from native x86-64/AArch64/RV64 call xrefs and runs BFS to return the shortest hop chain with exact call-site virtual addresses:

```json
{
  "found": true,
  "hops": 1,
  "path": [
    {"name": "main", "addr": "0x...", "call_site": null},
    {"name": "hash_u32", "addr": "0x...", "call_site": "0x..."}
  ],
  "limitations": ["Static direct callgraph BFS only; indirect calls via function pointers/vtables..."]
}
```

## 2. Structural Function Matching Across Stripped Binaries (`match-funcs`)

```bash
./build/blooddec match-funcs ./build/suite_O2 ./build/suite_O2_stripped --min-score 75
```

Even though `suite_O2_stripped` has **zero `.symtab` entries**, `blooddec` extracts per-function exact code hashes and CFG/IR/signature structural fingerprints (`n_insts`, `n_bbs`, `ops_live`, `n_params`, `n_callees`, `n_switches`, `code_bytes`) and pairs each stripped `sub_0x...` back to its original symbol with confidence score `100` (`exact_bytes`) or `75–99` (`structural_ir_cfg`).

## 3. Unpacking Native Libraries from Containers (`inspect-container`)

Got an APK, JAR, IPA, ZIP, or `.a` static library? Inspect and extract native `.so`/`.dll`/`.dylib`/`.o` members without leaving `blooddec`:

```bash
./build/blooddec inspect-container app.apk
./build/blooddec inspect-container app.apk --extract lib/arm64-v8a/libcore.so --out /tmp/libcore.so
./build/blooddec info /tmp/libcore.so --json
```
