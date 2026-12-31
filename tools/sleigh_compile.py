#!/usr/bin/env python3
"""SLEIGH (.slaspec) -> compact static C11 decoder & P-code IR table compiler.

Supports a practical subset of Ghidra Apache-2.0 .slaspec syntax:
  define endian = little | big;
  define token instr(32)
      op = (26, 31)
      imm16 = (0, 15) signed
      ...
  ;
  :MNEM ops is field=val & field2=val2 { <pcode semantics> }

Emits a zero-dependency C11 header with:
  - inline bitfield extractors (unsigned + sign-extended)
  - popcount-sorted (mask, match, mnem, pcode_op, fmt_kind, pcode_src) table
  - collision detection on identical (mask, match) encodings
  - zero-alloc decoder lookup `bd_<prefix>_decode_rule(uint32_t word)`
"""
import re
import sys


def parse_int(tok: str) -> int:
    tok = tok.strip()
    if tok.startswith(("0b", "0B")):
        return int(tok[2:], 2)
    if tok.startswith(("0x", "0X")):
        return int(tok[2:], 16)
    return int(tok, 10)


def classify_pcode(mnem: str, ops: str, pcode: str):
    """Classify constructor P-code semantics into compact opcode & format tags."""
    pc = " ".join(pcode.split())
    pcl = pc.lower()
    ml = mnem.lower()

    # Format tags match C lifter conventions
    if ml in ("nop", "mflr", "mtlr"):
        fmt = "FMT_NONE"
    elif ml == "jr" or ml == "bx":
        fmt = "FMT_R1"
    elif ml in ("j", "jal", "b", "bl"):
        fmt = "FMT_JUMP"
    elif ml in ("jalr",):
        fmt = "FMT_JALR"
    elif ml in ("lui", "addis"):
        fmt = "FMT_UIMM"
    elif ml in ("lw", "lbu", "lb", "lh", "lhu", "sw", "sb", "sh", "lwz", "stw", "lbz", "stb", "lhz", "sth", "ldr", "str", "ldrb", "strb", "ldrh", "strh"):
        fmt = "FMT_MEM"
    elif ml in ("beq", "bne", "blez", "bgtz", "bltz", "bgez", "blt", "bge", "bgt", "ble"):
        fmt = "FMT_BRANCH"
    elif ml in ("cmpwi", "cmplwi", "cmp_imm", "cmn_imm", "tst_imm"):
        fmt = "FMT_CMP_IMM"
    elif ml in ("cmp", "cmn", "tst"):
        fmt = "FMT_CMP_REG"
    elif ml in ("sll", "srl", "sra"):
        fmt = "FMT_SHAMT"
    elif ml in ("addi", "addiu", "slti", "sltiu", "andi", "ori", "xori", "andi.", "add_imm", "sub_imm", "mov_imm", "and_imm", "orr_imm", "eor_imm"):
        fmt = "FMT_IMM"
    elif ml in ("mov", "mvn"):
        fmt = "FMT_R2"
    else:
        fmt = "FMT_R3"

    # P-code semantic opcode tag
    if not pc or ml == "nop":
        pop = "PC_NOP"
    elif ml in ("blr",):
        pop = "PC_RET"
    elif ml in ("jr", "bx"):
        pop = "PC_JR"
    elif ml in ("jal", "bl"):
        pop = "PC_CALL"
    elif ml in ("jalr",):
        pop = "PC_CALLIND"
    elif ml in ("j", "b"):
        pop = "PC_JMP"
    elif ml == "beq":
        pop = "PC_BEQ"
    elif ml == "bne":
        pop = "PC_BNE"
    elif ml == "blt":
        pop = "PC_BLT"
    elif ml == "bge":
        pop = "PC_BGE"
    elif ml == "bgt":
        pop = "PC_BGT"
    elif ml == "ble":
        pop = "PC_BLE"
    elif ml == "bltz":
        pop = "PC_BLTZ"
    elif ml == "bgez":
        pop = "PC_BGEZ"
    elif ml == "blez":
        pop = "PC_BLEZ"
    elif ml == "bgtz":
        pop = "PC_BGTZ"
    elif ml == "mflr":
        pop = "PC_MFLR"
    elif ml == "mtlr":
        pop = "PC_MTLR"
    elif "*[ram]:" in pcl and pcl.lstrip().startswith("*[ram]:"):
        if ":1" in pcl:
            pop = "PC_STORE1"
        elif ":2" in pcl:
            pop = "PC_STORE2"
        else:
            pop = "PC_STORE4"
    elif "*[ram]:" in pcl:
        if ":1" in pcl:
            pop = "PC_LOAD1"
        elif ":2" in pcl:
            pop = "PC_LOAD2"
        else:
            pop = "PC_LOAD4"
    elif ml in ("cmpwi", "cmplwi", "cmp", "cmp_imm"):
        pop = "PC_CMP"
    elif ml in ("tst", "tst_imm"):
        pop = "PC_TST"
    elif ml in ("lui", "addis"):
        pop = "PC_LUI"
    elif "<<" in pc:
        pop = "PC_SHL"
    elif "s>>" in pc:
        pop = "PC_SAR"
    elif ">>" in pc:
        pop = "PC_SHR"
    elif ml in ("nor",):
        pop = "PC_NOR"
    elif ml in ("bic",):
        pop = "PC_BIC"
    elif ml in ("mvn",):
        pop = "PC_NOT"
    elif ml in ("subf",):
        pop = "PC_RSUB"
    elif ml in ("rsb",):
        pop = "PC_RSUB"
    elif ml in ("mul", "mullw"):
        pop = "PC_MUL"
    elif ml in ("div", "divw"):
        pop = "PC_SDIV"
    elif ml in ("sltu", "sltiu"):
        pop = "PC_ULT"
    elif ml in ("slt", "slti"):
        pop = "PC_SLT"
    elif "+" in pc:
        pop = "PC_ADD"
    elif "-" in pc:
        pop = "PC_SUB"
    elif "^" in pc:
        pop = "PC_XOR"
    elif "|" in pc:
        pop = "PC_OR"
    elif "&" in pc:
        pop = "PC_AND"
    else:
        pop = "PC_COPY"

    return pop, fmt


def compile_slaspec(src: str, prefix: str):
    lines = []
    for raw in src.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    text = "\n".join(lines)

    m_end = re.search(r"define\s+endian\s*=\s*(little|big)\s*;", text)
    endian = m_end.group(1) if m_end else "little"

    tokens = {}
    token_width = 32
    for m in re.finditer(r"define\s+token\s+(\w+)\s*\(\s*(\d+)\s*\)(.*?);", text, re.S):
        tname = m.group(1)
        token_width = int(m.group(2))
        body = m.group(3)
        for fm in re.finditer(r"(\w+)\s*=\s*\(\s*(\d+)\s*,\s*(\d+)\s*\)(\s+signed)?", body):
            fname = fm.group(1)
            lo = int(fm.group(2))
            hi = int(fm.group(3))
            is_signed = bool(fm.group(4))
            if lo > hi or hi >= token_width:
                raise ValueError(f"invalid bit range {fname}=({lo},{hi}) in token {tname}({token_width})")
            tokens[fname] = (lo, hi, is_signed)

    rules = []
    seen = {}
    ctor_re = re.compile(r":([A-Za-z0-9_.\-]+)([^\n{]*?)\bis\b([^\n{;]+)(?:\{([^}]*)\}|;)", re.S)
    for m in ctor_re.finditer(text):
        mnem = m.group(1).strip()
        ops = m.group(2).strip()
        constraints = m.group(3).strip()
        pcode = (m.group(4) or "").strip()
        mask = 0
        val = 0
        parts = [p.strip() for p in constraints.split("&") if p.strip()]
        valid = True
        for p in parts:
            cm = re.match(r"(\w+)\s*=\s*(0x[0-9a-fA-F]+|0b[01]+|\d+)$", p)
            if not cm:
                valid = False
                continue
            fn = cm.group(1)
            fv = parse_int(cm.group(2))
            if fn not in tokens:
                raise ValueError(f"unknown token field '{fn}' in constructor '{mnem}'")
            lo, hi, _ = tokens[fn]
            width = hi - lo + 1
            fmask = ((1 << width) - 1) << lo
            if fv < 0 or fv >= (1 << width):
                raise ValueError(f"value {fv} out of range for {fn} ({width} bits)")
            mask |= fmask
            val |= (fv << lo)
        if not valid and mask == 0:
            continue
        key = (mask, val)
        if key in seen:
            raise ValueError(f"collision: '{mnem}' and '{seen[key]}' share mask={mask:#x} val={val:#x}")
        seen[key] = mnem
        pop, fmt = classify_pcode(mnem, ops, pcode)
        rules.append({
            "mnem": mnem,
            "ops": ops,
            "mask": mask,
            "val": val,
            "spec": bin(mask).count("1"),
            "pop": pop,
            "fmt": fmt,
            "pcode": " ".join(pcode.split()),
        })

    # Sort most-specific patterns first (highest popcount, then deterministic tie-break)
    rules.sort(key=lambda r: (-r["spec"], r["mask"], r["val"], r["mnem"]))

    up = prefix.upper()
    out = [
        f"#ifndef BD_SLEIGH_{up}_H",
        f"#define BD_SLEIGH_{up}_H",
        "",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "",
        f"// Auto-generated by tools/sleigh_compile.py (endian={endian}, width={token_width}, rules={len(rules)})",
        f"#define BD_SLEIGH_{up}_BIG_ENDIAN {1 if endian == 'big' else 0}",
        f"#define BD_SLEIGH_{up}_WIDTH {token_width}u",
        f"#define BD_SLEIGH_{up}_RULE_COUNT {len(rules)}u",
        "",
        "#ifndef BD_SLEIGH_ENUMS_DEFINED",
        "#define BD_SLEIGH_ENUMS_DEFINED",
        "typedef enum bd_sleigh_pcode_op {",
        "    PC_NOP = 0, PC_COPY, PC_ADD, PC_SUB, PC_RSUB, PC_MUL, PC_SDIV,",
        "    PC_AND, PC_OR, PC_XOR, PC_NOR, PC_BIC, PC_NOT,",
        "    PC_SHL, PC_SHR, PC_SAR, PC_SLT, PC_ULT, PC_LUI,",
        "    PC_LOAD1, PC_LOAD2, PC_LOAD4, PC_STORE1, PC_STORE2, PC_STORE4,",
        "    PC_CMP, PC_TST, PC_JMP, PC_JR, PC_CALL, PC_CALLIND, PC_RET,",
        "    PC_BEQ, PC_BNE, PC_BLT, PC_BGE, PC_BGT, PC_BLE,",
        "    PC_BLTZ, PC_BGEZ, PC_BLEZ, PC_BGTZ, PC_MFLR, PC_MTLR",
        "} bd_sleigh_pcode_op;",
        "",
        "typedef enum bd_sleigh_fmt {",
        "    FMT_NONE = 0, FMT_R1, FMT_R2, FMT_R3, FMT_IMM, FMT_UIMM,",
        "    FMT_SHAMT, FMT_MEM, FMT_BRANCH, FMT_JUMP, FMT_JALR,",
        "    FMT_CMP_IMM, FMT_CMP_REG",
        "} bd_sleigh_fmt;",
        "#endif",
        "",
    ]

    for fname, (lo, hi, is_signed) in sorted(tokens.items()):
        w = hi - lo + 1
        m_hex = (1 << w) - 1
        if is_signed:
            sign_bit = 1 << (w - 1)
            out.append(
                f"static inline int32_t bd_{prefix}_f_{fname}(uint32_t w) "
                f"{{ uint32_t v = (w >> {lo}u) & 0x{m_hex:x}u; return (int32_t)((v ^ 0x{sign_bit:x}u) - 0x{sign_bit:x}u); }}"
            )
        else:
            out.append(
                f"static inline uint32_t bd_{prefix}_f_{fname}(uint32_t w) "
                f"{{ return (w >> {lo}u) & 0x{m_hex:x}u; }}"
            )

    out.extend([
        "",
        f"typedef struct bd_{prefix}_rule {{",
        "    uint32_t mask;",
        "    uint32_t match;",
        "    uint16_t pcode_op;",
        "    uint16_t fmt;",
        "    const char *mnem;",
        f"}} bd_{prefix}_rule;",
        "",
        f"static const bd_{prefix}_rule BD_{up}_RULES[{len(rules)}] = {{",
    ])
    for r in rules:
        comment = f" // {r['pcode']}" if r["pcode"] else ""
        out.append(
            f"    {{ 0x{r['mask']:08x}u, 0x{r['val']:08x}u, {r['pop']}, {r['fmt']}, \"{r['mnem']}\" }},{comment}"
        )
    out.extend([
        "};",
        "",
        f"static inline const bd_{prefix}_rule *bd_{prefix}_decode_rule(uint32_t word) {{",
        f"    for (size_t i = 0; i < {len(rules)}u; i++) {{",
        f"        if ((word & BD_{up}_RULES[i].mask) == BD_{up}_RULES[i].match) return &BD_{up}_RULES[i];",
        "    }",
        "    return NULL;",
        "}",
        "",
        f"static inline const char *bd_{prefix}_decode_mnem(uint32_t word) {{",
        f"    const bd_{prefix}_rule *r = bd_{prefix}_decode_rule(word);",
        "    return r ? r->mnem : NULL;",
        "}",
        "",
        f"#endif // BD_SLEIGH_{up}_H",
        "",
    ])
    return "\n".join(out)


def main():
    if len(sys.argv) != 4:
        print(f"usage: {sys.argv[0]} <spec.slaspec> <prefix> <out.h>", file=sys.stderr)
        sys.exit(2)
    spec_path, prefix, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(spec_path, "r", encoding="utf-8") as f:
        src = f.read()
    header = compile_slaspec(src, prefix)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(header)
    print(f"sleigh_compile: {spec_path} -> {out_path} ({len(header)} bytes)")


if __name__ == "__main__":
    main()
