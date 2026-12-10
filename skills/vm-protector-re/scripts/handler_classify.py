#!/usr/bin/env python3
"""Segment a VM instruction trace into handler invocations and emit candidate classifications.

Accepts:
  - csv   : idx,rip,disasm[,rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp,...] (from x64dbg_trace_vm.txt)
  - text  : 0x140004010: movzx eax, byte ptr [rsi]
  - jsonl : {"rip": "0x140004010", "disasm": "movzx eax, byte ptr [rsi]", "bytes": "0fb606"}
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

TEXT_LINE_RE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]+)\s*[:|\t ]\s*(.+?)\s*$")
MEM_REG_RE = re.compile(r"\[([re]?[a-d]x|[re]?[sb]p|[re]?[sd]i|r(?:[89]|1[0-5]))(?:\s*([+-])\s*(?:0x)?([0-9a-fA-F]+))?\]", re.I)
IMM_RE = re.compile(r",\s*(?:0x[0-9a-fA-F]+|-?\d+)\s*$")
IND_BRANCH_RE = re.compile(r"^(?:(?:jmp|call)\s+(?:[re]?[a-z0-9]+|qword|dword|\[)|ret[n]?\b)", re.I)


def parse_ea(val: str | int) -> int:
    if isinstance(val, int):
        return val
    return int(str(val).strip(), 16) if str(val).strip().lower().startswith("0x") else int(str(val).strip(), 16)


def load_trace(path: Path, fmt: str) -> list[dict]:
    if fmt == "auto":
        suf = path.suffix.lower()
        fmt = "jsonl" if suf == ".jsonl" else ("csv" if suf == ".csv" else "text")
    rows: list[dict] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        if fmt == "jsonl":
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                rows.append({"rip": parse_ea(obj["rip"]), "disasm": obj["disasm"].strip(), "bytes": obj.get("bytes", "")})
        elif fmt == "csv":
            reader = csv.reader(fh)
            for parts in reader:
                if len(parts) < 3 or parts[1].strip().lower() in ("rip", "eip", "cip"):
                    continue
                try:
                    ea = parse_ea(parts[1])
                except ValueError:
                    continue
                rows.append({"rip": ea, "disasm": parts[2].strip(), "bytes": ""})
        else:
            for line in fh:
                m = TEXT_LINE_RE.match(line)
                if m:
                    rows.append({"rip": int(m.group(1), 16), "disasm": m.group(2).strip(), "bytes": ""})
    return rows


def detect_boundaries(rows: list[dict], dispatcher_ea: int | None, min_hits: int) -> set[int]:
    if dispatcher_ea is not None:
        return {dispatcher_ea}
    counts: Counter[int] = Counter()
    for r in rows:
        if IND_BRANCH_RE.match(r["disasm"]):
            counts[r["rip"]] += 1
    return {ea for ea, cnt in counts.items() if cnt >= min_hits}


def split_handlers(rows: list[dict], boundaries: set[int], split_before: bool) -> list[list[dict]]:
    slices: list[list[dict]] = []
    cur: list[dict] = []
    for r in rows:
        hit = r["rip"] in boundaries
        if hit and split_before:
            if cur:
                slices.append(cur)
            cur = [r]
        else:
            cur.append(r)
            if hit:
                slices.append(cur)
                cur = []
    if cur:
        slices.append(cur)
    return slices


def infer_vm_regs(rows: list[dict]) -> dict[str, list[tuple[str, int]]]:
    mem_base_loads: Counter[str] = Counter()
    mem_base_stores: Counter[str] = Counter()
    step_regs: Counter[str] = Counter()
    for r in rows:
        dis = r["disasm"].lower()
        mnem = dis.split()[0] if dis else ""
        ops = dis[len(mnem):].strip()
        parts = [p.strip() for p in ops.split(",")]
        if mnem in ("lodsb", "lodsw", "lodsd", "lodsq"):
            step_regs["rsi"] += 2
            mem_base_loads["rsi"] += 1
            continue
        if len(parts) == 2:
            dst, src = parts
            if md := MEM_REG_RE.search(dst):
                mem_base_stores[md.group(1).lower()] += 1
            if ms := MEM_REG_RE.search(src):
                if mnem != "lea":
                    mem_base_loads[ms.group(1).lower()] += 1
            if mnem in ("add", "sub") and re.fullmatch(r"[re]?[a-z0-9]+", dst) and IMM_RE.search(dis):
                if dst not in ("rsp", "esp"):
                    step_regs[dst] += 1
        elif mnem in ("inc", "dec") and parts:
            step_regs[parts[0]] += 1
    return {
        "stepped_ptr_candidates_vIP_or_vSP": step_regs.most_common(5),
        "mem_load_bases": mem_base_loads.most_common(5),
        "mem_store_bases": mem_base_stores.most_common(5),
    }


def classify_body(insns: list[dict], dispatch_eas: set[int]) -> tuple[str, str]:
    mnems: list[str] = []
    texts: list[str] = []
    for ins in insns:
        if ins["rip"] in dispatch_eas and len(insns) > 1:
            continue
        d = ins["disasm"].lower()
        texts.append(d)
        mnems.append(d.split()[0] if d else "")
    mset = set(mnems)
    n_push = mnems.count("push")
    n_pop = mnems.count("pop")

    if ("pushfq" in mset or "pushfd" in mset) and n_push >= 5:
        return "VM_ENTER", f"pushf + {n_push} pushes"
    if ("popfq" in mset or "popfd" in mset) and n_pop >= 5:
        return "VM_EXIT", f"popf + {n_pop} pops"
    if len(insns) <= 4 and any(ins["rip"] in dispatch_eas for ins in insns):
        return "DISPATCH", "fetch/jump stub"
    if "not" in mset and "and" in mset:
        return "VNAND_OR_VNOR", "contains NOT + AND (De Morgan universal gate)"
    if "not" in mset and "or" in mset:
        return "VNOR_OR_VNAND", "contains NOT + OR (De Morgan universal gate)"
    if "imul" in mset or "mul" in mset or "idiv" in mset or "div" in mset:
        return "VMUL_DIV", "multiply/divide op"
    if mset & {"shl", "shr", "sar", "sal", "rol", "ror", "shld", "shrd"}:
        return "VSHIFT_ROT", "shift/rotate op"
    if "xor" in mset and any(re.search(r"xor\s+\w+,\s*(?:\w+|\[)", t) and not re.match(r"xor\s+(\w+),\s*\1\b", t) for t in texts):
        return "VXOR", "non-zeroing XOR"
    if "sub" in mset and any("sub " in t and not re.match(r"sub\s+(?:rsp|esp|rbp|ebp|rsi|esi),\s*(?:0x)?[1248]\b", t) for t in texts):
        return "VSUB", "non-step SUB"
    if "add" in mset and any("add " in t and not re.match(r"add\s+(?:rsp|esp|rbp|ebp|rsi|esi),\s*(?:0x)?[1248]\b", t) for t in texts):
        return "VADD", "non-step ADD"
    if "and" in mset:
        return "VAND", "bitwise AND"
    if "or" in mset:
        return "VOR", "bitwise OR"
    if "cmp" in mset or "test" in mset or "cmov" in " ".join(mnems):
        return "VCMP_VJCC", "compare/conditional select"
    if any(t.startswith(("mov", "movzx", "movsx")) and "[" in t.split(",")[0] for t in texts if "," in t):
        if any(t.startswith(("mov", "movzx", "movsx")) and "[" in t.split(",")[1] for t in texts if "," in t):
            return "VMEM_OR_STACK_XFER", "mem load + mem store"
        return "VSTORE", "memory store dominant"
    if any(t.startswith(("mov", "movzx", "movsx")) and "[" in t.split(",")[1] for t in texts if "," in t):
        return "VLOAD", "memory load dominant"
    return "UNKNOWN", f"mnems={','.join(mnems[:6])}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Classify VM handler invocations from an instruction trace.")
    ap.add_argument("trace", type=Path, help="Input trace file (csv/text/jsonl)")
    ap.add_argument("--format", choices=["auto", "csv", "text", "jsonl"], default="auto")
    ap.add_argument("--dispatcher", default=None, help="Explicit dispatcher/branch VA (hex, e.g. 0x140004020)")
    ap.add_argument("--split-before", action="store_true", help="Start a new handler slice before boundary VA (use with central dispatcher entry)")
    ap.add_argument("--min-hits", type=int, default=3, help="Auto-detect indirect branch boundary frequency threshold")
    ap.add_argument("--top", type=int, default=25, help="Max handler entries to print")
    ap.add_argument("--json-out", type=Path, default=None, help="Write structured summary JSON")
    args = ap.parse_args()

    rows = load_trace(args.trace, args.format)
    if not rows:
        print("ERROR: 0 trace instructions parsed.")
        return 1
    disp_ea = parse_ea(args.dispatcher) if args.dispatcher else None
    boundaries = detect_boundaries(rows, disp_ea, args.min_hits)
    slices = split_handlers(rows, boundaries, split_before=args.split_before)

    grouped: dict[int, list[list[dict]]] = defaultdict(list)
    for sl in slices:
        grouped[sl[0]["rip"]].append(sl)

    summary_rows = []
    for entry_ea, insts in sorted(grouped.items(), key=lambda kv: len(kv[1]), reverse=True):
        rep = insts[0]
        tag, reason = classify_body(rep, boundaries)
        avg_len = round(sum(len(x) for x in insts) / len(insts), 1)
        summary_rows.append({
            "entry_ea": hex(entry_ea),
            "hits": len(insts),
            "avg_insns": avg_len,
            "candidate_tag": tag,
            "reason": reason,
            "first_insn": rep[0]["disasm"],
            "last_insn": rep[-1]["disasm"],
        })

    reg_hints = infer_vm_regs(rows)
    report = {
        "trace_file": str(args.trace),
        "total_insns": len(rows),
        "boundary_eas": [hex(x) for x in sorted(boundaries)],
        "total_slices": len(slices),
        "unique_entries": len(grouped),
        "register_hints": reg_hints,
        "note": "Candidate heuristic labels only; confirm handler semantics via symbolic simplification or manual disassembly.",
        "handlers": summary_rows,
    }

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Trace: {args.trace.name} | insns={len(rows)} | slices={len(slices)} | unique_handlers={len(grouped)}")
    print(f"Boundaries: {', '.join(report['boundary_eas'][:6]) or '(none)'}")
    print(f"Stepped ptr candidates (vIP/vSP): {reg_hints['stepped_ptr_candidates_vIP_or_vSP']}")
    print(f"{'ENTRY_EA':14s} {'HITS':>5s} {'LEN':>5s}  {'CANDIDATE_TAG':18s}  REASON")
    for h in summary_rows[: args.top]:
        print(f"{h['entry_ea']:14s} {h['hits']:5d} {h['avg_insns']:5.1f}  {h['candidate_tag']:18s}  {h['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
