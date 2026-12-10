#!/usr/bin/env python3
"""IDAPython 9.5+ script: locate candidate VM protector sections, VMEnter stubs,
indirect dispatchers, and pointer/RVA handler tables (heuristics, not proof).

Headless usage (IDA 9.5):
    idat.exe -A -S"ida_find_dispatcher.py --out report.json" target.exe

Interactive / ida-pro-mcp:
    File -> Script file... (or import and call analyze(top_n=15)).
"""

from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter, defaultdict

import ida_auto
import ida_bytes
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_nalt
import ida_name
import ida_pro
import ida_segment
import ida_ua
import idautils
import idc

BADADDR = ida_idaapi.BADADDR


def _get_seg_by_idx(idx: int):
    info_cls = getattr(ida_segment, "segment_info_t", None)
    fn = getattr(ida_segment, "get_segment_info_by_num", None)
    if info_cls is not None and fn is not None:
        info = info_cls()
        return info if fn(info, idx) else None
    return ida_segment.getnseg(idx)


def _get_seg_perm(seg) -> int:
    return seg.get_perm() if hasattr(seg, "get_perm") else seg.perm


def _get_seg_type(ea: int) -> int:
    info_cls = getattr(ida_segment, "segment_info_t", None)
    fn = getattr(ida_segment, "get_segment_info", None)
    if info_cls is not None and fn is not None:
        info = info_cls()
        if fn(info, ea):
            return info.get_type() if hasattr(info, "get_type") else getattr(info, "type", 0)
        return 0
    s = ida_segment.getseg(ea)
    return s.type if s else 0


def _get_seg_name(ea: int, seg=None) -> str:
    fn = getattr(ida_segment, "get_segment_name", None)
    if fn is not None:
        return fn(ea) or ""
    s = seg if seg is not None else ida_segment.getseg(ea)
    return (ida_segment.get_segm_name(s) or "") if s else "?"

SUSPICIOUS_SEC_RE = re.compile(
    r"^\.?(vmp\d*|themida|winlic|oreans|enigma\d*|vlizer|cv\d*|protect|obsidium|aspack|upx\d*|mpress|petite|securom)$",
    re.I,
)
ROLLING_OPS = {"xor", "add", "sub", "rol", "ror", "bswap", "not", "neg", "inc", "dec"}
FETCH_OPS = {"lodsb", "lodsw", "lodsd", "lodsq", "movzx", "movsx", "movsxd", "mov"}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = float(len(data))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_segments() -> tuple[list[dict], list[tuple[int, int]]]:
    results = []
    exec_ranges: list[tuple[int, int]] = []
    n_segs = ida_segment.get_segm_qty()
    for i in range(n_segs):
        seg = _get_seg_by_idx(i)
        if not seg:
            continue
        name = _get_seg_name(seg.start_ea, seg)
        size = seg.end_ea - seg.start_ea
        perm = _get_seg_perm(seg)
        is_exec = bool(perm & ida_segment.SEGPERM_EXEC)
        is_write = bool(perm & ida_segment.SEGPERM_WRITE)
        is_read = bool(perm & ida_segment.SEGPERM_READ)
        perm_str = ("R" if is_read else "-") + ("W" if is_write else "-") + ("X" if is_exec else "-")
        if is_exec:
            exec_ranges.append((seg.start_ea, seg.end_ea))
        sample_len = min(size, 2 * 1024 * 1024)
        raw = ida_bytes.get_bytes(seg.start_ea, sample_len) or b""
        ent = round(shannon_entropy(raw), 3)
        flags: list[str] = []
        if SUSPICIOUS_SEC_RE.match(name.strip()):
            flags.append("protector-name")
        if ent >= 6.8:
            flags.append("high-entropy")
        if is_exec and is_write:
            flags.append("RWX")
        results.append({
            "name": name,
            "start_ea": hex(seg.start_ea),
            "end_ea": hex(seg.end_ea),
            "size": size,
            "perm": perm_str,
            "entropy": ent,
            "flags": flags,
            "_start": seg.start_ea,
            "_end": seg.end_ea,
            "_susp": bool(flags),
        })
    return results, exec_ranges


def in_ranges(ea: int, ranges: list[tuple[int, int]]) -> bool:
    return any(s <= ea < e for s, e in ranges)


def is_import_thunk(ea: int, insn: ida_ua.insn_t) -> bool:
    op0 = insn.ops[0]
    if op0.type == ida_ua.o_mem:
        if _get_seg_type(op0.addr) == ida_segment.SEG_XTRN:
            return True
        nm = ida_name.get_name(op0.addr) or ""
        if nm.startswith(("__imp_", "_imp_")):
            return True
    return False


def scan_dispatchers_and_vmenters(segs: list[dict], top_n: int = 15) -> tuple[list[dict], list[dict]]:
    dispatchers: list[dict] = []
    push_call_targets: dict[int, list[int]] = defaultdict(list)
    regsave_entries: list[dict] = []

    for seg in segs:
        if "X" not in seg["perm"]:
            continue
        start, end = seg["_start"], seg["_end"]
        is_susp = seg["_susp"]
        # Bound full instruction walk on giant non-suspicious segments to keep runtime snappy.
        walk_end = end if is_susp else min(end, start + 1 * 1024 * 1024)
        ea = start
        recent_mnems: list[tuple[int, str]] = []
        while ea < walk_end and ea != BADADDR:
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
                next_ea = ida_bytes.next_head(ea, walk_end)
                if next_ea <= ea:
                    break
                ea = next_ea
                recent_mnems.clear()
                continue
            insn = ida_ua.insn_t()
            ilen = ida_ua.decode_insn(insn, ea)
            if ilen <= 0:
                ea += 1
                recent_mnems.clear()
                continue
            mnem = insn.get_canon_mnem() or ""
            recent_mnems.append((ea, mnem))
            if len(recent_mnems) > 18:
                recent_mnems.pop(0)

            # Pattern 1: push imm; call/jmp rel -> candidate VMEnter wrapper stub
            if mnem in ("call", "jmp") and insn.ops[0].type in (ida_ua.o_near, ida_ua.o_far):
                if len(recent_mnems) >= 2 and recent_mnems[-2][1] == "push":
                    prev_insn = ida_ua.insn_t()
                    if ida_ua.decode_insn(prev_insn, recent_mnems[-2][0]) > 0 and prev_insn.ops[0].type == ida_ua.o_imm:
                        tgt = insn.ops[0].addr
                        if tgt != ea + ilen:
                            push_call_targets[tgt].append(recent_mnems[-2][0])

            # Pattern 2: pushfq/pushfd followed/surrounded by >= 5 register pushes -> candidate VMEnter prologue
            if mnem in ("pushfq", "pushfd", "pushf"):
                pushes = sum(1 for a, m in recent_mnems if m == "push" and (ea - a) <= 48)
                fwd_ea = ea + ilen
                fwd_limit = min(walk_end, ea + 48)
                while fwd_ea < fwd_limit:
                    fi = ida_ua.insn_t()
                    fl = ida_ua.decode_insn(fi, fwd_ea)
                    if fl <= 0:
                        break
                    if (fi.get_canon_mnem() or "") == "push":
                        pushes += 1
                    fwd_ea += fl
                if pushes >= 5:
                    xref_cnt = sum(1 for _ in idautils.CodeRefsTo(recent_mnems[0][0], False))
                    regsave_entries.append({
                        "ea": hex(ea),
                        "segment": seg["name"],
                        "nearby_pushes": pushes,
                        "window_start_xrefs": xref_cnt,
                        "kind": "pushf+regsave",
                    })

            # Pattern 3: indirect jmp/call (not IAT thunk) or push reg; ret -> candidate dispatcher exit
            is_ind_jmp = (
                mnem == "jmp"
                and insn.ops[0].type in (ida_ua.o_reg, ida_ua.o_phrase, ida_ua.o_displ)
                and not is_import_thunk(ea, insn)
            )
            is_ind_call = (
                is_susp
                and mnem == "call"
                and insn.ops[0].type in (ida_ua.o_reg, ida_ua.o_phrase, ida_ua.o_displ)
                and not is_import_thunk(ea, insn)
            )
            is_push_ret = False
            if mnem in ("retn", "ret") and len(recent_mnems) >= 2 and recent_mnems[-2][1] == "push":
                pi = ida_ua.insn_t()
                if ida_ua.decode_insn(pi, recent_mnems[-2][0]) > 0 and pi.ops[0].type == ida_ua.o_reg:
                    is_push_ret = True

            if is_ind_jmp or is_ind_call or is_push_ret:
                win_mnems = [m for _, m in recent_mnems[:-1]]
                rolling_hits = sum(1 for m in win_mnems if m in ROLLING_OPS)
                fetch_hits = sum(1 for m in win_mnems if m in FETCH_OPS)
                has_scale = insn.ops[0].type in (ida_ua.o_phrase, ida_ua.o_displ) and getattr(insn.ops[0], "specflag1", 0) != 0
                xref_to = sum(1 for _ in idautils.CodeRefsTo(recent_mnems[0][0], False))
                score = (
                    (3 if is_susp else 0)
                    + (2 if has_scale else 0)
                    + (2 if is_push_ret else 1)
                    + min(rolling_hits, 4)
                    + min(fetch_hits, 3)
                    + min(xref_to, 5)
                )
                if score >= 5:
                    dis = idc.generate_disasm_line(ea, 0) or mnem
                    kind = "push-ret" if is_push_ret else ("indirect-call" if is_ind_call else "indirect-jmp")
                    dispatchers.append({
                        "ea": hex(ea),
                        "segment": seg["name"],
                        "disasm": dis,
                        "kind": kind,
                        "score": score,
                        "rolling_ops_win": rolling_hits,
                        "fetch_ops_win": fetch_hits,
                        "indexed_mem": has_scale,
                    })

            next_ea = ida_bytes.next_head(ea, walk_end)
            ea = next_ea if next_ea > ea else ea + ilen

    vmenters = list(regsave_entries)
    for tgt, callers in sorted(push_call_targets.items(), key=lambda kv: len(kv[1]), reverse=True)[:top_n]:
        if len(callers) >= 2:
            sname = _get_seg_name(tgt)
            vmenters.append({
                "ea": hex(tgt),
                "segment": sname,
                "caller_count": len(callers),
                "sample_callers": [hex(c) for c in callers[:5]],
                "kind": "push-imm+branch-fanin",
            })

    dispatchers.sort(key=lambda d: d["score"], reverse=True)
    return dispatchers[:top_n], vmenters[:top_n]


def scan_handler_tables(segs: list[dict], exec_ranges: list[tuple[int, int]], is_64: bool, min_entries: int = 8, top_n: int = 12) -> list[dict]:
    img_base = ida_nalt.get_imagebase()
    ptr_size = 8 if is_64 else 4
    tables: list[dict] = []

    for seg in segs:
        seg_len = seg["_end"] - seg["_start"]
        if seg_len < min_entries * ptr_size or seg_len > 8 * 1024 * 1024:
            continue
        raw = ida_bytes.get_bytes(seg["_start"], seg_len)
        if not raw:
            continue
        for stride, mode in ((ptr_size, "abs-ptr"), (4, "rva32")) if is_64 else ((4, "abs-ptr"),):
            run_start = None
            run_vals: list[int] = []
            for off in range(0, len(raw) - stride + 1, stride):
                val = int.from_bytes(raw[off : off + stride], "little", signed=False)
                target = (img_base + val) if mode == "rva32" else val
                if val != 0 and in_ranges(target, exec_ranges):
                    if run_start is None:
                        run_start = seg["_start"] + off
                    run_vals.append(target)
                else:
                    if run_start is not None and len(run_vals) >= min_entries and len(set(run_vals)) >= min(4, min_entries):
                        tables.append({
                            "ea": hex(run_start),
                            "segment": seg["name"],
                            "mode": mode,
                            "entries": len(run_vals),
                            "unique_targets": len(set(run_vals)),
                            "sample_targets": [hex(x) for x in run_vals[:4]],
                            "in_suspicious_seg": seg["_susp"],
                        })
                    run_start = None
                    run_vals = []
            if run_start is not None and len(run_vals) >= min_entries and len(set(run_vals)) >= min(4, min_entries):
                tables.append({
                    "ea": hex(run_start),
                    "segment": seg["name"],
                    "mode": mode,
                    "entries": len(run_vals),
                    "unique_targets": len(set(run_vals)),
                    "sample_targets": [hex(x) for x in run_vals[:4]],
                    "in_suspicious_seg": seg["_susp"],
                })

    tables.sort(key=lambda t: (t["in_suspicious_seg"], t["unique_targets"], t["entries"]), reverse=True)
    return tables[:top_n]


def analyze(top_n: int = 15, min_table: int = 8) -> dict:
    ida_auto.auto_wait()
    is_64 = bool(ida_ida.inf_is_64bit())
    proc = ida_ida.inf_get_procname()
    segs, exec_ranges = scan_segments()
    dispatchers, vmenters = scan_dispatchers_and_vmenters(segs, top_n=top_n)
    tables = scan_handler_tables(segs, exec_ranges, is_64=is_64, min_entries=min_table, top_n=top_n)
    public_segs = [{k: v for k, v in s.items() if not k.startswith("_")} for s in segs]
    return {
        "ida_version": ida_kernwin.get_kernel_version(),
        "input_file": idc.get_input_file_path(),
        "processor": proc,
        "bits": 64 if is_64 else 32,
        "min_ea": hex(ida_ida.inf_get_min_ea()),
        "max_ea": hex(ida_ida.inf_get_max_ea()),
        "note": "Heuristic static candidates only; verify dynamically via trace/breakpoint.",
        "segments": public_segs,
        "vmenter_candidates": vmenters,
        "dispatcher_candidates": dispatchers,
        "handler_table_candidates": tables,
    }


def _parse_out_arg(argv: list[str]) -> str | None:
    for i, tok in enumerate(argv):
        if tok == "--out" and i + 1 < len(argv):
            return argv[i + 1]
        if tok.startswith("--out="):
            return tok.split("=", 1)[1]
    return None


def main() -> None:
    argv = list(idc.ARGV) if hasattr(idc, "ARGV") else sys.argv
    out_path = _parse_out_arg(argv[1:])
    report = analyze()
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"[ida_find_dispatcher] wrote {out_path}")
    print(
        f"[ida_find_dispatcher] IDA {report['ida_version']} | {report['processor']} {report['bits']}-bit | "
        f"segs={len(report['segments'])} vmenters={len(report['vmenter_candidates'])} "
        f"dispatchers={len(report['dispatcher_candidates'])} tables={len(report['handler_table_candidates'])}"
    )
    for d in report["dispatcher_candidates"][:8]:
        print(f"  DISP score={d['score']:2d} {d['ea']} ({d['segment']}): {d['disasm']} [{d['kind']}]")
    for t in report["handler_table_candidates"][:5]:
        print(f"  TBL  n={t['entries']:3d} uniq={t['unique_targets']:3d} {t['ea']} ({t['segment']}, {t['mode']})")
    if getattr(ida_kernwin.cvar, "batch", False):
        ida_pro.qexit(0)


if __name__ == "__main__":
    main()
