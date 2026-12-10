#!/usr/bin/env python3
"""Reusable offline PE triage, x64/x86 xref, .pdata-bounded disasm, and hex dump helper."""
import argparse
import hashlib
import math
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import zipfile
import pefile

SUSP_KW = (
    "socket", "connect", "http", "internet", "wininet", "winhttp", "url",
    "regset", "regcreate", "regopen", "createprocess", "shellexec", "winexec",
    "writefile", "deletefile", "createfile", "virtualalloc", "virtualprotect",
    "writeprocess", "openprocess", "createremotethread", "isdebuggerpresent",
    "checkremotedebugger", "ntqueryinformationprocess", "ntsetinformationthread",
    "loadlibrary", "getprocaddress", "crypt", "bcrypt", "outputdebugstring",
    "addvectoredexceptionhandler", "setunhandledexceptionfilter",
)
STR_PAT = re.compile(
    r"flag|cmo\{|pass|key|serial|license|correct|wrong|invalid|valid|grant|denied|"
    r"good|fail|enter|input|secret|hidden|congrat|win|try again|base64|xor|decrypt|"
    r"debug|patch|crack|nope|success|error|usage",
    re.I,
)
NOISE_KW = (
    "basic_", "locale", "facet", "ctype", "numpunct", "time_", "money_", "collate",
    "messages", "codecvt", "iostream", "streambuf", "std::", "__gnu", "key_comp",
    "keyboard", "keyword", "debug_", "invalid argument", "mingw", "format error:",
)


def entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    cnt = [0] * 256
    for b in buf:
        cnt[b] += 1
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in cnt if c)


def load_pdata(pe: pefile.PE) -> list[tuple[int, int]]:
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".pdata":
            raw = s.get_data()
            out = []
            for i in range(0, len(raw) - 11, 12):
                b, e = struct.unpack_from("<II", raw, i)
                if b and e > b:
                    out.append((b, e))
            return out
    return []


def find_func(funcs: list[tuple[int, int]], rva: int):
    for b, e in funcs:
        if b <= rva < e:
            return (b, e)
    # Tiny C registers .pdata BeginAddress right after the function prologue (~8-24 bytes)
    for b, e in funcs:
        if 0 < b - rva <= 0x18:
            return (rva, e)
    return None


def build_iat(pe: pefile.PE) -> dict[int, str]:
    ib = pe.OPTIONAL_HEADER.ImageBase
    out = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode(errors="replace")
        for imp in entry.imports:
            nm = imp.name.decode(errors="replace") if imp.name else f"ord_{imp.ordinal}"
            out[imp.address - ib] = f"{dll}!{nm}"
    return out


def peek_str(pe: pefile.PE, data: bytes, rva: int, limit: int = 200):
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return None
    if off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + 64)
    if end <= off:
        return None
    chunk = data[off:end]
    if len(chunk) >= 2 and all(0x20 <= b <= 0x7E or b in (9, 10, 13) for b in chunk):
        txt = chunk.decode("ascii")
        if len(txt) > 72:
            txt = txt[:72] + "..."
        return repr(txt)
    return None


def cmd_triage(args):
    p = pathlib.Path(args.file)
    data = p.read_bytes()
    pe = pefile.PE(data=data)
    ib = pe.OPTIONAL_HEADER.ImageBase
    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    print(f"file={p.name} size={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
    print(f"arch={'x64' if is64 else 'x86'} machine={hex(pe.FILE_HEADER.Machine)} ib={hex(ib)} ep_rva={hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)} subsys={pe.OPTIONAL_HEADER.Subsystem}")
    print("sections:")
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode(errors="replace")
        print(f"  {nm:8s} rva=0x{s.VirtualAddress:x} vsz=0x{s.Misc_VirtualSize:x} raw=0x{s.PointerToRawData:x} rsz=0x{s.SizeOfRawData:x} ch=0x{s.Characteristics:x} ent={entropy(s.get_data()):.2f}")

    tls = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]]
    print(f"tls: rva=0x{tls.VirtualAddress:x} sz=0x{tls.Size:x}")
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks:
        cb_rva = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks - ib
        try:
            off = pe.get_offset_from_rva(cb_rva)
            fmt, step = ("<Q", 8) if is64 else ("<I", 4)
            for i in range(16):
                va = struct.unpack_from(fmt, data, off + i * step)[0]
                if va == 0:
                    break
                print(f"  cb[{i}] rva=0x{va - ib:x}")
        except Exception as e:
            print(f"  tls read err: {e}")

    flagged = []
    non_sys = []
    print("imports:")
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode(errors="replace")
        dl = dll.lower()
        if any(dl.startswith(k) for k in ("libstdc++", "libgcc", "libwinpthread")):
            non_sys.append(dll)
        names = [imp.name.decode(errors="replace") if imp.name else f"ord_{imp.ordinal}" for imp in entry.imports]
        preview = ", ".join(names[:12]) + (" ..." if len(names) > 12 else "")
        print(f"  {dll} ({len(names)}): {preview}")
        for nm in names:
            if any(k in nm.lower() for k in SUSP_KW):
                flagged.append(f"{dll}!{nm}")
    print(f"flagged_imports ({len(flagged)}): {flagged}")
    if non_sys:
        print(f"non_system_runtime_dlls: {non_sys}")
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        syms = [e.name.decode(errors="replace") if e.name else f"ord_{e.ordinal}" for e in pe.DIRECTORY_ENTRY_EXPORT.symbols]
        print(f"exports ({len(syms)}): {syms[:20]}")

    clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
    if clr.VirtualAddress:
        print(f"dotnet_clr: rva=0x{clr.VirtualAddress:x} sz=0x{clr.Size:x}")

    ov = pe.get_overlay_data_start_offset()
    if ov is not None and ov < len(data):
        ovd = data[ov:]
        prev = ovd[:32]
        prev_txt = prev.decode("ascii") if all(0x20 <= b <= 0x7E for b in prev) else prev.hex()
        print(f"overlay: off=0x{ov:x} len={len(ovd)} ent={entropy(ovd):.2f} head={prev_txt!r}")

    try:
        r = subprocess.run(["diec", "-b", str(p)], capture_output=True, text=True, timeout=10)
        print("diec:", " | ".join(line.strip() for line in r.stdout.splitlines() if line.strip()))
    except Exception as e:
        print(f"diec: err ({e})")

    if args.include_text:
        ranges = [(0, data)]
    else:
        ranges = [
            (s.PointerToRawData, data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
            for s in pe.sections
            if not (s.Characteristics & 0x20000000) and s.SizeOfRawData > 0
        ]
    asc, u16 = [], []
    for base, chunk in ranges:
        asc.extend((base + m.start(), m.group().decode("ascii")) for m in re.finditer(rb"[\x20-\x7e]{4,}", chunk))
        u16.extend((base + m.start(), m.group().decode("utf-16le")) for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", chunk))
    scope = "full-file" if args.include_text else "non-exec"
    print(f"strings_total ({scope}): ascii={len(asc)} utf16le={len(u16)}")
    shown = 0
    for kind, items in (("A", asc), ("U", u16)):
        for off, s in items:
            if args.all_strings or (STR_PAT.search(s) and len(s) < 180 and not any(k in s.lower() for k in NOISE_KW)):
                try:
                    rva = hex(pe.get_rva_from_offset(off))
                except Exception:
                    rva = "raw"
                print(f"  {kind} off=0x{off:x} rva={rva}: {s!r}")
                shown += 1
                if shown >= args.max_strings:
                    print(f"  ... (capped display at {args.max_strings}; pass --max-strings to inspect more)")
                    return


def disasm_range(pe: pefile.PE, data: bytes, start_rva: int, size: int, max_insns: int = 260):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    ib = pe.OPTIONAL_HEADER.ImageBase
    iat = build_iat(pe)
    off = pe.get_offset_from_rva(start_rva)
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    count = 0
    for ins in md.disasm(data[off:off + size], start_rva):
        note = ""
        if is64 and "rip " in ins.op_str:
            expr = ins.op_str.split("rip ")[1].split("]")[0].replace(" ", "")
            try:
                tgt = ins.address + ins.size + int(expr, 16)
                if tgt in iat:
                    note = f" ; {iat[tgt]}"
                else:
                    ps = peek_str(pe, data, tgt)
                    note = f" ; {ps}" if ps else f" ; rva=0x{tgt:x}"
            except Exception:
                pass
        elif not is64:
            for m in re.finditer(r"0x([0-9a-fA-F]{6,8})", ins.op_str):
                va = int(m.group(1), 16)
                rva = va - ib
                if rva in iat:
                    note = f" ; {iat[rva]}"
                elif 0 < rva < pe.OPTIONAL_HEADER.SizeOfImage:
                    ps = peek_str(pe, data, rva)
                    if ps:
                        note = f" ; {ps}"
        print(f"0x{ins.address:x}: {ins.mnemonic:7s} {ins.op_str}{note}")
        count += 1
        if count >= max_insns:
            print(f"... (capped at {max_insns} insns; pass --max-insns to show more)")
            break


def find_xrefs(pe: pefile.PE, data: bytes, target_rvas: set[int]) -> list[tuple[int, int]]:
    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    ib = pe.OPTIONAL_HEADER.ImageBase
    hits = []
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):
            continue
        td = s.get_data()
        tva = s.VirtualAddress
        if is64:
            for i in range(len(td) - 6):
                b0, b1 = td[i], td[i + 1]
                # RIP-relative LEA/MOV/CMP/TEST/CALL/JMP (ModRM mod=00, rm=101)
                if b0 in (0x8D, 0x8B, 0x89, 0x3B, 0x39, 0xFF) and (b1 & 0xC7) == 0x05:
                    disp = struct.unpack_from("<i", td, i + 2)[0]
                    tgt = tva + i + 6 + disp
                    if tgt in target_rvas:
                        addr = tva + (i - 1 if i > 0 and 0x40 <= td[i - 1] <= 0x4F else i)
                        hits.append((addr, tgt))
        else:
            for tr in target_rvas:
                needle = struct.pack("<I", ib + tr)
                pos = 0
                while True:
                    idx = td.find(needle, pos)
                    if idx == -1:
                        break
                    hits.append((tva + idx, tr))
                    pos = idx + 1
    return sorted(set(hits))


def cmd_xref(args):
    data = pathlib.Path(args.file).read_bytes()
    pe = pefile.PE(data=data)
    targets = set()
    raw_rvas = set()
    if args.query.lower().startswith("0x"):
        targets.add(int(args.query, 16))
    else:
        needle = args.query.encode("ascii")
        needle_u16 = args.query.encode("utf-16le")
        for pat in (needle, needle_u16):
            pos = 0
            while True:
                idx = data.find(pat, pos)
                if idx == -1:
                    break
                # Walk back within printable text only so non-NUL blobs (e.g. Rust slices) don't bleed into jump tables
                try:
                    rva = pe.get_rva_from_offset(idx)
                    raw_rvas.add(rva)
                    targets.add(rva)
                    step = 1 if pat is needle else 2
                    start = idx
                    while start >= step and idx - start < 256:
                        ch = data[start - step:start]
                        if step == 1:
                            b = ch[0]
                            if not (0x20 <= b <= 0x7E or b in (9, 10, 13)):
                                break
                        else:
                            if ch[1] != 0 or not (0x20 <= ch[0] <= 0x7E or ch[0] in (9, 10, 13)):
                                break
                        start -= step
                    targets.add(pe.get_rva_from_offset(start))
                except Exception:
                    pass
                pos = idx + 1
    print("target_rvas:", [hex(x) for x in sorted(targets)])
    funcs = load_pdata(pe)
    hits = find_xrefs(pe, data, targets)
    if not hits and raw_rvas:
        win = {r - d for r in raw_rvas for d in range(1, 0x41) if r >= d}
        hits = find_xrefs(pe, data, win)
        if hits:
            print("note: matched via non-NUL slice prefix window [rva-0x40, rva)")
    seen_funcs = []
    for addr, tgt in hits:
        fn = find_func(funcs, addr)
        print(f"  xref 0x{addr:x} -> 0x{tgt:x} func={tuple(hex(x) for x in fn) if fn else None}")
        if fn and fn not in seen_funcs:
            seen_funcs.append(fn)
    if args.dis:
        if seen_funcs:
            for b, e in seen_funcs[:args.max_funcs]:
                print(f"=== caller 0x{b:x}..0x{e:x} (len=0x{e - b:x}) ===")
                disasm_range(pe, data, b, e - b, args.max_insns)
        elif hits:
            print("note: no .pdata bounds; showing linear window around first hit(s)")
            for addr, _ in hits[:args.max_funcs]:
                start = max(0x1000, addr - 0x40)
                print(f"=== window 0x{start:x}..0x{start + 0x180:x} ===")
                disasm_range(pe, data, start, 0x180, args.max_insns)


def cmd_dis(args):
    data = pathlib.Path(args.file).read_bytes()
    pe = pefile.PE(data=data)
    rva = int(args.rva, 16)
    funcs = load_pdata(pe)
    fn = find_func(funcs, rva)
    if args.size:
        size = int(args.size, 0)
        start = rva
    elif fn:
        start, end = fn
        size = end - start
    else:
        start, size = rva, 0x180
    print(f"=== dis 0x{start:x}..0x{start + size:x} (len=0x{size:x}) ===")
    disasm_range(pe, data, start, size, args.max_insns)


def cmd_hex(args):
    data = pathlib.Path(args.file).read_bytes()
    pe = pefile.PE(data=data)
    rva = int(args.rva, 16)
    n = int(args.length, 0)
    off = pe.get_offset_from_rva(rva)
    buf = data[off:off + n]
    print(f"rva=0x{rva:x} off=0x{off:x} len={len(buf)}")
    for i in range(0, len(buf), 16):
        chunk = buf[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        print(f"0x{rva + i:06x}: {hx:<47s}  {asc}")
    if args.u32:
        cnt = len(buf) // 4
        print("u32:", list(struct.unpack_from(f"<{cnt}I", buf)))


def cmd_find_dlls(args):
    need = [d.lower() for d in args.dlls]
    roots = [r"C:\Program Files\Git\ucrt64\bin", r"C:\Program Files\Git\mingw64\bin", r"C:\msys64", r"C:\mingw64", r"C:\Program Files"]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d.lower() not in (".git", "node_modules", "cache", "temp")]
            low = {f.lower() for f in fns}
            if all(d in low for d in need):
                print(dp)
                if not args.all:
                    return


def cmd_unpack(args):
    src = pathlib.Path(args.archive).resolve()
    out_dir = pathlib.Path(args.out).resolve() if args.out else src.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    seven = shutil.which("7z") or (r"C:\Program Files\7-Zip\7z.exe" if os.path.exists(r"C:\Program Files\7-Zip\7z.exe") else None)
    passwords = list(args.password or ["crackmes.one", "crackmes.de", ""])
    seen = set()
    queue = [src]
    while queue:
        cur = queue.pop(0)
        if cur in seen or not cur.is_file():
            continue
        seen.add(cur)
        before = set(out_dir.rglob("*"))
        ok = False
        if seven:
            for pw in passwords:
                r = subprocess.run([seven, "x", "-y", f"-p{pw}", f"-o{out_dir}", str(cur)], capture_output=True, text=True)
                if r.returncode == 0:
                    ok = True
                    print(f"unpacked {cur.name} via 7z (pw={pw!r})")
                    break
        if not ok and cur.suffix.lower() == ".zip":
            with zipfile.ZipFile(cur) as zf:
                for pw in passwords:
                    try:
                        zf.extractall(out_dir, pwd=pw.encode() if pw else None)
                        ok = True
                        print(f"unpacked {cur.name} via zipfile (pw={pw!r})")
                        break
                    except Exception:
                        pass
        if not ok:
            print(f"FAILED to unpack {cur.name}")
            continue
        for nf in sorted(set(out_dir.rglob("*")) - before):
            if nf.is_file() and nf.suffix.lower() in (".zip", ".7z", ".rar") and nf not in seen:
                queue.append(nf)
    for f in sorted(out_dir.rglob("*")):
        if f.is_file() and f != src:
            print(f"  {f.relative_to(out_dir)} ({f.stat().st_size} B)")


def cmd_dump_all(args):
    data = pathlib.Path(args.file).read_bytes()
    pe = pefile.PE(data=data)
    funcs = load_pdata(pe)
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    old_stdout = sys.stdout
    sys.stdout = out
    try:
        if funcs:
            print(f"funcs ({len(funcs)}):", [(hex(b), hex(e)) for b, e in funcs])
            for b, e in funcs:
                if args.max_rva and b >= int(args.max_rva, 16):
                    continue
                print(f"=== 0x{b:x}..0x{e:x} (len=0x{e - b:x}) ===")
                disasm_range(pe, data, b, e - b, args.max_insns)
        else:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
            ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
            md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
            for s in pe.sections:
                if s.Characteristics & 0x20000000:
                    nm = s.Name.rstrip(b"\x00").decode(errors="replace")
                    sz = s.Misc_VirtualSize or s.SizeOfRawData
                    start = s.VirtualAddress
                    off = pe.get_offset_from_rva(start)
                    head_cnt = sum(1 for _ in zip(range(8), md.disasm(data[off:off + min(sz, 64)], start)))
                    note = "no .pdata"
                    if head_cnt < 8 and start < ep < start + sz:
                        sz = (start + sz) - ep
                        start = ep
                        note = f"no .pdata; non-code head, pivoted to ep=0x{ep:x}"
                    print(f"=== linear {nm} 0x{start:x}..0x{start + sz:x} ({note}) ===")
                    disasm_range(pe, data, start, sz, max(args.max_insns, 10000))
    finally:
        sys.stdout = old_stdout
        if args.out:
            out.close()
            txt = open(args.out, encoding="utf-8").read().splitlines()
            calls = sorted({int(m.group(1), 16) for ln in txt for m in [re.search(r"call\s+0x([0-9a-f]+)$", ln)] if m})
            print(f"wrote {args.out} ({len(txt)} lines, pdata_funcs={len(funcs)}, direct_calls={len(calls)}: {[hex(c) for c in calls[:20]]})")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_t = sub.add_parser("triage")
    p_t.add_argument("file")
    p_t.add_argument("--all-strings", action="store_true")
    p_t.add_argument("--include-text", action="store_true")
    p_t.add_argument("--max-strings", type=int, default=80)
    p_t.set_defaults(func=cmd_triage)

    p_x = sub.add_parser("xref")
    p_x.add_argument("file")
    p_x.add_argument("query")
    p_x.add_argument("--dis", action="store_true")
    p_x.add_argument("--max-funcs", type=int, default=2)
    p_x.add_argument("--max-insns", type=int, default=260)
    p_x.set_defaults(func=cmd_xref)

    p_d = sub.add_parser("dis")
    p_d.add_argument("file")
    p_d.add_argument("rva")
    p_d.add_argument("size", nargs="?")
    p_d.add_argument("--max-insns", type=int, default=260)
    p_d.set_defaults(func=cmd_dis)

    p_h = sub.add_parser("hex")
    p_h.add_argument("file")
    p_h.add_argument("rva")
    p_h.add_argument("length")
    p_h.add_argument("--u32", action="store_true")
    p_h.set_defaults(func=cmd_hex)

    p_f = sub.add_parser("find-dlls")
    p_f.add_argument("dlls", nargs="+")
    p_f.add_argument("--all", action="store_true")
    p_f.set_defaults(func=cmd_find_dlls)

    p_u = sub.add_parser("unpack")
    p_u.add_argument("archive")
    p_u.add_argument("-o", "--out")
    p_u.add_argument("-p", "--password", action="append")
    p_u.set_defaults(func=cmd_unpack)

    p_da = sub.add_parser("dump-all")
    p_da.add_argument("file")
    p_da.add_argument("-o", "--out")
    p_da.add_argument("--max-rva")
    p_da.add_argument("--max-insns", type=int, default=1200)
    p_da.set_defaults(func=cmd_dump_all)

    argv = sys.argv[1:]
    # Allow literal leading-dash query tokens like `xref bin "--hint" --dis`
    if len(argv) >= 3 and argv[0] == "xref" and argv[2].startswith("-") and argv[2] not in ("-h", "--help", "--dis", "--max-funcs", "--max-insns", "--"):
        q = argv.pop(2)
        argv.extend(["--", q])
    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
