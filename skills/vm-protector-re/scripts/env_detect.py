#!/usr/bin/env python3
"""Auto-detect (and optionally install) VM-protector RE tooling on Windows/POSIX."""

from __future__ import annotations

import argparse
import importlib.metadata as meta
import json
import os
import platform
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_VENV = Path.home() / ".venvs" / "vm-re"
DEFAULT_TOOLS = Path.home() / "Tools" / "vm-re"

PIP_PACKAGES = [
    ("capstone", "capstone", "disassembly"),
    ("keystone-engine", "keystone", "assembly/patching"),
    ("unicorn", "unicorn", "CPU emulation"),
    ("z3-solver", "z3", "SMT solving / predicate simplification"),
    ("triton-library", "triton", "DBA / DSE / AST lifting (py3.12 wheel on Win64)"),
    ("pefile", "pefile", "PE header/section/IAT parsing"),
    ("lief", "lief", "PE/ELF/Mach-O parsing & rebuild"),
    ("pyelftools", "elftools", "ELF header/section parsing"),
    ("frida", "frida", "dynamic instrumentation"),
    ("miasm", "miasm", "optional IR/symbolic framework (sdist only on Win)"),
]

INSTALL_WHEELS = [
    "capstone",
    "keystone-engine",
    "unicorn",
    "z3-solver",
    "triton-library",
    "pefile",
    "lief",
    "pyelftools",
]

GITHUB_TOOLS = {
    "pe-sieve64": {
        "repo": "hasherezade/pe-sieve",
        "asset_exact": "pe-sieve64.exe",
        "subdir": "pe-sieve",
        "kind": "exe",
    },
    "ScyllaHide": {
        "repo": "x64dbg/ScyllaHide",
        "url": "https://github.com/x64dbg/ScyllaHide/releases/download/v1.4/ScyllaHide_2023-03-24_13-03.zip",
        "subdir": "ScyllaHide",
        "kind": "zip",
    },
    "NoVmp": {
        "repo": "can1357/NoVmp",
        "url": "https://github.com/can1357/NoVmp/releases/download/v1.0.6/NoVmp.exe",
        "subdir": "NoVmp",
        "kind": "exe",
    },
    "unlicense": {
        "repo": "ergrelet/unlicense",
        "url": "https://github.com/ergrelet/unlicense/releases/download/0.4.0/unlicense-py3.11-x64.zip",
        "subdir": "unlicense",
        "kind": "zip",
    },
}


def run_cmd(cmd: list[str], timeout: int = 12) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + "\n" + r.stderr).strip()
    except Exception as exc:
        return -1, str(exc)


def resolve_lnk(lnk_path: Path) -> Path | None:
    if platform.system() != "Windows" or not lnk_path.exists():
        return None
    ps = f"(New-Object -ComObject WScript.Shell).CreateShortcut('{str(lnk_path)}').TargetPath"
    rc, out = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=8)
    if rc == 0 and out.strip():
        p = Path(out.strip())
        if p.exists():
            return p
    return None


def find_ida() -> dict:
    candidates: list[Path] = []
    if env_dir := os.environ.get("IDA_DIR"):
        candidates.append(Path(env_dir))
    for base in [
        Path.home() / "Desktop",
        Path(r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
        Path(r"C:\IDA"),
        Path(r"C:\Tools"),
    ]:
        if base.exists():
            try:
                for p in sorted(base.iterdir(), reverse=True):
                    if p.is_dir() and "ida" in p.name.lower() and ((p / "ida.exe").exists() or (p / "idat.exe").exists() or (p / "idat").exists()):
                        candidates.append(p)
            except OSError:
                pass
    if which_ida := (shutil.which("idat") or shutil.which("ida") or shutil.which("idat64")):
        candidates.append(Path(which_ida).parent)

    ida_dir = next((c for c in candidates if c.exists()), None)
    py_dll = None
    if platform.system() == "Windows":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Hex-Rays\IDA") as k:
                py_dll = str(winreg.QueryValueEx(k, "Python3TargetDLL")[0])
        except OSError:
            pass
    if not ida_dir:
        return {"tool": "IDA Pro", "status": "unavailable", "detect": "scanned IDA_DIR, PATH, Desktop, Program Files", "path": None}
    has_idat = (ida_dir / "idat.exe").exists() or (ida_dir / "idat").exists()
    has_mcp = (ida_dir / "plugins" / "ida_mcp.py").exists() or (ida_dir / "plugins" / "ida_mcp").exists()
    detail = f"ready ({ida_dir.name}; idat={'yes' if has_idat else 'no'}; ida_mcp plugin={'yes' if has_mcp else 'no'})"
    if py_dll:
        detail += f"; py={Path(py_dll).parent.name}"
    return {"tool": "IDA Pro", "status": detail, "detect": f"dir `{ida_dir}` + registry `HKCU\\Software\\Hex-Rays\\IDA`", "path": str(ida_dir), "has_mcp_plugin": has_mcp, "py_dll": py_dll}


def find_x64dbg(arch: str) -> dict:
    exe = f"{arch}dbg.exe"
    found: Path | None = None
    if w := shutil.which(exe):
        found = Path(w)
    if not found:
        for lnk in [Path.home() / "Desktop" / f"{arch}dbg.lnk", Path.home() / "Desktop" / "x96dbg.lnk"]:
            tgt = resolve_lnk(lnk)
            if tgt:
                if tgt.name.lower() == exe:
                    found = tgt
                    break
                alt = tgt.parent / arch / exe
                if alt.exists():
                    found = alt
                    break
    if not found:
        dl = Path.home() / "Downloads"
        if dl.exists():
            hits = sorted(dl.glob(f"snapshot_*/release/{arch}/{exe}"), reverse=True)
            if hits:
                found = hits[0]
    if not found:
        return {"tool": f"{arch}dbg", "status": "unavailable", "detect": f"PATH, Desktop `.lnk`, `Downloads/snapshot_*`", "path": None}
    bdir = found.parent
    pdir = bdir / "plugins"
    plugins = sorted(p.name for p in pdir.iterdir()) if pdir.exists() else []
    has_scylla = (bdir / "Scylla.dll").exists()
    has_sh = any("scyllahide" in n.lower() for n in plugins)
    has_mcp = any("mcp" in n.lower() for n in plugins)
    status = f"ready (Scylla={'yes' if has_scylla else 'no'}, ScyllaHide={'yes' if has_sh else 'not installed'}, MCP plugin={'yes' if has_mcp else 'not built'})"
    return {"tool": f"{arch}dbg", "status": status, "detect": f"`{found}`", "path": str(found), "plugins": plugins}


def find_binary(name: str, cmds: list[str], extra_paths: list[Path], ver_args: list[str] | None = None) -> dict:
    found: Path | None = None
    for c in cmds:
        if w := shutil.which(c):
            found = Path(w)
            break
    if not found:
        for ep in extra_paths:
            if ep.exists():
                found = ep
                break
    if not found:
        return {"tool": name, "status": "unavailable", "detect": f"PATH ({', '.join(cmds)}) + `{DEFAULT_TOOLS}`", "path": None}
    ver = ""
    if ver_args:
        rc, out = run_cmd([str(found), *ver_args], timeout=8)
        first = next((l.strip() for l in out.splitlines() if l.strip()), "")
        if first:
            ver = f" — `{first[:64]}`"
    return {"tool": name, "status": f"ready{ver}", "detect": f"`{found}`", "path": str(found)}


def probe_python_pkgs(py_exe: Path) -> dict[str, str]:
    if not py_exe.exists():
        return {}
    if py_exe.resolve() == Path(sys.executable).resolve():
        out = {}
        for dist_name, mod_name, _ in PIP_PACKAGES:
            try:
                out[dist_name] = meta.version(dist_name)
            except meta.PackageNotFoundError:
                try:
                    m = __import__(mod_name)
                    out[dist_name] = str(getattr(m, "__version__", "installed"))
                except Exception:
                    out[dist_name] = "MISSING"
        return out
    snippet = (
        "import importlib.metadata as m, json; "
        f"pkgs = {[p[0] for p in PIP_PACKAGES]!r}; "
        "res = {};\n"
        "for p in pkgs:\n"
        "  try: res[p] = m.version(p)\n"
        "  except Exception: res[p] = 'MISSING'\n"
        "print(json.dumps(res))"
    )
    rc, txt = run_cmd([str(py_exe), "-c", snippet], timeout=15)
    if rc == 0:
        try:
            return json.loads(txt.splitlines()[-1])
        except json.JSONDecodeError:
            pass
    return {}


def download_file(url: str, dst: Path) -> tuple[bool, str]:
    dst.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "vm-protector-re-env-detect"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(dst, "wb") as fh:
            shutil.copyfileobj(resp, fh)
        return True, f"downloaded {dst.stat().st_size} B"
    except Exception as exc:
        return False, str(exc)


def install_missing(venv_dir: Path, tools_dir: Path) -> list[str]:
    notes: list[str] = []
    uv = shutil.which("uv")
    py_exe = venv_dir / ("Scripts/python.exe" if platform.system() == "Windows" else "bin/python")
    if uv:
        if not py_exe.exists():
            rc, out = run_cmd([uv, "venv", str(venv_dir), "--python", "3.12"], timeout=120)
            notes.append(f"uv venv 3.12 rc={rc}")
        if py_exe.exists():
            rc, out = run_cmd([uv, "pip", "install", "--python", str(py_exe), *INSTALL_WHEELS], timeout=180)
            notes.append(f"uv pip install wheels rc={rc}")
    else:
        rc, _ = run_cmd([sys.executable, "-m", "pip", "install", *INSTALL_WHEELS], timeout=180)
        notes.append(f"pip install rc={rc}")

    if platform.system() == "Windows":
        for name, spec in GITHUB_TOOLS.items():
            sub = tools_dir / spec["subdir"]
            url = spec.get("url")
            if not url and "asset_exact" in spec:
                try:
                    req = urllib.request.Request(
                        f"https://api.github.com/repos/{spec['repo']}/releases/latest",
                        headers={"User-Agent": "vm-protector-re-env-detect"},
                    )
                    rel = json.loads(urllib.request.urlopen(req, timeout=15).read().decode())
                    url = next((a["browser_download_url"] for a in rel.get("assets", []) if a["name"] == spec["asset_exact"]), None)
                except Exception as exc:
                    notes.append(f"{name}: release lookup failed ({exc})")
                    continue
            if not url:
                notes.append(f"{name}: asset URL not found")
                continue
            fname = url.rsplit("/", 1)[-1]
            target = (sub / fname) if spec["kind"] == "exe" else (tools_dir / fname)
            if target.exists() and target.stat().st_size > 0:
                notes.append(f"{name}: already present ({target})")
                continue
            ok, msg = download_file(url, target)
            if ok and spec["kind"] == "zip":
                with zipfile.ZipFile(target) as zf:
                    zf.extractall(sub)
            notes.append(f"{name}: {'ok' if ok else 'fail'} ({msg})")
    return notes


def collect(venv_dir: Path, tools_dir: Path, custom_py: Path | None, re_workdir: Path | None) -> dict:
    rows: list[dict] = []
    ida = find_ida()
    rows.append(ida)
    uv_mcp = shutil.which("ida-pro-mcp")
    uv_rc, uv_out = run_cmd(["uv", "tool", "list"], timeout=10) if shutil.which("uv") else (-1, "")
    mcp_line = next((l.strip() for l in uv_out.splitlines() if l.strip().startswith("ida-pro-mcp")), "")
    rows.append({
        "tool": "ida-pro-mcp",
        "status": f"ready ({mcp_line or 'found'})" if (uv_mcp or mcp_line) else "unavailable",
        "detect": "`uv tool list` / PATH `ida-pro-mcp`",
    })
    rows.append(find_x64dbg("x64"))
    rows.append(find_x64dbg("x32"))
    rows.append(find_binary("DIE (`diec`)", ["diec", "die"], [], ["--version"]))
    rows.append(find_binary("ScyllaHide (archive)", [], [
        tools_dir / "ScyllaHide" / "x64dbg" / "x64" / "plugins" / "ScyllaHideX64DBGPlugin.dp64",
        tools_dir / "ScyllaHide" / "Release" / "x64" / "ScyllaHideX64DBGPlugin.dp64",
        tools_dir / "ScyllaHide" / "x64" / "plugins" / "ScyllaHideX64DBGPlugin.dp64",
    ]))
    rows.append(find_binary("pe-sieve64", ["pe-sieve64", "pe-sieve"], [tools_dir / "pe-sieve" / "pe-sieve64.exe"], ["/version"]))
    rows.append(find_binary("NoVmp (VMP 3.0–3.5 x64, VTIL)", ["NoVmp"], [tools_dir / "NoVmp" / "NoVmp.exe"]))
    rows.append(find_binary("unlicense (Themida 2/3 x64)", ["unlicense"], [
        tools_dir / "unlicense" / "unlicense.exe",
        tools_dir / "unlicense" / "unlicense-py3.11-x64" / "unlicense.exe",
    ]))
    rows.append(find_binary("gcc / clang", ["gcc", "clang", "cl"], [], ["--version"]))
    rows.append(find_binary("uv", ["uv"], [], ["--version"]))
    rows.append(find_binary("git", ["git"], [], ["--version"]))

    if re_workdir:
        rows.append({
            "tool": f"RE workdir (`{re_workdir}`)",
            "status": "ready" if re_workdir.exists() else "missing",
            "detect": "`Path.exists()`",
        })

    venv_py = custom_py or (venv_dir / ("Scripts/python.exe" if platform.system() == "Windows" else "bin/python"))
    sys_py = Path(sys.executable)
    active_py = venv_py if venv_py.exists() else sys_py
    _, py_ver = run_cmd([str(active_py), "--version"])
    rows.append({"tool": "Analysis Python", "status": f"ready ({py_ver})", "detect": f"`{active_py}`"})
    pkgs_active = probe_python_pkgs(active_py)
    pkgs_sys = probe_python_pkgs(sys_py) if active_py.resolve() != sys_py.resolve() else {}
    for dist_name, _, purpose in PIP_PACKAGES:
        va = pkgs_active.get(dist_name, "MISSING")
        vs = pkgs_sys.get(dist_name, "MISSING")
        if va != "MISSING":
            st = f"ready (`{va}` in `{active_py.parent.parent.name}`) — {purpose}"
        elif vs != "MISSING":
            st = f"system Python only (`{vs}`) — {purpose}"
        else:
            st = f"unavailable — {purpose}"
        rows.append({"tool": f"py: `{dist_name}`", "status": st, "detect": f"`importlib.metadata.version('{dist_name}')`"})

    rows.append({
        "tool": "VTIL-Core",
        "status": "embedded in NoVmp (standalone C++20 lib not built)" if (tools_dir / "NoVmp" / "NoVmp.exe").exists() else "unavailable (source-only C++20)",
        "detect": "repo `vtil-project/VTIL-Core` publishes source only",
    })
    rows.append({
        "tool": "TitanHide (kernel anti-anti-debug)",
        "status": "not installed on host (use only inside test-signing VM snapshot)",
        "detect": "repo `mrexodia/TitanHide`",
    })
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "active_python": str(active_py),
        "rows": rows,
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"*Scanned:* `{report['timestamp_utc']}` · *Host:* `{report['host']}`",
        "",
        "| Tool | Status | Detection |",
        "|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(f"| {r['tool']} | {r['status']} | {r['detect']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Detect/install VM-protector RE tooling.")
    ap.add_argument("--venv", type=Path, default=DEFAULT_VENV, help="Isolated Python 3.12 venv path")
    ap.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS, help="Directory for standalone GitHub RE binaries")
    ap.add_argument("--python", type=Path, default=None, help="Explicit Python interpreter to probe")
    ap.add_argument("--workdir", type=Path, default=Path(os.environ.get("RE_WORKDIR", str(Path.home() / "Downloads" / "reverse"))), help="RE workspace directory to check")
    ap.add_argument("--install", action="store_true", help="Install missing Python wheels and official Windows GitHub releases")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--markdown", action="store_true", help="Emit Markdown table")
    args = ap.parse_args()

    install_log: list[str] = []
    if args.install:
        install_log = install_missing(args.venv, args.tools_dir)

    report = collect(args.venv, args.tools_dir, args.python, args.workdir)
    if install_log:
        report["install_log"] = install_log

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.markdown:
        print(render_markdown(report))
    else:
        print(f"Host: {report['host']} | Python: {report['active_python']}")
        for r in report["rows"]:
            print(f"  - {r['tool']:34s} | {r['status']}")
        if install_log:
            print("Install log:")
            for item in install_log:
                print(f"  * {item}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
