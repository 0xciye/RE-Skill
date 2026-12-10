# Tooling Auto-Detect, Setup & MCP Invocation

Companion reference for [vm-protector-re](../SKILL.md). Run [scripts/env_detect.py](../scripts/env_detect.py) to inspect or bootstrap the local analysis environment:

```powershell
python RE-Skill/skills/vm-protector-re/scripts/env_detect.py --markdown
python RE-Skill/skills/vm-protector-re/scripts/env_detect.py --install --markdown
```

## Expected Toolchain Matrix

Standard layout: Python 3.12 venv at `~/.venvs/vm-re` (matches IDA 9.x embedded Python 3.12; `triton-library` wheels target `cp312`) and standalone binaries in `~/Tools/vm-re`.

| Tool | Role | Notes / Verification |
|---|---|---|
| **IDA Pro 9.x** (`idat`) | Static triage, stub/dispatcher discovery | Run [ida_find_dispatcher.py](../scripts/ida_find_dispatcher.py) headless (`rc=0`, 0 warnings) |
| **`ida-pro-mcp` / `idalib-mcp`** | Live GUI (`Ctrl+Alt+M`, `127.0.0.1:13337/mcp`) or headless stdio MCP | Requires `IDADIR` env var pointing to IDA install dir |
| **`x64dbg` / `x32dbg` + `ScyllaHide`** | Dynamic unpacking, anti-debug hiding, VM tracing | Install `ScyllaHide` v1.4+ into `release/{x64,x32}/plugins/`; verify with `ScyllaTest_x64.exe` |
| **DIE (`die` / `diec`) + DIE MCP** | Protector/packer identification & section entropy | `diec -d -e <path>` or MCP `detect-it-easy / analyze_file` |
| **`pe-sieve64`** | Process image dumping & IAT reconstruction (`/dmode 3`, `/imp 3–5`) | `hasherezade/pe-sieve` |
| **`NoVmp`** | Static VTIL devirtualizer for unpacked VMProtect 3.0–3.5 x64 | `can1357/NoVmp`; requires Administrator elevation on Windows (`WinError 740` otherwise) |
| **`unlicense`** | Automated unpacker & IAT fixer for Themida/WinLicense 2.x/3.x | `ergrelet/unlicense` (match x64/x86 build to target arch) |
| **`TitanHide`** | Ring-0 anti-debug hiding for direct-syscall targets | **Isolated test-signing VM snapshot only** — never install on primary host |
| **`capstone` / `keystone` / `unicorn`** | Disasm, asm, fast OS-free VM trace capture | Installed in `~/.venvs/vm-re` |
| **`triton-library` + `z3-solver` + `miasm`** | Trace DSE, AST simplification, constraint solving, Python IR | `triton-library` 1.0.0rc4 (`cp312` wheel) + `z3-solver` + `miasm` in `~/.venvs/vm-re` |
| **`pefile` / `lief` / `pyelftools` / `frida`** | Binary parsing & boundary API hooking | `frida` for Stage 6 boundary observation |

## Verified IDAPython 9.5 API Differences

When running [ida_find_dispatcher.py](../scripts/ida_find_dispatcher.py) on IDA Pro 9.5 (`idat`):
- `ida_struct`, `ida_enum`, and `idaapi.get_inf_structure()` were removed in IDA 9.0 -> use `ida_typeinf` and `ida_ida.inf_is_64bit()` / `inf_get_*()`.
- **`BADADDR` lives in `ida_idaapi.BADADDR`** — `ida_ida.BADADDR` raises `AttributeError` on IDA 9.5.
- `ida_segment.getnseg(i)` is deprecated -> use `info = ida_segment.segment_info_t(); ida_segment.get_segment_info_by_num(info, i)` and call `info.get_perm()` (no `.perm` attribute).
- `ida_segment.get_segm_name(seg)` is deprecated -> use `ida_segment.get_segment_name(ea)` (takes an **address `ea`**, not `segment_t`).

## MCP & Headless CLI Invocation

- **IDA MCP / `idalib-mcp`:** set `IDADIR` (no underscore) to the IDA installation directory. Live GUI listens on `127.0.0.1:13337/mcp` (`Edit -> Plugins -> MCP`, `Ctrl+Alt+M`); headless uses `idalib-mcp --stdio`. In a live session, load/eval [ida_find_dispatcher.py](../scripts/ida_find_dispatcher.py) and call `analyze(top_n=15)`.
- **IDA headless CLI (no GUI / no live MCP):**
  ```powershell
  & "$env:IDADIR\idat.exe" -A -L"ida.log" -S"`"RE-Skill\skills\vm-protector-re\scripts\ida_find_dispatcher.py`" --out `"ida_report.json`"" target.exe
  ```
- **x64dbg / `x64dbgMCP`:** see CMake build instructions in [MCP-CATALOG.md](../../../MCP-CATALOG.md) for `.dp64`/`.dp32` plugins. Without the MCP plugin, open `x64dbg.exe`, verify `Plugins -> ScyllaHide`, and load [x64dbg_trace_vm.txt](../scripts/x64dbg_trace_vm.txt) in the `Script` tab.
- **DIE MCP:** call `detect-it-easy / analyze_file` with `{"file_path": "<abs_path>", "entropy": true, "deep_scan": true, "json_output": true}`, or CLI `diec -d -e <path>`.
