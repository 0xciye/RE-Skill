# Lessons Log — `vm-protector-re`

Record 1 entry after **every** real analysis sample (never include real serials/keys/flags/secrets or private target data). Run a pruning pass every 5 samples per [skill-learner](../skill-learner/SKILL.md).

## Sample #0 — `vm_keycheck_stripped.exe` *(synthetic x64 stack-based VM — smoke test, NOT commercial VMProtect/Themida)*

- **Date:** 2026-12-10 · **SHA-256 (prefix):** `68dd29ab0c8a2680` (`11,776 B`, stripped PE64, compiled with llvm-mingw `gcc -O1`).
- **Protector / version:** **synthetic** — `.vmp0` (`R-X`), `.vmp1` (`R--`), `VMEnter` (`pushfq` + GPR pushes + 2 `push imm32; jmp` stubs), rolling-XOR bytecode (`8` handlers: `push_in`, `push_imm`, `xor`, `add`, `nor`, `rol`, `acc_or`, `exit`), checking `<12-byte scratch key>`.
- **Detection signals:** `detect-it-easy` MCP (`analyze_file`) reported overall entropy `4.639` (`not packed`), highlighting `.vmp0` (`4.833`) and `.vmp1` (`0.498`).
- **What worked:**
  - `idat.exe` (**IDA Pro 9.5** headless) ran [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py) -> `rc=0`, **0 warnings**: detected `.vmp0`/`.vmp1`, `VMEnter` (`pushf+regsave` and `push-imm+branch-fanin`), dispatcher #1 (`call qword ptr [r15+rax*8]`, score 12), jump gate (`jmp rax`, score 8), and handler table (`.vmp1`, 8/8 unique pointers).
  - **Unicorn 2.1.4** traced all 4,236 instructions from entry trampoline to `ret` into the `x64dbg_trace_vm.txt` CSV format.
  - [handler_classify.py](scripts/handler_classify.py) segmented **10/10** entry points (`VM_ENTER`, `VM_EXIT`, 120 dispatch loops, and all 8/8 handlers).
  - **Triton 1.0.0rc4 + Z3 5.5.0** symbolically replayed all 4,236 instructions and recovered `<12-byte scratch key>`; verified natively on the unmodified PE (`rc=0` `OK`, invalid input `rc=1` `BAD`).
- **Failures / lessons learned (patched into scripts & `references/`):**
  1. **IDA 9.5 API drift:** `ida_ida.BADADDR` raises `AttributeError` (use `ida_idaapi.BADADDR`); `getnseg(i)` and `get_segm_name(seg)` are deprecated -> migrate to `segment_info_t()` + `get_segment_info_by_num(info, i)` + `info.get_perm()` and `get_segment_name(ea)`.
  2. **Call-based vs jmp-based dispatchers:** initial `handler_classify.py` split only on `jmp`/`ret`, collapsing all 8 `call [r15+rax*8]` handlers into 1 entry; adding indirect `call` splits fixed it (`2 -> 10` entries).
  3. **Rolling-key heuristic noise:** when `enc ^ rkey` is inlined inside fetch handlers (`h_push_in`, `h_push_imm`), `handler_classify.py` tags them `VXOR` — confirms tags are candidates only and require AST simplification/disasm confirmation.
  4. **Triton 1.0.0rc4 API:** `ac.bvuge(node, 0x20)` raises `TypeError` — constants must be wrapped with `ac.bv(0x20, 8)`.
  5. **`NoVmp.exe` v1.0.6:** returns `WinError 740` (requires Admin elevation) when launched non-elevated.
- **Time:** ~4 minutes (build, 2 IDA 9.5 API fix rounds, trace, and Triton solve).
- **Not yet verified on commercial targets:** VMProtect 2.x/3.x (including elevated `NoVmp.exe`), Themida/WinLicense 2.x/3.x (including `unlicense.exe` on real samples), and direct GUI execution of [x64dbg_trace_vm.txt](scripts/x64dbg_trace_vm.txt) / `x64dbgMCP`.
