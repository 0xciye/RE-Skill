# Lift & Simplify: Trace -> IR -> Simplification

Companion reference for [vm-protector-re](../SKILL.md). Collapses noisy multi-thousand-instruction VM traces into simplified expressions or direct input constraint solutions.

## 5-Step Pipeline

1. **Capture a clean trace:**
   - From a live Windows process: break at `VMEnter` and run [x64dbg_trace_vm.txt](../scripts/x64dbg_trace_vm.txt) (bounded by `$max_steps`) -> `vm_trace.csv`.
   - From an unpacked binary / pure function with minimal external APIs: load via `pefile` + run on **Unicorn 2.1.4** (`~/.venvs/vm-re/Scripts/python.exe`) recording `(addr, raw_bytes)` (hundreds of times faster than debugger single-stepping and immune to timing/user-mode anti-debug).
2. **Segment & classify handlers:**
   ```powershell
   ~/.venvs/vm-re/Scripts/python.exe RE-Skill/skills/vm-protector-re/scripts/handler_classify.py vm_trace.csv --min-hits 8 --json-out handlers.json
   ```
   - For centralized dispatchers, add `--dispatcher 0x<VA> --split-before`.
   - *Practical note:* when rolling-key `XOR` is inlined into each fetch handler, mnemonic heuristics may mislabel `VPUSH_*` as `VXOR` — treat tags as **candidates** until verified in steps 3–4.
3. **Semantic representation (IR / symbolic AST):**
   - **Trace DSE (recommended for short key/hash/crypto checkers):** replay each `(addr, raw_bytes)` into **Triton 1.0.0rc4** (`TritonContext(ARCH.X86_64)` or `ARCH.X86`), symbolizing only the input buffer (`ctx.symbolizeMemory(MemoryAccess(addr + i, CPUSIZE.BYTE))`). All concrete `vIP` fetches, rolling-key decryption, `vSP`/`vregs` traffic, indirect jumps, and junk code **collapse automatically**, leaving only AST nodes dependent on symbolic input.
   - **Static lifting (when full multi-branch CFG is needed):** use `NoVmp` (VMProtect 3.0–3.5 x64 only) or build a handler lifter targeting VTIL / LLVM IR / Miasm IR (`miasm.ir`).
4. **Simplification passes:**
   - **Constant folding & copy propagation:** eliminate rolling-key decryption and constant loads.
   - **Dead-code / dead-store elimination (DCE):** strip unused `RFLAGS` calculations and dead `vregs` writes.
   - **Stack slot forwarding:** replace `vSP` `push -> pop` chains with direct values.
   - **MBA / De Morgan synthesis:** run `ctx.simplify(ast, solver=True)` in Triton (Z3 backend), or `LinMBA` Möbius reduction (see [obfuscation-antidebug-tools.md](../../reverse-engineering/references/obfuscation-antidebug-tools.md)).
   - **Direct constraint solving:** when the goal is finding a valid input (e.g., `eax == 0`), pass `ast == ac.bv(0, 32)` straight to `ctx.getModel(...)` rather than trying to recompile pretty C.
5. **Mandatory verification:** test the recovered input or simplified expression against the **unmodified original binary outside any debugger** (>= 2 test vectors including negative cases). If input-dependent branches exist (`br(sym)`), inspect `ctx.getPathConstraints()` so hidden paths are not missed (single-trace DSE covers **1 path only**).

## Tool Selection by Protector & Version

| Scenario | Preferred Tool | Rationale / Limits |
|---|---|---|
| **Unpacked** VMProtect **3.0–3.5 x64** needing full CFG/pseudocode | `NoVmp` (VTIL) | Static, multi-branch, includes VTIL optimization passes; requires Admin, fails on 32-bit and 3.6+ |
| VMProtect **2.x / 3.x** (x86/x64), short low-branch routine (key check, constant decrypt, hash) | **Unicorn** (if OS-free) + **Triton + Z3** | Agnostic to rolling keys & per-build opcode shuffles; single-path per trace (iterate path exploration for branches) |
| Themida / WinLicense **2.x / 3.x** | Unpack with **`unlicense`** first; apply **Triton + Z3** only to essential VM slices | No reliable general multi-branch lifter for Lion/Falcon/Shark 3.x |
| Code Virtualizer / Enigma RISC VM / Custom VM | **Triton + Z3** on trace, or custom Python IR lifter (for small handler sets) | If `<= 32` clean handlers exist, a custom Python IR lifter is easier to read than DSE on multi-million-insn traces |
| Pure-Python IR manipulation / CFG experiments | **Miasm 0.1.5** | Disasm + IR + symbolic engine in `vm-re` venv; not a one-click unpacker |
| Trace `> 500k` insns or dense Win32 API / I/O / large crypto | **Do not devirtualize** — hook API boundaries (Frida/x64dbg) | AST blowup / Z3 timeout; see Stage 6 in [SKILL.md](../SKILL.md) |

## Triton 1.0.0rc4 Implementation Notes (Python 3.12)

- Bitvector comparisons via `ac = ctx.getAstContext()` require explicit constant wrappers `ac.bv(val, bits)` (e.g., `ac.bvuge(ac.variable(v), ac.bv(0x20, 8))` — passing a raw `int` raises `TypeError`).
- When encountering external APIs during Unicorn/Triton replay, stub concrete return values (or load post-call register/memory snapshots captured from x64dbg).
- Enable incremental simplification (`ctx.setMode(MODE.ALIGNED_MEMORY, True)`, `MODE.CONSTANT_FOLDING, True`, `MODE.AST_OPTIMIZATIONS, True`) on traces `> 10k` instructions to bound memory growth.

## References

- `JonathanSalwan/Triton` (DSE / AST / Z3 backend): `https://github.com/JonathanSalwan/Triton`
- `JonathanSalwan/VMProtect-devirtualization` (Triton + LLVM): `https://github.com/JonathanSalwan/VMProtect-devirtualization`
- `vtil-project/VTIL-Core` (VTIL optimization passes): `https://github.com/vtil-project/VTIL-Core`
- `can1357/NoVmp`: `https://github.com/can1357/NoVmp`
- `cea-sec/miasm`: `https://github.com/cea-sec/miasm`
- Unicorn Engine: `https://github.com/unicorn-engine/unicorn`
