# VM Protector Internals (VM Architecture)

Companion reference for [vm-protector-re](../SKILL.md). Use after unpacking/anti-analysis to map the boundaries and core components of a bytecode VM (VMProtect, Themida/Code Virtualizer, Enigma, or custom VMs).

## 6 Core Components to Map

| Component | Role | Static / Dynamic Identification |
|---|---|---|
| **`VMEnter` (VM entry)** | Transitions native -> bytecode: pushes `EFLAGS`/`RFLAGS` and all GPRs, allocates `vregs` scratch space, loads encrypted `vIP` from the immediate pushed before `call/jmp VMEnter`, initializes `vSP` and `rolling_key`. | High fan-in `push imm32; call/jmp stub` sites -> stub head contains `pushfq`/`pushfd` + consecutive `push reg`s (possibly interleaved with junk/jumps). Use [ida_find_dispatcher.py](../scripts/ida_find_dispatcher.py). |
| **`VM_CONTEXT` (`vIP`, `vSP`, `vregs`, `rolling_key`)** | Carries VM state across handlers. Register assignments are randomized per build (e.g., classic VMP often uses `rsi/esi` for `vIP` and `rbp/ebp` for `vSP`, but **must be verified per build**). | In a segmented trace ([handler_classify.py](../scripts/handler_classify.py)): a register stepping monotonically by `1/2/4/8` bytes with `[reg]`/`lods*` reads is a **`vIP`** candidate; a LIFO load/store pointer is a **`vSP`** candidate; a base pointer accessed at fixed `[reg + off]` offsets is a **`vregs`** candidate. |
| **Dispatcher** | Reads next opcode byte/word from `[vIP]`, advances `vIP` (forward *or* backward per `DF` `std`/`cld`), decrypts with `rolling_key`, computes next handler VA, and transfers control. | Two styles: **(1) Centralized** — handlers `jmp` back to one `jmp [table + idx*scale]` site (easy single BP); **(2) Threaded (direct/indirect)** — every handler tail inlines fetch+decode+`jmp reg` / `push reg; ret` (common in VMP 3.x; requires tracing or filtering all indirect jumps). |
| **Handler table** | Array of absolute pointers (4/8 bytes), 32-bit RVAs, or encoded offsets (XOR/ADD constant, imagebase-relative) pointing to handler entries. | Run `ida_find_dispatcher.py` to scan runs of `>= 8` consecutive executable pointers/RVAs. If encoded, read the decode formula right before the dispatcher's `jmp reg` in the trace. |
| **Handler (virtual semantics)** | Executes one primitive op on `vSP`/`vregs`/native memory, pushing updated `RFLAGS` (on VMProtect) after ALU ops. | Common groups: `VPUSH_IMM`, `VPUSH_REG` (`vregs` read), `VPOP_REG` (`vregs` write), `VLOAD`/`VSTORE` (1/2/4/8 B native deref), **universal logic gates (`VNOR`, `VNAND`)** (synthesizing `NOT/AND/OR/XOR` via De Morgan), `VADD`, `VSHL`/`VSHR`/`VSHLD`/`VSHRD`, `VMUL`/`VDIV`, `VJMP` (`vIP` write), `VREAD_VSP`/`VWRITE_VSP`, `VCPUID`/`VRDTSC`. |
| **`VMExit` (VM exit)** | Transitions bytecode -> native: pops all GPRs and `RFLAGS`/`EFLAGS` in reverse order, places native return target on top of stack, and executes `ret` (or `jmp reg`). | Trace tail exhibits consecutive `pop reg` + `popfq`/`popfd` + `ret` landing in native `.text` or an import stub. |

## Common Handler Noise (Distinguish from Real Logic)

- **Dead stores & junk arithmetic:** writes to registers/flags overwritten before any read (*Trashgen*). *Mitigation:* never read line-by-line by hand — use DCE / symbolic slicing (see [lifting.md](lifting.md)).
- **Opaque predicates:** always-true/false `jcc` branches (`mod 2^w` invariants, constant flag states). Single-path dynamic traces drop dead branches automatically; verify with Z3 during static CFG recovery.
- **Unconditional jump chaining (spaghetti/instruction splitting):** splits a 10-insn handler into 1-insn fragments linked by `jmp rel32` or `call next; pop reg`. Linear trace recording flattens jump chains automatically.
- **Mixed Boolean-Arithmetic (MBA) & universal gates:** expands `a ^ b` or `a + b` into 5–20 `NOR`/`NAND` handlers. Let AST/SMT simplification or `LinMBA` Möbius (see [obfuscation-antidebug-tools.md](../../reverse-engineering/references/obfuscation-antidebug-tools.md)) collapse them.
- **Handler duplication (shadow handlers):** identical semantics (e.g., `VADD32`) duplicated at multiple entry VAs with different junk/rolling keys. Group by **post-simplification AST equivalence**, not `entry_ea` alone.
- **`vIP` direction trap (`DF`):** VMProtect can emit **backward-reading** bytecode (`std` + `lodsb`, `vIP -= 1`). Always check `RFLAGS.DF` or the sign of `vIP` delta between consecutive fetches.

## Pre-Lifting Checklist

- [ ] Recorded `entry_ea` (`VMEnter`), `exit_ea` (`VMExit`), or isolated input/output boundary.
- [ ] Confirmed dispatch style (centralized vs threaded) and `unique_handlers` count in sample trace.
- [ ] Labeled **candidates** (verified via disasm/trace) for `vIP`, `vSP`, `vregs`, and `vIP` direction.
- [ ] Confirmed whether `rolling_key` updates from the pre-decryption or post-decryption value.

## References

- Rolf Rolles, *"Unpacking Virtualization Obfuscators"*, USENIX WOOT 2009: `https://www.usenix.org`
- `back.engineering` — VMProtect 2 `VM_CONTEXT`, `vIP`/`vSP`/`vregs`, rolling key, and `NOR`/`NAND` gate analysis
- `stuxnet147/Themida-Research` — Themida 3.x VM context notes: `https://github.com/stuxnet147/Themida-Research`
- `vtil-project/VTIL-Core` — virtual stack/register transition IR concepts: `https://github.com/vtil-project/VTIL-Core`
