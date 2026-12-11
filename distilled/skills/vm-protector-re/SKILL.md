---
name: vm-protector-re
description: "Verified reverse engineering and devirtualization for VM-protected native binaries (VMProtect 2.x/3.x, Themida/WinLicense 2.x/3.x, Code Virtualizer, Enigma). Activate on protector sections (.vmp0/.themida/.winlic/.vlizer/.enigma), virtualized entry stubs (push imm; call/jmp), redirected imports, dense anti-debug, or VM unpacking/lifting tasks. Do not use for non-virtualized binaries or simple packers (route to reverse-engineering)."
---

# VM Protector Reverse Engineering

Analyze, unpack, identify VM structures, and pragmatically lift/simplify native binaries protected by commercial VM protectors (VMProtect 2.x/3.x, Themida/WinLicense 2.x/3.x, Code Virtualizer, Enigma) in authorized labs — **boundary observation before full devirtualization**.

**Use when:** triage shows protector sections (`.vmp*`, `.themida`, `.winlic`, `.oreans`, `.vlizer`, `.enigma*`), high-entropy exec sections (>7.0), stripped/redirected IATs, dense anti-debug, or entry/target functions branching through `push imm32; call/jmp` stubs; or tasks needing unpacking, handler extraction from x64dbg/Unicorn traces, or lifting with NoVmp(VTIL)/Triton+Z3/Miasm.
**Cross-ref (don't duplicate):** base triage/IDA/debugger → [reverse-engineering](../reverse-engineering/SKILL.md) · anti-debug catalog & LinMBA → [obfuscation-antidebug-tools.md](../reverse-engineering/references/obfuscation-antidebug-tools.md) · YARA/IoC/Volatility/isolation → [malware-analysis](../malware-analysis/SKILL.md) · claim ledger → [research-rigor](../research-rigor/SKILL.md) · measured loop → [cracking](../cracking/SKILL.md) · keygen/honeypot/custom-VM → [cracking-license-re](../cracking-license-re/SKILL.md) · distillation → [skill-learner](../skill-learner/SKILL.md).

## Step 0 (mandatory) — detect & verify tooling
Run [scripts/env_detect.py](scripts/env_detect.py) before touching a sample (`--install` sets up a Python 3.12 venv in `~/.venvs/vm-re` and fetches official releases of ScyllaHide, pe-sieve64, NoVmp, unlicense into `~/Tools/vm-re`; [references/tooling.md](references/tooling.md)).

## 6-stage workflow
| Stage | Objective | Completion signal | Tools/refs | Pitfalls |
|---|---|---|---|---|
| **1. Triage** | Protector + version branch, SHA-256, full-pack vs selective virtualization, VMEnter stub scope | DIE output, section/entropy table, stub candidate list | DIE MCP / `diec -d -e`, [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py) | Trusting spoofed section names; assuming 2 virtualized fns = fully packed |
| **2. Neutralize anti-analysis** | Bypass debug checks, TLS callbacks, self-hash/CRC, timing (RDTSC/CPUID), anti-VM/kernel (enable observed layers only) | ScyllaTest passes; debugger run matches clean run | x64dbg + ScyllaHide (matching profile); TitanHide **VM snapshot only** · [references/anti-analysis.md](references/anti-analysis.md) | `0xCC` inside `.vmp*`/`.themida` breaks self-hash; enabling all spoof hooks crashes |
| **3. Unpack/dump** | *(packed only)* find OEP, dump, rebuild IAT + redirected/emulated stubs, verify PE | Dump opens clean in IDA: clean prologues/xrefs, IAT resolved | Themida 2/3: unlicense; general: Scylla/pe-sieve64 · [vmprotect.md](references/vmprotect.md), [themida.md](references/themida.md) | Confusing unpack=devirtualize; ignoring stolen OEP bytes; thunks left pointing into `.vmp*` |
| **4. Analyze VM** | Locate VMEnter/VMExit, dispatch style (centralized vs threaded), handler table, vIP/vSP/vregs/rolling_key candidates, classify handlers, separate junk/mutation | IDA JSON + segmented trace CSV w/ unique_handlers + vIP direction | [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py), [x64dbg_trace_vm.txt](scripts/x64dbg_trace_vm.txt), Unicorn, [handler_classify.py](scripts/handler_classify.py) · [vm-internals.md](references/vm-internals.md) | Assuming fixed vIP/vSP across builds; trusting heuristic VXOR tags w/ inline rolling key; forgetting DF (vIP backward) |
| **5. Lift & simplify** | Trace/bytecode → simplified IR/AST (const fold, DCE, stack forward, MBA), solve constraints | Expr/solver reproduces original output **100%** on ≥2 vectors (incl. negatives) | VMP 3.0–3.5 x64: NoVmp (Admin); short/low-branch: Unicorn+Triton+Z3; standalone IR: Miasm · [lifting.md](references/lifting.md) | Single-trace DSE covers 1 path (check getPathConstraints()); omitting `ac.bv(val,bits)` in Triton 1.0 |
| **6. Pragmatic stop** | Stop once objective met via boundary analysis without full devirt | Question answered w/ verified evidence; zero wasted lifting | Frida Interceptor, logging BPs on Win32/libc, I/O diff at VMEnter/VMExit | Devirtualizing >500k-insn routines that just wrap Win32/TLS/file APIs |

**When NOT to fully devirtualize:** (a) only need URLs/C2/config/decrypted buffers → hook network/file/crypto APIs post-init; (b) only need return values / native caller branch conditions → log args/returns at VMEnter/VMExit; (c) VM block is a thin API wrapper → resolving import redirection suffices.

## Fast decision matrix
| Signal | Action | Tools |
|---|---|---|
| Packed Themida/WinLicense 2.x–3.x (x64) | Auto-unpack first in sandbox; fall back to x64dbg+ScyllaHide | unlicense → x64dbg+ScyllaHide+pe-sieve64 |
| **Unpacked** VMProtect 3.0–3.5 x64, multi-branch CFG | Static lift (Admin) then cross-check vectors vs original | NoVmp (VTIL) |
| VMProtect 2.x/3.6+, Code Virtualizer, Enigma, short low-branch crypto/check | Capture VMEnter→VMExit trace (Unicorn if pure, x64dbg if OS-dependent) → DSE+Z3 | [x64dbg_trace_vm.txt](scripts/x64dbg_trace_vm.txt) / Unicorn + handler_classify.py + Triton + Z3 |
| Only a few fns virtualized; `.text` & IAT clean | Skip OEP unpack; locate VMEnter stubs, boundary hooks/per-fn traces | [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py) |
| Anti-debug bypasses ScyllaHide via direct syscall (`0F 05`) or KUSER_SHARED_DATA | Test-signing VM snapshot; HWBP/TitanHide or emulate slice | TitanHide (VM only) / Unicorn |
| Enigma Virtual Box (in-memory embedded files) | Hook NtCreateFile/NtOpenFile/NtReadFile post-init vs static container RE | x64dbg / Frida |
| Trace >500k insns, heavy input-dependent branching, dense OS API | Stop global DSE; split per call boundary or I/O boundary hooks | Frida / conditional logging BP |

## Rigor & honest limits
- **Rigor** (inherits [research-rigor](../research-rigor/SKILL.md)): record SHA-256, protector+specific version (or `unverified`), tool/MCP versions, offset/RVA/VA conventions; separate `verified` (trace/disasm/native run) vs `hypothesis` (heuristic tags) vs `unverified`. Never fabricate addresses, VM_CONTEXT offsets, or handler names.
- **Honest limits:** NoVmp v1.0.6 = unpacked VMProtect 3.0–3.5 x64 only, needs Admin (3.6+/32-bit usually fail); unlicense 0.4.0 **unpacks only**, doesn't devirt Tiger/Fish/Dolphin/Puma/Shark/Lion/Falcon (modern Themida 3.x needs manual/trace lifting); `x64dbg_trace_vm.txt` runs static if x64dbgMCP plugins unbuilt. **Stop and report** when samples/licenses missing, kernel drivers needed w/o VM snapshot, or manual lifting cost exceeds boundary value.

## Post-sample
Append 1 entry to [lessons.md](lessons.md) (protector/version, signals, worked, failed, time — **never** keys/serials/flags/secrets), then distill per [skill-learner](../skill-learner/SKILL.md) (prune every 5 samples, SKILL.md ≤150 soft/250 hard, log 1 line in [CHANGELOG.md](../../CHANGELOG.md)).

## Constraints
- Execute/debug/hook/unpack only in authorized labs or isolated VM snapshots (networking off for untrusted); never load research kernel drivers (TitanHide) on a primary host.
- Never devirt before Step 0 + evaluating boundary hooking.
- Never fabricate outputs, promote heuristic tags to verified, use native functions as black-box oracles (except documented I/O boundary), or write real serials/keys/flags/secrets/personal paths into SKILL.md/references/lessons.md.
- Run `validate_skills.py` (exit 0) after any edit; append 1 line to [CHANGELOG.md](../../CHANGELOG.md).
