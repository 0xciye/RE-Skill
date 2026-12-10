---
name: vm-protector-re
description: "Verified reverse engineering and devirtualization for VM-protected native binaries (VMProtect 2.x/3.x, Themida/WinLicense 2.x/3.x, Code Virtualizer, Enigma). Activate on protector sections (.vmp0/.themida/.winlic/.vlizer/.enigma), virtualized entry stubs (push imm; call/jmp), redirected imports, dense anti-debug, or VM unpacking/lifting tasks. Do not use for non-virtualized binaries or simple packers (route to reverse-engineering)."
---

# VM Protector Reverse Engineering

## Goal

Analyze, unpack, identify VM structures, and pragmatically lift/simplify native binaries protected by commercial VM protectors (VMProtect 2.x/3.x, Themida/WinLicense 2.x/3.x, Code Virtualizer, Enigma) in authorized lab environments, prioritizing **boundary observation before full devirtualization**.

## When to use

- Triage reveals protector sections (`.vmp*`, `.themida`, `.winlic`, `.oreans`, `.vlizer`, `.enigma*`), high-entropy executable sections (`> 7.0`), stripped/redirected IATs, dense anti-debug/integrity checks, or entry/target functions branching through `push imm32; call/jmp` stubs.
- Tasks requiring unpacking, handler extraction from x64dbg/Unicorn traces, or lifting virtualized functions with `NoVmp` (VTIL) / `Triton` + `Z3` / `Miasm`.
- **Cross-reference base skills instead of duplicating:** base triage & IDA/debugger workflow -> [reverse-engineering](../reverse-engineering/SKILL.md) · anti-debug API catalog & `LinMBA` -> [obfuscation-antidebug-tools.md](../reverse-engineering/references/obfuscation-antidebug-tools.md) · YARA/IoCs/Volatility/isolation -> [malware-analysis](../malware-analysis/SKILL.md) · 4-tier claim ledger -> [research-rigor](../research-rigor/SKILL.md) · measured cracking loop -> [cracking](../cracking/SKILL.md) · generic keygen/honeypot/custom-VM techniques -> [cracking-license-re](../cracking-license-re/SKILL.md) · post-task distillation -> [skill-learner](../skill-learner/SKILL.md).

## Instructions

### Step 0 (Mandatory) — Detect & Verify Tooling

Run [scripts/env_detect.py](scripts/env_detect.py) before touching a sample (pass `--install` to set up a Python 3.12 venv in `~/.venvs/vm-re` and fetch official GitHub releases for `ScyllaHide`, `pe-sieve64`, `NoVmp`, and `unlicense` into `~/Tools/vm-re`; see [references/tooling.md](references/tooling.md)):

```powershell
python RE-Skill/skills/vm-protector-re/scripts/env_detect.py --markdown
```

### 6-Stage Workflow

| Stage | Objective | Completion Signal | Tools & Refs | Common Pitfalls |
|---|---|---|---|---|
| **1. Triage** | Identify protector + version branch, SHA-256, full packing vs selective virtualization, `VMEnter` stub scope. | `diec`/DIE MCP output, section/entropy table, IDA stub candidate list. | DIE MCP (`analyze_file`) / `diec -d -e`, [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py) | Trusting renamed/spoofed section names; assuming a binary with 2 virtualized functions is fully packed. |
| **2. Neutralize anti-analysis** | Bypass user-mode debug checks, TLS callbacks, self-hash/CRC, timing (`RDTSC`/`CPUID`), anti-VM/kernel checks (enable only observed layers). | `ScyllaTest` passes; target under debugger matches clean-run behavior (no *corrupted*/*debugger* alerts). | `x64dbg`/`x32dbg` + `ScyllaHide` (matching profile); `TitanHide` **VM snapshot only** · [references/anti-analysis.md](references/anti-analysis.md) | Placing `0xCC` (`INT3`) inside `.vmp*`/`.themida` breaks self-hash; blindly enabling all spoof hooks causes crashes. |
| **3. Unpack / dump** | *(Packed targets only)* Find OEP, dump image, rebuild IAT & redirected/emulated import stubs, verify dumped PE. | Dumped PE opens cleanly in IDA: `.text` shows clean prologues/xrefs, IAT thunks resolved. | Themida 2/3: `unlicense`; general: `Scylla` / `pe-sieve64` · [references/vmprotect.md](references/vmprotect.md), [references/themida.md](references/themida.md) | Confusing **unpack = devirtualize**; ignoring stolen OEP bytes or leaving thunks pointing into `.vmp*`/`.themida`. |
| **4. Analyze VM** | Locate `VMEnter`/`VMExit`, dispatch style (centralized vs threaded), handler table, `vIP`/`vSP`/`vregs`/`rolling_key` candidates, classify handlers, separate junk/mutation. | IDA JSON report + segmented trace CSV with `unique_handlers` and `vIP` direction. | [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py), [x64dbg_trace_vm.txt](scripts/x64dbg_trace_vm.txt), Unicorn, [handler_classify.py](scripts/handler_classify.py) · [references/vm-internals.md](references/vm-internals.md) | Assuming fixed `vIP`/`vSP` registers across builds; trusting heuristic `VXOR` tags when rolling key is inline; forgetting `DF` (`vIP` stepping backward). |
| **5. Lift & simplify** | Convert trace or bytecode into simplified IR/AST (constant folding, DCE, stack forwarding, MBA) and solve input constraints. | Expression/solver reproduces original binary output **100%** on >= 2 test vectors (including negative cases). | VMP 3.0–3.5 x64: `NoVmp` (Admin); short/low-branch: Unicorn + `Triton` + `Z3`; standalone IR: `Miasm` · [references/lifting.md](references/lifting.md) | Forgetting single-trace DSE covers 1 path only (must check `getPathConstraints()`); omitting `ac.bv(val, bits)` wrappers in Triton 1.0. |
| **6. Pragmatic stop** | Stop as soon as the task objective is met via boundary analysis without full devirtualization. | Task question answered with verified runtime/static evidence; zero wasted lifting effort. | Frida `Interceptor`, logging BPs on Win32/libc APIs, I/O diff at `VMEnter`/`VMExit` | Attempting to devirtualize `> 500k`-insn routines that just wrap Win32/TLS/file APIs observable at the boundary. |

- **When NOT to fully devirtualize:** (a) only need URLs/C2/config/decrypted buffers -> hook network/file/crypto APIs post-init; (b) only need return values or native caller branch conditions -> log args/returns at `VMEnter`/`VMExit`; (c) VM block is a thin API wrapper -> resolving import redirection suffices.

### Fast Decision Matrix

| Observed Signal | Priority Action | Primary Tools |
|---|---|---|
| Packed Themida / WinLicense 2.x–3.x (x64) | Try automated unpacking first in sandbox; fall back to x64dbg + ScyllaHide on failure | `unlicense` -> `x64dbg` + `ScyllaHide` + `pe-sieve64` |
| **Unpacked** VMProtect 3.0–3.5 x64 needing multi-branch CFG | Attempt static lift (elevated Admin) then cross-check test vectors against original binary | `NoVmp` (embeds VTIL) |
| VMProtect 2.x / 3.6+, Code Virtualizer, Enigma, or short low-branch crypto/check | Capture `VMEnter -> VMExit` trace (Unicorn if pure, x64dbg if OS-dependent) -> DSE + Z3 | [x64dbg_trace_vm.txt](scripts/x64dbg_trace_vm.txt) / `Unicorn` + `handler_classify.py` + `Triton` + `Z3` |
| Only a few functions virtualized; `.text` & IAT clean | Skip OEP unpacking; locate `VMEnter` stubs and choose boundary hooks or per-function traces | [ida_find_dispatcher.py](scripts/ida_find_dispatcher.py) |
| Anti-debug bypasses ScyllaHide via direct `syscall` (`0F 05`) or `KUSER_SHARED_DATA` | Move to test-signing VM snapshot; use HWBP/TitanHide or emulate check slice | `TitanHide` (VM only) / `Unicorn` |
| Enigma Virtual Box (in-memory embedded files) | Hook `NtCreateFile`/`NtOpenFile`/`NtReadFile` post-init instead of static container RE | `x64dbg` / `Frida` |
| Trace `> 500k` insns, heavy input-dependent branching, or dense OS API calls | Stop global DSE; split per call boundary or switch to I/O boundary hooks | `Frida` / conditional logging BP |

### Rigor & Honest Limits

- **Rigor** (inherits [research-rigor](../research-rigor/SKILL.md)): every report must record **SHA-256**, **protector + specific version** (or `unverified`), tool/MCP versions, offset/RVA/VA conventions, and strictly separate **`verified`** (trace/disasm/native run) vs **`hypothesis`** (heuristic tags from `ida_find_dispatcher.py` / `handler_classify.py`) vs **`unverified`**. Never fabricate addresses, `VM_CONTEXT` offsets, or handler names.
- **Honest limits:** `NoVmp` v1.0.6 targets **unpacked VMProtect 3.0–3.5 x64** only and requires Administrator elevation (3.6+ / 32-bit usually fail); `unlicense` 0.4.0 **unpacks only** and does not devirtualize `Tiger`/`Fish`/`Dolphin`/`Puma`/`Shark`/`Lion`/`Falcon` VMs (modern Themida 3.x requires narrow manual/trace lifting); `x64dbg_trace_vm.txt` runs as a static script if `x64dbgMCP` plugins are not built. **Stop and report** when commercial samples/licenses are missing, kernel drivers are needed without a VM snapshot, or manual lifting cost exceeds boundary analysis value.

### Post-Sample Improvement

After every completed sample (or skill-caused stop — skip environment faults), append 1 entry to [lessons.md](lessons.md) (`protector/version`, signals, what worked, what failed, time spent — **never** keys/serials/flags/secrets), then distill per [skill-learner](../skill-learner/SKILL.md) (pruning pass every 5 samples, keep `SKILL.md` <= 150 soft / 250 hard lines, log 1 line in [CHANGELOG.md](../../CHANGELOG.md)).

## Examples

- **Input:** "Analyze an authorized PE64 with `.vmp0` entropy 7.81 and IAT reduced to `LoadLibraryA`/`GetProcAddress`; recover the activation check condition."
  **Output:** Runs Step 0 (`env_detect.py`), confirms VMProtect branch via DIE, unpacks in sandbox using `x64dbg` + `ScyllaHide` (`VMProtect` profile, avoiding `0xCC` in `.vmp0`) -> memory-exec `.text` -> `Scylla`/`pe-sieve64`. Runs `ida_find_dispatcher.py` on the dump to find the checker's `VMEnter`. Uses `NoVmp` (Admin) if VMP 3.0–3.5 x64; otherwise traces the checker slice (Unicorn/`x64dbg_trace_vm.txt`), classifies handlers with `handler_classify.py`, runs `Triton` + `Z3` symbolic replay (checking `getPathConstraints()`), and verifies on the unmodified binary outside any debugger.
- **Input:** "An authorized Themida 3.x binary needs only its C2 endpoint and pre-encryption payload extracted."
  **Output:** Runs Step 0 + DIE triage. Applies Stage 6 (skip VM devirtualization): attempts `unlicense` 0.4.0 or executes in an isolated VM snapshot with FakeNet/INetSim + boundary hooks (`WinHttpSendRequest`/`SSL_write`/`BCryptEncrypt` post-init), reporting observed data with SHA-256 and separating `verified` boundary output from uninspected VM internals.

## Constraints

- Execute, debug, hook, or unpack binaries **only** in authorized lab environments or isolated VM snapshots (networking disabled for untrusted samples); never load research kernel drivers (`TitanHide`) onto a primary host OS.
- Never jump straight to devirtualization before completing Step 0 ([scripts/env_detect.py](scripts/env_detect.py)) and evaluating boundary hooking.
- Never fabricate tool outputs, promote heuristic tags to verified semantics, invoke native functions as black-box oracles in place of understanding logic (except documented I/O boundary observation), or write real serials/keys/flags/secrets or personal paths into `SKILL.md`, `references/*.md`, or [lessons.md](lessons.md).
- Always run `python RE-Skill/skills/skill-learner/scripts/validate_skills.py` (`exit 0`) after any skill edit and append 1 formatted line to [CHANGELOG.md](../../CHANGELOG.md).
