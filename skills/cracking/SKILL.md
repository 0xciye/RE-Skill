---
name: cracking
description: "Analyze and solve license/activation checks, keygens, serial/token recovery, and rollback-ready patches across platforms (PE/ELF/Mach-O, .NET/JVM/Python/Electron/WASM, APK/IPA, scripts, firmware) via a measured loop (triage -> analyze -> verify -> metrics -> distill). Do not use for general binary understanding without a cracking/licensing objective (route to reverse-engineering)."
---

# Cracking & License-Check Loop (Platform-Agnostic)

## Goal
Solve authorized cracking, license/trial/activation, keygen, serial/token, and rollback-patch targets through a verified, measured loop (`triage -> analyze -> verify -> metrics -> distill`), accumulating reusable playbooks via [DISTILL.md](DISTILL.md) without duplicating foundational RE skills.

## When to use
- Use when reversing license/activation checks, writing keygens, recovering serials/flags, bypassing anti-debug/integrity checks, or building rollback-ready patches on authorized multi-platform targets.
- Foundational references: [cracking-license-re](../cracking-license-re/SKILL.md) (deep devirt/honeypot/token/inverse) · [reverse-engineering](../reverse-engineering/SKILL.md) · [crypto-attacks](../crypto-attacks/SKILL.md) · [binary-exploitation](../binary-exploitation/SKILL.md) · [mobile-security](../mobile-security/SKILL.md) · [malware-analysis](../malware-analysis/SKILL.md) · [ctf-workflow](../ctf-workflow/SKILL.md) · [skill-learner](../skill-learner/SKILL.md).

## Instructions
### 1. Constraints & Environment
- Untrusted binaries: execute only inside an isolated VM/sandbox with networking disabled and a clean snapshot beforehand (authorized targets only); if no safe sandbox is available, stop and report before executing anything.
- Static first (choose platform-appropriate tools: IDA/Ghidra/BN/r2, ILSpy/dnSpy, jadx, bytecode/script tools), dynamic only when static analysis is insufficient (GDB/LLDB, x64dbg/WinDbg, Frida, emulators); never consult writeups for the active practice target.
- Honor per-target rules (no patching or brute-forcing when a deterministic solver/keygen is required) and inherit anti-fabrication, anti-oracle, anti-blind-tweak, and pre-patch parity gates from [reverse-engineering](../reverse-engineering/SKILL.md).

### 2. Per-Target Loop
1. **TRIAGE (<= 5 tool calls):** recursively unpack archives if needed; record format (PE/ELF/Mach-O/APK/IPA/managed/script/firmware), arch/ABI, compiler/runtime/packer/entropy, filtered strings (never truncate with `head` to claim absence), imports/exports/symbols, early init hooks (TLS, `.init_array`, `__mod_init_func`, `JNI_OnLoad`, static ctors), anti-debug/integrity checks, SHA-256, and file-offset/RVA/VA conventions.
2. **ANALYZE / SOLVE:** load the matching playbook in `playbooks/`, tracking `tool_calls`, `dead_ends`, and `duration_s`; extract workflows repeated across `>= 2` targets into `scripts/`.
3. **VERIFY:** execute the unmodified target natively in the sandbox and capture stdout/exit code or acceptance state (no live proof -> `unsolved`, do not add to `regression/`); set local loader paths (`LD_LIBRARY_PATH`/`DYLD_LIBRARY_PATH`/`PATH`) if bundled runtime `.so`/`.dylib`/`.dll` files are missing.
4. **LOG METRICS:** append 1 JSON line to [metrics.jsonl](metrics.jsonl): `{"id","type","result","tool_calls","duration_s","dead_ends","skill_version"}`.
5. **DISTILL:** run after every target (except environment failures) per [DISTILL.md](DISTILL.md) — inherits [skill-learner](../skill-learner/SKILL.md), backs up *before editing*, and keeps changes only if all **4 acceptance gates** pass; run a pruning pass every 5 targets.

### 3. Playbook Routing Table
| Triage signal | Playbook |
|---|---|
| Unpacked; encode/decode, XOR/affine, DFA tables, widened arrays, or multi-layer overlays/trailers | [static-encoding.md](playbooks/static-encoding.md) |
| Grouped `name`/ID + `serial`/license pairs (keygen), constant-time bitmask compare / token derivation | [keygen-hash.md](playbooks/keygen-hash.md) |
| Multi-round ARX/block cipher, branchless silent anti-debug, plaintext decoy strings/flags | [reversible-arx.md](playbooks/reversible-arx.md) |
| High-entropy sections / entry self-decrypting stub, lazy constant thunks, bytecode VM, obfuscated Go, non-`NUL` strings | [packed-vm.md](playbooks/packed-vm.md) |
| Scripts/bytecode (JS, Python `exec`/`marshal`), managed `.NET` without decompiler, or WebAssembly (`.wasm`) | [script-wasm.md](playbooks/script-wasm.md) |
| *(Platform-specific)* Windows PE offline triage / MinGW runtime DLLs / archive extraction on PowerShell 5.1 | [pe-offline.md](playbooks/pe-offline.md) ([pe_triage.py](scripts/pe_triage.py)) |

### 4. Decision Rules ("If X then Y")
- If core code is small or lacks symbols/unwind metadata -> dump full disassembly to `scratch/` and read in 1–2 slices; if large -> trace reverse xrefs from target strings/APIs (`xref -> caller -> checker`).
- If validation uses anti-debug/integrity checks, process-handle hardening, or lazy constant thunks -> trace clean sentinel values statically, read the slot-decode branch directly in the dispatcher, or use a spawned creator handle / out-of-`.text` system I/O API hooks after initialization.

### 5. Stop Condition
- If `tool_calls` exceeds `2x` the average for the same `type` in [metrics.jsonl](metrics.jsonl) without new progress -> stop, record `dead_ends`, run [DISTILL.md](DISTILL.md), and move to the next target (for the first 3 targets without a category average, use a hard cap of **60 tool calls**).

## Examples
- **Input:** "Analyze and write a keygen for an authorized stripped ARM64 ELF/Mach-O license checker `license_cli` in the lab."
  **Output:** Runs triage in <= 5 calls (format, ABI, entropy, `.init_array`/`__mod_init_func`, unfiltered target strings), opens [keygen-hash.md](playbooks/keygen-hash.md), reverses checks statically, writes standalone `solve.py`, verifies natively against >= 2 valid IDs + 1 invalid serial, logs to [metrics.jsonl](metrics.jsonl), and distills via [DISTILL.md](DISTILL.md).
- **Input:** "A VM-protected authorized desktop binary exceeds `2x` average `tool_calls` inside its bytecode dispatcher with no new progress."
  **Output:** Stops per Section 5, logs `result: "unsolved"`, skips `regression/`, distills the dead-end signature into `playbooks/packed-vm.md`, and moves to the next target.

## Constraints
- Authorized targets only (private lab, owned software, licensed security assessments, CTF/crackmes); `SKILL.md` <= 100 lines, `playbooks/*.md` <= 40 lines; permitted patches must pass [reverse-engineering](../reverse-engineering/SKILL.md) pre-patch gates and retain original bytes for rollback; inherit zero-leak rules (no serials/flags/secrets/VAs), single-skill-per-turn distillation, validator execution, and [CHANGELOG.md](../../CHANGELOG.md) logging from [skill-learner](../skill-learner/SKILL.md) and [DISTILL.md](DISTILL.md).
