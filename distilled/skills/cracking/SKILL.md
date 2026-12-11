---
name: cracking
description: "Analyze and solve license/activation checks, keygens, serial/token recovery, and rollback-ready patches across platforms (PE/ELF/Mach-O, .NET/JVM/Python/Electron/WASM, APK/IPA, scripts, firmware) via a measured loop (triage -> analyze -> verify -> metrics -> distill). Do not use for general binary understanding without a cracking/licensing objective (route to reverse-engineering)."
---

# Cracking & License-Check Loop (Platform-Agnostic)

Solve authorized cracking/license/trial/activation/keygen/serial/rollback-patch targets through a verified measured loop `triage → analyze → verify → metrics → distill`, accumulating playbooks via [DISTILL.md](DISTILL.md) without duplicating RE basics.

**Use when:** reversing license/activation, writing keygens, recovering serials/flags, bypassing anti-debug/integrity, or building rollback patches on authorized multi-platform targets.
**Refs:** [cracking-license-re](../cracking-license-re/SKILL.md) (deep devirt/honeypot/token/inverse) · [reverse-engineering](../reverse-engineering/SKILL.md) · [crypto-attacks](../crypto-attacks/SKILL.md) · [binary-exploitation](../binary-exploitation/SKILL.md) · [mobile-security](../mobile-security/SKILL.md) · [malware-analysis](../malware-analysis/SKILL.md) · [ctf-workflow](../ctf-workflow/SKILL.md) · [anti-agent-hardening](../anti-agent-hardening/SKILL.md) (anti-AI/anti-analyst hardening: poison/decoys, exhaustion traps, entanglement, runtime shields; drifting values, analyzer OOM) · [skill-learner](../skill-learner/SKILL.md).

## 1. Constraints & environment
- Untrusted binaries: isolated VM/sandbox, networking disabled, clean snapshot first (authorized only); no safe sandbox → stop and report before executing.
- Static first (IDA/Ghidra/BN/r2, ILSpy/dnSpy, jadx, bytecode/script tools); dynamic only when static insufficient (GDB/LLDB, x64dbg/WinDbg, Frida, emulators); never read writeups for the active practice target.
- Honor per-target rules (no patch/brute-force when a deterministic solver/keygen is required); inherit anti-fabrication, anti-oracle, anti-blind-tweak, pre-patch parity gates from [reverse-engineering](../reverse-engineering/SKILL.md).

## 2. Per-target loop
1. **TRIAGE (≤5 calls):** unpack archives; record format, arch/ABI, compiler/runtime/packer/entropy, filtered strings (no `head`-truncation), imports/exports/symbols, early init hooks (TLS, `.init_array`, `__mod_init_func`, `JNI_OnLoad`, static ctors), anti-debug/integrity, SHA-256, offset/RVA/VA conventions.
2. **ANALYZE/SOLVE:** load matching `playbooks/`, tracking `tool_calls`, `dead_ends`, `duration_s`; extract workflows repeated across ≥2 targets into `scripts/`.
3. **VERIFY:** run the unmodified target natively in sandbox; capture stdout/exit/acceptance (no live proof → `unsolved`, don't add to `regression/`); set `LD_LIBRARY_PATH`/`DYLD_LIBRARY_PATH`/`PATH` if bundled runtime missing.
4. **LOG METRICS:** 1 JSON line to [metrics.jsonl](metrics.jsonl): `{"id","type","result","tool_calls","duration_s","dead_ends","skill_version"}`.
5. **DISTILL:** after every target (except env failures) per [DISTILL.md](DISTILL.md); back up before editing; keep only if all 4 gates pass; pruning pass every 5 targets.

## 3. Playbook routing
| Triage signal | Playbook |
|---|---|
| Unpacked; encode/decode, XOR/affine, DFA tables, widened arrays, multi-layer overlays/trailers | [static-encoding.md](playbooks/static-encoding.md) |
| Grouped name/ID + serial/license pairs (keygen), constant-time bitmask compare / token derivation | [keygen-hash.md](playbooks/keygen-hash.md) |
| Multi-round ARX/block cipher, branchless silent anti-debug, plaintext decoy strings/flags | [reversible-arx.md](playbooks/reversible-arx.md) |
| High-entropy sections / self-decrypting entry stub, lazy constant thunks, bytecode VM, obfuscated Go, non-NUL strings | [packed-vm.md](playbooks/packed-vm.md) |
| Scripts/bytecode (JS, Python exec/marshal), managed .NET w/o decompiler, WASM | [script-wasm.md](playbooks/script-wasm.md) |
| Windows PE offline triage / MinGW runtime DLLs / archive extraction on PowerShell 5.1 | [pe-offline.md](playbooks/pe-offline.md) ([pe_triage.py](scripts/pe_triage.py)) |

## 4. Decision rules
- Core code small / no symbols → dump full disasm to `scratch/`, read in 1–2 slices; large → trace reverse xrefs from target strings/APIs (`xref → caller → checker`).
- Validation uses anti-debug/integrity, handle hardening, or lazy constant thunks → trace clean sentinels statically, read slot-decode branch in dispatcher, or use a spawned creator handle / out-of-`.text` system-I/O hooks after init.

## 5. Stop condition
- `tool_calls` > 2× average for same `type` in [metrics.jsonl](metrics.jsonl) without progress → stop, record `dead_ends`, run DISTILL, next target (first 3 targets lacking an average: hard cap 60 calls).

## Constraints
- Authorized targets only (private lab, owned software, licensed assessments, CTF/crackmes); `SKILL.md` ≤100 lines, `playbooks/*.md` ≤40; permitted patches pass RE pre-patch gates and keep original bytes; inherit zero-leak (no serials/flags/secrets/VAs), single-skill-per-turn distillation, validator run, [CHANGELOG.md](../../CHANGELOG.md) logging from [skill-learner](../skill-learner/SKILL.md) + [DISTILL.md](DISTILL.md).
