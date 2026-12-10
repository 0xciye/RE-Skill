---
name: cracking-license-re
description: "Platform-agnostic cracking and protection-analysis techniques for authorized binaries, apps, and license checks (native PE/ELF/Mach-O, managed bytecode, mobile, firmware): honeypot filtering, environment-token capture, static VM devirtualization, bijective inverse solvers, and verified rollback patching. Route end-to-end measured cracking loops to cracking; do not use for vuln hunting, exploit chains, or malware IoCs."
---

# Cracking, Keygenning, and License-Check Techniques

## Goal

Provide canonical, platform-agnostic recovery techniques to produce deterministic serials, keygens, activation tokens, or verified rollback patches from authorized software, license checks, keygenmes, and crackmes — honoring target rules (no blind patching or brute force when a deterministic key solver is required).

## When to use

- Reversing license/trial/activation checks, serial validators, keygen routines, or custom bytecode VMs across any OS, architecture, or runtime; separating decoy/honeypot checks from the authoritative validator; inverting bijective multi-stage transforms into a standalone solver.
- Producing minimal rollback-ready patches (native bytes or bytecode/IL/smali) when explicitly allowed (must clear [reverse-engineering](../reverse-engineering/SKILL.md) Step 5.5).
- Optional platform-specific ref (load only for obfuscated Win64 PEs / `SplitMix64` nested VMs): [references/win64-nested-vm-notes.md](references/win64-nested-vm-notes.md).
- **Route elsewhere:** end-to-end measured cracking loop (`metrics.jsonl`, `regression/`, `playbooks/`, stop threshold) → [cracking](../cracking/SKILL.md) · general reverse engineering, unpacking, diffing, or vuln tracing → [reverse-engineering](../reverse-engineering/SKILL.md) · standard cipher/PRNG/RSA/ECC/lattice attacks → [crypto-attacks](../crypto-attacks/SKILL.md) · exploit PoCs → [binary-exploitation](../binary-exploitation/SKILL.md) · timed CTF orchestration → [ctf-workflow](../ctf-workflow/SKILL.md) · malware triage → [malware-analysis](../malware-analysis/SKILL.md).

## Instructions

Keep **one** incrementally updated `analyze.py` plus **one** standalone `solve.py` per target. Record SHA-256, rule constraints (keygen-only vs patch-allowed), target format/ABI, and exact file-offset / RVA / VA conventions.

### 1. Survey protections before deep decompilation

- Reuse base triage from [reverse-engineering](../reverse-engineering/SKILL.md) Step 2; for managed/packaged apps (`.NET`/JVM/DEX/Python/JS-Electron/WASM), decompile metadata/bytecode before inspecting native bridges; fold global-seeded constant decoders, lazy string decryptors, encoded pointer tables, and algebraic opaque predicates offline before analyzing core checks. (Obfuscated Win64 PE notes: [references/win64-nested-vm-notes.md](references/win64-nested-vm-notes.md).)
- If validation diverges during startup → inspect early init hooks statically (TLS callbacks, `.init_array`, `__mod_init_func`, `JNI_OnLoad`, module/static constructors) for clean vs debugged sentinel constants instead of stepping runtime init interactively.

### 2. Defeat honeypots and capture clean environment tokens

- **Honeypot early-check filter:** readable strings or passing outputs from clean early loops may be decoys whose mismatch status is discarded downstream behind an opaque predicate. Trace every helper's return/out-param to the authoritative gate, and validate recovered chunks against key-derived output/feature decryptors plus a clean run.
- **Late attach outside self-hash scope:** before placing software breakpoints (`0xCC`/`brk`/`trap`) or inline hooks (Frida `Interceptor`), xref hashing helpers to map integrity-checked code and read-only data ranges. Launch un-debugged so startup checks store clean sentinels while blocking on input, then attach only at an unhashed wrapper boundary to inspect clean combined tokens; confirm the token decrypts downstream tables cleanly rather than guessing masks.

### 3. Devirtualize custom bytecode VMs statically

- Locate the VM fetch loop, PC/state update, and handler dispatch table; decrypt fixed-stride or stream-masked bytecode and companion CFG tables offline into one IR listing before reversing individual handlers.
- Collapse duplicate/shadow handler tables and opaque noise handlers first, verify conditional-branch (`cbr`/`select`) polarity on a known fail input, and watch for self-modifying or input-keyed bytecode slices in nested VMs (worked `SplitMix64`/dual-table notes: [references/win64-nested-vm-notes.md](references/win64-nested-vm-notes.md)).

### 4. Invert deterministically and verify natively

- **Exact bijective inverses (mod 2^w):** invert `x ^= x << s` and `x ^= x >> s` by fixed-point re-substitution `ceil(w / s)` times; invert odd-constant multiply via `pow(m, -1, 1 << w)`; invert ARX/Feistel rounds in reverse order (`R = ror(R ^ L, r2); L = rol((L ^ rk) - R, r1)`); regenerate seeded Fisher–Yates S-boxes forward then tabulate `inv_sbox`; undo CBC-XOR feedback (`b[j] ^= b[j - 1]`) from `j = n - 1` down to `1`.
- **Clean verification:** feed `solve.py`'s output into the unmodified target outside any debugger/instrumentation and require both the expected success output/behavior and exit status. When patching is permitted, clear [reverse-engineering](../reverse-engineering/SKILL.md) Step 5.5 and retain original bytes for rollback.

## Examples

- **Input:** "Recover a deterministic license key from an authorized stripped desktop binary (ELF/Mach-O/PE) with opaque-predicate bloat, an early init anti-debug hook, and an encrypted custom VM."
  **Output:** Isolates core validator routines via triage/xrefs and extracts clean init-hook sentinels statically, discards unconsumed early ASCII decoys, spawns un-debugged to input pause and attaches at an unhashed wrapper via Frida to capture clean runtime tokens, decrypts bytecode/CFG offline and collapses redundant dispatch into IR, inverts each bijective stage in `solve.py`, and verifies against the unmodified binary natively.
- **Input:** "An authorized app/keygenme rejects a serial that passes its first prefix/XOR check cleanly."
  **Output:** Traces the early helper's output forward to check whether downstream logic masks it off behind an opaque predicate or mixes an environment token into a later stage, checks any keyed output decryptor for independent chunk validity, and pivots to the authoritative validator.

## Constraints

- Operate **only** on explicitly authorized software, license checks, CTF binaries, keygenmes, or crackmes; honor target rules (no patching or brute force when a deterministic solver is required).
- Inherit anti-oracle, anti-bloat, anti-blind-tweak, raw-disassembly/bytecode verification, and pre-patch parity gates from [reverse-engineering](../reverse-engineering/SKILL.md) and [crypto-attacks](../crypto-attacks/SKILL.md), and post-task distillation hygiene from [skill-learner](../skill-learner/SKILL.md).
- Never treat an early passing sub-check as authoritative without tracing its consumer and verifying cleanly on the unmodified target; never place inline BPs/hooks inside self-hashed ranges before mapping integrity boundaries.
