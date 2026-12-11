---
name: cracking-license-re
description: "Platform-agnostic cracking and protection-analysis techniques for authorized binaries, apps, and license checks (native PE/ELF/Mach-O, managed bytecode, mobile, firmware): honeypot filtering, environment-token capture, static VM devirtualization, bijective inverse solvers, and verified rollback patching. Route end-to-end measured cracking loops to cracking; do not use for vuln hunting, exploit chains, or malware IoCs."
---

# Cracking, Keygenning, and License-Check Techniques

Produce deterministic serials/keygens/activation tokens or verified rollback patches from authorized software, license checks, keygenmes, crackmes — honoring target rules (no blind patch/brute force when a deterministic solver is required).

**Use when:** reversing license/trial/activation/serial validators/keygens/custom bytecode VMs on any OS/arch/runtime; separating decoy/honeypot from authoritative validator; inverting bijective multi-stage transforms into a standalone solver; minimal rollback patches (native/IL/smali) when allowed (clear [reverse-engineering](../reverse-engineering/SKILL.md) §5.5).
Optional platform ref (obfuscated Win64 PE / SplitMix64 nested VMs): [references/win64-nested-vm-notes.md](references/win64-nested-vm-notes.md).
**Route:** measured loop (metrics/regression/playbooks/stop) → [cracking](../cracking/SKILL.md) · general RE/unpack/diff/vuln → [reverse-engineering](../reverse-engineering/SKILL.md) · cipher/PRNG/RSA/ECC/lattice → [crypto-attacks](../crypto-attacks/SKILL.md) · exploit PoC → [binary-exploitation](../binary-exploitation/SKILL.md) · CTF → [ctf-workflow](../ctf-workflow/SKILL.md) · malware → [malware-analysis](../malware-analysis/SKILL.md).

Keep **one** incremental `analyze.py` + **one** standalone `solve.py` per target. Record SHA-256, rule constraints (keygen-only vs patch-allowed), format/ABI, offset/RVA/VA conventions.

## 1. Survey protections before deep decompilation
- Reuse base triage ([reverse-engineering](../reverse-engineering/SKILL.md) §2). Managed/packaged → decompile metadata/bytecode before native bridges. Fold global-seeded constant decoders, lazy string decryptors, encoded pointer tables, and algebraic opaque predicates offline before core checks.
- Validation diverges at startup → inspect early init hooks statically (TLS callbacks, `.init_array`, `__mod_init_func`, `JNI_OnLoad`, static ctors) for clean vs debugged sentinel constants, not interactive stepping.
- **.NET:** `de4dot --detect` then `de4dot` deobfuscate (keep the original); decompile with `ilspycmd -p`; prefer IL-patch (`ldc.i4.1; ret` to force a bool gate) over C# recompile, and script metadata edits with dnlib; async/`yield` validators compile to `MoveNext()` state machines (read IL, not the C# view); a module `.cctor` may run anti-tamper first.

## 2. Defeat honeypots, capture clean environment tokens
- **Honeypot early-check filter:** readable strings / passing early loops may be decoys whose mismatch is discarded downstream behind an opaque predicate. Trace every helper's return/out-param to the authoritative gate; validate recovered chunks against key-derived output/feature decryptors + a clean run.
- **Late attach outside self-hash scope:** before SW breakpoints (`0xCC`/`brk`/`trap`) or inline hooks (Frida Interceptor), xref hashing helpers to map integrity-checked code + rodata ranges. Launch un-debugged so startup stores clean sentinels while blocking on input, then attach only at an unhashed wrapper boundary to read clean combined tokens; confirm the token decrypts downstream tables cleanly rather than guessing masks.

## 3. Devirtualize custom bytecode VMs statically
- Locate the VM fetch loop, PC/state update, handler dispatch table; decrypt fixed-stride or stream-masked bytecode + CFG tables offline into one IR listing before reversing handlers.
- Collapse duplicate/shadow handler tables and opaque noise handlers first; verify conditional-branch (`cbr`/`select`) polarity on a known-fail input; watch for self-modifying or input-keyed bytecode slices in nested VMs.

## 4. Invert deterministically and verify natively
- **Exact bijective inverses (mod 2^w):** invert `x ^= x << s` and `x ^= x >> s` by fixed-point re-substitution `ceil(w/s)` times; invert odd-constant multiply via `pow(m,-1,1<<w)`; invert ARX/Feistel rounds in reverse (`R = ror(R^L, r2); L = rol((L^rk)-R, r1)`); regenerate seeded Fisher–Yates S-boxes forward then tabulate `inv_sbox`; undo CBC-XOR feedback (`b[j] ^= b[j-1]`) from `j=n-1` down to `1`.
- **Clean verification:** feed `solve.py` output into the unmodified target outside any debugger/instrumentation, require both expected success output and exit status. Patching permitted → clear [reverse-engineering](../reverse-engineering/SKILL.md) §5.5, retain original bytes.

## Constraints
- Authorized software/checks/CTF/keygenmes/crackmes only; honor target rules (no patch/brute force when a deterministic solver is required).
- Inherit anti-oracle, anti-bloat, anti-blind-tweak, raw-disasm/bytecode verification, pre-patch parity gates from [reverse-engineering](../reverse-engineering/SKILL.md) + [crypto-attacks](../crypto-attacks/SKILL.md); distillation hygiene from [skill-learner](../skill-learner/SKILL.md).
- Never treat an early passing sub-check as authoritative without tracing its consumer + verifying cleanly; never place inline BPs/hooks inside self-hashed ranges before mapping integrity boundaries.
