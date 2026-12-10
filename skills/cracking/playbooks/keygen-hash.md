# Playbook: Keygen & Multi-Pass Serial Check

## Applicability Signals
- Target expects a grouped `name`/ID + `serial`/license pair (e.g., `PFX-XXXX-YYYY-ZZZZ`), often with case normalization and charset constraints.
- Final comparison uses constant-time bit accumulation `(a1 ^ b1) | (a2 ^ b2) | ... == 0`, or uses the valid serial itself as a key to decrypt activation strings/payloads.

## Steps
1. Run platform triage (for offline Windows PE see [pe-offline.md](pe-offline.md)); read any bundled README/docs for input format and sample vectors.
2. If core code is small, dump all functions to `scratch/` and read in 1–2 slices; if large, pivot via reverse `xref` from `serial`/`license` prompts or error messages.
3. Isolate 4 routines: (a) `name`/ID normalization/validation, (b) `serial` string-to-integer group parser, (c) per-pass expected-value derivation (watch 16/32/64-bit widths, rotates, FNV/LCG/golden-ratio constants), and (d) comparison + token/payload decryption.
4. Map pointer arguments according to the platform ABI (`rdi,rsi,rdx,rcx,r8,r9` SysV x64 · `rcx,rdx,r8,r9` Win64 · `x0..x7` ARM64 · `a0..a7` RISC-V) across `parse_serial`, `derive`, and `compare` — **output group order is often permuted** relative to pass execution order.
5. Write a general keygen for any valid `name`/ID in `solve.py`; verify natively on the unmodified target with >= 2 distinct valid inputs, case-sensitivity checks, and 1 invalid/decoy serial.

## Common Pitfalls & Fast Avoids
- Python arbitrary-precision integers silently corrupt 16/32/64-bit hashes -> always mask `& 0xFFFF` / `& 0xFFFFFFFF` / `& 0xFFFFFFFFFFFFFFFF` after adds, multiplies, left shifts, and rotates.
- Confusing sign-extension (`movsx`, `ldrsb`) with unsigned byte loads (`& 0xFF`) when reading ASCII/UTF-8 characters.
- Minimal-compiler unwind/symbol tables can place function entries a few bytes past the prologue -> inspect preceding bytes if an `xref` misses.

## Limits
- Never patch the final branch when output or features are decrypted from the serial (produces garbage); never brute-force serials when deterministic generation/inversion is possible.
