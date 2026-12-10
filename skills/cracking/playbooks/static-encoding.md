# Playbook: Static Encoding, Byte-Wise & Widened Arrays

## Applicability Signals
- Unpacked binary/module with low/medium code entropy; init hooks (TLS / `.init_array` / `__mod_init_func` / static ctors) are empty or standard runtime boilerplate.
- Accept/reject strings are plaintext in rodata/constant pool; uses fixed encodings (Base64/hex/substitution), per-byte transforms (`xor`/`add`/`sub`/`rol` by index `i`), or widened arrays (`uint32_t`/`uint64_t`) hidden from `strings`.

## Steps
1. Run platform triage (SHA-256, entropy, init hooks, imports, overlay/trailer, target strings; for offline Windows PE see [pe-offline.md](pe-offline.md)).
2. Follow reverse `xref` from target strings/APIs to the caller, then open the invoked checker routine (avoid dumping CRT/stdlib boilerplate).
3. Classify the check:
   - Symmetric `f(input) == f(embedded)` with injective `f`: confirm `embedded` is unmodified and read the source array directly.
   - Index-dependent transform `g(input[i], i) == target[i]` (XOR/add/sub/rot): invert operations in exact reverse order `mod 256`.
   - Fixed encoding `f(input) == const`: dump the referenced table, verify padding/endianness, and decode deterministically.
   - State-transition table (DFA `st = tbl[st * K + f(c)]`): read matrix `tbl` and backtrack the unique transition to the accepting state (watch for branchless anti-debug shifting the accept state under a debugger).
   - Multi-layer overlay / trailer (trailing data after EOF paired with a decoy `main` lacking a real check): peel `data[ov_off:]` through Base64 / hex / single-byte or repeating XOR / nested magic headers (PDF `/OpenAction /JS`, ZIP, zlib; watch literal `\n` escapes in PDFs).
4. For string-building loops / SSO buffers / UTF-16 or UTF-32 arrays, verify element stride (`2`/`4` bytes) and low-byte masks.
5. Write standalone `solve.py`; verify natively on the unmodified target with both valid and invalid inputs (set loader path if shared libraries are missing; use raw `bytes` `stdin`/`stdout` without `text=True` when failure paths emit non-UTF-8 bytes). When rules ask for the **decrypted console success output** rather than the input key, capture the exact printed string produced by the unique valid input before submitting.

## Common Pitfalls & Fast Avoids
- Dumping noisy runtime helpers or truncating `stdout` -> always follow the call edge `xref -> caller -> checker`.
- Inverting `(x ^ k) + c*i` in the wrong order -> subtract `c*i` (`& 0xff`) first, then XOR `k`.
- Misreading endianness or element width when extracting embedded constant arrays.

## Limits
- Never patch conditional jumps or brute-force when target rules prohibit it; never call native functions in memory as a black-box oracle.
