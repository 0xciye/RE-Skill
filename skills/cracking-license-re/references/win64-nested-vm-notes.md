# Cracking & License RE — Win64 Nested-VM & Obfuscation Notes

Companion reference to [cracking-license-re](../SKILL.md). Open only when inspecting heavily obfuscated Win64 PEs or custom encrypted bytecode VMs matching the patterns below.

## Win64 PE survey & Windows CLI quirks

- **`.pdata` + user TLS callback split:** enumerate `IMAGE_DIRECTORY_ENTRY_EXCEPTION` 12-byte `RUNTIME_FUNCTION` records to isolate compact user routines inside bloated `.text`. Flag `IMAGE_TLS_DIRECTORY` callbacks at low user RVAs ahead of CRT `__dyn_tls_init`; extract clean vs debugged sentinel constants directly from `cmp`/`cmov` instead of stepping early startup under a debugger.
- **Lazy string decryptors & encoded ptr tables:** locate shared lazy-init decryptors (e.g. `lock cmpxchg` state byte + PRNG/xorshift stream) and scan `.text` for `E8`/`E9` sites over raw opcode byte windows when backward disassembly desyncs. Recover relocation-backed encoded pointer tables (e.g. `t0 - (t1 ^ t2)` or `slot + imm64`) statically via `.reloc` mapped onto `FF 25` IAT thunks.
- **Seed-folded constants & algebraic opaque identities:** if one read-only global feeds `rol`/`shr`/`xor` immediate decoding (`rol(k, r) ^ k ^ imm`), fold it in Python before reading arithmetic. Discard `rdtsc`-seeded branches reducing to identities mod 2^w (`a² - b² == (a+b)(a-b)`, `((~(y^y) & x) ^ y) ^ (x^y) == 0`, `x * ~x` always even) instead of waiting on GUI decompilation of 200 KB+ functions.
- **Windows CLI quirks:** `llvm-strings` (llvm-mingw) rejects GNU `-e l` for UTF-16LE — scan raw bytes in Python with `(?:[\x20-\x7e]\x00){5,}`; pass `--file <path>` (not a bare positional argument) to [binary_analyzer.py](../../reverse-engineering/scripts/binary_analyzer.py).

## PRNG-encrypted & nested custom bytecode VMs

- **Fixed-width PRNG-encrypted instruction tables:** inspect the single bytecode pointer read in the VM fetch loop; when fixed-stride records (`N * stride`) use an affine PC permutation masked by `SplitMix64(pc)` (or similar stateless mixer), decrypt all `N` instructions offline. Watch for a per-instruction flag bit skipping XOR on relocated pointer immediates.
- **Companion-table mixer reuse:** basic-block PC maps, switch-case keys, and switch targets often share the exact same `SplitMix64` multipliers, shifts, and XOR constant — extract only the table-specific additive offset to dump the full CFG/IR to one text file.
- **Dual-table & shadow-duplicated dispatch:** compute `opA(op)` and `opB(op)` across the entire opcode index space when parity dispatch switches between two encoded handler tables (`tableA`/`tableB`) — if identical, drop the branch. Separate contiguous `rdtsc`-noise/trap handler ranges from real logical opcodes duplicated via a random shadow bit (`2 * K` entries behind a permutation + linear-XOR table) before reading handler bodies.
- **Nested VM-in-VM & delayed XOR-SMC:** trace running stream-cipher decryption state per fetched opcode/operand byte inside the inner interpreter, record any late toggle enabling XOR decryption over sub-slice `[a, b)` keyed by an earlier input chunk, verify embedded bytecode self-hashes (FNV/CRC), and confirm `cbr`/`select` true-vs-false polarity on a known fail branch before inverting.
