---
name: crypto-attacks
description: "Identify embedded cryptographic algorithms from constants and round counts, audit implementation weaknesses (hardcoded keys, weak PRNG/KDF, ECB, nonce reuse, CBC/RSA padding oracles, lattice/RSA math flaws), extract keys, and write Python decryptors. Do not use for general binary disassembly or TLS pinning checks."
---

# Embedded Cryptography Analysis and Attacks

## Goal

Detect and identify cryptographic primitives inside binaries or protocols, pinpoint implementation or mathematical weaknesses, extract keys or recover plaintext, and ship a verified Python script reproducing the result.

## When to use

- Identifying a cipher, hash, checksum, or custom transform discovered while reversing a binary, firmware image, malware sample, or authorized handshake.
- Auditing key provenance, cipher mode, IV/nonce hygiene, PRNG predictability, padding handling, MAC ordering, or constant-time comparisons.
- Attacking weak symmetric, stream, PRNG, RSA, DH, ECC, or lattice constructions (including CTF crypto and authorized protocol reviews).
- **Route elsewhere:** general disassembly and control-flow recovery -> [reverse-engineering](../reverse-engineering/SKILL.md); TLS trust anchors and certificate pinning on mobile -> [mobile-security](../mobile-security/SKILL.md); anti-cheat heartbeat/telemetry enforcement architecture -> [anti-cheat](../anti-cheat/SKILL.md); general endpoint traffic capture -> [pentest](../pentest/SKILL.md).

## Instructions

### 1. Detect and identify the primitive

1. Scan strings (`aes|sha|md5|rsa|chacha|salsa|rc4|gcm|cbc|ecb|pbkdf|hmac|ecdsa`), crypto API imports (`BCrypt*`, `CryptEncrypt`/`Decrypt`, OpenSSL `EVP_*`, `AES_*`, mbedTLS, libsodium), and large constant arrays (256-byte S-boxes, CRC tables, round-key schedules). Follow xrefs to every caller.
2. Match embedded magic constants (check both endiannesses) and loop round counts:

| Constant (hex / ASCII) | Algorithm | Typical rounds |
|---|---|---|
| `0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476` | MD5 / SHA-1 init | MD5: 64 · SHA-1: 80 |
| `0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6` | SHA-1 `K[]` | 80 |
| `0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a` | SHA-256 init | 64 |
| `0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5` | SHA-256 `K[]` | 64 |
| `0xcbbb9d5dc1059ed8, 0x629a292a367cd507` | SHA-512 init | 80 |
| `0x63, 0x7c, 0x77, 0x7b, ...` (256 B) | AES S-box | 10 / 12 / 14 (128/192/256) |
| `0x9e3779b9` (or `-0x61c88647`) | TEA / XTEA delta | 32 cycles (64 Feistel rounds) |
| `0x61707865, 0x3320646e, 0x79622d32, 0x6b206574` (`expand 32-byte k`) | ChaCha20 / Salsa20 | 20 |
| `0xc6a4a793` / `0xc7c7c7c7` (or 3.14159… `P`/`S` arrays) | Blowfish | 16 |
| 0..255 init loop + swap with `j = (j + S[i] + key[i % len]) & 0xff` | RC4 KSA | 256-step KSA |
| `0xedb88320` (reversed zlib) / `0x1021` (CCITT) | CRC-32 / CRC-16 | table or bit loop |
| `0xc6a4a7935bd1e995` | MurmurHash64A multiplier | 1 per 8 B block |

3. Note round counts for other common block ciphers (DES: 16, Camellia: 18/24, Serpent: 32) and **check for custom tweaks** (modified constants, altered S-box, reduced rounds, non-standard byte order, extra XOR whitening).

### 2. Trace key, nonce, and data flow

1. Rename state variables in the decompiler (`key`, `iv`, `nonce`, `state`, `round_key`, `pt`, `ct`, `mac`) and verify element widths/signedness and rotation widths against disassembly.
2. Record key provenance (hardcoded bytes, stack string, derived via KDF, PRNG-seeded, negotiated over wire), input/output lengths, and padding/framing scheme.
3. For protocol/handshake reviews (including authorized anti-cheat telemetry channels), check four boundaries: cipher + mode + key provenance; IV/nonce uniqueness across messages and sessions; presence and order of authentication (`Encrypt-then-MAC` or AEAD vs unauthenticated/malleable ciphertext or `MAC-then-Encrypt`); key binding to device, account, and fresh server nonce (replay/downgrade protection) plus constant-time tag comparison (`CRYPTO_memcmp` vs `memcmp`).

### 3. Check implementation and mathematical weaknesses

- **Symmetric / XOR / stream:** single-byte XOR (brute 256), repeating/index XOR (`^ key[i % n] ^ (i & 0xff)`, recover via known plaintext or Hamming-distance scoring), hardcoded AES/RC4/ChaCha key, ECB block replay/shuffling (identical plaintext blocks -> identical ciphertext), CTR/GCM/RC4/ChaCha nonce/keystream reuse (`C1 ^ C2 = P1 ^ P2`), reduced rounds, unauthenticated CBC malleability (bit-flip in `C[i-1]` alters `P[i]`), CBC PKCS#7 padding oracle (distinct bad-padding vs bad-MAC error/timing).
- **Hashes & MACs:** length-extension attacks on Merkle–Damgård hashes (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`) used as `H(secret || msg)` when `len(secret)` is known or tightly bounded (via `hlextend` / `hash_extender`); not applicable to HMAC, SHA-3, or BLAKE2.
- **KDF / PRNG:** low-entropy or time-based seed (`srand(time(NULL))` — enumerate bounded window), static salt or uniterated hash, Mersenne Twister (`MT19937`) state recovery after 624 consecutive 32-bit outputs, LCG modulus/multiplier recovery from consecutive outputs.
- **Public-key / algebraic / lattice:** shared prime across RSA moduli (pairwise GCD), close primes (Fermat factoring), small private exponent `d < N^0.25 / 3` (Wiener), low `e` broadcast (Hastad + CRT) or linearly related plaintexts (Franklin-Reiter), partial key/root leakage (Coppersmith via SageMath), common modulus with coprime `e1, e2`, RSA PKCS#1 v1.5 padding oracle (Bleichenbacher), repeated or biased ECDSA nonce `k` (algebraic recovery or HNP via LLL/BKZ; sequential oracle fetches to avoid index skew; WOTS+/XMSS leaf reuse).
- **Custom ciphers:** invert bijective per-byte ops (`XOR`, `ADD`/`SUB`, `ROL`/`ROR`, fixed S-box) in reverse order; verify comparison direction (`transform(input) == target` vs `transform(target) == secret`); for non-trivial linear/boolean transforms solve with `z3-solver` or `galois` (`GF(2^8)` Gaussian elimination).
- **Specialized CTF/cryptanalysis recipes** (AES-128 DFA, CRC-w target forging, SIDH/Castryck–Decru, PARI `E.gens()` reproduction, blinded binary-GCD trace, square-totient RSA/Cheon BSGS, AGCD factoring, cumulative-index decoders): [references/advanced-cryptanalysis.md](references/advanced-cryptanalysis.md).

### 4. Reuse bundled scripts and solve cleanly

- CBC PKCS#7 & RSA Bleichenbacher padding oracles: [scripts/padding_oracle_suite.py](scripts/padding_oracle_suite.py)
- RSA Wiener, Fermat, common-modulus, Hastad broadcast, and pairwise-GCD attacks: [scripts/rsa_attack_suite.py](scripts/rsa_attack_suite.py)
- Server TLS version and cipher posture audit (route mobile pinning to [mobile-security](../mobile-security/SKILL.md)): [tls_auditor.py](scripts/tls_auditor.py)
- Standard libraries: `pycryptodome` (`Crypto.Cipher`), `cryptography`, `z3-solver`, `galois`, SageMath (LLL/BKZ/Coppersmith), `yafu`/`cado-nfs`, `hashcat`/`john`, CyberChef.
- Replicate the exact routine from disassembly/bytes in a standalone Python script — never map or call a target binary's native routine as a black-box oracle to avoid reversing its internals (see [reverse-engineering](../reverse-engineering/SKILL.md)).
- Deep attack playbooks (RSA, ECC, DH, lattice/LWE, stream ciphers, PRNG, modern block ciphers, ZKP, PQ): [references/ctf-crypto/](references/ctf-crypto/).

### 5. Verify against test vectors and report

1. Cross-check your Python implementation against at least one captured `(input, output)` pair (or debugger dump before/after the function) before attacking unknown ciphertext.
2. Report: binary/protocol locator (RVA/offset), algorithm & any custom divergence, key/nonce/RNG source, exact weakness class, reproducible script + recovered output (redacting real secrets outside the authorized channel), and minimal remediation (AEAD such as AES-GCM/ChaCha20-Poly1305 with unique nonces, CSPRNG, proper KDF, constant-time verify).

## Examples

- **Input:** "Decompiled config loader at RVA `0x140004A20` loops 64 iterations referencing constant `0x9E3779B9` with a 16-byte static `.rdata` buffer."
  **Output:** Identifies XTEA (32 cycles / 64 Feistel rounds; check endianness and whether `(sum >> 11) & 3` order matches TEA vs XTEA) with hardcoded 128-bit key at the referenced `.rdata` RVA. Extracts key + ciphertext bytes, writes Python XTEA decryptor, confirms magic bytes of decrypted config against a runtime post-call dump in x64dbg.
- **Input:** "Authorized UDP telemetry heartbeat encrypts packets with ChaCha20 using `nonce = counter` reset to `0` on reconnect while reusing a cached daily session key."
  **Output:** Confirms stream-cipher nonce reuse across reconnects (`C1 ^ C2 = P1 ^ P2`, plaintext recovery via crib-dragging; also flags lack of Poly1305 tag if unauthenticated). Proves keystream overlap on two owned test captures; recommends per-session ephemeral key negotiation (rekey on reconnect) with AEAD.

## Constraints

- Operate **only** on explicitly authorized binaries, captures, test servers, or CTF targets; if oracle/endpoint testing scope is unclear, ask before sending queries.
- Never claim a cipher is standard AES/ChaCha/SHA solely from its magic constants — verify round count, S-box bytes, schedule, and mode against disassembly/bytes.
- Never guess MAC, SipHash, cipher, or token formulas or intermediates by blind bit-flipping, sign negation (`-v`), bitwise complement (`~v`), constant tweaking, or grepping outputs for ASCII — recover every operator, constant, bit width, and endianness directly from disassembly/bytes.
- Do not attack sound, properly parameterized modern primitives by brute force when implementation flaws are absent; report `no implementation flaw observed within scope`.
- Never upload sensitive keys, ciphertexts, or proprietary samples to external online decoders without explicit authorization.
