---
name: crypto-attacks
description: "Identify embedded cryptographic algorithms from constants and round counts, audit implementation weaknesses (hardcoded keys, weak PRNG/KDF, ECB, nonce reuse, CBC/RSA padding oracles, lattice/RSA math flaws), extract keys, and write Python decryptors. Do not use for general binary disassembly or TLS pinning checks."
---

# Embedded Cryptography Analysis and Attacks

Detect/identify crypto primitives in binaries or protocols, find implementation/math weaknesses, extract keys or recover plaintext, ship a verified Python script reproducing the result.

**Use when:** ID a cipher/hash/checksum/custom transform found while reversing; auditing key provenance, cipher mode, IV/nonce hygiene, PRNG predictability, padding, MAC ordering, constant-time compare; attacking weak symmetric/stream/PRNG/RSA/DH/ECC/lattice (incl. CTF crypto, authorized protocol reviews).
**Route:** general disasm → [reverse-engineering](../reverse-engineering/SKILL.md) · TLS trust/pinning on mobile → [mobile-security](../mobile-security/SKILL.md) · anti-cheat telemetry enforcement → [anti-cheat](../anti-cheat/SKILL.md) · endpoint traffic capture → [pentest](../pentest/SKILL.md).

## 1. Detect & identify the primitive
1. Scan strings (`aes|sha|md5|rsa|chacha|salsa|rc4|gcm|cbc|ecb|pbkdf|hmac|ecdsa`), crypto API imports (BCrypt*, CryptEncrypt/Decrypt, OpenSSL EVP_*, AES_*, mbedTLS, libsodium), large constant arrays (256-byte S-boxes, CRC tables, round-key schedules). Follow xrefs to every caller.
2. Match magic constants (both endiannesses) and round counts:

| Constant | Algorithm | Rounds |
|---|---|---|
| `0x67452301,0xefcdab89,0x98badcfe,0x10325476` | MD5 / SHA-1 init | MD5:64 · SHA-1:80 |
| `0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xca62c1d6` | SHA-1 K[] | 80 |
| `0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a` | SHA-256 init | 64 |
| `0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5` | SHA-256 K[] | 64 |
| `0xcbbb9d5dc1059ed8,0x629a292a367cd507` | SHA-512 init | 80 |
| `0x63,0x7c,0x77,0x7b,...` (256B) | AES S-box | 10/12/14 |
| `0x9e3779b9` (`-0x61c88647`) | TEA/XTEA delta | 32 cycles |
| `0x61707865,0x3320646e,0x79622d32,0x6b206574` (`expand 32-byte k`) | ChaCha20/Salsa20 | 20 |
| `0xc6a4a793`/`0xc7c7c7c7` (π P/S arrays) | Blowfish | 16 |
| 0..255 init + swap `j=(j+S[i]+key[i%len])&0xff` | RC4 KSA | 256-step |
| `0xedb88320` (zlib) / `0x1021` (CCITT) | CRC-32 / CRC-16 | table/bit loop |
| `0xc6a4a7935bd1e995` | MurmurHash64A mul | 1/8B |

3. Other block ciphers (DES:16, Camellia:18/24, Serpent:32); **check custom tweaks** (modified constants, altered S-box, reduced rounds, byte order, extra XOR whitening).

## 2. Trace key/nonce/data flow
1. Rename state vars (key, iv, nonce, state, round_key, pt, ct, mac); verify widths/signedness/rotation against disasm.
2. Record key provenance (hardcoded, stack string, KDF-derived, PRNG-seeded, wire-negotiated), I/O lengths, padding/framing.
3. Protocol reviews — check 4 boundaries: cipher+mode+key provenance; IV/nonce uniqueness across messages+sessions; presence+order of auth (Encrypt-then-MAC/AEAD vs unauth/malleable or MAC-then-Encrypt); key binding to device+account+fresh server nonce (replay/downgrade) + constant-time tag compare (CRYPTO_memcmp vs memcmp).

## 3. Weaknesses
- **Symmetric/XOR/stream:** single-byte XOR (brute 256); repeating/index XOR (`^key[i%n]^(i&0xff)`, known-plaintext/Hamming scoring); hardcoded AES/RC4/ChaCha key; ECB block replay/shuffle (identical pt blocks→identical ct); CTR/GCM/RC4/ChaCha nonce/keystream reuse (`C1^C2=P1^P2`); reduced rounds; unauth CBC malleability (bit-flip `C[i-1]` alters `P[i]`); CBC PKCS#7 padding oracle (distinct bad-padding vs bad-MAC error/timing).
- **Hashes/MACs:** length-extension on Merkle–Damgård (MD5/SHA-1/SHA-256/SHA-512) used as `H(secret||msg)` with known/bounded `len(secret)` (hlextend/hash_extender); not HMAC/SHA-3/BLAKE2.
- **KDF/PRNG:** low-entropy/time seed (`srand(time(NULL))` — enumerate window); static/uniterated salt; MT19937 state recovery after 624 outputs; LCG modulus/multiplier recovery from consecutive outputs.
- **Public-key/algebraic/lattice:** shared prime (pairwise GCD); close primes (Fermat); small `d < N^0.25/3` (Wiener); low-e broadcast (Hastad+CRT) or linear plaintexts (Franklin-Reiter); partial leakage (Coppersmith via SageMath); common modulus coprime e1,e2; RSA PKCS#1 v1.5 oracle (Bleichenbacher); repeated/biased ECDSA nonce k (algebraic or HNP via LLL/BKZ; sequential oracle fetches; WOTS+/XMSS leaf reuse).
- **Custom ciphers:** invert bijective per-byte ops (XOR, ADD/SUB, ROL/ROR, fixed S-box) in reverse; verify compare direction (`transform(input)==target` vs `transform(target)==secret`); non-trivial linear/boolean transforms → z3-solver or galois (GF(2^8) Gaussian elimination).
- **Specialized CTF recipes** (AES-128 DFA, CRC forging, SIDH/Castryck–Decru, PARI E.gens(), blinded binary-GCD trace, square-totient RSA/Cheon BSGS, AGCD factoring) → [references/advanced-cryptanalysis.md](references/advanced-cryptanalysis.md).

## 4. Tools & solve cleanly
- Padding oracles (CBC PKCS#7 & RSA Bleichenbacher): [scripts/padding_oracle_suite.py](scripts/padding_oracle_suite.py)
- RSA Wiener/Fermat/common-modulus/Hastad/pairwise-GCD: [scripts/rsa_attack_suite.py](scripts/rsa_attack_suite.py)
- TLS version/cipher posture: [tls_auditor.py](scripts/tls_auditor.py)
- Libs: pycryptodome, cryptography, z3-solver, galois, SageMath (LLL/BKZ/Coppersmith), yafu/cado-nfs, hashcat/john, CyberChef.
- Replicate the exact routine from disasm/bytes in standalone Python — never call the target's native routine as a black-box oracle to avoid reversing it ([reverse-engineering](../reverse-engineering/SKILL.md)).
- Deep playbooks: [references/ctf-crypto/](references/ctf-crypto/).

## 5. Verify & report
1. Cross-check your Python against ≥1 captured `(input,output)` pair (or debugger dump before/after the fn) before attacking unknown ciphertext.
2. Report: locator (RVA/offset), algorithm + custom divergence, key/nonce/RNG source, weakness class, reproducible script + recovered output (redact real secrets outside the authorized channel), minimal fix (AEAD AES-GCM/ChaCha20-Poly1305 w/ unique nonces, CSPRNG, proper KDF, constant-time verify).

## Constraints
- Authorized binaries/captures/test servers/CTF only; ask before oracle/endpoint testing if scope unclear.
- Never call a cipher standard AES/ChaCha/SHA from magic constants alone — verify round count, S-box, schedule, mode against disasm.
- Never guess MAC/SipHash/cipher/token formulas by blind bit-flipping, sign negation, complement, constant tweaking, or grepping outputs for ASCII — recover every operator/constant/width/endianness from disasm/bytes.
- Don't brute-force sound modern primitives when no impl flaw — report `no implementation flaw observed within scope`.
- Never upload sensitive keys/ciphertexts/proprietary samples to external decoders without authorization.
