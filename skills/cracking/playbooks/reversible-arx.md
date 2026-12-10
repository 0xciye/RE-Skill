# Playbook: Reversible ARX & Silent Anti-Debug

## Applicability Signals
- Unpacked binary/module reading a fixed-length key/passphrase (typically 8/16/32 bytes) packed into `uint32_t`/`uint64_t` words.
- Contains anti-debug/timing/integrity checks (`ptrace(PTRACE_TRACEME)` / `/proc/self/status` `TracerPid` on Linux, `sysctl` `P_TRACED`/`PT_DENY_ATTACH` on macOS/iOS, `CheckRemoteDebuggerPresent`/`NtQueryInformationProcess`/`PEB` on Windows, `Debug.isDebuggerConnected` on Android) that **do not exit immediately** — instead silently poisoning the comparison target via branchless masks.
- Contains suspiciously readable plaintext flag/license strings or a `--hint` option (usually decoys).

## Steps
1. Run platform triage (for offline Windows PE see [pe-offline.md](pe-offline.md)); pivot from string/entry/state-table `xref`s into `main` and key-schedule/cipher helpers (avoid linear reads since optimizing compilers reorder `main`).
2. Analyze anti-debug helpers statically and trace clean return values (`0`): for branchless mixing (`neg; sbb`, `cmp; adc`, `csel`, SIMD `and`/`andn`/`or`), extract the clean mask branch directly — **no debugger attach needed**.
3. Replicate the exact key schedule (xorshift/LCG/FNV) with explicit bit-width masks (`(1 << W) - 1`), noting odd multipliers (`| 1`) are invertible via `pow(mul, -1, 1 << W)`.
4. Invert cipher rounds in reverse order `r = N-1 .. 0`:
   - Undo cross-lane mixing (prefix-sum / Feistel / `GF(2^8)` matrix via Gaussian elimination) **first**; watch for stale `old_w` copies before in-place overwrites.
   - Undo per-lane ops in reverse forward order: subtract `add` -> multiply by `pow(mul, -1, 1 << W)` -> invert xorshift `x ^= x >> s` (doubling shift `s, 2s, ... < W`) -> `ror` -> XOR `rk[r][i]`; for modular exponentiation over prime field `F_p` (`gcd(e, p-1) = 1`), use `pow(y, pow(e, -1, p-1), p)`.
   - Hidden Galois LFSR feedback polynomial after `k` right shifts (`s_0 -> s_k`): factor `x^k * rev(s_0) + rev(s_k)` over `GF(2)[x]` to extract degree-`W` factors directly instead of brute-forcing.
   - Overdetermined `add + XOR + rot` constraints mod `2^k` across multiple rotations: linearize carry-free LSBs into a `GF(2)` linear system covering all rotated bit positions and solve via Gaussian elimination.
   - Large-modulus RSA (`1024+` bits) in bignum libraries: check for full-word bit rotations (`rol`/`ror` of width `W`) applied to `(N, e, c)` before running Fermat (`a = isqrt(N)`) or Wiener continued fractions on `e / N`.
   - `d`-dimensional commutative associative algebra over `F_p` given by `d` structure-constant matrices `T[k][i][j]`: check irreducibility of a left-multiplication characteristic polynomial to confirm `F_{p^d}`, then invert exponentiation via `e^{-1} mod (p^d - 1)`.
   - General Weierstrass elliptic curve over large `F_p`: compute `j`-invariant to detect low-degree CM (Heegner numbers, e.g., `j == -640320^3 mod p` for `D = -163`), find trace `t` via Cornacchia (`4p = t^2 + |D|y^2`), verify `#E = p + 1 +/- t`, and invert scalar multiplication via `s^{-1} mod #E`.
   - Short reversible 64-bit state paths (e.g., 10 steps): use multithreaded C meet-in-the-middle (`5+5` split) partitioned by `k` low bits of the midpoint state to bound RAM usage.
   - Alternating half-block ciphers with dynamic round keys (`half-SPN`/`Feistel`): zero the active half right before key derivation to verify `rk[i]` depends only on the fixed half; if so, step backward from target `T` and inject the known fixed half in `[last_state_write, first_rk_write)` to harvest `rk[i]` directly without lifting the KDF.
   - ARX rotation discovery & `OR`-accumulated checks: intersect reverse rotations `AND_k ror_W(round(z ^ (1 << k)) ^ round(z), k)` to expose cumulative shift; when a checker returns `OR_i (buf[i] ^ T[i])`, OR `~rv` across `{0, ~0}` corners over multiple ASLR spawns and test single/pair bit flips turning bit `0` of `rv` from `1 -> 0` to partition independent equation blocks and detect rank-deficient checks (`< state_bits`) early.
   - Non-bijective 4-lane rotated `chi` layer: enumerate single-round preimages rapidly with unit-propagating DPLL, but on multi-block sponges verify `capacity` leakage or diffusion before building backward search trees.
   - Linear short-vector problems over `GF(p)` with sum or fixed prefix/suffix constraints: eliminate exact congruences via RREF over `GF(p)` *before* Kannan embedding (avoids huge penalty weights causing FP precision loss) and benchmark on synthetic same-dimension instances; if bounded deep-LLL fails synthetic tests, escalate early to higher-blocksize BKZ (`fpylll`/`flatter`) instead of blind sweeps.
   - Triangular rational (De Jonquières) DAGs over `GF(2^8)` & conditional byte-permutation trees: strip constant `1` terms to isolate `p_i * b_i^{-1}` (both affine), iteratively substitute terms already in the linear basis and take the left kernel of remaining nonlinear columns to peel off affine equations; for recursive permutation trees whose control bits lie outside the frame's target mask, control bits stay invariant across the frame so replay sub-branches (and inverse leaf S-boxes) in exact reverse order.
   - Rank-drop constraints `rank(M_t * [I_k; X]) < k` over finite field `F_p` (Grassmannian `Gr(k, n)`): apply Cauchy–Binet to turn all `k`-minors into linear equations cutting Plücker space `Lambda^k(F_p^n)` to kernel `K`; restrict independent quadratic Grassmann–Plücker relations to `K`, apply a random balanced basis split into high/low coordinates `(H, L)` and RREF to express most `HH U HL` monomials in a small residual set `E subset HL` and `LL`; form cubic overlap syzygies `(h*l_a)*l_b - (h*l_b)*l_a = 0` reduced to `Span((E*L) U LLL)` until corank reaches `1` to fix the unique projective Plücker point, normalize the base coordinate to `1`, and read out `X`.
   - Square homogeneous quadratic systems `n x n` over small odd prime fields `F_q`: exploiting `Q_k(-x) = Q_k(x)`, fix `x_0 in {1..(q-1)/2}` to split into `(q-1)/2` overdetermined inhomogeneous `n x (n-1)` slices, lowering regularity degree `d_reg`, solve each slice via F4 (`msolve`), and filter solutions to `(F_q^*)^n` (discarding spurious zero-coordinate roots).
5. Check for KDF bugs that directly use the **comparison target constant** (output hash) as the payload decryption seed before investing in hash/VM inversion; for dynamic `exp`/`log` S-boxes, verify loop boundaries (`sbox[0] = 0`, `exp[255] = 0`) and whether the final round retains `MixColumns`.
6. Recover the passphrase/key, decrypt the payload/flag, and verify natively on the unmodified target (both valid argv/stdin and invalid input).

## Common Pitfalls & Fast Avoids
- Inverting a prefix-sum layer incorrectly when the last element adds stale `old_w` instead of the updated value -> check load ordering before the `add` chain.
- Trusting plaintext flag/license strings in rodata or `--hint` output -> always verify whether a decryptor overwrites them or they print only on a decoy branch.

## Limits
- Never patch the final comparison when real output is decrypted from the passphrase hash; never brute-force.
