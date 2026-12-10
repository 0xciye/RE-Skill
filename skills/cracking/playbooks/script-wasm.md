# Playbook: Script, Bytecode & WebAssembly (JS / Python / WASM)

## Applicability Signals
- Target is JavaScript/Node.js (`.js`/`.mjs`, minified bundle with string/number decoders or micro-VM), WebAssembly (`.wasm`), dynamic scripts like Python (`.py`/`.pyc`) wrapped in multi-layer `exec`/`eval`/`compile`/`marshal`/`base64`/compression, or managed `.NET` analyzed without a decompiler.

## Steps
1. **Static safety screen before execution:** count network, filesystem, process, and FFI keywords/imports (`require`, `fetch`, `child_process`, `fs`, `http`, `net`, `socket`, `urllib`, `subprocess`, `os.system`, `ctypes`, `.wasm` `import` section). Never blindly `exec()`/`eval()` uninspected payloads.
2. **WebAssembly without `wasm2wat`:** write a compact LEB128 parser for `type`/`import`/`export`/`code`/`data` sections; for straight-line functions, build a stack evaluator with linear MBA simplification (`(x^y)+((x&y)<<1) -> x+y`, `(x|y)-(x&y) -> x^y`) and eliminate always-false opaque predicates (e.g., `((x|1)^4 & 15) != 1`).
3. **Obfuscated JS constants & micro-VMs:** initialize state/RNS/micro-VM constant and string-decoder helpers inside an isolated `node:vm` context with a mocked monotonic clock (`performance.now`/`Date.now`), fold decoded literals back into a `scratch/` copy before reading the checker, and ignore obfuscator-injected fake attestation/copyright strings.
4. **Inverting composite ciphers:** for balanced multi-round Feistel networks with bijective inter-/post-round whitening (odd multiply + XOR + rotate), compute modular inverses `mod 2^W` via `pow(m, -1, 1<<W)` or Newton–Raphson and invert layers along the dependency chain.
5. **Layered Python (`exec`/`base64`/`marshal`) & multi-stage CTR:** extract constant blobs or—after statically auditing the decoder and blocking network/process imports and write `open`—hook `compile`/`exec` to dump each layer with clean anti-trace flag `0` (forwarding shard dicts between layers; if key derivation self-checks `sha256(key) == const`, use the matching digest directly). Watch for **duplicate function/class definitions** (Python binds the *last* definition).
6. **Managed `.NET` without a decompiler:** parse the CLI directory -> `#US` stream (ECMA-335 compressed lengths, UTF-16LE minus trailing flag byte) and read `ldloc.N` operand order directly from CIL format calls to avoid swapping field pairs.
7. **Safe verification:** copy scripts that create local files into a temp directory; match `bytes` vs `str` on `stdin` (omit `text=True` in `subprocess.run` when sending `bytes`), always print both `stdout` and `stderr` on non-zero exits, and stop reading immediately after the acceptance string if a `sleep` loop follows.

## Common Pitfalls & Fast Avoids
- Reading the first Python function definition and missing an identically named override later in the file.
- Running a script in the source directory (polluting it with SQLite/key files) or printing only `stdout` and missing `ModuleNotFoundError` on `stderr`.
- Guessing config env var names (e.g., `KDF`) instead of reading the parsing branch in the unpacked code.

## Limits
- Never patch the checker branch when the answer/payload is decrypted from the key; avoid installing external dependencies when stdlib suffices (document any shim used only on unreached branches).
