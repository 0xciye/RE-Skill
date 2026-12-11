---
name: reverse-engineering
description: "General-purpose, platform-agnostic reverse engineering: disassemble, decompile, unpack, debug, diff, reconstruct logic/formats/protocols, and trace input-to-sink bugs across native (PE/ELF/Mach-O/raw), managed (.NET/JVM/DEX/Python/JS-Electron/WASM), mobile, script, or firmware targets on any CPU architecture. Do not use for exploit chaining, cracking/keygen loops, YARA/IoC malware triage, or pure cryptanalysis."
---

# Reverse Engineering (General-Purpose, Cross-Platform)

Reconstruct logic, algorithms, formats, APIs, protocols, update diffs, and reachable input-to-sink bugs in any authorized compiled/bytecode/packaged/firmware artifact via reproducible static+dynamic+instrumentation+traffic workflows backed by verified evidence.

**Use when:** understanding native (PE/ELF/Mach-O/COFF/raw/kmod), managed (.NET/JVM/DEX/Python/JS-Electron-Hermes/Lua/WASM), script or firmware on any arch (x86/x64, ARM/ARM64, MIPS, RISC-V); unpacking, deobfuscating, diffing two builds (BinDiff, Diaphora, ghidriff), or input→sink tracing.
**Companion refs (load when needed):** PyGhidra MCP → [references/pyghidra-scripting.md](references/pyghidra-scripting.md) · toolchains/obfuscation(MBA/CFF/opaque/VM/lifting)/anti-debug/plugins → [references/obfuscation-antidebug-tools.md](references/obfuscation-antidebug-tools.md) · niche format/lifting/hypervisor-trace limits → [references/field-edge-cases.md](references/field-edge-cases.md).
**Route:** cracking/keygen/license → [cracking](../cracking/SKILL.md) (deep devirt/inverse → [cracking-license-re](../cracking-license-re/SKILL.md); commercial protectors → [vm-protector-re](../vm-protector-re/SKILL.md)) · memory-corruption PoC → [binary-exploitation](../binary-exploitation/SKILL.md) · cipher/cryptanalysis → [crypto-attacks](../crypto-attacks/SKILL.md) · YARA/IoC/RAM forensics → [malware-analysis](../malware-analysis/SKILL.md) · pentest → [pentest](../pentest/SKILL.md) · kernels → [windows-kernel](../windows-kernel/SKILL.md)/[linux-platform-security](../linux-platform-security/SKILL.md) · mobile → [mobile-security](../mobile-security/SKILL.md) · game SDKs → [game-engine](../game-engine/SKILL.md) · anti-AI/analyst-directed hardening (poison/decoys, exhaustion traps, cross-artifact entanglement, runtime anti-debug shields; drifting values, analyzer OOM) → [anti-agent-hardening](../anti-agent-hardening/SKILL.md) · disputed/sanitizer → [research-rigor](../research-rigor/SKILL.md).

## 1. Lock scope, identity, addressing
1. Confirm authorization before executing/debugging/hooking/patching (unknown → static first, isolated VM/sandbox only). MCP map: [MCP-CATALOG.md](../../MCP-CATALOG.md).
2. Smallest workflow: **triage** / **focus** (one question) / **interact** (rename/retype) / **analysis** (whole) / **diff** (two builds).
3. Record path, **SHA-256**, format, arch/endianness/ABI, base+layout, compiler/runtime/packer, mitigations, tool version, symbol identity (PDB/DWARF/dSYM; rebuild/rebase invalidates runtime VAs).
4. Keep **file offset** / **RVA** / **runtime VA** distinct; separate imported symbol / statically reachable / observed runtime call.
5. **Never truncate triage:** don't pipe strings/symbols/disasm to `head` and claim absence — `grep -inE` or paginate (100–200) and record the slice.

## 2. Fast 8-step triage (canonical base survey)
Helpers: [check_tools.py](scripts/check_tools.py), [triage.py](scripts/triage.py), [binary_analyzer.py](scripts/binary_analyzer.py), [app_inspect.py](scripts/app_inspect.py), [extract_endpoints.py](scripts/extract_endpoints.py), [decompile_export.py](scripts/ghidra/decompile_export.py).
1. **Format/arch/runtime:** `file`/`readelf`/`objdump`/`otool`/`nm`/DIE/`rizin`/`checksec`/`binwalk`. Managed/packaged → jump to extractor (ILSpy/dnSpy, jadx/cfr, pyinstxtractor, asar, wasm2wat); **Go** stripped → `go version -m` (toolchain/modules/deps even under `-trimpath -ldflags=-s -w`) + `runtime.pclntab` keeps function names without GoReSym; **Electron Bytenode** `.jsc` → run under the sample's own Electron with `ELECTRON_RUN_AS_NODE=1`. **Firmware:** run binwalk v2+v3+unblob+jefferson+ubi_reader all before calling an image encrypted (vendor magics TRX `HDR0`, uImage `27 05 19 56`, SquashFS `hsqs`); physical dump via CH341A+flashrom or UART/JTAG pads (`TX RX GND VCC`/`TDI TDO TCK TMS`, match voltage first, never `saveenv`).
2. **Segments/sections/entropy:** map code/rodata/data/bss/resources/overlays/bytecode pools/flash; flag entropy `>7.0`, RWX, writable code, oversized data. Separate encrypted from packed-plaintext via Shannon `≥7.99` + printable-ASCII ratio vs ~37% + repeated-16-byte-block count (ECB); spot memory-restored packers by section `RawSize=0` virtual sections with EP inside the sole large section + decoy IAT (<20 imports).
3. **Strings (filtered/paginated):** URLs/endpoints, paths/config, error/log/format, banners, keywords; check ASCII/UTF-8/UTF-16; run FLOSS/`rabin2 -z` when sparse.
4. **Imports/exports/FFI:** group into network, fs, process/exec, mem/protection (mmap/mprotect, VirtualAlloc/Protect), IPC/device/syscall (ioctl, DeviceIoControl, pipes, sockets, XPC, D-Bus, Binder), crypto, config, dynamic loading, FFI (P/Invoke, JNI, ctypes, N-API), anti-analysis.
5. **Symbols/entries:** named vs unnamed; entry + pre-main hooks (`_start`, main, init/fini, `.init_array`, `__mod_init_func`/ObjC `+load`, TLS callbacks, `JNI_OnLoad`, static ctors, firmware reset/IRQ vectors).
6. **Bidirectional worklist:** forward from entries/exports/dispatch; backward via xrefs from anchor strings/constants/imports.
7. **Selective skim (20–30 lines):** entry + 1–2 pivot routines for architecture (event loop, I/O, state machine, parser, unpacker).
8. **Task list** keyed by offset/RVA/symbol. Runnable → cheap trace first (strace/ltrace, dtruss, Procmon, Frida).

## 3. Reconstruct logic / formats / data flow
1. **Logic/formats:** state structs, field offsets/endianness, dispatch switches/vtables, transform loops; rewrite minimal exact model in script, cross-check constants vs raw bytes.
2. **Tag untrusted sources** (sockets/TLS, HTTP/RPC/IPC, IOCTLs, files/archives, argv/env, deserializers, shmem, MMIO/UART) with `(ptr, byte_len, elem_count, signedness, encoding, terminator)`; propagate types across callees.
3. **Arithmetic/lifetime:** sign vs zero extension, truncation (64→32→16), signed compare before unsigned length, allocator overflow (`count*elem_size+header`), decoded-length recompute, cursor math (`end-p < len`), formatter return (would-write vs copied). Pair alloc/acquire with release on error paths (double-free, UAF, refcount drift, uninit padding, double-fetch/TOCTOU).
4. **Sinks & reachability:** unchecked copies/indexing, non-literal format strings, unsafe downcasts/union tags/mutable fn-ptrs, command/path exec, missing authz. Backward-slice guards to entry (z3/angr for dense arithmetic); hand memory-corruption to [binary-exploitation](../binary-exploitation/SKILL.md).

## 4. Tool patterns (by platform)
- **Static (IDA/Ghidra/BN/rizin):** pivot via imports/strings/xrefs; rename, fix sigs/calling conv, apply structs so types propagate. Sync raw disasm/IR to check branch polarity, shift width, frame size, indirect targets. Automate (IDAPython/PyGhidra/BN/r2pipe; ReVa).
- **Debuggers (GDB/LLDB/x64dbg/WinDbg):** rebase BPs `module+RVA` under PIE/ASLR. HW data watchpoints on input bytes to find late readers/writers; conditional logging BPs on ABI arg registers. Break at the final compare (watch decoys) to verify `f(input)==target` vs `f(target)==secret`. Packed → pause right after self-decrypt/exec-permission flip, dump image+loader metadata, resume static. Reversible trace (rr, WinDbg TTD, VM snapshots) for races/corruption.
- **Instrumentation/emulation (Frida/Qiling/Unicorn):** hook I/O/decode/dispatch with hexdumps+backtraces. Diff coverage on 1-field-differing inputs to find divergence. Emulate foreign-arch/stripped/firmware offline ([scripts/unicorn_trace_emu.py](scripts/unicorn_trace_emu.py)).
- **Protocol/traffic:** plaintext TLS via `SSLKEYLOGFILE` or hook pre-encrypt/post-decrypt + packet timestamps (tshark). Diff two single-action frames → magic/endianness/length/opcode/seq/flags/MAC/CRC; xref opcodes to parser dispatch.
- **Diffing (BinDiff/Diaphora/ghidriff):** log both SHA-256s, arch, compiler/opt, tool versions. Similarity = lead; inspect changed blocks near key logic/trust boundaries; verify in raw disasm.

## 5. Evidence discipline + pre-patch gate
1. **Label every claim:** `FACT` (bytes/asm/trace) / `INFERENCE` / `HYPOTHESIS` / `REFUTED`.
2. **One consolidated script** (no throwaway sprawl); one falsifiable single-variable hypothesis per run; confirm constants/signedness/widths/ABI/polarity against raw bytes.
3. **Trace limits:** state coverage unit, denominator, input set, thread/process scope, overhead, exceptions, observer distortion (observed edge ≠ all feasible paths).
4. **Multi-session persistence:** `REVERSE.md` + `labels.csv` + `dead_ends.md`. Notes every 2–3 calls; 10 calls no progress → log tried/why/next, split, pivot. Template [findings-template.md](references/findings-template.md).
5. **Pre-patch gate (mandatory):** confirm (a) dataflow — downstream consumers + silent corruption, (b) ABI/boundary — live registers, calling conv, stack alignment, callee-saved, edge cases, (c) 100% modeled parity vs original; save original bytes for rollback.
6. **Output:** unify by execution flow with SHA-256, format/arch, tool version, offset/RVA/VA convention, exact locators, evidence tags, verified output, coverage limits.

## Constraints
- Authorized artifacts/dumps/devices/captures only; ask before executing/hooking/patching if scope unclear.
- Never extrapolate runtime behavior/reachability/intent from an import, decompiler heuristic, similarity score, or entropy alone; never `head`/`tail`-truncate to claim absence.
- Never use mapped untrusted code as a black-box oracle to skip understanding; never blind-tweak constants/bits (see [crypto-attacks](../crypto-attacks/SKILL.md)); never patch without clearing §5.5.
- Never leave decompiler-only claims unverified on material branches/signedness/widths/ABI/indirect targets; never upload samples/payloads/DBs to online services without authorization.
