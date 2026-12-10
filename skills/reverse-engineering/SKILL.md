---
name: reverse-engineering
description: "General-purpose, platform-agnostic reverse engineering: disassemble, decompile, unpack, debug, diff, reconstruct logic/formats/protocols, and trace input-to-sink bugs across native (PE/ELF/Mach-O/raw), managed (.NET/JVM/DEX/Python/JS-Electron/WASM), mobile, script, or firmware targets on any CPU architecture. Do not use for exploit chaining, cracking/keygen loops, YARA/IoC malware triage, or pure cryptanalysis."
---

# Reverse Engineering (General-Purpose, Cross-Platform)

## Goal

Reconstruct program logic, algorithms, data/file formats, APIs, wire protocols, update diffs, and reachable input-to-sink bugs in any authorized compiled, bytecode, packaged, or firmware artifact using reproducible static, dynamic, instrumentation, and traffic-correlation workflows backed by verified evidence.

## When to use

- Understanding behavior, internals, algorithms, file formats, or protocols of native binaries/libraries (PE, ELF, Mach-O, COFF, raw blobs, kernel modules), managed/bytecode targets (`.NET`, JVM/JAR, DEX, Python, JS/Electron/Hermes, Lua, WASM), scripts, or embedded firmware across any architecture (x86/x64, ARM/ARM64, MIPS, RISC-V, etc.).
- Unpacking, deobfuscating, diffing two builds (BinDiff, Diaphora, `ghidriff`), or tracing untrusted input from entry points to dangerous sinks.
- **Load companion refs only when needed:** ReVa PyGhidra MCP → [references/pyghidra-scripting.md](references/pyghidra-scripting.md) · platform toolchains, obfuscation (MBA/CFF/opaque predicates/VM/lifting), anti-debug, plugins → [references/obfuscation-antidebug-tools.md](references/obfuscation-antidebug-tools.md) · niche format/lifting edge cases & hypervisor trace limits → [references/field-edge-cases.md](references/field-edge-cases.md).
- **Route elsewhere:** cracking, keygen, license/activation bypass & measured loop -> [cracking](../cracking/SKILL.md) (deep VM-devirt/inverse primitives -> [cracking-license-re](../cracking-license-re/SKILL.md); commercial VM protectors -> [vm-protector-re](../vm-protector-re/SKILL.md)) · memory-corruption PoCs -> [binary-exploitation](../binary-exploitation/SKILL.md) · cipher ID & cryptanalysis -> [crypto-attacks](../crypto-attacks/SKILL.md) · suspicious-file triage, YARA, IoCs, RAM forensics -> [malware-analysis](../malware-analysis/SKILL.md) · multi-component pentest -> [pentest](../pentest/SKILL.md) · OS-kernel internals -> [windows-kernel](../windows-kernel/SKILL.md) / [linux-platform-security](../linux-platform-security/SKILL.md) · mobile packaging/attestation -> [mobile-security](../mobile-security/SKILL.md) · game-engine SDKs -> [game-engine](../game-engine/SKILL.md) · disputed claims or sanitizer triage -> [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Lock scope, identity, and addressing conventions

1. Confirm authorization before executing, debugging, hooking, or patching (unknown artifact → static first, isolated VM/sandbox only). Map available local MCP servers via [MCP-CATALOG.md](../../MCP-CATALOG.md).
2. Pick the smallest workflow: **triage** (first look), **focus** (one question), **interact** (rename/retype DB), **analysis** (whole artifact), or **diff** (two builds).
3. Record path, **SHA-256**, format, arch/endianness/ABI, base address & memory layout, compiler/runtime/packer, mitigations, tool version, and symbol identity (PDB/DWARF/dSYM/mappings; rebuild or rebase invalidates prior runtime VAs).
4. Keep **file offsets**, **RVAs**, and **runtime VAs** strictly distinct; separate **imported symbol**, **statically reachable path**, and **observed runtime call**.
5. **Never truncate triage output:** never pipe strings, symbol lists, or disassembly to `head` and claim absence — filter with `grep -inE` or paginate (100–200 items) and record the exact slice read.

### 2. Fast 8-step cross-platform triage (canonical owner for base artifact survey)

Optional helper scripts: [check_tools.py](scripts/check_tools.py), [triage.py](scripts/triage.py), [binary_analyzer.py](scripts/binary_analyzer.py), [app_inspect.py](scripts/app_inspect.py), [extract_endpoints.py](scripts/extract_endpoints.py), [decompile_export.py](scripts/ghidra/decompile_export.py), [DecompileExport.java](scripts/ghidra/DecompileExport.java).

1. **Format, arch & runtime:** inspect headers/magic with platform-appropriate tools (`file`, `readelf`/`objdump`, `otool`/`nm`, DIE/PE-bear, `rizin`, `checksec`, `binwalk` for firmware). If managed/packaged (`.NET`, JAR/APK, Python bundle, Electron `asar`, WASM) → switch straight to its extractor/decompiler (`ILSpy`/`dnSpy`, `jadx`/`cfr`, `pyinstxtractor`, `asar`, `wasm2wat`; see [references/obfuscation-antidebug-tools.md](references/obfuscation-antidebug-tools.md)).
2. **Segments, sections & entropy:** map code, read-only data, writable data, uninitialized data, resources/overlays, bytecode pools, or flash partitions; flag high entropy (`> 7.0`), `RWX` mappings, writable code, or oversized data regions (edge cases → [references/field-edge-cases.md](references/field-edge-cases.md)).
3. **Strings (filtered/paginated):** search URLs/endpoints, paths/config keys, error/log/format strings, library banners, and domain keywords; check encodings (ASCII, UTF-8, UTF-16) and run `FLOSS` / `rabin2 -z` / hex dump when plaintext strings are sparse.
4. **Imports, exports & FFI:** group external calls into network, filesystem, process/exec, memory/protection (e.g. `mmap`/`mprotect`, `VirtualAlloc`/`VirtualProtect`), IPC/device/syscall (`ioctl`, `DeviceIoControl`, pipes, sockets, XPC, D-Bus, Binder), crypto, config/storage, dynamic loading, FFI (`P/Invoke`, JNI, `ctypes`, N-API), and anti-analysis.
5. **Symbols & entry points:** compare named vs unnamed counts (stripped level); map entry points and pre-main hooks (`_start`, `main`, library init/fini, `.init_array`, `__mod_init_func`/ObjC `+load`, TLS callbacks, `JNI_OnLoad`, static constructors, firmware reset/IRQ vectors).
6. **Bidirectional worklist:** walk *forward* from entries/exports/dispatch tables and pivot *backward* via xrefs from anchor strings, constants, and imports.
7. **Selective skim (20–30 lines):** inspect entry plus 1–2 pivot routines to capture high-level architecture (event loop, I/O, state machine, parser, unpacker) before deep-diving.
8. **Actionable task list:** key open questions by exact offset/RVA/symbol. For runnable targets, capture a cheap behavioral trace first (`strace`/`ltrace`, `dtruss`, Procmon, or Frida trace).

### 3. Reconstruct logic, formats, or data flow (input-to-sink)

1. **Logic, formats & algorithms:** identify state structs, field offsets/endianness, dispatch switches/vtables, and transformation loops; rewrite the minimal exact model in script and cross-check constants against raw bytes.
2. **Untrusted sources (when auditing/tracing data flow):** tag every boundary input (sockets/TLS, HTTP/RPC/IPC, device IOCTLs, files/archives, `argv`/env, deserializers, shared memory, MMIO/UART) with `(ptr, byte_len, elem_count, signedness, encoding, terminator)` and propagate types across callees.
3. **Arithmetic & lifetime:** check sign vs zero extension, integer truncation (`64→32→16`), signed comparison before unsigned length, allocator overflow (`count * elem_size + header`), decoded-length recomputation, safe cursor math (`end - p < len`), and formatter return values (would-have-written vs copied). Pair every allocation/acquire with release on error paths (double-free, UAF, refcount drift, uninit padding, double-fetch/TOCTOU).
4. **Candidate sinks & reachability:** inspect unchecked copies/indexing, non-literal format strings, unsafe downcasts/union tags/mutable function pointers, command/path execution, and missing authz branches. Backward-slice guarding predicates to entry (use `z3` or `angr` when arithmetic is dense); hand confirmed memory-corruption bugs to [binary-exploitation](../binary-exploitation/SKILL.md).

### 4. Core tool usage patterns (pick by target platform)

- **Static disassemblers / decompilers (IDA, Ghidra, Binary Ninja, rizin/r2; MCP via catalog):** pivot via imports/strings/xrefs; rename, fix signatures/calling conventions, and apply structs so types propagate. Always sync raw disassembly/IR/bytecode to check signed vs unsigned branch polarity, shift width, frame size, and indirect targets. Automate repetitive sweeps (IDAPython, PyGhidra, BN Python, r2pipe; ReVa [reverse-engineering-assistant](https://github.com/cyberkaida/reverse-engineering-assistant), [deep-analysis/SKILL.md](references/reva-deep-analysis/SKILL.md), [idasql-workflow.md](../malware-analysis/references/case-workflow/idasql-workflow.md), guard [idb_http_guard.py](scripts/idb_http_guard.py)).
- **Live debuggers (GDB, LLDB, x64dbg, WinDbg):** rebase breakpoints relative to module load under PIE/ASLR (`module+RVA`). Use hardware data watchpoints on input bytes/fields to locate late readers/writers quickly, and conditional logging breakpoints on ABI argument registers (`SysV x64`, `Win64`, `AAPCS64`, `ARM32`, `RISC-V`). Break at the final compare (watch earlier decoys) to verify direction (`f(input) == target` vs `f(target) == secret`). For packed targets, pause right after self-decryption or exec-permission transition, dump the unpacked image/segment/assembly/DEX with loader metadata repaired, and resume statically. Use reversible trace (`rr`, WinDbg TTD, VM snapshots) for races or corruption.
- **Dynamic instrumentation & emulation (Frida, Qiling, Unicorn):** hook I/O, decode, or dispatch points via `Interceptor.attach` (or runtime hooks for Java/ObjC/JS) with hex dumps and backtraces. Diff coverage traces (`Stalker`/DBI) on 1-field-differing inputs to pinpoint branch divergence. Emulate foreign-arch, stripped, or firmware snippets offline via Qiling or [scripts/unicorn_trace_emu.py](scripts/unicorn_trace_emu.py).
- **Protocol & traffic correlation:** capture plaintext TLS via `SSLKEYLOGFILE` or hook pre-encrypt/post-decrypt wrappers alongside packet timestamps (`tshark`/Wireshark). Diff two single-action frames to map magic, endianness, length prefix, opcode, sequence, flags, and MAC/CRC; xref opcodes to the parser dispatch table.
- **Binary diffing (BinDiff, Diaphora, `ghidriff`):** log both SHA-256s, arch, compiler/opt changes, and tool versions. Treat similarity scores as leads — inspect changed basic blocks near key logic or trust boundaries and verify semantics in raw disassembly/bytecode.

### 5. Evidence discipline, persistence, and pre-patch gate

1. **Label every claim:** `FACT` (bytes/asm/bytecode/trace), `INFERENCE` (deduced from `FACT`s), `HYPOTHESIS` (untested), or `REFUTED` (logged to avoid retries).
2. **One consolidated analysis script:** maintain **one** incremental script (avoid sprawling throwaway probes); test one falsifiable single-variable hypothesis per run. Confirm material constants, signedness, widths, ABI, and branch polarity directly against raw bytes/instructions.
3. **Trace/coverage limits:** state coverage unit, denominator, input set, thread/process scope, overhead, exceptions, and observer distortion (observed edge ≠ all feasible paths; hypervisor edge limits → [references/field-edge-cases.md](references/field-edge-cases.md)).
4. **Multi-session persistence:** maintain `REVERSE.md` + `labels.csv` + `dead_ends.md` ([references/re-skill/](references/re-skill/)). Record notes every 2–3 calls; if **10 calls yield no progress** → log tried/why/next in `dead_ends.md`, split into sub-tasks, and pivot. Formal multi-artifact cases → [evidence-state-protocol.md](../malware-analysis/references/case-workflow/evidence-state-protocol.md), [focus-workflow.md](../malware-analysis/references/case-workflow/focus-workflow.md). Template: [findings-template.md](references/findings-template.md).
5. **Pre-patch verification gate (mandatory before emitting any patch):** confirm (a) *dataflow* — downstream consumers and silent corruption/poisoning, (b) *ABI & boundary state* — live registers, target calling convention, stack alignment, callee-saved registers, and edge cases, and (c) *100% modeled parity* vs the original artifact, saving original bytes for rollback.
6. **Output:** unify findings by execution flow with SHA-256, format/arch, tool version, file/RVA/VA convention, exact locators, evidence tags, verified output, and coverage limits.

## Examples

- **Input:** "Reverse the binary framing format and check for length bugs in `libproto.so` / `proto_daemon` (stripped ARM64/x64, SHA-256 supplied)."
  **Output:** Runs Step 2 triage (format, ABI, entropy, imports, stripped status), pivots backward from socket-read xrefs, maps frame struct (`magic`, endianness, `opcode`, `count`, payload), verifies integer truncation in raw disassembly against decompiler output, tests a controlled single-variable input under GDB/LLDB/Frida (`FACT`), documents the wire spec + unreviewed opcodes, and delegates exploitability chaining to [binary-exploitation](../binary-exploitation/SKILL.md) if needed.
- **Input:** "Diff `firmware_v2.1.bin` and `firmware_v2.2.bin` (or two native app releases) to see what changed in the parser."
  **Output:** Logs both SHA-256s, arch, base load address, and diff tool version; filters layout/compiler churn; locates the updated handler adding canonical prefix validation and `end - p < field_len`; confirms the semantic delta in raw disassembly (`FACT`) and lists unmatched regions as unreviewed.
- **Input:** "Document the custom serialization routine inside a stripped CLI binary or bytecode archive (`.jar`/`.dll`/`.wasm`)."
  **Output:** Extracts/decompiles bytecode or locates entry and pivot xrefs (no `head` truncation), distinguishes `FACT` vs `INFERENCE`, confirms field widths/endianness/constants in raw instructions, writes one standalone Python parser verified against sample captures, and states untested branches.

## Constraints

- Operate **only** on explicitly authorized artifacts, dumps, devices, or captures; ask before executing, hooking, or patching if scope is unclear.
- Never extrapolate runtime behavior, reachability, or intent solely from an import, decompiler heuristic, similarity score, or packing/entropy alone; never truncate triage output with `head`/`tail` to claim absence.
- Never invoke mapped untrusted/target native code as a black-box oracle to skip understanding its logic, never brute-tweak constants/bits blindly (see [crypto-attacks](../crypto-attacks/SKILL.md)), never spawn throwaway probe-script sprawl, and never patch blindly without clearing Step 5.5.
- Never leave decompiler-only claims unverified on material branches, signedness, widths, ABI, or indirect targets; never upload samples, payloads, or private DBs to online services without explicit authorization.
