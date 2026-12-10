# Obfuscation, Anti-Debug, and RE Tool/Plugin Reference

Companion reference to [reverse-engineering](../SKILL.md).

## Platform-specific triage stages

### Windows PE
1. Snapshot isolated VM (FLARE VM, Windows SDK, Sysinternals).
2. Triage headers/compiler/packer/entropy with DIE, PE-bear, CFF Explorer, or PEStudio; run `capa` (capabilities) and `FLOSS` (decoded/stack strings).
3. Unpack installers/archives: 7-Zip, UniExtract2 (Inno/NSIS/InstallShield/WiX), `lessmsi`/Orca (`.msi`), Resource Hacker/RisohEditor (resources/manifests), `upx -d`.
4. Native decompile: IDA Pro, Ghidra, Binary Ninja, Cutter/Rizin; IDR (Delphi VCL `.dfm`); GoReSym/Redress (Go `.gopclntab`, Rust crate info).
5. Managed/packaged extraction:
   - `.NET`: ILSpy (`ilspycmd`, or external ILSpy MCP in [MCP-CATALOG.md](../../../MCP-CATALOG.md)), dnSpyEx, dotPeek.
   - Electron/Node: `npx asar extract app.asar out/`.
   - Python (PyInstaller/py2exe/Nuitka): `pyinstxtractor-ng` → `pycdc` (build from source for 3.9+) / `uncompyle6` / PyLingual.
   - Java `.jar` / Launch4j: JADX, Recaf, Vineflower.
   - AutoIt/AHK: `Exe2Aut`, `AHK_decompiler`.
6. Dynamic & memory: x64dbg + Scylla, WinDbg (+ TTD, `.dmp` via `udmp-parser`/`kdmp-parser`), System Informer, PE-sieve / HollowsHunter (runtime-unpacked/injected PE images), KsDumper (kernel dump).
7. Behavioral & network: ProcMon, Rohitab API Monitor, Autoruns, Regshot; Wireshark, mitmproxy, Fiddler, Burp, TCPView.
8. Local storage: SQLite browser, Registry Explorer, ImHex / 010 Editor / HxD.

### Linux ELF
1. Multi-arch isolation: QEMU/KVM, container, or REMnux; `qemu-user-static` + `gdb-multiarch` for ARM/MIPS/PPC/RISC-V.
2. Unpack containers/packages: `dpkg-deb -x`, `rpm2cpio | cpio -idmv`, `--appimage-extract`, `unsquashfs`, `ostree`/`skopeo`/Dive; firmware with `binwalk` or `unblob` (SquashFS, CramFS, JFFS2, ext4, initramfs).
3. ELF triage: `file`, `readelf -a`, `readelf -d | grep NEEDED`, `checksec --file=<bin>`, DIE, `capa`, `FLOSS`.
4. Native/managed: Ghidra (DWARF), IDA, Binary Ninja, Rizin/Cutter (`rz-ghidra` built from source via `r2pm -ci r2ghidra`), `objdump -d -M intel`, `nm -C`, `c++filt`; `AvaloniaILSpy`/`ilspycmd` (.NET), `pyinstxtractor-ng`, `asar`, `UnSHc` (`shc`).
5. Dynamic trace: `strace -f -s 256`, `ltrace`, GDB + pwndbg/GEF, `rr` (reverse debug), `edb`/SeerGDB, `LD_PRELOAD`, Frida, eBPF (`bpftrace`/`bcc` uprobes & kprobes).
6. Runtime/IPC/network: `/proc/<pid>/{maps,mem,fd,exe}`, `lsof -p`, `pspy`, `modinfo`/`lsmod`; `tcpdump`/`tshark`, `ss -tulpan`, `busctl`/`dbus-monitor`.

### macOS & firmware notes
- **macOS:** Mach-O fat binaries, code signature/entitlements, ObjC/Swift metadata, dyld; IDA/Hopper/Ghidra, `class-dump`. (For mobile IPA/iOS see [mobile-security](../../mobile-security/SKILL.md).)
- **Firmware:** UART/JTAG/SPI dumps, `binwalk`/`unblob`, base-address inference from vector tables/absolute string pointer alignment, Ghidra SVD loader for MMIO peripherals. See [re-formats/firmware-embedded.md](re-formats/firmware-embedded.md).

## Obfuscation taxonomy & recovery

| Mechanism | Indicator | Recovery approach / tools |
|---|---|---|
| Packing / encryption | High entropy (>7.0), tiny `.text`, minimal IAT (`LoadLibrary`/`GetProcAddress`) | `upx -d` if standard; dynamic break on `VirtualAlloc`/`VirtualProtect` (RWX) or OEP exec transition → dump + Scylla IAT rebuild, or PE-sieve |
| Mixed Boolean-Arithmetic (MBA) | Nested XOR/AND/ADD/OR identities (e.g. `x+y = (x^y)+2*(x&y)`), often fed extra dummy/`rand()` operands that cancel mod `2^w` | D-810, SSPAM, MBA-Blast, SiMBA, `msynth`; for fast dependency-free static lifting over `n`-var `w`-bit linear MBA (without invoking the binary as a black-box oracle), execute lifted asm symbolically on `2^n`-entry minterm vectors mod `2^w` (`c → (-c, ..., -c)` since `sum_u M_u(x) = -1`, `~a = -1 - a`), guard bitwise ops with an `is_bool` flag to reject silent nonlinear collapse (splitting top-level `imul`/`idiv` between simplified `LinMBA` terms), invert via subset Möbius transform, and cross-check parity against a concrete lifted interpreter on random `w`-bit vectors |
| Control-flow flattening (CFF / OLLVM) | Switch-dispatcher loop switching on encrypted/updated state variable | Symbolic execution, D-810 (IDA), de-ollvm, SATURN |
| Opaque predicates | Invariant branches (`x^2 mod 4 in {0,1}`, pointer aliasing) masking junk | Abstract interpretation + Z3 SMT check |
| Virtualization (VMProtect, Themida, Code Virtualizer) | Per-build randomized bytecode, fetch→decode→execute handler table | Hook API boundaries first unless devirt is required; otherwise trace lifting, handler pattern matching, concolic exec (VMPAttack, NoVmp, Oreans UnVirtualizer, VTIL) |
| Binary lifting | Need compiler optimization passes over obfuscated asm | Lift to LLVM IR / VEX / ESIL (McSema, remill, RetDec, Binary Ninja MLIL/HLIL) |
| Inline anti-disasm / nanomites / SMC | Jump-into-middle-of-instruction, `INT3` parent-handled dispatch, runtime write-to-code | Undefine/re-decode at real target bytes; emulate in Unicorn/Qiling or trace in debugger |
| Call-chain instruction shuffling | Thousands of unique single-caller `call` targets landing on `pop <scratch_reg>` (e.g. `pop r8`, `41 58`) paired with scarce `endbr64`/prologue entries | Separate real callees (PLT + prologue/entry list) from synthetic `call tgt` → `pop <reg>` edges; recursively unwind to `tgt + len(pop reg)`, terminate on shared `leave; ret` epilogue thunks, and resolve shuffled `lea reg, [rip + disp32]` with exact `va + insn.size + disp` before lifting |

## Anti-debug catalog (Windows & Linux)

- **Windows user-mode:** `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`ProcessDebugPort`, `ProcessDebugFlags`, `ProcessDebugObjectHandle`), `NtSetInformationThread(ThreadHideFromDebugger)`, `PEB.BeingDebugged` / `NtGlobalFlag` / heap flags, `INT 2D` / `INT 3` byte scans, `OutputDebugString`, timing (`rdtsc`, `QueryPerformanceCounter`, `GetTickCount64`), early TLS callbacks, VEH / unhandled-exception-filter checks, parent-process checks, self-debug (`NtCreateDebugObject`).
- **Windows kernel-mode:** `KdDebuggerEnabled` / `KdDebuggerNotPresent`, `DR0`–`DR7` monitoring/clearing, `KPROCESS.DebugPort` zeroing, NMI callbacks, context inspection for HWBPs.
- **Linux user-mode:** `ptrace(PTRACE_TRACEME)`, `/proc/self/status` (`TracerPid`), `/proc/self/maps` (Frida `gum-js-loop`/`linjector`), signals (`SIGTRAP`), timing deltas, direct syscalls.
- **Hide / bypass plugins (authorized lab debugging):** ScyllaHide (x64dbg/IDA), TitanHide (kernel), HyperHide (hypervisor), SharpOD. For foreign-arch or heavy anti-debug isolation, emulate via Qiling or Unicorn (`../scripts/unicorn_trace_emu.py`).

## Plugin ecosystems (shortlist)

- **IDA Pro:** HexRaysPyTools, HRDevHelper, ClassInformer, FLIRT/Lumina, IDAPython, Lighthouse (coverage), D-810, de-ollvm, Diaphora, BinDiff.
- **Ghidra:** GhidraScript (Java/Python), PyGhidra (`pyghidra-scripting.md`), Ghidraaas, SVD loader, `ghidriff`.
- **Binary Ninja:** Sidekick, type libraries, HLIL scripts, headless batch.
- **radare2 / iaito:** `r2pipe` (Python/JS/Rust), `r2ghidra`, `r2dec`.
- **WinDbg:** WinDbg Preview/WinDbgX, TTD extensions, SwishDbgExt, `!analyze`.
- **x64dbg:** ScyllaHide, TitanEngine, x64dbgpy.
- **Cheat Engine / memory:** ReClass.NET, CE Mono/IL2CPP helpers, auto-assembler, pointer scan. (Linux: PINCE, edb.)

## Deep local reference catalogs

- CTF reversing pattern libraries (VMs, MBA, runtime oracles, Unicorn/Qiling, Go/Rust/Swift/Haskell/C++, hardware, advanced tools): [ctf-reverse/](ctf-reverse/)
- Format & framework guides (`native-binaries.md`, `managed-bytecode.md`, `frameworks-packagers.md`, `js-electron-wasm.md`, `web-apis-protocols.md`, `diffing.md`): [re-formats/](re-formats/)
- Deep Ghidra ReVa patterns & examples: [reva-deep-analysis/](reva-deep-analysis/)
