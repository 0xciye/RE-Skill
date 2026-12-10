# VMProtect 2.x vs 3.x — Traits & Handling

Companion reference for [vm-protector-re](../SKILL.md). Load when DIE or headers indicate VMProtect (`.vmp0`/`.vmp1`/`.vmp2`, renamed protector sections, or `push imm32; call/jmp rel32` stubs converging on a register-saving entry).

## Version Comparison

| Aspect | VMProtect 2.x | VMProtect 3.0–3.5 | VMProtect 3.6+ (3.8/3.9) |
|---|---|---|---|
| Protection modes | Mutation / Virtualization / Ultra (Mutation + Virtualization) | Same + heavy constant obfuscation ("Ultra") and per-build handler duplication/shuffling | Expanded MBA obfuscation and added environment checks; *per-minor-build specifics vary* (check with `diec -d` + `VMEnter` trace) |
| Platforms | PE x86/x64 *(primary)* | PE/ELF/Mach-O x86/x64, .NET (later 3.x) | Adds ARM64 in recent 3.x releases *(verify on binary header)* |
| VM architecture | Stack-based with `vregs` scratch area on native stack; universal **NOR** / **NAND** gates | Stack-register hybrid, tight rolling-key encryption across handlers; opcode map & `VMEnter` layout randomized per build | Same as 3.0–3.5 with more rolling transform variants and denser junk *(verify opcode diffs via trace)* |
| Handler table & dispatch | `push imm32; call VMEnter`; indirect jump through rolling-transformed handler table | Next-handler address transform + rolling-key operand decode inlined at each handler tail (direct/indirect threaded) | Often multiple independent VM instances/tables in one binary |
| Packing & import protection | Optional Pack output + Import protection (thunks jump into dynamic API resolver stubs) | Import stubs mutated/virtualized; API pointers split across add/sub/XOR chains inside `.vmp*` | Same + Memory Protection hashing `.text` & `.vmp*` |
| Memory / CRC checks | Hashes code/sections; careless `INT3` (`0xCC`) breaks checksums or raises corrupted alert | Stricter integrity checks (may silently poison state instead of exiting — *verify via section-read loop xrefs*) | Similar; prefer hardware BPs (`DR0–DR3`) or clean-process dumps |
| Best tools | Trace + Unicorn/Triton, `vmemu`-style lifters / `back.engineering` VMP 2 notes | Unpack first then try `NoVmp` v1.0.6 (**x64 3.0–3.5 only**), fallback to trace + Triton/Z3 for narrow routines | `NoVmp` v1.0.6 **usually fails / unsupported**; use API boundary hooks or targeted trace + Triton/Z3 |

## Fast Identification Signals

- **DIE (`diec -d -e`):** reports `Protector: VMProtect(2.x|3.x)`. If section names are stripped/renamed, look for: unusually large trailing `R-X`/`RWX` section, entropy `> 7.0` (when packed), minimal IAT (often only `LoadLibraryA`, `GetProcAddress`, `VirtualProtect`), and high fan-in `push imm32; call/jmp <vmenter>` stubs.
- **Check virtualization scope:** run [ida_find_dispatcher.py](../scripts/ida_find_dispatcher.py) — count `push imm; branch` callers converging on the same target. If only a few sensitive routines (license check, crypto) enter VM stubs -> **not** full-file packed; skip heavy OEP dumping.

## Unpacking Packed Builds (2.x & 3.x)

1. Enable ScyllaHide (`VMProtect` profile in `scylla_hide.ini`) in x64dbg/x32dbg; never place `0xCC` inside `.vmp*` while Memory Protection is active.
2. Set conditional BPs on `VirtualProtect` / `NtProtectVirtualMemory` (or `LoadLibraryA` / `GetProcAddress` if import protection is active) to watch original `.text` decryption and restoration to `PAGE_EXECUTE_READ`.
3. Once `.text` is decrypted (confirm clean prologues/string xrefs), set a **memory-execute** or **hardware-execute BP** on `.text` -> `Run` to break near OEP. *Note:* if OEP itself is virtualized, the first `.text` hit is usually a CRT/helper called after virtualized startup.
4. Dump the image with `Scylla` or `pe-sieve64.exe /pid <PID> /dmode 3`.
5. Rebuild IAT: run `Scylla` (`IAT Autosearch` -> `Get Imports`). Thunks pointing into `.vmp*` (import redirection/obfuscated stubs) need short tracing (or `pe-sieve64` `/imp 3`–`/imp 5`) until landing on the real DLL export, then fix pointers before `Fix Dump`.
6. **Verify:** load the dump in IDA/DIE to confirm imports, section permissions, and (only if execution is required) test in a sandbox.

## Using `NoVmp` (VMProtect 3.0–3.5 x64 Only)

- Requires an **unpacked** PE x64 (dump packed builds first). `NoVmp.exe` v1.0.6 manifest requires Windows Administrator elevation (`WinError 740` when run non-elevated).
- Pass `VMEnter` / image base per binary flags; validate devirtualized logic against the unmodified binary on >= 2 test vectors (never blindly trust experimental x64 recompilation).
- On parse errors or 3.6+ builds: **stop forcing `NoVmp`** and pivot to [lifting.md](lifting.md) (Triton/Unicorn on target trace) or boundary hooks.

## References

- VMProtect official documentation (Mutation / Virtualization / Ultra): `https://vmpsoft.com`
- `can1357/NoVmp` — static VTIL devirtualizer for VMProtect 3.0–3.5 x64: `https://github.com/can1357/NoVmp`
- `vtil-project/VTIL-Core` — Virtual Translation Intermediate Language: `https://github.com/vtil-project/VTIL-Core`
- `JonathanSalwan/VMProtect-devirtualization` — dynamic devirtualization with Triton + LLVM: `https://github.com/JonathanSalwan/VMProtect-devirtualization`
- `back.engineering` — VMProtect 2 architecture analysis (`VMEnter`, rolling decryption, `NOR`/`NAND` handlers)
- Rolf Rolles, *"Unpacking Virtualization Obfuscators"*, USENIX WOOT 2009: `https://www.usenix.org`
