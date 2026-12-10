# Themida / WinLicense 2.x vs 3.x & Relatives (Code Virtualizer, Enigma)

Companion reference for [vm-protector-re](../SKILL.md). Load when triage shows Oreans SecureEngine (`.themida`, `.winlic`, `.oreans`, `.vlizer`) or Enigma Protector (`.enigma1`, `.enigma2`).

## Themida / WinLicense 2.x vs 3.x (Oreans SecureEngine)

| Aspect | 2.x | 3.x |
|---|---|---|
| Product scope | Themida (protection) · WinLicense (Themida + licensing/HWID/trial) | Same SecureEngine family; heavily upgraded VM generators and anti-analysis |
| VM families (Oreans macros) | **Fish**, **Tiger** (lightweight, speed-focused), **Dolphin** (medium), **Puma**, **Shark** (heavy, multi-layer) | Adds/upgrades **Lion**, **Falcon** with 32/64-bit variants *(exact VM family requires handler analysis — `diec` typically reports only family/branch)* |
| Handler & dispatch traits | Register shuffling, per-build handler mutation, more uniform dispatcher frame than 3.x | Dynamic rolling keys, overlapping handlers, dense MBA, escalated hypervisor/kernel checks |
| Packing / IAT protection | Compressed/encrypted original sections, API wrapper tables (`XBundler`/import redirection/stolen OEP bytes) | Similar; selected OS APIs replaced by emulated stubs or direct syscalls inside protected regions *(exact API list varies per build — verify by tracing call thunks)* |
| Pragmatic unpacking | Try `unlicense` v0.4.0 (supports 2.x & 3.x x86/x64) first; fall back to x64dbg + ScyllaHide (`Themida` profile) | Same — `unlicense` handles many 3.x builds but may hit newer anti-debug/anti-VM or heavy stolen bytes |
| Handler devirtualization | Narrow community PoCs for specific legacy VMs (e.g., `gavz/TDE_Themida` for Fish, `backengineering/themida-devirt`) | **No reliable general automated lifter.** Lift narrow functions via trace + Triton/Z3/Miasm; most real cases should stop at unpack + boundary hooks |

*Key distinction:* **unpack != devirtualize**. `unlicense`, Scylla, or `pe-sieve` restore non-virtualized `.text` and IAT readability in IDA; blocks wrapped in `VM_START` / `VM_END` (or a virtualized OEP) still execute inside the SecureEngine VM.

## Unpacking Workflow for Themida/WinLicense

1. **Try automated unpacking first (inside isolated sandbox/VM):**
   ```powershell
   ~/Tools/vm-re/unlicense/unlicense.exe -- --help
   ~/Tools/vm-re/unlicense/unlicense.exe <target.exe>
   ```
   *(For 32-bit targets, fetch the x86 release `unlicense-py3.11-x86.zip` from `ergrelet/unlicense`.)*
2. **If `unlicense` fails (crash / timeout / anti-debug / wrong OEP):**
   - Use x64dbg/x32dbg + ScyllaHide `Themida` profile (if kernel/hypervisor checks block ring 3 -> switch to a VM snapshot with TitanHide/HyperHide; see [anti-analysis.md](anti-analysis.md)).
   - Set BPs on `VirtualAlloc` / `VirtualProtect` / `GetSystemTimeAsFileTime` (or `BaseThreadInitThunk` / CRT startup APIs like `GetCommandLineA`/`W`, `__set_app_type`, `GetModuleHandleA(NULL)` depending on the original compiler).
   - Once CRT startup hits and `.text` is decrypted -> unwind the call stack to locate the OEP region (watch for **stolen bytes** relocated into `.themida` — document them instead of guessing prologue bytes).
   - Dump with `pe-sieve64` or `Scylla`, and fix IAT thunks pointing into Oreans wrappers using an import tracer or wrapper-exit target logging script.

## Close Relatives

| Protector | Relationship & Signals | Pragmatic Strategy |
|---|---|---|
| **Code Virtualizer** (Oreans) | Standalone Oreans VM engine without full-file packing; shares the same VM families (`Tiger`, `Fish`, `Dolphin`, `Puma`, `Shark`, `Lion`, `Falcon`), often `.vlizer` (renameable). | No full PE unpack needed. Locate calls into VM stubs (`ida_find_dispatcher.py`), then choose boundary hooks or targeted trace+lift via Triton/Z3. |
| **Enigma Protector** (x86/x64) | Commercial protector with licensing/HWID/virtual box; often `.enigma1`, `.enigma2` (renameable). **RISC VM** compiles to internal `PCODE` with configurable Trashgen/obfuscation. *(Per-minor-version bytecode details vary — verify via trace.)* | Unpack dynamically with x64dbg + ScyllaHide (`VirtualAlloc`/`VirtualProtect` -> memory-exec `.text` -> `Scylla`/`pe-sieve64`). For Virtual Box (in-memory embedded files), hook `NtCreateFile`/`NtOpenFile`/`NtReadFile` post-init instead of static container RE. |

## References

- Oreans Technologies (Themida / WinLicense / Code Virtualizer VM profiles): `https://www.oreans.com`
- `ergrelet/unlicense` — dynamic unpacker & IAT fixer for Themida/WinLicense 2.x/3.x (x86/x64): `https://github.com/ergrelet/unlicense`
- `backengineering/themida-devirt` — static devirtualization research on Themida samples: `https://github.com/backengineering/themida-devirt`
- `stuxnet147/Themida-Research` — Themida 3.x VM context & handler structure notes: `https://github.com/stuxnet147/Themida-Research`
- `gavz/TDE_Themida` — Fish VM helper plugin: `https://github.com/gavz/TDE_Themida`
- The Enigma Protector (PCODE / RISC VM & Virtual Box): `https://www.enigmaprotector.com`
