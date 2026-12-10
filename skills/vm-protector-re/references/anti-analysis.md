# Anti-Analysis on VM Protectors — Priority Order & Handling

Companion reference for [vm-protector-re](../SKILL.md). **Do not duplicate** the base anti-debug API catalog — see `Anti-debug catalog` in [obfuscation-antidebug-tools.md](../../reverse-engineering/references/obfuscation-antidebug-tools.md). This reference covers **bypass priority**, **protector-specific profiles**, and **traps** (timing, hypervisor, kernel, self-hash).

## Neutralization Priority (Cheapest -> Most Invasive)

1. **Avoid execution if static analysis suffices:** only open a debugger/VM when the binary is packed or mixes runtime environment tokens.
2. **User-mode hiding (ScyllaHide):** load the matching preset profile (`VMProtect` or `Themida` in `scylla_hide.ini`) in x64dbg/x32dbg before Entry Point (break on System Breakpoint / TLS callback).
3. **Preserve self-hash / integrity:** **never** place software breakpoints (`0xCC` / `INT3`) inside code or `.vmp*`/`.themida` sections before mapping integrity-check ranges. Prefer hardware breakpoints (`DR0–DR3`, verifying the protector does not scrub `DR*` via `NtSetContextThread` / exception handlers) or page-guard/permission BPs (`VirtualProtect` / `PAGE_NOACCESS`, watching for exception noise).
4. **Late attach:** when a binary checks environment flags only during TLS/init and then blocks on input (stdin/UI), launch **un-debugged** to the input wait and attach at a wrapper outside self-hashed ranges (see [cracking-license-re](../../cracking-license-re/SKILL.md) Section 2).
5. **Timing & anti-VM / hypervisor:** intervene only after **confirming observed** branches depending on `RDTSC`/`CPUID`/ACPI/registry (enabling every spoof hook blindly often causes crashes or logic drift).
6. **Kernel-mode hiding (isolated test-signing VM snapshot only):** escalate to `TitanHide` (or hypervisor `HyperHide`) only when the protector uses **direct syscalls** bypassing ScyllaHide `ntdll` hooks or reads kernel state (`KUSER_SHARED_DATA.KdDebuggerEnabled`, `DebugPort`). *Warning:* never load research kernel drivers onto a primary host OS (BSOD / boot risk).

## Protection Layer & Trap Matrix

| Check Layer | VMProtect / Themida Manifestation | Pragmatic Mitigation | Version Notes / Limits |
|---|---|---|---|
| **User-mode debug flags & syscalls** | `PEB`, `NtQueryInformationProcess` (`0x07`/`0x1E`/`0x1F`), `NtSetInformationThread(0x11)`, `NtQuerySystemInformation(0x23)` | Enable matching ScyllaHide profile; if direct `syscall` (`0F 05`) bypasses `ntdll` hooks -> break/emulate in place or use TitanHide in VM | VMP 3.x & Themida 3.x frequently embed direct syscall stubs for sensitive checks |
| **Debug register stripping** | `GetThreadContext`/`SetThreadContext`, intentional SEH/VEH reading or clearing `CONTEXT.Dr0..Dr3` | Enable `NtGetContextThread`/`NtSetContextThread` & `KiUserExceptionDispatcher` in ScyllaHide; verify HWBPs survive the first exception | Common across VMP 2/3 & Themida 2/3 |
| **Early TLS callbacks** | Runs before `AddressOfEntryPoint`; debugger detection often **does not exit immediately** — silently corrupts decryption keys/globals | Break on TLS callbacks in x64dbg (`Options -> Preferences -> Events -> TLS Callbacks`); or read comparison branches statically in IDA first | Static `IMAGE_TLS_DIRECTORY` inspection is always safer and faster than single-stepping CRT |
| **Memory integrity / CRC** | Prints *"File corrupted"* or emits wrong output after placing `0xCC` / 1-byte patch | Use HWBP instead of `0xCC`; if patching is required, find section-reader loops via **hardware read watchpoint** (`ba r4` / `bph addr, r, 4`) | VMP 2/3 & Themida 2/3; may use cross-checking CRC loops hashing each other |
| **Timing (`RDTSC` + `CPUID` + `RDTSC`)** | `CPUID` forces a **VM-exit** on Intel VT-x/AMD-V: bare metal ~50–200 cycles vs untuned VM ~1,200–2,000+ cycles *(thresholds vary by CPU/hypervisor)* | Short debug: single-step across `rdtsc` pairs and adjust `edx:eax` or hook `GetTickCount64`/`QueryPerformanceCounter`. KVM/QEMU lab: hide hypervisor bit (`kvm=off`, `hypervisor=off`) and tune TSC scaling/offset if needed | VMP 3.x & Themida 3.x (`Anti-VM` enabled); handle LBR / `XSETBV` / multi-vCPU skew only when trace proves they execute |
| **Anti-VM artifacts (leaf/string/device)** | `CPUID` leaf `0x1` bit 31 (hypervisor present), leaf `0x40000000` (vendor string), SMBIOS/MAC/registry/guest-additions services, `XSETBV` fault | For static artifact checks: sanitize VM guest profile (SMBIOS, MAC, dummy drivers) or patch read results in trace/Unicorn | Never claim a VM is "completely undetectable"; verify hooks with `ScyllaTest_x64.exe` (bundled with ScyllaHide) |
| **Window / process / driver scan** | Enumerates debugger windows/processes (`x64dbg`, `ida`, `cheatengine`, `procmon`, `wireshark`) | Enable `NtUserFindWindowEx`/`NtUserBuildHwndList`/`NtQuerySystemInformation(Process)` in ScyllaHide | Often enabled by default in Themida 2/3 & Enigma |

## Verification Signals

- `ScyllaTest_x64.exe` passes all user-mode checks enabled in the active profile.
- Sample under the debugger reaches the same observable state as a clean un-debugged run (matching prompt/exit code/traffic, no *"A debugger has been found"* or *"File corrupted"*).

## References

- `x64dbg/ScyllaHide` (`ScyllaHide.pdf` & `scylla_hide.ini` v1.4): `https://github.com/x64dbg/ScyllaHide`
- `mrexodia/TitanHide` (ring-0 kernel driver for isolated research VMs): `https://github.com/mrexodia/TitanHide`
- `secret.club` — hypervisor detection research (`CPUID`/`RDTSC` VM-exit delta, LBR, `XSETBV`): `https://secret.club`
- Internal base anti-debug API catalog: [obfuscation-antidebug-tools.md](../../reverse-engineering/references/obfuscation-antidebug-tools.md)
