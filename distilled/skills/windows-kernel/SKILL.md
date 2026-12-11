---
name: windows-kernel
description: "Analyze Windows kernel drivers (.sys), IOCTL/IRP trust boundaries, ntoskrnl symbols, callbacks, ETW, Segment Heap pool contracts and forensics, DSE, PatchGuard, VBS/HVCI, KDP, EFI boot stages, and VT-x/AMD-V/WHP hypervisor defenses. Route device-initiated PCIe memory access to dma-attack."
---

# Windows Kernel and Driver Security

## When to use
- Auditing a `.sys` driver's IOCTL/IRP surface, ACLs, buffer validation, IRQL discipline, or BYOVD exposure.
- Resolving build-specific kernel offsets (`EPROCESS`, `ETHREAD`, `MMVAD`, `DRIVER_OBJECT`, `IRP`) via `ntoskrnl.exe` symbols.
- Inspecting callbacks, ETW (incl. `Microsoft-Windows-Threat-Intelligence`), hooks (SSDT/IRP/InfinityHook), physical/virtual/MDL memory APIs.
- `ExAllocatePool2/3`, KDP/Secure Pool, Segment Heap scanning (Win10 19H1+), pool forensics (`PoolBigPageTable`, `PiDDBCacheTable`, `MmUnloadedDrivers`), crash dumps.
- DSE, PatchGuard (KPP), Secure Boot, VBS/HVCI (VTL0/VTL1), EFI/DXE boot threats, VT-x/AMD-V/ARM VE, Windows Hypervisor Platform (WHP) boundaries.
- **Route elsewhere:** device-originated PCIe DMA, IOMMU/KDP/DMAR/IVRS, USB acquisition bridges → [dma-attack](../dma-attack/SKILL.md); `.sys` disassembly & input-to-sink taint → [reverse-engineering](../reverse-engineering/SKILL.md); anti-cheat rollout policy → [anti-cheat](../anti-cheat/SKILL.md); covert driver-comm channels → [game-hacking](../game-hacking/SKILL.md); Linux/Proton → [linux-platform-security](../linux-platform-security/SKILL.md); disputed claims → [research-rigor](../research-rigor/SKILL.md).

## 1. Pin build, symbols, active platform policy
1. Record exact Windows version/build/UBR, arch (x64/Arm64), driver hash/version/signer, symbol identity (PDB GUID/age — a name without type info does not prove struct layout), provenance.
2. Resolve offsets dynamically from matching `ntoskrnl.exe` via `dbghelp` (`srv*cache*https://msdl.microsoft.com/download/symbols`), never hardcode across builds. Core layouts: `EPROCESS`, `ETHREAD`, `KTHREAD`, `KAPC`/`KAPC_STATE`, `MMVAD`, `PEB`/`TEB`, `DRIVER_OBJECT`, `DEVICE_OBJECT`, `IRP`, `SSDT`, `IDT`, `GDT`, `PspCidTable`, `PiDDBCacheTable`, `MmUnloadedDrivers`, `PoolBigPageTable`.
3. Record **supported** vs **configured** vs **running** state separately for: Secure Boot (incl. DBX), DSE (`CI.dll`/test-signing/WHQL), Vulnerable Driver Blocklist (write-block vs load-block; incomplete), VBS (`VTL0` normal vs `VTL1` secure kernel), HVCI (`W→X` via CI policy + EPT/SLAT; compatibility ≠ every signed driver's data ops/IOCTLs safe).

## 2. Audit driver attack surfaces

| Threat class | Required boundary | Evidence focus |
|---|---|---|
| Dangerous privileged interface | Caller reaches sensitive `IRP_MJ_DEVICE_CONTROL`/dispatch | Device ACLs (`SDDL`), per-IOCTL authz, constrained functionality |
| BYOVD (vulnerable signed driver) | Affected driver loaded/loadable + reachable interface | Exact hash/version, signer/provenance, loaded inventory, active block policy |
| Driver-mediated acquisition | Host kernel component + usable read interface (incl. WinPmem) | Driver/service identity, calling process, interface access, timeline (see [dma-attack](../dma-attack/SKILL.md)) |
| Kernel code/data tampering | Ability to modify protected state | Trusted baseline, ownership, integrity/EPT events |

- Inspect `DriverEntry` (`DriverUnload`, `IRP_MJ_CREATE`, `IRP_MJ_DEVICE_CONTROL`), transfer method (`METHOD_BUFFERED`, `METHOD_IN/OUT_DIRECT`, `METHOD_NEITHER`), buffer lengths, output init (pool-leak), double-fetch on user buffers, object lifetime, IRP cancellation, calling/access IRQL.
- Flag privileged primitives: `MmMapIoSpace` (contract is I/O space or locked pages, not arbitrary live RAM), `MmCopyMemory`, `\Device\PhysicalMemory`, `ZwRead/WriteVirtualMemory`, `KeStackAttachProcess`, `MmCopyVirtualMemory`, `IoAllocateMdl`/`MmProbeAndLockPages`/`MmMapLockedPagesSpecifyCache`.
- Historical BYOVD examples (verify hash/version vs current block rules): `gdrv.sys`, `iqvw64e.sys`, `MsIo64.sys`, `mhyprot2.sys`, `dbutil_2_3.sys`, `RTCore64.sys`, `Capcom.sys`. Chain: load vuln driver → IOCTL/mem bug → kernel R/W → alter DSE/load unsigned/token (`EPROCESS.Token`).
- Use **Driver Verifier** only on a recovery-capable test VM (it deliberately bugchecks); retain config + crash dump.

## 3. Callbacks, ETW, hooking surfaces
- **Documented callbacks:** Process (`PsSetCreateProcessNotifyRoutine{,Ex,Ex2}`), Thread (`PsSetCreateThreadNotifyRoutine{,Ex}`), Image (`PsSetLoadImageNotifyRoutine{,Ex}`), Object (`ObRegisterCallbacks` — `HANDLE_CREATE`/`DUPLICATE`), APC/stack (`KeInitializeApc`, `KeInsertQueueApc`, `KeStackAttachProcess`, `RtlWalkFrameChain`), Registry (`CmRegisterCallback{,Ex}`), Minifilter (`FltRegisterFilter`).
- **ETW** (providers→sessions→consumers; controllers `xperf`/`tracelog`/`logman`): provider types manifest/TraceLogging/legacy MOF. Security-critical: `Kernel-Process`, `Kernel-File`, `Kernel-Audit-API-Calls`, `Microsoft-Windows-Threat-Intelligence` (PPL+; emits `NtReadVirtualMemory`/`NtWriteVirtualMemory`/`NtMapViewOfSection` on protected procs).
- **Tampering targets:** `ntdll!EtwEventWrite`, `nt!EtwpEventWriteFull`, `EtwThreatIntProvRegHandle`, unlinked `EtwRegistration`; legacy hooks (SSDT — PG-protected; per-driver IRP dispatch; InfinityHook via `HalPrivateDispatchTable`). Do **not** assume a thread debugger-hide flag silences ETW generically.
- **PatchGuard (KPP):** periodic verification ending in bugcheck on tamper. Research threat categories: timing window, exception/DPC/thread-context manipulation, hypervisor EPT interception.

## 4. Segment Heap pool & forensics contracts
- **API boundaries:** `ExAllocatePool2`/`ExAllocatePool3` (min Win10 2004; Pool3 adds extended params; **no** down-level fallback). Pool2 zero-inits unless `POOL_FLAG_UNINITIALIZED` (doesn't protect reused/partially-init buffers). At `DISPATCH_LEVEL`, allocations + accessed memory must stay non-paged.
- **KDP/Secure Pool:** VBS/SLAT-backed static read-only + dynamic secure-pool (`ExAllocatePool3` + KDP). Not every Pool3 allocation is protected — verify params, protection return state, region/lifecycle, trusted HV/policy path.
- **Segment Heap scanning (Win10 19H1+, symbols required; offsets/thresholds build-specific):** resolve `nt!RtlpHpHeapGlobals` (`HeapKey`, `LfhKey`), `nt!ExpPoolQuotaCookie`, per-pool `_SEGMENT_HEAP` in `nt!PoolVector`:
  1. *BigPool/Large:* walk `nt!PoolBigPageTable` for unbacked allocations lacking loaded module/`DRIVER_OBJECT`.
  2. *Variable-Size (VS):* walk `_SEGMENT_HEAP→VsContext→SubsegmentList`; decode `_HEAP_VS_CHUNK_HEADER` via `encoded ^ chunk_addr ^ HeapKey`; inspect paired `_POOL_HEADER` `PoolTag`.
  3. *kLFH:* inspect `LfhContext→Buckets[]→AffinitySlots→Subsegments` (randomized; `FreeHint` encoded with `LfhKey`).
  4. *Integrity/exec checks:* validate build-matched `_SEGMENT_HEAP` signature (e.g. `0xDDEEDDEE` where symbols confirm), VS header consistency, executable `NonPagedPool` chunks outside loaded modules.
- **Attribution limits:** pool tags are caller-supplied labels, not identities (`pooltag.txt` match/absence never proves a driver/rootkit alone). Claims citing `PiDDBCacheTable`/`MmUnloadedDrivers`/`PoolBigPageTable` need exact-build defs, collection method, retention/coverage limits, corroborating stacks/module/service records. A bugcheck code is a starting point, not a unique signature.

## 5. EFI/boot, hypervisor, WHP claims
- **EFI/boot:** DXE and `ExitBootServices` hooks run pre-kernel (before DSE/PatchGuard/HVCI init) with EFI runtime services (`GetVariable`/`SetVariable`), memory map, ACPI persisting into runtime. Keep boot-stage tampering, runtime residency (≠ reboot persistence), device DMA distinct; Secure Boot + DBX + measured boot address different parts.
- **HW virtualization:** VT-x (`VMCS` guest/host `CR0/3/4`, segs, `DR7`, `GDTR`/`IDTR` + controls + exits on `CPUID`/`INVLPG`/`CR`/`MSR`/EPT violation/`VMCALL`; **EPT** = GPA→HPA, constrains **CPU** access only, not device DMA), AMD-V/SVM (`VMCB`, `NPT`, `VMRUN`/`VMSAVE`/`VMLOAD`), ARM VE (`EL2`, stage-2). Don't assume fixed 4-level EPT. Hypervisor presence (e.g. Hyper-V guest discovery) is normal, implies neither stealth nor misuse.
- **WHP scope:** user-mode guest partition/VP management via Windows hypervisor; does **not** grant host-kernel control. `WHvRunVirtualProcessor` (x64 min Win10 1803; Arm64 min Win11 24H2 `26100.3915`) reports a guest stop, not full tracing/replay, and has **no generic `syscall` exit reason**. Check OS/SDK/arch/nested support.
- **Hypervisor-defense claims — verify all five:** (1) exact coverage (pages, mappings, access class, lifecycle), (2) policy owner, (3) access observation (exit context + coverage + correlation), (4) prevention (enforced denial + resulting state; an exit ≠ denial), (5) out-of-scope gaps (aliases, update paths, device DMA, firmware, faults).

**Tooling:** WinDbg/Preview (+TTD, `!analyze`), System Informer, OpenArk, WinArk, DriverView, Process Monitor, API Monitor, ETW consumers; OSR Driver Loader / KDU (isolated test VMs only).

## Constraints
- Operate **only** on authorized drivers, dumps, and isolated/recovery-capable test VMs (bad patches/hooks/Verifier bugcheck the host); if scope is unclear, ask.
- Don't copy undocumented offsets, pool-header formulas, or thresholds across builds without verifying matching binary + symbols.
- Don't state `ExAllocatePool2` falls back pre-2004, that every Pool3 is KDP-protected, that `ThreadHideFromDebugger` hides from ETW, or that WHP gives a generic syscall exit/host-kernel access.
- Keep detection, prevention, post-event integrity, recovery distinct; route disputed/production-policy claims through [research-rigor](../research-rigor/SKILL.md).
