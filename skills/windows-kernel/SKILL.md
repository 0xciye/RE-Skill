---
name: windows-kernel
description: "Analyze Windows kernel drivers (.sys), IOCTL/IRP trust boundaries, ntoskrnl symbols, callbacks, ETW, Segment Heap pool contracts and forensics, DSE, PatchGuard, VBS/HVCI, KDP, EFI boot stages, and VT-x/AMD-V/WHP hypervisor defenses. Route device-initiated PCIe memory access to dma-attack."
---

# Windows Kernel and Driver Security

## Goal

Assess Windows kernel drivers, protection features, telemetry channels, Segment Heap pool structures, boot trust boundaries, and virtualization/WHP defenses strictly pinned to exact Windows builds, symbols, and documented contracts.

## When to use

- Auditing a supplied Windows `.sys` driver's IOCTL/IRP surface, ACLs, buffer validation, IRQL discipline, or BYOVD/vulnerable signed-driver exposure.
- Resolving build-specific kernel structure offsets (`EPROCESS`, `ETHREAD`, `MMVAD`, `DRIVER_OBJECT`, `IRP`) via `ntoskrnl.exe` symbols.
- Inspecting kernel callbacks, ETW (including `Microsoft-Windows-Threat-Intelligence`), hooking surfaces (SSDT/IRP/InfinityHook), or physical/virtual/MDL memory APIs.
- Analyzing `ExAllocatePool2`/`ExAllocatePool3`, KDP/Secure Pool, Segment Heap pool scanning (Win10 19H1+), pool forensics (`PoolBigPageTable`, `PiDDBCacheTable`, `MmUnloadedDrivers`), or crash/bugcheck dumps.
- Reviewing DSE, PatchGuard (KPP), Secure Boot, VBS/HVCI (VTL0/VTL1), EFI/DXE boot-time threats, Intel VT-x / AMD-V / ARM VE, or Windows Hypervisor Platform (WHP) boundaries.
- **Route elsewhere:** device-originated PCIe DMA, IOMMU/KDP/DMAR/IVRS state, or USB acquisition bridges → [dma-attack](../dma-attack/SKILL.md); `.sys` binary disassembly & input-to-sink taint → [reverse-engineering](../reverse-engineering/SKILL.md); system-level anti-cheat detection/rollout policy → [anti-cheat](../anti-cheat/SKILL.md); covert driver-comm channels taxonomy (Win32k data-ptr swaps, etc.) → [game-hacking](../game-hacking/SKILL.md); Linux/Proton assumptions → [linux-platform-security](../linux-platform-security/SKILL.md); disputed claims → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Pin build, symbols, and active platform policy

1. Record exact Windows version/build/UBR, architecture (x64/Arm64), driver hash/version/signer, symbol identity (PDB GUID/age; public vs private symbols differ — a symbol name without type info does not prove struct layout), and acquisition provenance.
2. Resolve kernel offsets dynamically from the matching local `ntoskrnl.exe` using `dbghelp` (`srv*cache*https://msdl.microsoft.com/download/symbols` or offline cache) instead of hardcoding offsets across builds. Core layouts/tables: `EPROCESS`, `ETHREAD`, `KTHREAD`, `KAPC`/`KAPC_STATE`, `MMVAD`, `PEB`/`TEB`, `DRIVER_OBJECT`, `DEVICE_OBJECT`, `IRP`, `SSDT`, `IDT`, `GDT`, `PspCidTable`, `PiDDBCacheTable`, `MmUnloadedDrivers`, `PoolBigPageTable`.
3. Separately record **supported**, **configured**, and **running** state for Secure Boot (incl. DBX), DSE (`CI.dll` / test-signing / WHQL), Vulnerable Driver Blocklist (distinguish write-to-disk block vs load-block; blocklists are incomplete), VBS (`VTL0` normal vs `VTL1` secure kernel + enclaves), and HVCI (Memory Integrity: `W→X` enforced via CI policy + EPT/SLAT; compatibility does not make every signed driver's data operations or IOCTLs safe).

### 2. Audit driver attack surfaces

| Threat class | Required boundary | Evidence & review focus |
|---|---|---|
| Dangerous privileged interface | Caller reaches sensitive `IRP_MJ_DEVICE_CONTROL` / dispatch op | Device ACLs (`SDDL`), per-IOCTL caller authz, constrained functionality |
| Vulnerable signed-driver abuse (BYOVD) | Affected driver loaded or loadable + reachable interface | Exact hash/version, signer/provenance, loaded inventory, active block policy |
| Driver-mediated acquisition | Host kernel component + usable read interface (incl. legit IR like WinPmem) | Driver/service identity, calling process, interface access, timeline (see [dma-attack](../dma-attack/SKILL.md) to separate host acquisition from PCIe DMA) |
| Kernel code/data tampering | Ability to modify protected state | Trusted baseline, ownership, integrity/EPT events |

- Inspect `DriverEntry` (`DriverUnload`, `IRP_MJ_CREATE`, `IRP_MJ_DEVICE_CONTROL`), transfer method (`METHOD_BUFFERED`, `METHOD_IN/OUT_DIRECT`, `METHOD_NEITHER`), input/output buffer lengths, output initialization (prevent pool leaks), double-fetch on user buffers, object lifetime, IRP cancellation, and calling/access IRQL.
- Flag exposed physical/virtual/MDL primitives in privileged handlers: `MmMapIoSpace` (documented contract is I/O space or locked pages, not arbitrary live RAM), `MmCopyMemory`, `\Device\PhysicalMemory`, `ZwRead/WriteVirtualMemory`, `KeStackAttachProcess`, `MmCopyVirtualMemory`, `IoAllocateMdl` / `MmProbeAndLockPages` / `MmMapLockedPagesSpecifyCache`.
- Known historical BYOVD reference examples (verify exact hash/version against current block rules): `gdrv.sys`, `iqvw64e.sys`, `MsIo64.sys`, `mhyprot2.sys`, `dbutil_2_3.sys`, `RTCore64.sys`, `Capcom.sys`. Conceptual chain: load vulnerable signed driver → trigger IOCTL/memory bug → kernel R/W → alter DSE/load unsigned code or token (`EPROCESS.Token`).
- Use **Driver Verifier** only on a recovery-capable test VM (it deliberately bugchecks); retain config and crash dump.

### 3. Map callbacks, ETW, and hooking surfaces

- **Documented callbacks:** Process (`PsSetCreateProcessNotifyRoutine{,Ex,Ex2}`), Thread (`PsSetCreateThreadNotifyRoutine{,Ex}`), Image (`PsSetLoadImageNotifyRoutine{,Ex}`), Object (`ObRegisterCallbacks` — `OB_OPERATION_HANDLE_CREATE`/`DUPLICATE`), APC/stack (`KeInitializeApc`, `KeInsertQueueApc`, `KeStackAttachProcess`, `RtlWalkFrameChain`), Registry (`CmRegisterCallback{,Ex}`), Minifilter (`FltRegisterFilter`).
- **ETW (`providers → sessions → consumers`; controllers: `xperf`, `tracelog`, `logman`):** provider types are manifest-based (`wevtutil`), TraceLogging, and legacy MOF. Security-critical kernel providers: `Microsoft-Windows-Kernel-Process`, `Kernel-File`, `Kernel-Audit-API-Calls`, and `Microsoft-Windows-Threat-Intelligence` (requires PPL+; emits `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtMapViewOfSection` on protected processes).
- **Tampering targets to inspect:** user-mode `ntdll!EtwEventWrite`, kernel `nt!EtwpEventWriteFull`, `EtwThreatIntProvRegHandle`, unlinked `EtwRegistration` entries; legacy hooks (SSDT — PG-protected; per-driver IRP dispatch hooks; InfinityHook via `HalPrivateDispatchTable`). Do **not** assume a thread debugger-hide flag silences ETW generically — verify per build/provider.
- **PatchGuard (KPP):** periodic verification of critical kernel structures ending in bugcheck on tamper (research threat categories: timing window, exception/DPC/thread-context manipulation, hypervisor EPT interception).

### 4. Apply Segment Heap pool and forensics contracts

- **Public API boundaries:** `ExAllocatePool2` and `ExAllocatePool3` (min client Windows 10 2004; Pool3 adds extended parameters; **no** automatic down-level fallback on older kernels). Pool2 zero-initializes unless `POOL_FLAG_UNINITIALIZED` is passed, which does not protect reused buffers or partially initialized structs. At `DISPATCH_LEVEL`, allocations and accessed memory must remain non-paged.
- **KDP / Secure Pool:** VBS/SLAT-backed static read-only data and dynamic secure-pool allocations (`ExAllocatePool3` + KDP). Do not assume every Pool3 allocation is protected; verify API parameters, active protection return state, exact region/lifecycle, and trusted hypervisor/policy path.
- **Segment Heap scanning (Win10 19H1+, symbols required — offsets/thresholds are build-specific, not ABI):** resolve `nt!RtlpHpHeapGlobals` (`HeapKey`, `LfhKey`), `nt!ExpPoolQuotaCookie` (`ProcessBilled`), and per-pool `_SEGMENT_HEAP` entries in `nt!PoolVector`:
  1. *BigPool / Large:* walk `nt!PoolBigPageTable` (`PoolTrackTable`) for unbacked allocations lacking a loaded module / `DRIVER_OBJECT` (no inline header).
  2. *Variable-Size (VS):* walk `_SEGMENT_HEAP → VsContext → SubsegmentList`; decode `_HEAP_VS_CHUNK_HEADER` via `encoded ^ chunk_addr ^ HeapKey`; inspect paired `_POOL_HEADER` `PoolTag`.
  3. *kLFH:* inspect `LfhContext → Buckets[] → AffinitySlots → Subsegments` (randomized placement; `FreeHint` encoded with `LfhKey`).
  4. *Integrity & executable checks:* validate build-matched `_SEGMENT_HEAP` signature (e.g. `0xDDEEDDEE` on layouts where confirmed by symbols), VS header consistency, and executable `NonPagedPool` chunks outside loaded modules.
- **Forensic attribution limits:** pool tags are **caller-supplied** debugging labels, not cryptographic identities (`pooltag.txt` match/absence never proves a signed driver or hidden rootkit alone). Any claim citing `PiDDBCacheTable`, `MmUnloadedDrivers`, or `PoolBigPageTable` needs exact-build definitions, collection method, retention/coverage limits, and corroborating stacks/module/service records. A bugcheck code is a starting point (inspect params + stack), not a unique corruption/exploit signature.

### 5. Bound EFI/boot-time, hypervisor, and WHP claims

- **EFI / boot-time threats:** DXE and `ExitBootServices` hooks execute pre-kernel (before DSE, PatchGuard, and HVCI initialize) with EFI runtime services (`GetVariable`/`SetVariable`), EFI memory map, and ACPI tables persisting into OS runtime. Keep boot-stage tampering, runtime residency (≠ reboot persistence), and device DMA distinct; Secure Boot + DBX + measured boot address separate parts of the chain.
- **Hardware virtualization:** Intel VT-x (`VMCS` guest/host state `CR0/3/4`, segs, `DR7`, `GDTR`/`IDTR` + control fields + exits on `CPUID`/`INVLPG`/`CR`/`MSR`/EPT violation + `VMCALL`; **EPT** translates GPA→HPA and constrains **CPU** access only, not device DMA), AMD-V/SVM (`VMCB`, `NPT`, `VMRUN`/`VMSAVE`/`VMLOAD`), ARM VE (`EL2`, stage-2). Do not assume fixed 4-level EPT paging without checking processor capabilities/controls. Presence of a hypervisor (e.g. Hyper-V guest-visible discovery) is normal and implies neither stealth nor misuse.
- **WHP API scope:** Windows Hypervisor Platform lets user-mode apps manage guest partitions/VPs via the Windows hypervisor; it does **not** grant host-kernel control. `WHvRunVirtualProcessor` (x64 min Win10 1803; Arm64 min Win11 24H2 `26100.3915`) reports a guest stop, not complete instruction tracing or replay, and has **no generic `syscall` exit reason** in its documented enum. Check actual OS/SDK/arch/nested support.
- **Hypervisor-based defense claims — verify all five before asserting protection:** (1) *exact coverage* (pages, active mappings, access class, lifecycle — not vague names like "callback list"), (2) *policy owner* (who can modify mappings/config), (3) *access observation* (exit context + coverage + mapping/exec correlation), (4) *prevention* (enforced denial + resulting state; an exit alone ≠ denial), and (5) *out-of-scope gaps* (unprotected aliases, permitted update paths, device DMA, firmware, service faults).

**Tooling:** WinDbg / WinDbg Preview (+ TTD, `!analyze`), System Informer, OpenArk, WinArk, DriverView, Process Monitor, API Monitor, ETW consumers; OSR Driver Loader / KDU (isolated test VMs only).

## Examples

- **Input:** "A report says enabling HVCI stops all BYOVD signed drivers from disabling ETW, and that an EPT trap also blocks PCIe DMA."
  **Output:** Reject both conflations. HVCI enforces `W→X` kernel code integrity via VTL1/EPT, which does not inspect authorized/vulnerable data writes in an already-loaded signed driver (e.g. patching writable ETW registration data); blocklists are separate and incomplete. EPT gates CPU GPA→HPA access only — device-originated DMA requires separate IOMMU verification via [dma-attack](../dma-attack/SKILL.md).
- **Input:** "Check a kernel minidump showing an unrecognized 4-char PoolTag inside `NonPagedPoolNx` — confirm it is a manually mapped cheat driver."
  **Output:** Record observation (dump hash, OS build, PDB identity, tag, non-executable `Nx` attribute, range). Reject standalone attribution: pool tags are caller-supplied, unbacked/unknown tags require correlating loaded modules, allocation stack (if enabled), driver/service records, and parser completeness. Label `inconclusive` pending corroboration.

## Constraints

- Operate **only** on explicitly authorized drivers, dumps, and isolated/recovery-capable test VMs (bad kernel patches, hooks, or Driver Verifier runs bugcheck the host); if scope is unclear, ask.
- Do not copy hardcoded undocumented offsets, pool-header decoding formulas, or thresholds across Windows builds without verifying matching binary + symbols.
- Do not state that `ExAllocatePool2` falls back on pre-2004 Windows, that every `ExAllocatePool3` call is KDP-protected, that `ThreadHideFromDebugger` hides a thread from ETW, or that WHP provides a generic syscall exit or host-kernel access.
- Keep detection, prevention, post-event integrity, and recovery as distinct outcomes; route disputed or production-policy claims through [research-rigor](../research-rigor/SKILL.md).
