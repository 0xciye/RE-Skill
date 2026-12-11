---
name: game-hacking
description: "Classify game-cheat capabilities and build defensive coverage maps across memory access, injection, hooking, AI visual aimbot (YOLO/TensorRT) pipelines, covert driver-communication channels, HID input simulators (KMBox/Arduino/G HUB), HWID spoofing, and stack spoofing. Use for cross-layer cheat threat modeling; route single surfaces to narrower skills."
---

# Game-Cheat Capabilities and Threat Modeling

## When to use
- Comparing cheat families or building a defensive coverage matrix across user-mode, kernel, below-OS, visual/input, server, supply-chain surfaces.
- Documenting AI visual aimbot architecture and the YOLO → ONNX → TensorRT pipeline.
- Cataloging covert kernel-to-user driver comm channels (beyond standard IOCTLs).
- Reviewing hardware/software input-injection (KMBox Net/B, Arduino/Teensy HID, vulnerable Logitech G HUB DLLs), HWID spoofing identifiers, or return-address/call-stack spoofing.
- **Route elsewhere once a single boundary dominates:** rendering hooks/overlays/ImGui/OBS/W2S → [graphics-api](../graphics-api/SKILL.md); Unreal/Unity/Source object models + SDK extraction → [game-engine](../game-engine/SKILL.md); driver ACLs/callbacks/ETW/pools/EFI/hypervisors → [windows-kernel](../windows-kernel/SKILL.md); PCIe DMA vs USB bridges, LeechCore/WinPmem, IOMMU → [dma-attack](../dma-attack/SKILL.md); layered detection, ML aimbot features, HID detection, enforcement → [anti-cheat](../anti-cheat/SKILL.md); server RPC/economy/replay authority → [game-server-security](../game-server-security/SKILL.md); build/mod/update chain → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); Linux/Proton → [linux-platform-security](../linux-platform-security/SKILL.md); mobile → [mobile-security](../mobile-security/SKILL.md); binary analysis/obfuscation → [reverse-engineering](../reverse-engineering/SKILL.md).

## 1. Classify by privilege layer & attack-surface family
Place the threat by escalation tier (capabilities compose freely, **not** a mandatory ladder):
- **User-mode:** memory R/W (`OpenProcess` + `Read/WriteProcessMemory`, `NtReadVirtualMemory`, mapped files/shared sections), injection (DLL, manual map, shellcode, thread hijack, APC), hooking (inline detour, IAT/EAT, VTable, HWBP, syscall), graphics/input API hooks.
- **Kernel-mode:** signed-or-vulnerable driver memory access, MDL copies, `KeStackAttachProcess`, handle-protection bypass, callback/page-table/object manipulation.
- **Below OS / external:** hypervisor virtualization, PCIe DMA FPGA hardware, EFI runtime drivers, dual-PC capture + HID actuator.

Ten-family coverage table (name objective + failed boundary *before* tools):

| Threat family | Required capability / failed boundary | Primary control / observation | Benign analog / limit |
|---|---|---|---|
| Client-state observation (ESP, radar) | Read access to client-resident data | Minimize server replication; host/process integrity | Read-only abuse changes no memory |
| State manipulation (aim, recoil, speed, fly, noclip, teleport, silent aim, skins, unlock) | Modify local/submitted state + weak server validation | Authoritative server validation | Prediction, rollback, latency, bugs resemble anomalies |
| Code injection/modification | Path to run foreign code or patch pages | Module/code provenance, unbacked-exec & stack checks | Legit overlays, debuggers, plugins |
| Privileged driver/interface abuse | Reachable driver interface + permission/vuln | Driver inventory, ACLs, validation, block policy | Valid signature ≠ safe driver ([windows-kernel](../windows-kernel/SKILL.md)) |
| Hardware DMA access | Bus-master endpoint + accessible RAM mappings | IOMMU/ACS isolation, platform policy | Topology/firmware/OS dependent ([dma-attack](../dma-attack/SKILL.md)) |
| Host-mediated remote capture | Host read privilege + USB/network transport | Acquisition driver/process provenance | 2nd PC doesn't turn host read into DMA |
| Graphics/overlay abuse | Rendering hook or compositor surface access | Layer-matched rendering/capture evidence | Recording tools, accessibility overlays ([graphics-api](../graphics-api/SKILL.md)) |
| Visual automation (CV aimbot) | Frame access + detector/decision loop | Gameplay behavior + capture context | Avoids direct game-memory read |
| Input automation (trigger, bhop, HID aim) | Accepted input-generation path | Device context, provenance, longitudinal behavior | Accessibility tools, KVMs, remappers |
| Protocol/business-rule abuse | Server accepts untrusted client assertions | Authz, state versions, ordering, idempotency | Normal retries/reordering ([game-server-security](../game-server-security/SKILL.md)) |

Execution topologies: **external** (pattern scan → read game memory out-of-process → compute → transparent overlay / `SendInput` or HID; avoid writing view angles externally) vs **internal** (inject → read engine objects via [game-engine](../game-engine/SKILL.md) → hook presentation via [graphics-api](../graphics-api/SKILL.md)). W2S projection math: canonical formula in [graphics-api](../graphics-api/SKILL.md).

## 2. Covert kernel-to-user driver comm channels
Inspect beyond plain `DeviceIoControl` IOCTLs (`Buffered`/`Direct`/`METHOD_NEITHER`):
- **Data-pointer swaps in legit syscalls/Win32k:** `NtUserGetObjectInformation`, `NtConvertBetweenAuxiliaryCounterAndPerformanceCounter`, `NtUserRegisterRawInputDevices`, `NtGdiGetCOPPCompatibleOPMInformation`, `NtDxgkGetTrackedWorkloadStatistics`, `NtUserGetPointerInfoList`, `NtUserSetInformationThread`, `NtDCompositionSetChildRootVisual`.
- **Shared memory:** named sections (`ZwCreateSection` + `ZwMapViewOfSection`), physical mappings, shared event signaling.
- **Callback-mediated:** `CmRegisterCallbackEx`, minifilter comm ports (`FltCreateCommunicationPort`), object callbacks carrying payload pointers.
- **Unconventional:** kernel named pipes, `NtUserPostMessage`, ETW provider channels, Winsock Kernel (`WSK`), FS filter callbacks, `DbgPrint` interception.

## 3. AI visual aimbot & YOLO/TensorRT pipelines
Architecture: `Gaming PC (game + capture) → frame stream (same-PC shared texture / OBS filter plugin, or 2nd PC via NDI / capture card) → cropped crosshair ROI (320x320 or 640x640) → lightweight detector (YOLOv5/v8/v10/v11 nano/small via TensorRT/CUDA/DirectML/ONNX) → NMS + target filter → delta = (target - center) * sens → trajectory shaping → HID/driver mouse output`. (Capture backends: [graphics-api](../graphics-api/SKILL.md); replay detection: [anti-cheat](../anti-cheat/SKILL.md); lab training/export: [references/ai-aimbot-and-hid-specs.md](references/ai-aimbot-and-hid-specs.md).) Parametric shaping curves (Bezier/cubic, jitter, overshoot) never guarantee human equivalence — repeated curves become statistical features.

## 4. Input-simulation, HWID, stack-evasion surfaces
- **Input sources (no stealth ranking — record observer, integrity level, sampling, benign controls):**
  - *User-mode API:* `SendInput` (UIPI integrity restrictions; delivery not guaranteed), `mouse_event`/`keybd_event`, DirectInput hook — also accessibility/UI testing.
  - *Kernel/filter driver:* `mouclass` (`MouseClassServiceCallback`), keyboard filters, `interception.sys`, vendor drivers (historically vulnerable LGS `lcore.dll` / Logitech G HUB `ghub_mouse.dll` exposing `ghub_mouse_move(dx, dy)`). Familiar publisher ≠ exemption.
  - *External HID bridges:* KMBox Net UDP, KMBox B/Pro CDC serial, Arduino Leonardo/Teensy HID — wire layouts & example command codes in [references/ai-aimbot-and-hid-specs.md](references/ai-aimbot-and-hid-specs.md); Raw Input separates devices but can't authenticate human intent; KVMs/remappers share this class.
- **HWID spoofing surfaces** (spoofing one field is detectable only vs an independent reference; keep platform trust tiers separate): disk serial (`IOCTL_STORAGE_QUERY_PROPERTY`, SMART), NIC MAC (NDIS `OID_802_3_PERMANENT_ADDRESS`), SMBIOS (board serial, UUID, BIOS vendor), GPU serial (registry/NVAPI/ADL), monitor EDID, volume serial (`NtQueryVolumeInformationFile`), TPM Endorsement Key (EK).
- **Stack & module evasion:** return-address spoofing (`JMP RBX` gadget, synthetic frames, fibers), fake call-stack construction targeting `RtlWalkFrameChain`/`NtQueryInformationThread` — validated defensively via `.pdata`/`UNWIND_INFO` and `RtlVirtualUnwind` consistency. Module hiding (unlinking PEB `Ldr`/VAD), per-build signature mutation, code protection/virtualization ([reverse-engineering](../reverse-engineering/SKILL.md)). EFI/boot runtime residency vs persistence: [windows-kernel](../windows-kernel/SKILL.md).

## 5. Capability deliverable
Per analyzed family emit: objective · prerequisite capability · exposed resource · trust boundary crossed · effect (read-only leak vs state write) · preventive control vs symptom-only detector · legit uses that resemble it · versioned source · unresolved uncertainty.

## Constraints
- Use **only** for authorized threat modeling, defensive review, owned games, or isolated lab research; if authorization/scope is unclear, ask.
- Don't present tool names, dual-PC layouts, EFI loading, or humanization curves as "undetectable" or assign universal stealth rankings; a missing artifact is never proof of zero detectability.
- Don't substitute `SendInput` restrictions or HID descriptors as standalone proof of human origin or misconduct.
- Keep latency/accuracy/KMBox command codes scoped to the exact tested hardware/firmware/model rather than quoting fixed universal figures; apply [research-rigor](../research-rigor/SKILL.md) to factual/comparative claims.
