---
name: game-hacking
description: "Classify game-cheat capabilities and build defensive coverage maps across memory access, injection, hooking, AI visual aimbot (YOLO/TensorRT) pipelines, covert driver-communication channels, HID input simulators (KMBox/Arduino/G HUB), HWID spoofing, and stack spoofing. Use for cross-layer cheat threat modeling; route single surfaces to narrower skills."
---

# Game-Cheat Capabilities and Threat Modeling

## Goal

Classify game-cheat capabilities by objective, prerequisite privilege, trust boundary, and defender observation channel to produce accurate cross-layer threat models and authorized lab research plans without conflating tool names with undetectability.

## When to use

- Comparing multiple cheat families or building a defensive coverage matrix across user-mode, kernel-mode, below-OS, visual/input, server, and supply-chain surfaces.
- Documenting AI visual aimbot architecture and the YOLO → ONNX → TensorRT object-detection pipeline.
- Cataloging covert kernel-to-user driver communication channels (beyond standard IOCTLs).
- Reviewing hardware/software input-injection surfaces (KMBox Net/B, Arduino/Teensy HID, vulnerable Logitech G HUB DLLs), HWID spoofing identifiers, or return-address/call-stack spoofing mechanics.
- **Route elsewhere once a single boundary dominates:** rendering hooks, overlays, ImGui, OBS backends, and World-to-Screen math → [graphics-api](../graphics-api/SKILL.md); Unreal/Unity/Source object models and SDK extraction → [game-engine](../game-engine/SKILL.md); driver ACLs, callbacks, ETW, pools, EFI/boot mechanics, and hypervisors → [windows-kernel](../windows-kernel/SKILL.md); PCIe DMA vs USB bridges, LeechCore/WinPmem, and IOMMU → [dma-attack](../dma-attack/SKILL.md); layered detection, ML aimbot features, HID detection, and enforcement → [anti-cheat](../anti-cheat/SKILL.md); server RPC/economy/replay authority → [game-server-security](../game-server-security/SKILL.md); build/mod/update supply chain → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); Linux/Proton → [linux-platform-security](../linux-platform-security/SKILL.md); mobile → [mobile-security](../mobile-security/SKILL.md); binary analysis/obfuscation → [reverse-engineering](../reverse-engineering/SKILL.md).

## Instructions

### 1. Classify by privilege layer and attack-surface family

Place the threat by escalation tier (capabilities compose freely and are **not** a mandatory ladder):
- **User-mode:** memory read/write (`OpenProcess` + `Read/WriteProcessMemory`, `NtReadVirtualMemory`, mapped files/shared sections), injection (DLL, manual map, shellcode, thread hijack, APC), hooking (inline detour, IAT/EAT, VTable, HWBP, syscall), graphics/input API hooks.
- **Kernel-mode:** signed-or-vulnerable driver memory access, MDL copies, `KeStackAttachProcess`, handle-protection bypass, callback/page-table/object manipulation.
- **Below OS / external:** hypervisor virtualization, PCIe DMA FPGA hardware, EFI runtime drivers, dual-PC capture + HID actuator.

Map to the ten-family coverage table (name the objective and failed boundary *before* listing tools):

| Threat family | Required capability / failed boundary | Primary control / observation | Benign analog / coverage limit |
|---|---|---|---|
| Client-state observation (ESP, radar) | Read access to client-resident data | Minimize unnecessary server replication; host/process integrity | Read-only abuse changes no game memory |
| State manipulation (aim, recoil, speed, fly, noclip, teleport, silent aim, skins, unlock) | Modify local/submitted state + weak server validation | Authoritative server validation of transitions | Prediction, rollback, latency, bugs resemble anomalies |
| Code injection / modification | Path to execute foreign code or patch pages | Module/code provenance, unbacked-exec & stack checks | Legit overlays, debuggers, instrumentation, plugins |
| Privileged driver/interface abuse | Reachable driver interface + permission or vuln | Driver inventory, ACLs, validation, block policy | Valid signature ≠ safe driver (see [windows-kernel](../windows-kernel/SKILL.md)) |
| Hardware DMA access | Bus-master endpoint + accessible RAM mappings | IOMMU/ACS isolation, platform policy | Topology/firmware/OS dependent (see [dma-attack](../dma-attack/SKILL.md)) |
| Host-mediated remote capture | Host read privilege + USB/network transport | Acquisition driver/process provenance | Second PC does not turn host read into DMA |
| Graphics / overlay abuse | Rendering hook or compositor surface access | Layer-matched rendering/capture evidence | Recording tools, accessibility overlays (see [graphics-api](../graphics-api/SKILL.md)) |
| Visual automation (CV aimbot) | Frame access + detector/decision loop | Gameplay behavior + available capture context | Avoids direct game-memory read artifacts |
| Input automation (trigger, bhop, HID aim) | Accepted input-generation path | Device context, provenance, longitudinal behavior | Accessibility tools, KVMs, remappers |
| Protocol / business-rule abuse | Server accepts untrusted client assertions | Authz, state versions, ordering, idempotency | Normal retries/reordering (see [game-server-security](../game-server-security/SKILL.md)) |

Execution topologies: **external** (pattern scan → read game memory out-of-process → compute → transparent overlay / `SendInput` or HID; avoid writing view angles externally) vs **internal** (inject into process → read engine objects directly via [game-engine](../game-engine/SKILL.md) layouts → hook presentation via [graphics-api](../graphics-api/SKILL.md)). For World-to-Screen projection math, use the canonical formula in [graphics-api](../graphics-api/SKILL.md).

### 2. Map covert kernel-to-user driver communication channels

When reviewing a driver-backed architecture or threat model, inspect beyond plain `DeviceIoControl` IOCTLs (`Buffered` / `Direct` / `METHOD_NEITHER`):
- **Data-pointer swaps in legitimate syscalls / Win32k:** e.g. `NtUserGetObjectInformation`, `NtConvertBetweenAuxiliaryCounterAndPerformanceCounter`, `NtUserRegisterRawInputDevices`, `NtGdiGetCOPPCompatibleOPMInformation`, `NtDxgkGetTrackedWorkloadStatistics`, `NtUserGetPointerInfoList`, `NtUserSetInformationThread`, `NtDCompositionSetChildRootVisual`.
- **Shared memory:** named sections (`ZwCreateSection` + `ZwMapViewOfSection`), physical mappings, shared event signaling.
- **Callback-mediated:** `CmRegisterCallbackEx`, minifilter comm ports (`FltCreateCommunicationPort`), object callbacks carrying payload pointers.
- **Unconventional:** kernel named pipes, `NtUserPostMessage`, ETW provider channels, Winsock Kernel (`WSK`), FS filter callbacks, `DbgPrint` interception.

### 3. Model AI visual aimbot & YOLO/TensorRT pipelines

Architecture: `Gaming PC (game + capture) -> frame stream (same-PC shared texture / OBS filter plugin, or 2nd PC via NDI / capture card) -> cropped crosshair ROI (320x320 or 640x640) -> lightweight detector (YOLOv5/v8/v10/v11 nano/small via TensorRT/CUDA/DirectML/ONNX) -> NMS + target filter -> delta = (target - center) * sens -> trajectory shaping -> HID/driver mouse output`. (Capture-backend semantics: [graphics-api](../graphics-api/SKILL.md); replay detection signals: [anti-cheat](../anti-cheat/SKILL.md); lab training/export pipeline: [references/ai-aimbot-and-hid-specs.md](references/ai-aimbot-and-hid-specs.md).) Parametric shaping curves (Bezier/cubic, jitter, overshoot) never guarantee human equivalence because repeated curves become statistical features.

### 4. Catalog input-simulation, HWID, and stack-evasion surfaces

- **Input sources (no stealth ranking — record actual observer, integrity level, sampling, and benign controls):**
  - *User-mode API:* `SendInput` (subject to UIPI integrity-level restrictions; delivery not guaranteed), `mouse_event`/`keybd_event`, DirectInput hook — also used by accessibility/UI testing.
  - *Kernel/filter driver:* `mouclass` (`MouseClassServiceCallback`), keyboard filters, `interception.sys`, vendor drivers (e.g. historically vulnerable LGS `lcore.dll` / Logitech G HUB `ghub_mouse.dll` exposing `ghub_mouse_move(dx, dy)` via load/injection). Familiar publisher != exemption.
  - *External HID bridges* (KMBox Net UDP, KMBox B/Pro CDC serial, Arduino Leonardo / Teensy HID — wire layouts & example command codes in [references/ai-aimbot-and-hid-specs.md](references/ai-aimbot-and-hid-specs.md); Raw Input separates devices but cannot authenticate human intent; KVMs/remappers share this class).
- **HWID spoofing surfaces** (spoofing one field is detectable only against an independent reference; keep platform trust tiers separate): disk serial (`IOCTL_STORAGE_QUERY_PROPERTY`, SMART — disk filter driver), NIC MAC (NDIS `OID_802_3_PERMANENT_ADDRESS` — miniport hook), SMBIOS tables (board serial, UUID, BIOS vendor), GPU serial (registry / NVAPI / ADL), monitor EDID, volume serial (`NtQueryVolumeInformationFile`), TPM Endorsement Key (EK).
- **Stack & module evasion concepts:** return-address spoofing (`JMP RBX` gadget, synthetic frames, fibers) and fake call-stack construction targeting `RtlWalkFrameChain` / `NtQueryInformationThread` — validated defensively via `.pdata` / `UNWIND_INFO` and `RtlVirtualUnwind` consistency. Module hiding (unlinking PEB `Ldr` list / VAD entries), per-build signature mutation, and code protection/virtualization (see [reverse-engineering](../reverse-engineering/SKILL.md)). For EFI/boot-time runtime residency vs persistence boundaries, see [windows-kernel](../windows-kernel/SKILL.md).

### 5. Write the capability deliverable

For every analyzed family, emit: objective · prerequisite capability · exposed resource · trust boundary crossed · effect (distinguish read-only leak vs state write) · preventive control vs symptom-only detector · legitimate uses that resemble it · versioned source · unresolved uncertainty.

## Examples

- **Input:** "Compare an internal DLL ESP vs a dual-PC YOLO + KMBox Net aimbot for our competitive FPS threat model."
  **Output:** Two-row capability breakdown separating trust boundaries (in-process code execution + game-memory read + presentation hook vs out-of-band frame capture + network transport + USB HID injection), preventive controls (process/handle/code integrity + minimizing off-screen replication vs server-side movement/angle sanity + visibility discipline), detection surfaces (routing hook/capture checks to `graphics-api`, replay ML features `f1–f15` & HID/LAN visibility limits to `anti-cheat`), benign controls (streaming OBS, KVMs, accessibility devices), and remaining gaps.
- **Input:** "Decode an authorized lab UDP packet capture containing 16-byte headers starting with `[MAC][RAND][INDEXPTS][0x45 0x73 0xDE 0xAE]`."
  **Output:** Identifies little-endian command field `0xAEDE7345` matching documented example KMBox Net `mouse_move` (flagged as firmware-version-dependent until checked against the device binary/SDK), verifies monotonic `INDEXPTS` sequence progression, and notes payload layout verification and `enc_*` possibilities.

## Constraints

- Use **only** for authorized threat modeling, defensive architecture review, owned games, or isolated lab research; if authorization/scope is unclear, ask.
- Do not present tool names, dual-PC layouts, EFI loading, or humanization curves as "undetectable" or assign universal stealth rankings; a missing artifact is never proof of zero detectability.
- Do not substitute `SendInput` restrictions or HID descriptors as standalone proof of human origin or misconduct.
- Keep latency, accuracy, and KMBox command codes scoped to the exact tested hardware/firmware/model version rather than quoting fixed universal figures; apply [research-rigor](../research-rigor/SKILL.md) to factual/comparative claims.
