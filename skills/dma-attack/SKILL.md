---
name: dma-attack
description: "Classify hardware PCIe DMA versus host-mediated remote memory acquisition (USB bridges, LeechCore, WinPmem), perform read-only PCIe/capability/AER inventory, verify four-layer IOMMU/KDP/ACPI (DMAR/IVRS) and ACS state, and scope TPM/DRTM attestation and containment. Route host-only kernel mechanisms to windows-kernel."
---

# PCIe DMA Analysis and IOMMU Verification

## Goal

Classify suspected external or remote memory-acquisition paths accurately, gather read-only PCIe and four-layer IOMMU verification evidence within OS ownership rules, and avoid false attribution from informal firmware tiers, ACPI tables, or host-only artifacts.

## When to use

- Classifying a dual-PC setup, FPGA PCIe endpoint, USB bridge cable (e.g. UGREEN US516/90212), Thunderbolt/USB4 tunnel, or LeechCore / PCILeech / MemProcFS / WinPmem artifact.
- Designing or reviewing a read-only PCIe inventory, capability-chain walk, BAR/link/AER/MSI telemetry pass, or DMA forensic evidence capture.
- Auditing claims that VT-d, AMD-Vi, ACS, ATS/PASID, Kernel DMA Protection (KDP), ACPI `DMAR`/`IVRS`, TPM/PCR quotes, or Secure Launch protect an endpoint against DMA.
- Need bit-level TLP DW0, Type-0 header, PCIe Cap `0x10`, MSI/MSI-X, Extended Cap, AER, VT-d/AMD-Vi page tables, ACS bits, or the 18-item candidate IOMMU coverage/failure-mode index → load [references/pcie-iommu-ref.md](references/pcie-iommu-ref.md).
- **Route elsewhere:** host-only kernel drivers, EPT/VBS/HVCI internals, or SMM/boot drivers → [windows-kernel](../windows-kernel/SKILL.md); overall anti-cheat correlation, HID injectors, or enforcement rollout → [anti-cheat](../anti-cheat/SKILL.md); cross-layer cheat threat models → [game-hacking](../game-hacking/SKILL.md); disputed claims or statistical calibration → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Separate the four architecture roles before calling it "DMA"

Always record (1) **acquisition** (memory initiator + access authority), (2) **transport** (link moving requests/data), (3) **analysis/presentation** (host interpreting bytes), and (4) **input/control** (separate actuator path, e.g. HID µC) independently, plus write capability and unknowns:

| Architecture | Memory initiator | Main defensive boundary |
|---|---|---|
| Hardware PCIe DMA | Bus-mastering PCIe endpoint (e.g. FPGA in M.2 or tunneled TB3/USB4) issuing Memory TLPs | Device isolation (IOMMU/ACS), mapping lifecycle, platform policy |
| Host-mediated capture | Host software/kernel driver (e.g. WinPmem) even when streamed to a 2nd PC | Driver trust, interface authz, host telemetry (not an IOMMU bypass) |
| Offline image analysis | Previously saved dump moved across systems | Image provenance, hash, timestamp |
| USB transfer cable | Active USB-to-USB bridge moving app files (not PCIe tunneling; connector shape ≠ chipset/DMA) | Host app/device access |

- **Tool provenance rule:** `PCILeech`, `LeechCore` (supports hardware, software drivers, images, and remote `LeechAgent`), and `MemProcFS` span different layers. A filename (e.g. `LeechCore.dll`), mounted view, or second PC does **not** prove FPGA hardware is present; conversely, a clean game process list or absent FPGA does **not** prove no host-mediated acquisition occurred.
- **Thunderbolt / USB4:** a connector or cable label does not prove PCIe tunneling is enabled; verify port capability, pre-boot vs runtime hot-plug policy, ACS on controller/downstream ports, and arrival events.

### 2. Run the four-layer read-only PCIe inventory & correlation

Treat layers independently — a signal or gap at one layer never fills another. Preserve API/collector, timestamp, OS build, device path, readable span, error status, and baseline version (`present` / `absent` / `conflicting` / `unknown`):

1. **L1 — Identity & topology:** user-mode PnP inventory via SetupAPI / Configuration Manager (`VID`/`DID`/`SVID`/`SDID`, class, parent/child path, `DEVPKEY_Device_ProblemCode`, OS resources) cross-referenced with SMBIOS slots (which can be incomplete). For Intel VMD, follow Windows' enumerated parent/child tree and owner driver — never assume fixed VMD BAR offsets or walk private `pci.sys` structs.
2. **L2 — Capability (read-only):** on Windows kernel paths, use `IRP_MN_READ_CONFIG` or `BUS_INTERFACE_STANDARD.GetBusData` within owning scope (record partial readable spans/errors; never zero-fill). Read Command/BME (permission bit commonly set on NICs/NVMe/GPUs — not proof of active misuse), OS-reported BAR resources, and validate standard/extended capability chains (see [references/pcie-iommu-ref.md](references/pcie-iommu-ref.md)).
3. **L3 — Baseline consistency:** compare identity, class, driver/service binding (a missing/stopped service or problem code is context, not a universal fake-service rule), negotiated Link Speed/Width (devices legitimately train below max; `Link Status` polling misses transient LTSSM/ASPM transitions), AER counters (zero may mean unreadable/unsupported, not "too clean"), and OS/ETW interrupt accounting against **versioned, matched** hardware/firmware/driver/topology/power/workload baselines. Two APIs reading the same bus-driver cache are **not** independent sources.
4. **L4 — IOMMU assurance:** execute Step 3 below.

Replace informal "public/private firmware tier" nicknames with the **five device-evidence dimensions**: (1) identity/provenance (`consistent` / `inconsistent` / `unverified`), (2) configuration/function (specific discrepancy + alternatives), (3) runtime behavior (calibrated anomaly under matched workload/power), (4) memory-access policy (`permitted` / `denied` on established path), and (5) platform trust (measured properties; unmeasured explicit). Absence from a reference list = `unknown`, not malicious.

### 3. Verify IOMMU state across four distinct layers

Never collapse these into a single `iommu_enabled` boolean; report each separately (plus a 5th field for any observed fault/denied request with count, source, and interval):

1. **Advertised (`present` / `absent` / `malformed` / `unknown`):** enumerate duplicates with `EnumSystemFirmwareTables` before calling `GetSystemFirmwareTable('ACPI', id)` (which returns only the first match). `FirmwareTableID` is little-endian: pass explicit DWORD `0x52414D44` (`RAMD` → Intel `DMAR`) or `0x53525649` (`SRVI` → AMD `IVRS`), not C multi-character literals. Parse as untrusted input: verify returned size ≥ fixed header (`48 B` for DMAR), `Length` fits buffer and minimum, checksum strictly over declared `Length`, and every variable-length sub-structure stays in bounds with nonzero positive stride (preventing overflow/infinite loops). Valid checksum or matching OEM ID is **not** cryptographic authentication.
2. **OS policy (`on` / `off` / `unsupported` / `unknown`):** check Windows Security *Memory access protection* and `msinfo32` *Kernel DMA Protection* — system-level policy, **not** proof every internal endpoint is remapped (and KDP does **not** require VBS; per-device DMA remapping can also be active when KDP is Off). Check Device Manager's per-device *DMA Remapping Policy* property (`0`/`1`/absent = driver lacks support; `2` = supported; varies by slot; distinguish absent property from API error).
3. **Live unit state (`enabled` / `disabled` / `conflicting` / `unknown`):** read only via platform-owner diagnostics or a documented OS interface with unit-level semantics — never map an arbitrary `DRHD`/`IVHD` physical base with `MmMapIoSpace` as a generic check. If unavailable, mark `unknown`.
4. **Requester coverage (`evidenced` / `not evidenced` / `conflicting` / `unknown`):** bind enumerated PnP device → parent/bridge topology → supported segment:BDF requester ID → matching DRHD/IVHD scope (accounting for include-all, aliases, VMD, and ACS bridge path) → supported runtime domain/mapping evidence (static ACPI scope ≠ active runtime mapping; reserve `not covered` for affirmative proof).

Review candidate IOMMU failure modes (1–16, S5, S6 — disabled, pre-boot, identity domain, driver over-allocation, ATS stale DevTLB, ACS/P2P gap, lazy IOTLB flush, FLR race, SMM, OS/driver bug, HV failure, no IRQ remapping, RMRR/IVMD, snoop bit, PASID, table spoof, allowed buffer exposure, post-compromise tamper) in [references/pcie-iommu-ref.md](references/pcie-iommu-ref.md).

### 4. Bound lab-only signals, attestation, and containment

- **Lab-only timing & MSI-X / access-pattern stats:** Windows has no generic per-device DMA TLP completion-latency API (do not substitute software-request latency or infer FPGA emulation from low variance alone; Kolmogorov–Smirnov, Anderson–Darling, and Hill tail estimators apply only to controlled protocol-analyzer or owner-counter captures on matched hardware/workloads, checking mean, variance, tails, modes, and autocorrelation — naive random jitter fails distribution matching). Likewise, Fano factor, frame-interval autocorrelation, and address-entropy metrics (broad discovery → periodic frame-cadence reads) require a collector that actually observes device DMA — **never** attribute an EPT CPU trap to a PCIe endpoint. PCIe protocol analyzers capture only their insertion point (record model, filters, drops).
- **TPM / DRTM attestation:** validate TPM implementation, PCR bank/profile (reset/extend rules are profile-dependent — no universal fixed table), key enrollment/trust chain (e.g. Windows cloud AIK flow, not automatically manufacturer cert), qualifying nonce freshness, digest + event-log consistency, and appraisal policy. Secure Launch (DRTM) measures startup execution, not arbitrary post-boot scans. Windows OEM DMA contract defines a PCR 7 event for reduced DMA protection; absence is meaningful only on a trustworthy, complete log. A valid quote does **not** enumerate live PCIe devices or current IOMMU mappings.
- **Containment ownership:** remapping revocation, bus-master clearing, and downstream-port containment (DPC) belong to the OS/platform/owning driver. Record authorized policy owner, affected hierarchy, in-flight I/O, recovery owner, availability impact, and completion evidence; preserve evidence before acting, and separate access restriction from sanction decisions.
- **Forensic capture package:** supported read-only config snapshot + capability chain (with readable spans), Link Status/ASPM history, OS MSI/MSI-X arrival timeline, owner-approved AER events, OS/platform IOMMU faults + assignment status (or `unknown`), ACS bridge state, separated CPU EPT vs device DMA fault events, TPM quote + profile + event log, raw `MCFG`/`DMAR`/`IVRS` tables, PnP + SMBIOS slot/BIOS/firmware inventory, and (if lab-instrumented) completion-latency histograms.

## Examples

- **Input:** "Check shows `DMAR` table exists with valid checksum and `msinfo32` reports Kernel DMA Protection `On` — conclude our internal M.2 NVMe slot cannot perform unauthorized DMA."
  **Output:** Fill the 4-layer record: `Advertised = present` (note checksum ≠ authentication, verify `EnumSystemFirmwareTables` for duplicates), `OS policy = on` (KDP status does not guarantee coverage of every internal endpoint), `Live unit state = unknown`, `Requester coverage = not evidenced` (also inspect the device's *DMA Remapping Policy* property, DRHD include-all/scope, ACS chain, and live OS diagnostics). Conclusion: `inconclusive` for that M.2 endpoint.
- **Input:** "A video claims plugging a UGREEN US516 USB 3.0 cable between two PCs performs FPGA-free hardware DMA using `LeechCore.dll` and bypasses VT-d."
  **Output:** Separate the 4 roles: US516 is an active USB transfer cable (transport, not PCIe tunneling). Reading RAM without a PCIe requester requires a host-mediated acquisition source (e.g. a kernel driver such as WinPmem); a second PC or `LeechCore.dll` filename proves neither FPGA hardware nor active backend. Because host CPU kernel execution is outside device-IOMMU scope, software acquisition is **not** a VT-d bypass; route driver controls to [windows-kernel](../windows-kernel/SKILL.md).

## Constraints

- Operate **only** on explicitly authorized hardware, traces, or isolated test labs with a recovery path; if scope is unclear, ask.
- **Never** modify another driver's live PCI config headers, Command/BME, BAR sizing probes (all-ones writes), MSI/MSI-X vector masks, FLR/link-control/slot-status bits, sticky W1C AER status registers, raw ECAM/`MCFG`, `DRHD`/`IVHD` physical pages, or IOMMU tables from a generic collector or anti-cheat routine. Active MSI-X masking or conformance tests are restricted exclusively to isolated device-owner labs.
- Do not map a single missing signal, blank read, zero AER/fault count, or `not evidenced` field to "clean" or "tampered"; keep `unknown` explicit.
- Do not cite FPGA firmware nicknames/tiers to predict guaranteed detection or claim TPM attestation is universally necessary or sufficient.
- Do not include or act on physical-memory tampering, ACPI patching, or FPGA firmware-synthesis/spoofing recipes outside explicitly authorized lab scope.
