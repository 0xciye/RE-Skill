---
name: dma-attack
description: "Classify hardware PCIe DMA versus host-mediated remote memory acquisition (USB bridges, LeechCore, WinPmem), perform read-only PCIe/capability/AER inventory, verify four-layer IOMMU/KDP/ACPI (DMAR/IVRS) and ACS state, and scope TPM/DRTM attestation and containment. Route host-only kernel mechanisms to windows-kernel."
---

# PCIe DMA Analysis and IOMMU Verification

## When to use
- Classifying a dual-PC setup, FPGA PCIe endpoint, USB bridge cable (e.g. UGREEN US516/90212), Thunderbolt/USB4 tunnel, or LeechCore/PCILeech/MemProcFS/WinPmem artifact.
- Designing/reviewing a read-only PCIe inventory, capability-chain walk, BAR/link/AER/MSI telemetry pass, or DMA forensic capture.
- Auditing claims that VT-d, AMD-Vi, ACS, ATS/PASID, Kernel DMA Protection (KDP), ACPI `DMAR`/`IVRS`, TPM/PCR quotes, or Secure Launch protect an endpoint.
- Need bit-level TLP DW0, Type-0 header, PCIe Cap `0x10`, MSI/MSI-X, Extended Cap, AER, VT-d/AMD-Vi page tables, ACS bits, or the 18-item IOMMU coverage/failure-mode index → [references/pcie-iommu-ref.md](references/pcie-iommu-ref.md).
- **Route elsewhere:** host-only kernel drivers, EPT/VBS/HVCI, SMM/boot drivers → [windows-kernel](../windows-kernel/SKILL.md); anti-cheat correlation, HID injectors, rollout → [anti-cheat](../anti-cheat/SKILL.md); cross-layer cheat models → [game-hacking](../game-hacking/SKILL.md); disputed claims/stats → [research-rigor](../research-rigor/SKILL.md).

## 1. Separate four architecture roles before calling it "DMA"
Record independently: (1) **acquisition** (initiator + access authority), (2) **transport**, (3) **analysis/presentation**, (4) **input/control** (separate actuator, e.g. HID µC), plus write capability and unknowns:

| Architecture | Memory initiator | Main defensive boundary |
|---|---|---|
| Hardware PCIe DMA | Bus-mastering endpoint (FPGA in M.2 or TB3/USB4 tunnel) issuing Memory TLPs | Device isolation (IOMMU/ACS), mapping lifecycle, platform policy |
| Host-mediated capture | Host SW/kernel driver (e.g. WinPmem), even streamed to 2nd PC | Driver trust, interface authz, host telemetry (not an IOMMU bypass) |
| Offline image analysis | Saved dump moved across systems | Image provenance, hash, timestamp |
| USB transfer cable | Active USB-to-USB bridge moving files (not PCIe tunneling; connector shape ≠ chipset) | Host app/device access |

- **Tool provenance:** `PCILeech`/`LeechCore` (HW, SW drivers, images, remote `LeechAgent`)/`MemProcFS` span layers. A filename (`LeechCore.dll`), mounted view, or 2nd PC does **not** prove FPGA; a clean process list / absent FPGA does **not** prove no host-mediated acquisition.
- **TB/USB4:** a connector/label doesn't prove PCIe tunneling enabled; verify port capability, pre-boot vs runtime hot-plug policy, ACS on controller/downstream ports, arrival events.

## 2. Four-layer read-only PCIe inventory & correlation
Treat layers independently (a signal/gap at one never fills another). Preserve API/collector, timestamp, OS build, device path, readable span, error status, baseline version (`present`/`absent`/`conflicting`/`unknown`):
1. **L1 — Identity & topology:** user-mode PnP (SetupAPI/CfgMgr: `VID`/`DID`/`SVID`/`SDID`, class, parent/child, `DEVPKEY_Device_ProblemCode`, resources) × SMBIOS slots (may be incomplete). For Intel VMD follow Windows' enumerated parent/child tree + owner driver — never assume fixed VMD BAR offsets or walk private `pci.sys` structs.
2. **L2 — Capability (read-only):** on Windows kernel paths use `IRP_MN_READ_CONFIG` or `BUS_INTERFACE_STANDARD.GetBusData` within scope (record partial spans/errors; never zero-fill). Read Command/BME (set on NICs/NVMe/GPUs — not proof of misuse), BAR resources, validate std/extended capability chains ([references/pcie-iommu-ref.md](references/pcie-iommu-ref.md)).
3. **L3 — Baseline consistency:** compare identity, class, driver/service binding (missing/stopped service is context, not a universal fake rule), Link Speed/Width (devices legitimately train below max; polling misses LTSSM/ASPM transitions), AER counters (zero may = unreadable/unsupported, not "too clean"), OS/ETW interrupt accounting against **versioned, matched** baselines. Two APIs reading the same bus-driver cache are **not** independent.
4. **L4 — IOMMU assurance:** Step 3 below.

Replace informal "firmware tier" nicknames with **five device-evidence dimensions:** (1) identity/provenance (`consistent`/`inconsistent`/`unverified`), (2) config/function (discrepancy + alternatives), (3) runtime behavior (calibrated anomaly, matched workload/power), (4) memory-access policy (`permitted`/`denied` on established path), (5) platform trust (measured; unmeasured explicit). Absence from a reference list = `unknown`, not malicious.

## 3. Verify IOMMU state across four distinct layers
Never collapse into one `iommu_enabled` boolean; report each + a 5th field for observed fault/denial (count, source, interval):
1. **Advertised** (`present`/`absent`/`malformed`/`unknown`): enumerate duplicates with `EnumSystemFirmwareTables` before `GetSystemFirmwareTable('ACPI', id)` (returns first match only). `FirmwareTableID` little-endian: pass explicit DWORD `0x52414D44` (`RAMD`→Intel `DMAR`) or `0x53525649` (`SRVI`→AMD `IVRS`), not C multi-char literals. Parse as untrusted: size ≥ fixed header (`48 B` for DMAR), `Length` fits buffer + minimum, checksum strictly over `Length`, every sub-structure in bounds with nonzero positive stride. Valid checksum/OEM ID ≠ cryptographic auth.
2. **OS policy** (`on`/`off`/`unsupported`/`unknown`): Windows Security *Memory access protection* + `msinfo32` *Kernel DMA Protection* — system policy, **not** proof every endpoint is remapped (KDP does **not** require VBS; per-device remapping can be active when KDP Off). Device Manager *DMA Remapping Policy* (`0`/`1`/absent = no driver support; `2` = supported; varies by slot; distinguish absent property from API error).
3. **Live unit state** (`enabled`/`disabled`/`conflicting`/`unknown`): read only via platform-owner diagnostics or documented OS interface with unit-level semantics — never map an arbitrary `DRHD`/`IVHD` base with `MmMapIoSpace`. If unavailable, mark `unknown`.
4. **Requester coverage** (`evidenced`/`not evidenced`/`conflicting`/`unknown`): bind PnP device → parent/bridge topology → segment:BDF requester ID → matching DRHD/IVHD scope (account for include-all, aliases, VMD, ACS bridge path) → runtime domain/mapping evidence (static ACPI scope ≠ active mapping; reserve `not covered` for affirmative proof).

Review candidate IOMMU failure modes (1–16, S5, S6 — disabled, pre-boot, identity domain, driver over-allocation, ATS stale DevTLB, ACS/P2P gap, lazy IOTLB flush, FLR race, SMM, OS/driver bug, HV failure, no IRQ remapping, RMRR/IVMD, snoop bit, PASID, table spoof, allowed-buffer exposure, post-compromise tamper) in [references/pcie-iommu-ref.md](references/pcie-iommu-ref.md).

## 4. Bound lab-only signals, attestation, containment
- **Lab timing & MSI-X/access stats:** Windows has no generic per-device DMA TLP completion-latency API (don't substitute SW-request latency or infer FPGA from low variance). KS/Anderson-Darling/Hill tail estimators apply only to controlled protocol-analyzer or owner-counter captures on matched HW/workloads (mean, variance, tails, modes, autocorrelation). Fano factor, frame-interval autocorrelation, address-entropy require a collector that actually observes device DMA — **never** attribute an EPT CPU trap to a PCIe endpoint. Protocol analyzers capture only their insertion point (record model, filters, drops).
- **TPM/DRTM attestation:** validate TPM impl, PCR bank/profile (reset/extend rules profile-dependent — no universal table), key enrollment/trust chain (e.g. Windows cloud AIK, not auto manufacturer cert), nonce freshness, digest + event-log consistency, appraisal policy. Secure Launch (DRTM) measures startup, not post-boot scans. OEM DMA contract defines a PCR 7 event for reduced DMA protection; absence meaningful only on a trustworthy complete log. A valid quote does **not** enumerate live PCIe devices or current mappings.
- **Containment ownership:** remapping revocation, bus-master clearing, downstream-port containment (DPC) belong to OS/platform/owning driver. Record authorized policy owner, affected hierarchy, in-flight I/O, recovery owner, availability impact, completion evidence; preserve evidence before acting; separate access restriction from sanction.
- **Forensic capture package:** read-only config snapshot + capability chain (readable spans), Link Status/ASPM history, MSI/MSI-X arrival timeline, owner-approved AER events, OS/platform IOMMU faults + assignment (or `unknown`), ACS bridge state, separated CPU EPT vs device DMA faults, TPM quote + profile + event log, raw `MCFG`/`DMAR`/`IVRS`, PnP + SMBIOS slot/BIOS/firmware inventory, (if lab-instrumented) completion-latency histograms.

## Constraints
- Operate **only** on authorized hardware/traces or isolated test labs with a recovery path; if scope is unclear, ask.
- **Never** modify another driver's live PCI config headers, Command/BME, BAR sizing probes (all-ones writes), MSI/MSI-X masks, FLR/link-control/slot-status bits, sticky W1C AER status, raw ECAM/`MCFG`, `DRHD`/`IVHD` pages, or IOMMU tables from a generic collector/anti-cheat routine. Active MSI-X masking/conformance tests are isolated device-owner labs only.
- Don't map a single missing signal, blank read, zero AER/fault count, or `not evidenced` to "clean" or "tampered"; keep `unknown` explicit.
- Don't cite FPGA firmware nicknames/tiers to predict detection or claim TPM attestation universally necessary/sufficient.
- Don't include physical-memory tampering, ACPI patching, or FPGA firmware-synthesis/spoofing recipes outside authorized lab scope.
