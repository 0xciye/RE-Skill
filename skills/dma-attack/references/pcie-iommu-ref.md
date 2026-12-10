# PCIe Configuration, IOMMU Internals, and Coverage Catalog

Companion reference to [dma-attack](../SKILL.md). Pin exact PCIe Base Spec, Intel VT-d, AMD I/O Virtualization, and ACPI specification revisions before applying field offsets to a target machine.

## PCIe protocol stack & TLP header

Layers: **Transaction (TLP)** (memory/IO/config R/W, completions, messages) · **Data Link (DLLP)** (`Ack`, `Nak`, `InitFC1/2`, `UpdateFC`, `PM_*`, vendor; credits per `PH/PD`, `NPH/NPD`, `CplH/CplD`) · **Physical (Ordered Sets)** (link training, equalization, clock recovery). Many FPGA designs primarily customize the Transaction layer; lower-layer behavior depends on the hard IP, link partner, and config, and must be validated on the actual link.

**TLP DW0 (base header is 3 DW = 12 B, or 4 DW = 16 B for 64-bit addr / certain Msg):**
```text
[31:29] Fmt (000=3DW, 001=4DW, 010=3DW+data, 011=4DW+data, 100=Prefix)
[28:24] Type (0_0000=MRd/MWr, 0_0100=Cfg0, 0_0101=Cfg1, 0_1010=Cpl/CplD, 1_0rrr=Msg/MsgD)
[22:20] TC[2:0]      (default 0; nonzero valid when configured)
[18]    Attr[2]      (ID-Based Ordering)
[15]    TD           (ECRC trailer present)
[14]    EP           (poisoned data)
[13:12] Attr[1:0]    (Relaxed Ordering, No Snoop — coherency, not IOMMU permission)
[11:10] AT[1:0]      (00=Untranslated, 01=ATS Translation Req, 10=Translated)
[9:0]   Length[9:0]  (DWords; 0x000 = 1024 DW = 4 KB)
```
- **DW1:** 16-bit Requester ID (Bus:Device:Function, `BDF`) + 8-bit Tag (5-bit legacy = 32 outstanding; Extended / 10-Bit Tag when enabled).
- **Routing:** Address (Mem/IO), ID (Cfg/Cpl by BDF), Implicit (some Msg).
- **Classes:** Posted (MWr, Msg), Non-Posted (MRd, IO/Cfg R/W), Completion (`Cpl`/`CplD`).
- **Completion status:** `000` SC · `001` UR · `010` CRS · `100` CA.
- **LTSSM states:** `Detect → Polling → Configuration → L0 → L0s/L1/L2 → Recovery → Hot Reset → Disabled → Loopback`.

## Type-0 endpoint config space (256 B) & capabilities

- **Hardware access mechanisms (x86):** legacy **CAM** (`0xCF8`/`0xCFC`, `0x00`–`0xFF` only); **ECAM** (MMIO base from ACPI `MCFG`: `base + ((bus << 20) | (dev << 15) | (func << 12) | off)`, covers `0x000`–`0xFFF`). On Windows, use `IRP_MN_READ_CONFIG` or `BUS_INTERFACE_STANDARD.GetBusData` within owning scope — raw `MCFG` mapping is not a supported substitute.
- **Legacy header:** `0x00` VendorID (2 B) · `0x02` DeviceID (2 B) · `0x04` Command (`[2]` BME, `[1]` Mem, `[0]` IO) · `0x06` Status (`[4]` CapList) · `0x08` Rev + Class (Base/Sub/ProgIF) · `0x0C` CacheLine / Latency / HeaderType (`0x00` endpoint, `0x01` bridge, `0x80` multi-function) / BIST · `0x10`–`0x27` BAR0–BAR5 (`[0]` 0=Mem/1=IO, `[2:1]` `10`=64-bit pair, `[3]` Prefetchable) · `0x2C` SubVID/SubDID · `0x30` ExpROM · `0x34` CapPtr · `0x3C` IRQ Line/Pin.
- **Standard capability chain (`[ID:8 | Next:8]`):** DW-aligned in `0x40`–`0xFF`, `0x00` terminates. Validate alignment, bounds, and acyclicity; headers have no generic length field. IDs: `0x01` PM, `0x05` MSI, `0x10` PCIe, `0x11` MSI-X, `0x12` SATA, `0x13` PCI AF, `0x14` Enhanced Allocation.
- **PCIe Express Cap (`0x10`, relative offsets):** `+0x02` PCIeCaps · `+0x04` DevCaps (MPS Supported `[2:0]`: `0=128..5=4096 B`, FLR, Phantom) · `+0x08` DevCtrl (MPS `[7:5]`, MRRS `[14:12]`, error enables) · `+0x0A` DevStatus (CED/NFED/FED/URD/TxPending) · `+0x0C` LinkCaps (MaxSpeed/Width, ASPM, L0s/L1 latencies) · `+0x10` LinkCtrl · `+0x12` LinkStatus (Current Speed `[3:0]`, Width `[9:4]`, LT) · `+0x24` DevCaps2 (CompletionTimeout, AtomicOp, OBFF, LTR) · `+0x28` DevCtrl2 · `+0x2C` LinkCaps2 · `+0x30` LinkCtrl2 · `+0x32` LinkStatus2.
- **MSI (`0x05`) / MSI-X (`0x11`):** MSI MsgCtrl: `[0]` Enable, `[3:1]` MMC (0–5 → 1–32 vectors), `[6:4]` MME, `[7]` 64-bit, `[8]` PVM; x86 MSI Addr `[31:20] = 0xFEE` (LAPIC prefix), `[19:12]` DestID. MSI-X: up to 2,048 BAR-mapped 16 B entries (AddrLo/Hi/Data/VectorCtrl) + Pending Bit Array (PBA).
- **Extended capability chain (`0x100`–`0xFFF`, `[Next:12 | Ver:4 | ID:16]`):** `0x0001` AER · `0x0002` VC · `0x0003` DSN (8 B, **not** an auth credential) · `0x000B` VSEC · `0x000D` ACS · `0x000E` ARI · `0x000F` ATS · `0x0010` SR-IOV · `0x0015` RBAR · `0x0018` LTR · `0x001B` PASID · `0x001D` DPC · `0x001E` L1 PM Substates · `0x001F` PTM.
- **AER (`0x0001`):** Correctable (Receiver, Bad TLP, Bad DLLP, Replay Timer Timeout); Uncorrectable Non-Fatal (Completion Timeout, CA, UR, ACS Violation); Uncorrectable Fatal (Malformed TLP, DLL Protocol, Surprise Down). Status registers are sticky W1C — do not write from a generic collector. Header Log (16 B) holds the first logged uncorrectable TLP header.

## IOMMU structures & ACS bits

- **Intel VT-d:** `BDF → Root Table (256 × 16 B, by Bus) → Context Table (256 × 16 B, by Dev:Func) → Second-Level PT (3–5 levels → 4 KB; L2 leaf 2 MB, L3 leaf 1 GB)`. Context fields: `SLPTPTR`, `Domain ID` (16 b), `AW` (39/48/57-bit), `T`, `P`, `FPD`. PTE bits: `[0] R`, `[1] W`, `[7] PS`, `[N-1:12]` next/frame PA. **Scalable Mode (VT-d 3.0+):** check `RTADDR_REG.TTM` (adds `PASID Dir → PASID Table → first-level PT`). ACPI `DMAR` fixed header = 48 B (36 B ACPI header + HAW + flags + reserved); struct Type 0 = DRHD, Type 1 = RMRR. Faults: circular Fault Recording Registers.
- **AMD-Vi:** Single-level Device Table indexed by BDF → 32 B DTE (`PT root`, `Mode` 0–6, 16-bit `Domain ID`, `IR`/`IW`, `GV` nested, PASID fields) → I/O PTs (1–6 levels; 4 KB / 2 MB / 1 GB). ACPI `IVRS` (`IVHD`, `IVMD`) uses distinct layout/selector rules — do not parse as DMAR. Faults: circular Event Log Buffer (`IO_PAGE_FAULT`, `INVALID_DEVICE_REQUEST`, ATS events).
- **IOTLB & ATS invalidation:** With ATS active, both IOMMU IOTLB and endpoint DevTLB cache mappings. Full revocation requires: (1) IOMMU IOTLB flush (Global, Domain-Selective, or Page-Selective), (2) ATS Invalidate Request to endpoint, (3) endpoint Invalidate Completion. Lazy mode defers flush into batches.
- **IOMMU groups:** Linux exposes `/sys/kernel/iommu_groups/N/devices/`; Windows has no equivalent public sysfs view.
- **ACS Extended Cap (`0x000D`) bits:** `[0]` Source Validation (SV) · `[1]` Translation Blocking (TB, blocks `AT=10`) · `[2]` P2P Request Redirect (RR) · `[3]` P2P Completion Redirect (CR) · `[4]` Upstream Forwarding (UF) · `[5]` P2P Egress Control (EC) · `[6]` Direct Translated P2P (DT). Interpret alongside full bridge hierarchy, root-complex routing, and platform policy — no single universal bitset applies everywhere.
- **PCIe IDE (PCIe 6.0+):** adds link-level MAC integrity (and optional encryption) against physical interposers/retimers, **not** against a rogue endpoint originating valid TLPs after key establishment.

## Candidate IOMMU coverage & adjacent failure modes

Non-ranked defensive threat-model index (legacy IDs kept for traceability only — **not** prevalence estimates, universal bypass claims, or standalone findings). Confirm with version-pinned specs and target-system evidence.

| ID | Candidate class | Scope & required evidence |
|---|---|---|
| 1 | IOMMU disabled / not applied | Actual requester path unremapped under platform policy (ACPI/KDP alone inconclusive). Platform state, not cheating proof. |
| 2 | Pre-boot DMA exposure | Firmware/platform leaves device isolated insufficiently before runtime OS policy starts; verify boot contract. |
| 3 | Identity / pass-through domain | `IOVA == PA` is not automatically unrestricted; check actual permitted ranges and policy. |
| 4 | Driver over-allocation (Thunderclap class) | Device reads/writes bytes within a broader-than-intended valid mapping; inspect allocation, mapped span, and contents. |
| 5 | ATS stale translation / trust gap | Requires ATS enabled & accepted for requester plus missing/unsafe invalidation; `AT=10` alone ≠ bypass. |
| 6 | ACS / peer-to-peer routing gap | Traffic stays below IOMMU enforcement point; check every bridge, root-complex routing, and IOMMU grouping. |
| 7 | Lazy / faulty IOTLB invalidation | Translation stays usable past promised revocation; establish teardown and invalidation completion ordering. |
| 8 | FLR / hot-reset lifetime race | Device continues DMA while mappings/buffers are revoked or reused; requires ordering proof. |
| 9 | SMM trust-boundary failure | Ring `-2` CPU access bypasses device IOMMU (adjacent firmware flaw, not PCIe DMA); mitigations: Boot Guard/PSB, STM, SMM lock registers. |
| 10 | DMA-remapping / OS / driver defect | Version-specific bug breaking mapping contract; tie to advisory, code, or repro. |
| 11 | Hypervisor trust failure | Compromised HV or control path weakens both CPU and DMA isolation; boot attestation ≠ full runtime proof. |
| 12 | Missing interrupt remapping | Separate from DMA memory translation; verify platform support, enablement, address routing, and validation. |
| 13 | RMRR / IVMD overbroad scope | Distinct Intel/AMD reserved-memory tables; flag only validated, OEM-baseline-inconsistent entries. |
| 14 | Snoop-bit / coherency mismatch | `No-Snoop` governs cache coherency, not IOMMU permissions; requires platform-specific coherency impact. |
| 15 | PASID confusion / context binding | Relevant only when PASID/SVM is enabled and binds a requester to an overly broad or wrong address space. |
| 16 | DMAR / IVRS integrity or parser issue | Check raw OS-exposed bytes, strict length/bounds validation, firmware provenance, and measured boot; checksum/OEM ID ≠ auth. |
| S5 | Allowed DMA buffer exposure | Sensitive data resides inside a legitimately mapped buffer (not an IOMMU bypass); trace driver buffer ownership/contents. |
| S6 | Post-compromise IOMMU table tamper | Privileged kernel/driver/HV compromise alters policy/tables; requires independent compromise evidence (see [windows-kernel](../../windows-kernel/SKILL.md)). |
