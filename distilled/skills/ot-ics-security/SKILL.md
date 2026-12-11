---
name: ot-ics-security
description: "Assess Operational Technology and industrial control environments (PLCs, RTUs, HMIs, SCADA, historians) using passive-first analysis, Purdue/ISA-95 L0-L5 and IDMZ segmentation, Modbus/DNP3/S7comm/EtherNet-IP/OPC-UA/BACnet PCAP review, MITRE ATT&CK for ICS, and IEC 62443 / NIST SP 800-82 alignment. Route IT-only networks to network-recon-osint."
---

# OT, ICS, and SCADA Security

Evaluate industrial control architectures, captured ICS traffic, exposure, resilience vs Purdue/ISA-95, MITRE ATT&CK for ICS, IEC 62443 / NIST SP 800-82 — with **physical safety and process continuity ahead of every test or forensic action**.

**Use when:** reviewing IT/OT segmentation vs Purdue/ISA-95 (L0–L5 + L3.5 IDMZ), dual-homed engineering workstations, remote vendor access; passively dissecting ICS PCAP (Modbus/TCP, DNP3, S7comm/-plus, EtherNet/IP+CIP, OPC-UA, IEC 60870-5-104, IEC 61850 GOOSE/MMS, BACnet); passive asset discovery / read-only exposure checks (Shodan/Censys) for PLC/RTU/IED/HMI/SCADA/historian; mapping to **ATT&CK for ICS**, IEC 62443 zones/conduits/SL 1–4, NIST SP 800-82r3/NERC CIP, OT-aware monitoring/IR.
**Route:** pure IT PCAP/OSINT/Suricata → [network-recon-osint](../network-recon-osint/SKILL.md) · extracted PLC/RTU firmware RE → [reverse-engineering](../reverse-engineering/SKILL.md) · IT-side enterprise IR → [digital-forensics-ir](../digital-forensics-ir/SKILL.md) · IT/jump-host hardening → [secops-purple-grc](../secops-purple-grc/SKILL.md).

## 1. Physical-safety & authorization gate (mandatory first)
A malformed packet, port scan, or dropped PLC cycle can damage machinery, trigger environmental release, or injure people.
- **Default strictly to `offline` (SPAN/TAP PCAP, diagrams, configs) or `passive`.**
- Require written authorization, asset-owner + safety-engineer sign-off, maintenance window (or isolated lab bench), tested rollback/manual-operations plan before **any** active read-only probe.
- **Never** actively scan/probe/write/fuzz **Safety-Instrumented Systems (SIS)** or live unapproved production OT. State `Safety constraints honored: <method>` in every deliverable.

## 2. Map to Purdue / ISA-95
| Level | Zone | Assets | Boundary |
|---|---|---|---|
| 4–5 | Enterprise/IT | ERP, corporate LAN, internet | **Never** route directly to L0–L2 |
| 3.5 | **IDMZ** | Jump hosts, patch/AV relays, historian replica | Brokered inspected IT↔OT only (no pass-through) |
| 3 | Operations | SCADA, historians, engineering WS | Hardened, authenticated, monitored |
| 2 | Supervisory | HMIs, area control servers | Restricted conduits to L1/L3 |
| 1 | Control | PLCs, RTUs, IEDs (+ isolated SIS) | Whitelisted talkers/function codes only |
| 0 | Process | Sensors, actuators, drives | Physical wired/fieldbus |

Flag: missing/bypassed IDMZ, flat IT/OT VLANs, direct L4/L5→L0–L2 routes, dual-homed engineering WS bridging IT/OT, unmonitored remote vendor VPNs/modems landing in L1–L3, insufficient BPCS↔SIS isolation.

## 3. Passive protocol analysis & asset inventory
Assume legacy ICS protocols carry **no auth/encryption by design** — reachability often = command authority. Inventory MAC/OUI→vendor, IP pairs, protocol roles from SPAN/TAP (tshark ICS dissectors or GRASSMARLIN); flag unexpected talkers + **state-changing ops**:

| Protocol (port) | High-signal checks & state-changing ops |
|---|---|
| Modbus/TCP (502) | Unauthenticated exposure beyond cell; write/control FC **5, 6, 15, 16, 22, 23** |
| S7comm/-plus (102) | PLC start/stop, program block up/download, **Write Var** (vs benign Read Var) |
| DNP3 (20000) | Missing SAv5; **Select, Operate, Direct Operate, Cold/Warm Restart** |
| EtherNet/IP+CIP (44818/2222) | Forward-Open sessions, attribute/parameter writes, controller mode changes |
| OPC-UA (4840) | Security policy None, anonymous auth, unvalidated client cert trustlists, FreeOpcUa CVE-2022-25888 (CreateSession i=461 over None skipping ActivateSession for Browse/Read/Write; raw TCP HELF/OPNF) |
| IEC 60870-5-104 (2404) / IEC 61850 (GOOSE/MMS) | Unauthenticated telecontrol commands, broadcast/L2 spoofing scope |
| BACnet (47808) | WriteProperty/ReinitializeDevice exposed on corporate/public interfaces |

- **Passive PCAP summary & dork generator:** `tshark -r capture.pcap -T json > capture.json` → [ics_protocol_analyzer.py](scripts/ics_protocol_analyzer.py) (`--input capture.json`; `--dorks --vendor siemens`; `--demo`). Selectively flags state-changing Modbus (FC 5/6/15/16/22/23), S7comm (Write Var, block up/download, start/stop — skipping Read Var), DNP3 app commands.
- **External exposure (passive only):** authorized org IP ranges on Shodan/Censys (`port:502 product:Modbus`, `port:20000`, `tag:ics`, `"Siemens, SIMATIC"`, `port:47808`); never publish live exposed device IPs/details.
- **Authorized read-only active fallback (lab/approved window only, never SIS):** low-rate read-only nmap NSE (`modbus-discover`, `s7-info`, `bacnet-info`, `enip-info`).

## 4. ATT&CK for ICS, IEC 62443, OT-aware detection/IR
- **Threat modeling (ATT&CK for ICS):** trace across Inhibit Response Function, Impair Process Control, Impact (T0883 Internet-Accessible Device, T0836 Modify Parameter, T0831 Manipulation of Control, T0814 DoS, T0816 Device Restart/Shutdown; historical: Stuxnet, TRITON/TRISIS on SIS, Industroyer, PIPEDREAM). State physical process impact alongside each gap.
- **Controls:** partition into **IEC 62443** zones/conduits with target vs current **SL 1–4** across 7 FRs (FR1 IAC, FR2 UC, FR3 integrity, FR4 confidentiality, FR5 restricted data flow, FR6 timely response, FR7 availability); cross-check **NIST SP 800-82r3** (+ NERC CIP for BES owners).
- **OT monitoring & modified IR:** baseline fixed talker pairs, protocol sets, command cadences; alert on unexpected writes, program downloads, new engineering sessions, off-hours changes, any L4→L1 flow. During an active OT incident (with [digital-forensics-ir](../digital-forensics-ir/SKILL.md)), **human safety + safe process shutdown/continuity outrank evidence preservation** — involve plant/safety engineers and verify manual-operation fallback *before* isolating any controller/HMI. Report via safety-weighted layout [ot-ics-ref.md](references/ot-ics-ref.md).

## Constraints
- **Never** active-scan/version-flood/state-write/fuzz live production OT without written authorization + asset-owner/safety-engineer sign-off + approved maintenance window + rollback/manual readiness — and **never** target SIS.
- Never issue immediate "unplug/isolate the PLC now" IR without confirming physical process safety + manual-control fallback with plant operators.
- Never publish live internet-exposed ICS IPs, credentials, ladder logic, or site layouts outside the authorized owner channel.
- Separate read-only polling from state-changing commands; never claim `--demo`/synthetic captures represent plant telemetry.
