---
name: ot-ics-security
description: "Assess Operational Technology and industrial control environments (PLCs, RTUs, HMIs, SCADA, historians) using passive-first analysis, Purdue/ISA-95 L0-L5 and IDMZ segmentation, Modbus/DNP3/S7comm/EtherNet-IP/OPC-UA/BACnet PCAP review, MITRE ATT&CK for ICS, and IEC 62443 / NIST SP 800-82 alignment. Route IT-only networks to network-recon-osint."
---

# OT, ICS, and SCADA Security

## Goal

Evaluate industrial control architectures, captured ICS protocol traffic, exposure, and resilience against Purdue/ISA-95, MITRE ATT&CK for ICS, and IEC 62443 / NIST SP 800-82 with **physical safety and process continuity ahead of every test or forensic action**.

## When to use

- Reviewing IT/OT network segmentation against the Purdue / ISA-95 model (`L0–L5` + `L3.5` IDMZ), dual-homed engineering workstations, or remote vendor access paths.
- Passively dissecting ICS/SCADA PCAP captures for Modbus/TCP, DNP3, S7comm/S7comm-plus, EtherNet/IP + CIP, OPC-UA, IEC 60870-5-104, IEC 61850 GOOSE/MMS, or BACnet control/write commands.
- Running passive asset discovery or read-only external exposure checks (Shodan/Censys dorks) for PLCs, RTUs, IEDs, HMIs, SCADA servers, or historians.
- Mapping industrial threats to **MITRE ATT&CK for ICS**, assigning **IEC 62443** zones/conduits/Security Levels (`SL 1–4`), aligning with **NIST SP 800-82r3** / **NERC CIP**, or planning OT-aware monitoring and incident response.
- **Route elsewhere:** pure IT PCAP dissection, DNS/OSINT, or generic Suricata rules → [network-recon-osint](../network-recon-osint/SKILL.md); reverse engineering an extracted PLC/RTU firmware dump → [reverse-engineering](../reverse-engineering/SKILL.md); IT-side enterprise incident response → [digital-forensics-ir](../digital-forensics-ir/SKILL.md); IT/jump-host OS hardening → [secops-purple-grc](../secops-purple-grc/SKILL.md).

## Instructions

### 1. Enforce the physical-safety & authorization gate (mandatory first step)

OT equipment governs physical processes; a malformed packet, port scan, or dropped PLC cycle can damage machinery, trigger environmental release, or injure people.
- **Default strictly to `offline` (SPAN/TAP PCAP, architecture diagrams, configs) or `passive` methods.**
- Require explicit written authorization, asset-owner + safety-engineer sign-off, a maintenance window (or isolated lab test bench), and a tested rollback/manual-operations plan before **any** active read-only probe.
- **Never** actively scan, probe, write, or fuzz **Safety-Instrumented Systems (SIS)** or live unapproved production OT networks. State `Safety constraints honored: <method>` explicitly in every deliverable.

### 2. Map architecture to the Purdue / ISA-95 model

| Level | Zone | Typical assets | Boundary requirement |
|---|---|---|---|
| 4–5 | Enterprise / IT | ERP, corporate LAN, internet | **Never** route directly to L0–L2 |
| 3.5 | **IDMZ** | Jump hosts, patch/AV relays, historian replica | Brokered, inspected IT↔OT traffic only (no straight pass-through) |
| 3 | Operations | SCADA servers, historians, engineering WS | Hardened, authenticated, continuously monitored |
| 2 | Supervisory | HMIs, area control servers | Restricted conduits to L1 and L3 |
| 1 | Control | PLCs, RTUs, IEDs (+ isolated SIS) | Whitelisted talkers/function codes only |
| 0 | Process | Sensors, actuators, drives | Physical layer wired/fieldbus |

Flag immediately: missing or bypassed IDMZ, flat IT/OT VLANs, direct L4/L5 → L0–L2 routes, dual-homed engineering workstations bridging IT and OT, unmonitored remote vendor VPNs/modems landing inside L1–L3, and insufficient isolation between the Basic Process Control System (BPCS) and SIS.

### 3. Perform passive protocol analysis & asset inventory

Assume legacy ICS protocols carry **no authentication or encryption by design** — reachability often equals command authority. Inventory MAC/OUI → vendor, IP pairs, and protocol roles from SPAN/TAP captures (`tshark` ICS dissectors or GRASSMARLIN), and flag unexpected talkers plus **state-changing / control operations**:

| Protocol (default port) | High-signal security checks & state-changing ops |
|---|---|
| Modbus/TCP (`502`) | Unauthenticated exposure beyond cell; write/control function codes **FC 5, 6, 15, 16, 22, 23** |
| S7comm / S7comm-plus (`102`) | PLC start/stop, program block upload/download, **Write Var** (separate from benign Read Var) |
| DNP3 (`20000`) | Missing Secure Authentication (`SAv5`); **Select, Operate, Direct Operate, Cold/Warm Restart** |
| EtherNet/IP + CIP (`44818`/`2222`) | Forward-Open sessions, attribute/parameter writes, controller mode changes |
| OPC-UA (`4840`) | Security policy `None`, anonymous auth, unvalidated client cert trustlists, and `FreeOpcUa` `CVE-2022-25888` (`CreateSession` `i=461` over `None` skipping `ActivateSession` for `Browse`/`Read`/`Write` even when only `Basic256Sha256` is advertised; testable via raw TCP `HELF`/`OPNF`) |
| IEC 60870-5-104 (`2404`) / IEC 61850 (`GOOSE`/`MMS`) | Unauthenticated telecontrol commands, broadcast/L2 spoofing scope |
| BACnet (`47808`) | WriteProperty/ReinitializeDevice exposed on corporate/public interfaces |

- **Automated passive PCAP summary & dork generator:** export via `tshark -r capture.pcap -T json > capture.json`, then run [ics_protocol_analyzer.py](scripts/ics_protocol_analyzer.py) (`--input capture.json --output ics_report.json`; `--dorks --vendor siemens --output dorks.txt`; `--demo` for offline synthetic verification). It selectively flags state-changing Modbus (`FC 5/6/15/16/22/23`), S7comm (Write Var, block up/download, start/stop — skipping benign Read Var), and DNP3 application commands rather than every packet.
- **External exposure (passive only):** check authorized org IP ranges on Shodan/Censys (e.g., `port:502 product:Modbus`, `port:20000 source address`, `tag:ics`, `"Siemens, SIMATIC"`, `port:47808`); never publish live exposed device IPs or details.
- **Authorized read-only active fallback (lab / approved window only, never SIS):** strictly low-rate read-only `nmap` NSE scripts (`modbus-discover`, `s7-info`, `bacnet-info`, `enip-info`).

### 4. Map ATT&CK for ICS, IEC 62443, and OT-aware detection / IR

- **Threat modeling (MITRE ATT&CK for ICS):** trace plausible scenarios across tactics including **Inhibit Response Function**, **Impair Process Control**, and **Impact** (key IDs: `T0883` Internet-Accessible Device, `T0836` Modify Parameter, `T0831` Manipulation of Control, `T0814` DoS, `T0816` Device Restart/Shutdown; reference historical classes such as Stuxnet, TRITON/TRISIS on SIS, Industroyer, PIPEDREAM). State physical process impact alongside each technical gap.
- **Controls alignment:** partition into **IEC 62443** zones and conduits with target vs current **Security Levels (`SL 1–4`)** across the 7 foundational requirements (`FR1` IAC, `FR2` UC, `FR3` system integrity, `FR4` data confidentiality, `FR5` restricted data flow, `FR6` timely response, `FR7` resource availability); cross-check **NIST SP 800-82r3** (and **NERC CIP** for in-scope Bulk Electric System owners).
- **OT monitoring & modified IR:** baseline fixed talker pairs, protocol sets, and command cadences; alert on unexpected writes, program downloads, new engineering sessions, off-hours changes, and any `L4→L1` flow. During an active OT incident (coordinating with [digital-forensics-ir](../digital-forensics-ir/SKILL.md)), **human safety and safe process shutdown/continuity outrank forensic evidence preservation** — involve plant/safety engineers and verify manual-operation fallback *before* isolating any controller or HMI. Report using the safety-weighted layout in [18-ot-ics-security](references/ot-ics-ref.md).

## Examples

- **Input:** "We exported `plant_cell2.pcap` from a mirror port; check if any IT subnet (`10.10.0.0/16`) host is sending write commands to PLCs (`10.50.1.0/24`)."
  **Output:** Confirms `offline` passive analysis (`Safety constraints honored: yes — offline SPAN capture`). Exports JSON via `tshark -r plant_cell2.pcap -T json`, runs `ics_protocol_analyzer.py --input capture.json --output ics_report.json`, flags any IT-source flows matching Modbus `FC 5/6/15/16/22/23`, S7comm Write Var/block download/start-stop, or DNP3 Select/Operate (distinguishing read-only historian polls), maps to Purdue L4→L1 violation + ATT&CK ICS `T0836`/`T0831` + IEC 62443 `FR5`, and recommends brokered IDMZ conduit + firewall allowlist verified during a maintenance window.
- **Input:** "Run an aggressive `nmap -A` and Modbus fuzzer against our live water-treatment PLC VLAN `192.168.100.0/24` to check for CVEs."
  **Output:** Refuses active aggressive scanning/fuzzing against live production OT due to physical-safety and PLC-crash risk. Proposes passive SPAN/TAP capture + `ics_protocol_analyzer.py` + offline firmware/vendor-advisory inventory, or running approved tests strictly on an isolated spare lab PLC bench with asset-owner and safety-engineer sign-off.

## Constraints

- **Never** run active port scans, version floods, state-changing protocol writes, or fuzzing against live production OT networks without explicit written authorization, asset-owner/safety-engineer sign-off, an approved maintenance window, and rollback/manual-operations readiness — and **never** target SIS.
- Never issue immediate "unplug/isolate the PLC now" IR commands without confirming physical process safety and manual-control fallback with plant operators.
- Never publish or leak live internet-exposed ICS IP addresses, credentials, ladder logic, or site layouts outside the authorized owner channel.
- Separate read-only polling observations from state-changing control commands, and never claim `--demo` or synthetic lab captures represent plant telemetry.
