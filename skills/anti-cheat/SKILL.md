---
name: anti-cheat
description: "Evaluate layered game anti-cheat architecture (user, kernel, hypervisor, server), behavioral and AI-aimbot telemetry/ML pipelines, hardware HID injector signals, RAWMOUSE input provenance, missing-event limits, shared-address restriction reports, and staged detector rollout/recovery. Route engine, kernel, DMA, or server internals to their narrower skills."
---

# Anti-Cheat Architecture and Detection Operations

## Goal

Design, review, and operate layered anti-cheat detection and telemetry pipelines while preserving input provenance, accounting for missing events and shared networks, staging changes safely, and separating detection evidence from enforcement sanctions.

## When to use

- Mapping system-level anti-cheat layers (user-mode, kernel-mode, hypervisor, server-side) and comparing architectural trade-offs across major deployments (EAC, BattlEye, Vanguard, FACEIT AC, VAC, FairFight, ACE, XIGNCODE3, nProtect GameGuard).
- Designing or auditing behavioral / ML replay pipelines for zero-memory AI visual aimbots and contextual hardware HID injector telemetry.
- Interpreting `RAWMOUSE` units, uploaded client input fields, callback/ETW gaps, or heartbeat/screenshot disruptions.
- Investigating reported shared-network restrictions, HTTP `429` limits, account/device links, or claimed ban durations.
- Planning shadow/canary detector rollouts, health telemetry, and post-incident decision recovery.
- **Route elsewhere:** statistical calibration, sample splits, FDR, governance, and the four reasoning layers (`observation → finding → attribution → decision`) → [research-rigor](../research-rigor/SKILL.md); Segment Heap pool internals, callbacks, ETW, BYOVD, DSE/HVCI/EPT contracts → [windows-kernel](../windows-kernel/SKILL.md); PCIe inventory, completion latency, MSI-X telemetry, ACS, and 4-layer IOMMU/TPM checks → [dma-attack](../dma-attack/SKILL.md); obfuscation/anti-debug/packing details → [reverse-engineering](../reverse-engineering/SKILL.md); cross-layer cheat capability map & YOLO/KMBox mechanics → [game-hacking](../game-hacking/SKILL.md); screenshot/OBS backend semantics → [graphics-api](../graphics-api/SKILL.md); server authority, economy, clocks, and replay fidelity → [game-server-security](../game-server-security/SKILL.md); Linux/Proton → [linux-platform-security](../linux-platform-security/SKILL.md); mobile anti-cheat/attestation → [mobile-security](../mobile-security/SKILL.md); telemetry cipher/nonce hygiene → [crypto-attacks](../crypto-attacks/SKILL.md).

## Instructions

### 1. Map coverage across layers and products

1. Map each threat using [game-hacking](../game-hacking/SKILL.md)'s capability taxonomy against the four collector layers (no single layer sees all):
   - **User-mode** (e.g. VAC: signature scan, delayed waves): process/module hash verification, handle scan, overlay check, periodic screen capture (interpret capture backends via [graphics-api](../graphics-api/SKILL.md)).
   - **Kernel-mode** (e.g. EAC runtime load, BattlEye handle/injection focus, Vanguard boot-start driver + allowlisting, FACEIT AC platform integrity): driver signature/blocklist policy, callbacks & handle stripping, thread start/APC/DR/stack provenance, VAD and executable `NonPagedPool` / Segment Heap scanning (details and attribution limits in [windows-kernel](../windows-kernel/SKILL.md)).
   - **Hypervisor-assisted:** conditional CPU memory-permission enforcement for explicitly mapped regions only; separate from device DMA/IOMMU (verify all five evidence criteria in [windows-kernel](../windows-kernel/SKILL.md) and DMA correlation in [dma-attack](../dma-attack/SKILL.md)).
   - **Server-side** (e.g. FairFight, replay pipelines): authoritative statistical anomaly scoring, encrypted challenge-response heartbeats, telemetry clustering, replay review. (Audit heartbeat/telemetry ciphers with [crypto-attacks](../crypto-attacks/SKILL.md).)
2. Define each major protection's confirmed behavior separately from general patterns; keep runtime code-protection mechanisms (`PAGE_GUARD`, `VirtualProtect` monitoring, packing, compile-time import/string hiding, OLLVM/MBA — see [reverse-engineering](../reverse-engineering/SKILL.md)) distinct from detection coverage.

### 2. Enforce decision-unit, provenance, and missing-event discipline

Apply the four reasoning layers and calibration/FDR rules from [research-rigor](../research-rigor/SKILL.md), adding these AC-specific package fields:
- **Decision unit:** player / engagement / session / account / device / build + mode, patch, platform, input method, and timeframe.
- **Telemetry trust tag per field:** `server-observed`, `server-derived`, `client-reported` (untrusted until validated — server storage does not turn a client upload into a measured fact), or `reconstructed`.
- **Evidence package contents:** raw artifact or immutable ref, timestamps + ordering, schema/game/detector/threshold/model versions, feature transforms, sample counts, provenance, contradictory evidence, limitations, and exact rule fired.
- **Heartbeat & capture continuity:** diagnose scheduling, transport, collector, and backend faults before blaming the client; manage access-continuity policy separately from misconduct sanctions (a missed heartbeat alone is not proof of tampering).

Preserve observation and unit boundaries:

| Observation | Establishes | Does NOT establish |
|---|---|---|
| Client raw input (`RAWMOUSE`) | Values reported on that path (relative vs normalized-absolute) | Human intent, collector integrity, viewport pixels, or view-angle degrees without declared conversion |
| Client-uploaded input fields | What the wire protocol supplied | Physical hardware origin or completeness |
| Server-observed view/action state | State at that server stage (post-movement smoothing/correction) | Every raw/sub-tick sample or player's displayed frame |
| Replay / video | Retained capture slice (see [game-server-security](../game-server-security/SKILL.md)) | Omitted ticks, transforms, or original timing |
| Callback / ETW event | Activity inside that channel's documented scope | Whole-host coverage (e.g. `ObRegisterCallbacks` covers registered handle ops only) |

- **Missing-event check:** before treating absent events as absence of activity (or evasion), record provider enablement, collector continuity, event class, schema compatibility, observation window, and ETW buffer/event-loss counters. Do not claim `NtSetInformationThread(ThreadHideFromDebugger)` silences ETW generically.
- **DMA handoff:** when correlating PCIe/IOMMU hardware telemetry with gameplay detections, use **read-only** OS/platform interfaces per [dma-attack](../dma-attack/SKILL.md) (do not run live MSI-X vector masking or register probes in production collectors; any active MSI-X state-machine probe belongs strictly in an isolated device-owner lab).

### 3. Design or audit AI visual aimbot & hardware HID signals

Because screen-capture + CV + hardware-HID cheats can omit game-memory reads and in-process cheat drivers, evaluate matched baselines across three contextual channels (none are standalone class rules):

1. **Replay trajectory features** (declare coordinate space, units, sampling rate, visibility definition, and denominator; full 23-feature `f1`–`f15` / `s1`–`s8` catalog in [references/ml-features-and-network-claims.md](references/ml-features-and-network-claims.md)).
2. **Modeling & adversarial hygiene:** use GBDTs (XGBoost/LightGBM) for tabular vectors, Random Forest as baseline, or 1D-CNN/LSTM on raw `(dx, dy, dt)` sequences for offline batch review; ensemble only when held-out calibrated gain justifies cost. Include **top-percentile legit players** and **hard negatives** (controller aim-assist, accessibility tools). Neither sequence nor tabular models are inherently immune to attacker smoothing tuning — prefer combined, causally distinct features, retrain periodically, and validate cross-session dependence before aggregating risk.
3. **Environmental & hardware HID context:**
   - Capture signals (OBS Game Capture hook, shared GPU textures, WGC/BitBlt/Desktop Duplication — see [graphics-api](../graphics-api/SKILL.md)) are legitimate streaming evidence until corroborated.
   - USB HID & driver leads: known VID/PIDs (KMBox, Arduino Leonardo `2341:8036`, Teensy `16C0:0486`, CH340/CP2102), blank/generic manufacturer strings, multiple HID mice, mid-session connect/disconnects, `interception.sys` / `PiDDBCacheTable` (follow [windows-kernel](../windows-kernel/SKILL.md)), or vulnerable Logitech G HUB DLL loads. Compare timing/deltas against matched devices/polling rates; LAN UDP leads (e.g. KMBox Net) require a collector on that LAN segment.

### 4. Evaluate shared-network and restriction claims

Keep connection/auth failure, HTTP `429` rate limits, explicit account sanctions, explicit device restrictions, and correlated outages separate; respect NAT/CGNAT and IPv6 privacy-extension attribution limits and decompose multi-claim ban reports into independent verifiable assertions (full RFC checklist & 5-claim template in [references/ml-features-and-network-claims.md](references/ml-features-and-network-claims.md)).

### 5. Manage detector reliability, rollout, and decision recovery

Track four states separately:
1. **Collector/service health** (version, restarts, queue pressure, send errors — retries may recover delivery per OpenTelemetry internal telemetry) ≠ misconduct/innocence.
2. **Evidence validity** (`available` / `delayed` / `partial` / `invalid` / `unsupported` / `not-collected`, duplicates, schema match) ≠ measured zero.
3. **Detector execution** (`evaluated` / `not-evaluated`, rule/model version, result) ≠ sanction authorization.
4. **Decision state** (evidence, policy version, actor, review/correction history) ≠ infra telemetry.

- Record four distinct timestamps: source-event (`Timestamp`), collector-observed (`ObservedTimestamp`), server-receipt, and decision time; clock skew and buffering prevent equating deltas to pure network latency. Stratify outages by region, platform, collector version, cohort, and shared backend.
- **Stage changes:** offline review → shadow mode (zero sanction effects; isolate shadow writes/caches) → bounded canary cohort + control (avoid universal fixed % or durations; watch shared-dependency contamination) → expansion. Compare coverage, delivery age, error rate, evaluated count, trigger rate (a **lower** trigger rate can mean dropped input), and review burden over matched windows.
- **Decision recovery:** rolling back detector code/rules does **not** reverse prior sanctions, derived state, or lost data. Identify affected windows and versions, preserve original decision and correction as separate immutable records, review supporting + contrary evidence under policy, and name a recovery owner.

## Examples

- **Input:** "After deploying AimModel v2.3 to 10% canary, trigger rate dropped 40% and ETW memory-read events fell to zero for 8% of Windows 11 clients — promote to 100%?"
  **Output:** Hold promotion. The 40% trigger-rate drop may be caused by missing inputs rather than improved precision. Audit collector health, `evaluated` vs `not-evaluated` counts, delivery age, and ETW session buffer/event-loss counters across the canary cohort and control; keep missingness tagged `not-collected`/`partial`, never zero.
- **Input:** "Player flagged by `obs-graphics-hook64.dll` plus an Arduino Leonardo (`2341:8036`) HID mouse descriptor — auto-ban?"
  **Output:** Do not auto-ban on two contextual presence indicators. Record both as `observation` (OBS Game Capture is common legitimate software; Arduino HID covers custom peripherals/accessibility devices). Corroborate with independently collected, skill-matched gameplay/replay evidence (holding false-positive/appeal requirements) or queue for review with counterevidence preserved.

## Constraints

- Operate **only** on explicitly authorized telemetry, games, drivers, and test environments; if scope is unclear, ask.
- Do not issue universal FPR cutoffs, fixed signal counts ("any 3 hits = ban"), fixed sample floors, or arbitrary latency rules without versioned calibration on the target population.
- Do not turn collector faults, missing heartbeats, absent ETW logs, or benign software presence into misconduct verdicts; distinguish access continuity from punitive sanctions.
- Do not infer undocumented backend decision keys, timers, or future policy from repeated client-visible errors; never violate OS device ownership by issuing destructive/state-mutating live probes.
