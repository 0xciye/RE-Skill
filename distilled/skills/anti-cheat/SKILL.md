---
name: anti-cheat
description: "Evaluate layered game anti-cheat architecture (user, kernel, hypervisor, server), behavioral and AI-aimbot telemetry/ML pipelines, hardware HID injector signals, RAWMOUSE input provenance, missing-event limits, shared-address restriction reports, and staged detector rollout/recovery. Route engine, kernel, DMA, or server internals to their narrower skills."
---

# Anti-Cheat Architecture and Detection Operations

## When to use
- Mapping AC layers (user-mode, kernel, hypervisor, server-side) and comparing deployments (EAC, BattlEye, Vanguard, FACEIT AC, VAC, FairFight, ACE, XIGNCODE3, nProtect GameGuard).
- Designing/auditing behavioral/ML replay pipelines for zero-memory AI visual aimbots and hardware HID injector telemetry.
- Interpreting `RAWMOUSE` units, uploaded client input fields, callback/ETW gaps, heartbeat/screenshot disruptions.
- Investigating shared-network restrictions, HTTP `429`, account/device links, claimed ban durations.
- Planning shadow/canary rollouts, health telemetry, post-incident recovery.
- **Route elsewhere:** calibration, sample splits, FDR, governance, four reasoning layers → [research-rigor](../research-rigor/SKILL.md); Segment Heap/callbacks/ETW/BYOVD/DSE/HVCI/EPT → [windows-kernel](../windows-kernel/SKILL.md); PCIe inventory/completion latency/MSI-X/ACS/IOMMU/TPM → [dma-attack](../dma-attack/SKILL.md); obfuscation/anti-debug/packing → [reverse-engineering](../reverse-engineering/SKILL.md); cross-layer cheat map & YOLO/KMBox → [game-hacking](../game-hacking/SKILL.md); screenshot/OBS backends → [graphics-api](../graphics-api/SKILL.md); server authority/economy/clocks/replay → [game-server-security](../game-server-security/SKILL.md); Linux/Proton → [linux-platform-security](../linux-platform-security/SKILL.md); mobile AC/attestation → [mobile-security](../mobile-security/SKILL.md); telemetry cipher/nonce → [crypto-attacks](../crypto-attacks/SKILL.md).

## 1. Map coverage across layers and products
Map each threat ([game-hacking](../game-hacking/SKILL.md) taxonomy) against four collector layers (no single layer sees all):
- **User-mode** (e.g. VAC: signature scan, delayed waves): process/module hash, handle scan, overlay check, periodic screen capture (backends via [graphics-api](../graphics-api/SKILL.md)).
- **Kernel-mode** (EAC runtime load, BattlEye handle/injection, Vanguard boot-start + allowlisting, FACEIT platform integrity): driver signature/blocklist, callbacks & handle stripping, thread start/APC/DR/stack provenance, VAD + executable `NonPagedPool`/Segment Heap scanning (limits in [windows-kernel](../windows-kernel/SKILL.md)).
- **Hypervisor-assisted:** conditional CPU memory-permission enforcement for explicitly mapped regions only; separate from device DMA/IOMMU (verify five criteria in [windows-kernel](../windows-kernel/SKILL.md), DMA via [dma-attack](../dma-attack/SKILL.md)).
- **Server-side** (FairFight, replay): authoritative statistical scoring, encrypted challenge-response heartbeats, telemetry clustering, replay review (audit ciphers with [crypto-attacks](../crypto-attacks/SKILL.md)).

Define each protection's confirmed behavior separately from general patterns; keep code-protection mechanisms (`PAGE_GUARD`, `VirtualProtect` monitoring, packing, import/string hiding, OLLVM/MBA — [reverse-engineering](../reverse-engineering/SKILL.md)) distinct from detection coverage.

## 2. Decision-unit, provenance, missing-event discipline
Apply four reasoning layers + calibration/FDR from [research-rigor](../research-rigor/SKILL.md), plus AC fields:
- **Decision unit:** player/engagement/session/account/device/build + mode, patch, platform, input method, timeframe.
- **Telemetry trust tag per field:** `server-observed`, `server-derived`, `client-reported` (untrusted until validated — storage doesn't make an upload a fact), `reconstructed`.
- **Evidence package:** raw artifact/immutable ref, timestamps + ordering, schema/game/detector/threshold/model versions, feature transforms, sample counts, provenance, contradictory evidence, limitations, exact rule fired.
- **Heartbeat & capture continuity:** diagnose scheduling/transport/collector/backend faults before blaming client; manage access-continuity separately from sanctions (a missed heartbeat ≠ tampering).

| Observation | Establishes | Does NOT establish |
|---|---|---|
| Client raw input (`RAWMOUSE`) | Values reported on that path (relative vs normalized-absolute) | Human intent, collector integrity, viewport pixels, view-angle degrees without declared conversion |
| Client-uploaded input fields | What the wire protocol supplied | Physical hardware origin or completeness |
| Server-observed view/action state | State at that server stage (post-smoothing/correction) | Every raw/sub-tick sample or player's displayed frame |
| Replay/video | Retained capture slice ([game-server-security](../game-server-security/SKILL.md)) | Omitted ticks, transforms, original timing |
| Callback/ETW event | Activity in that channel's documented scope | Whole-host coverage (`ObRegisterCallbacks` = registered handle ops only) |

- **Missing-event check:** before treating absent events as absence/evasion, record provider enablement, collector continuity, event class, schema compatibility, window, ETW buffer/event-loss counters. Don't claim `ThreadHideFromDebugger` silences ETW generically.
- **DMA handoff:** correlate PCIe/IOMMU telemetry via **read-only** OS/platform interfaces per [dma-attack](../dma-attack/SKILL.md) (no live MSI-X masking/register probes in production collectors; active probes only in isolated device-owner lab).

## 3. AI visual aimbot & hardware HID signals
Screen-capture + CV + HW-HID cheats can omit game-memory reads and in-process drivers. Evaluate matched baselines across three contextual channels (none standalone):
1. **Replay trajectory features** (declare coordinate space, units, sampling rate, visibility def, denominator; full 23-feature `f1`–`f15`/`s1`–`s8` catalog in [references/ml-features-and-network-claims.md](references/ml-features-and-network-claims.md)).
2. **Modeling & adversarial hygiene:** GBDTs (XGBoost/LightGBM) for tabular, Random Forest baseline, 1D-CNN/LSTM on raw `(dx,dy,dt)` for offline batch. Ensemble only when held-out calibrated gain justifies. Include **top-percentile legit players** + **hard negatives** (controller aim-assist, accessibility). Neither sequence nor tabular models are immune to attacker smoothing — prefer combined causally-distinct features, retrain periodically, validate cross-session dependence before aggregating.
3. **Environmental & HID context:**
   - Capture signals (OBS Game Capture hook, shared GPU textures, WGC/BitBlt/Desktop Duplication — [graphics-api](../graphics-api/SKILL.md)) are legitimate streaming evidence until corroborated.
   - USB HID/driver leads: known VID/PIDs (KMBox, Arduino Leonardo `2341:8036`, Teensy `16C0:0486`, CH340/CP2102), blank/generic manufacturer strings, multiple HID mice, mid-session connect/disconnect, `interception.sys`/`PiDDBCacheTable` ([windows-kernel](../windows-kernel/SKILL.md)), vulnerable Logitech G HUB DLL loads. Compare timing/deltas vs matched devices/polling rates; LAN UDP leads (KMBox Net) need a collector on that LAN segment.

## 4. Shared-network & restriction claims
Keep connection/auth failure, HTTP `429`, explicit account sanctions, explicit device restrictions, and correlated outages separate; respect NAT/CGNAT and IPv6 privacy-extension attribution limits; decompose multi-claim ban reports into independent assertions (full RFC checklist & 5-claim template in [references/ml-features-and-network-claims.md](references/ml-features-and-network-claims.md)).

## 5. Detector reliability, rollout, decision recovery
Track four states separately:
1. **Collector/service health** (version, restarts, queue pressure, send errors — retries may recover) ≠ misconduct/innocence.
2. **Evidence validity** (`available`/`delayed`/`partial`/`invalid`/`unsupported`/`not-collected`, dups, schema) ≠ measured zero.
3. **Detector execution** (`evaluated`/`not-evaluated`, rule/model version, result) ≠ sanction authorization.
4. **Decision state** (evidence, policy version, actor, review/correction history) ≠ infra telemetry.

- Record four timestamps: source-event (`Timestamp`), collector-observed (`ObservedTimestamp`), server-receipt, decision time; clock skew/buffering prevent equating deltas to network latency. Stratify outages by region, platform, collector version, cohort, shared backend.
- **Stage changes:** offline review → shadow (zero sanction; isolate shadow writes/caches) → bounded canary + control (no universal fixed %/durations; watch shared-dependency contamination) → expansion. Compare coverage, delivery age, error rate, evaluated count, trigger rate (a **lower** rate can mean dropped input), review burden over matched windows.
- **Decision recovery:** rolling back detector code/rules does **not** reverse prior sanctions, derived state, or lost data. Identify affected windows/versions, preserve original decision + correction as separate immutable records, review supporting + contrary evidence under policy, name a recovery owner.

## Constraints
- Operate **only** on authorized telemetry, games, drivers, test environments; if scope is unclear, ask.
- Don't issue universal FPR cutoffs, fixed signal counts ("any 3 = ban"), fixed sample floors, or arbitrary latency rules without versioned calibration on the target population.
- Don't turn collector faults, missing heartbeats, absent ETW logs, or benign software presence into misconduct verdicts; distinguish access continuity from punitive sanctions.
- Don't infer undocumented backend keys/timers/policy from repeated client-visible errors; never violate OS device ownership with destructive/state-mutating live probes.
