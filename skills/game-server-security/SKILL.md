---
name: game-server-security
description: "Audit multiplayer game servers and backends for RPC/object authorization, session states, inventory/economy/purchase idempotency and concurrency, UDP retry failure modes, clock domains, ordering scopes, prediction/resimulation duplicates, and replay reconstruction fidelity. Route anti-cheat detector policy to anti-cheat."
---

# Game Server and Backend Security

## Goal

Trace consequential multiplayer operations end to end across client, transport, simulation server, backend, external billing/auth provider, and durable storage to uncover authority, concurrency, ordering, and replay-fidelity defects.

## When to use

- Reviewing game RPCs, replicated actions, matchmaking/session tickets, support/admin endpoints, or object-level authorization (horizontal/vertical).
- Auditing virtual currency, crafting, trading, inventory transfers, in-app purchase (IAP) receipts, webhooks, refunds, idempotency keys, and optimistic concurrency (ETags).
- Modeling UDP packet loss, duplication, reordering, timeouts, disconnects/reconnects, and server resource budgets.
- Separating clock domains, ordering guarantees, client-side prediction/resimulation, and replay recording fidelity when investigating anomalies or desync bugs.
- **Route elsewhere:** general web/non-game API pentesting -> [pentest](../pentest/SKILL.md); anti-cheat telemetry scoring, `RAWMOUSE` units, or player sanction policy -> [anti-cheat](../anti-cheat/SKILL.md); engine object models and SDK dumping -> [game-engine](../game-engine/SKILL.md); release/CI/server-artifact/mod supply chain -> [game-supply-chain-security](../game-supply-chain-security/SKILL.md); mobile client attestation/SDK packaging -> [mobile-security](../mobile-security/SKILL.md); evidence calibration -> [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Map one consequential operation end to end

Do not generalize across all endpoints first — pick one state-changing operation (e.g. trade accept, loot grant, IAP fulfillment, damage apply) and record:
- Initiating principal · authenticated identity · target object owner · requested action
- Authoritative validator (distinguish operator-controlled server vs player-controlled listen/P2P host; server execution alone ≠ correct validation)
- Allowed preconditions · exact state transition · persistence/transaction boundary · external dependencies · observable result
- Separate five stages: `client intent → local prediction → authoritative simulation → replicated visibility → durable account state`.

### 2. Check authority, session state, and boundary failures

| Attack objective | Failed boundary | Review focus |
|---|---|---|
| Read/alter another player's objects | Missing object/account authz | Per-op check of action + account + target object + title/tenant + workflow state |
| Inflate rewards via client claims | Accepts untrusted client assertions | Reward provenance, server-side rules, legal state transitions |
| Duplicate or corrupt economy state | Concurrent/retried calls escape txn semantics | Logical-op identity, state versions, atomicity, reconciliation |
| Unearned or misassigned purchases | Unverified/pending/unbound receipt trusted | Backend provider verification, purchase state, intended-account binding |
| Act on unverified/stale session | Weak session lifecycle handling | Explicit state machine: `pending` / `validated` / `invalid` / `expired` / `revoked` |
| Exhaust server CPU/memory/queues | Unbounded work or amplification | Per-op budgets, queue caps, congestion-aware retries |

- **Authentication ≠ authorization:** verify Steamworks (or platform provider) ticket contracts — an initial synchronous ticket API result may precede the authoritative verification callback, and account identity vs game ownership are separate conditions (check whether the chosen flow validates both). Include account linking, support/admin tools, and internal service credentials in the map. Never rely on hidden UI controls or opaque IDs for authorization.

### 3. Audit economy, inventory, and purchase lifecycles

1. Enumerate **every** balance/item path — `grant`, `spend`, `transfer`, `consume`, `mint`, `burn`, `refund`, `admin adjust` — before asserting conservation or non-negative invariants. Define transaction boundaries, partial external failure handling, reconciliation owner, and audit trail.
2. **Separate retry deduplication from stale-write rejection:** check the exact backend API contract rather than mixing patterns (for example, PlayFab Economy v2 distinguishes `IdempotencyId` from ETags and advises **not** combining both on one request because their retry semantics conflict).
3. Model IAP stages separately: `UI result → provider backend verification → eligible ownership → durable entitlement grant (bound to intended account) → ack/consumption → renewal → refund → revocation`. On Google Play Billing, a `PENDING` purchase must **not** grant an entitlement — wait for verified completion per contract.

### 4. Include network failure, timelines, and ordering scopes

- **Network failure model:** treat loss, duplication, reordering, delay, disconnect/reconnect, and ambiguous responses as normal inputs. **A timeout does not prove a write failed.** Distinguish retry of one logical operation, a brand-new operation, a stale write, and a repeated webhook/notification; record deduplication key scope and retention TTL. UDP gives no delivery, ordering, or security guarantees — apply established transport security and congestion-aware retry limits (RFC 8085). Packet irregularity alone ≠ malicious intent.
- **Separate timelines and clock domains:** distinguish `input sample`, `local prediction`, `server receipt`, `authoritative simulation`, `durable commit`, `replication`, `presentation`, and `replay playback`. Never mix simulation ticks, network ticks, render frames, monotonic durations, and UTC wall-clock timestamps without a documented mapping. Record source, units, epoch/origin, resolution, and sync uncertainty (`QueryPerformanceCounter` measures local monotonic intervals independently of UTC — higher resolution ≠ tighter cross-machine sync). Do not assert event order when sync uncertainty exceeds event separation. Pin the networking package contract (e.g. Unity Netcode for GameObjects 2.13 local/server time vs Netcode for Entities 1.4 prediction, partial ticks, and repeated simulation).
- **Scope every ordering guarantee:** state whether ordering holds per connection, channel, actor, object, or workflow. Example: Unreal reliable RPC ordering holds *within an actor*, not across actors; mixed reliable/unreliable traffic and independent `RepNotify` callbacks give no global order. Client callback, VFX, and log arrival orders are not committed gameplay-effect orders.
- **Prediction, correction, and resimulation:** client movement (e.g. Unreal `CharacterMovementComponent`) combines moves, applies server corrections, and replays saved moves while smoothing remote actors. **A correction alone is not cheating.** Record simulation tick, prediction pass, move aggregation, and missing-input flags; ensure revisited ticks or multiple sim steps per frame cannot emit duplicate persistent rewards, counters, or notifications.

### 5. Classify recordings before reconstructing replay state

Pin capture type (`authoritative event log`, `server-origin replication replay`, `client-origin replay`, `raw-input trace`, or `video`), source perspective, network relevance/culling, schema, sampling rate, checkpoints, quantization, playback transforms, and build match.
- Example contract caveats (Unreal `DemoNetDriver`): amortized checkpoints can blend actor data across multiple frames (causing playback visual artifacts), and replay actors can mutate shared live objects unless execution contexts are isolated.
- Keep four visibility definitions distinct when checking line-of-sight or reaction time: **server world visibility** · **replicated availability** · **replay visibility** · **player's displayed visibility**.
- Check temporal/replay failure modes: client-asserted time/state acceptance, cross-object ordering assumptions exceeding delivery guarantees, resimulation duplicating durable effects, incomplete/interpolated recordings treated as ground truth, and replay playback mutating live state.

### 6. Verify and report

Test against owned source, logs, internal concurrency/retry fixtures, and provider billing/auth sandboxes (covering duplicate delivery, races, pending auth, pending→completed→refunded IAPs, partial failures). Deliver: **operation map**, **authoritative-state inventory**, **invariant ledger**, **observed vs expected durable effects**, and **unresolved questions**. Keep backend correctness defects separate from cheating attribution; grade consequential claims with [research-rigor](../research-rigor/SKILL.md).

## Examples

- **Input:** "Players occasionally receive double currency when clicking 'Claim Quest' twice on flaky mobile LTE; the PlayFab Economy v2 call attaches both a fresh `IdempotencyId` and an ETag."
  **Output:** Two defects: (1) a *fresh* `IdempotencyId` per retry treats a duplicate delivery as a new logical operation (reuse one client/server-derived operation ID per quest claim across retries and enforce an authoritative claimed-state transition), and (2) PlayFab Economy v2 advises against mixing `IdempotencyId` and ETags on the same request due to conflicting retry semantics. Keep the root cause classified as a correctness/idempotency defect unless exploitation is separately evidenced.
- **Input:** "Server replay shows Player A firing 60 ms after Player B stepped around a corner; two `RepNotify` callbacks also logged out of order across Player A and a door actor."
  **Output:** Separate timelines and ordering scopes. Specify which visibility layer (`server world` vs `replicated` vs `replay` vs `displayed`) produced the 60 ms mark, check checkpoint amortization/interpolation/tick quantization and clock sync uncertainty, and note that cross-actor RPC/`RepNotify` ordering is not guaranteed in Unreal-style per-actor ordering — neither artifact alone establishes tampering without checking authoritative tick logs.

## Constraints

- Operate **only** on explicitly authorized servers, sandboxes, owned source, or supplied logs/replays; if target scope is unclear, ask before sending concurrent or replay requests.
- Do not generalize one provider or engine version's contract (Steamworks, PlayFab v2, Google Play, Unreal, Unity NGO/Entities) onto another without verifying current docs for the exact version.
- Do not infer client maliciousness from packet loss, jitter, server movement corrections, cross-actor callback order, or double-claim bugs caused by missing server idempotency.
- Do not assume timeouts indicate aborted writes or that a server replication replay equals a synchronous world snapshot or the player's rendered monitor frame.
