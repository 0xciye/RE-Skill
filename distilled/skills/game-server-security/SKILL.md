---
name: game-server-security
description: "Audit multiplayer game servers and backends for RPC/object authorization, session states, inventory/economy/purchase idempotency and concurrency, UDP retry failure modes, clock domains, ordering scopes, prediction/resimulation duplicates, and replay reconstruction fidelity. Route anti-cheat detector policy to anti-cheat."
---

# Game Server and Backend Security

## When to use
- Reviewing game RPCs, replicated actions, matchmaking/session tickets, support/admin endpoints, or object-level authorization (horizontal/vertical).
- Auditing virtual currency, crafting, trading, inventory transfers, IAP receipts, webhooks, refunds, idempotency keys, optimistic concurrency (ETags).
- Modeling UDP packet loss, duplication, reordering, timeouts, disconnects/reconnects, server resource budgets.
- Separating clock domains, ordering guarantees, client-side prediction/resimulation, replay recording fidelity.
- **Route elsewhere:** general web/non-game API pentesting → [pentest](../pentest/SKILL.md); AC telemetry scoring, `RAWMOUSE` units, sanction policy → [anti-cheat](../anti-cheat/SKILL.md); engine object models & SDK dumping → [game-engine](../game-engine/SKILL.md); release/CI/server-artifact/mod chain → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); mobile client attestation/SDK packaging → [mobile-security](../mobile-security/SKILL.md); evidence calibration → [research-rigor](../research-rigor/SKILL.md).

## 1. Map one consequential operation end to end
Don't generalize across all endpoints first — pick one state-changing operation (trade accept, loot grant, IAP fulfillment, damage apply) and record:
- Initiating principal · authenticated identity · target object owner · requested action
- Authoritative validator (operator-controlled server vs player-controlled listen/P2P host; server execution alone ≠ correct validation)
- Allowed preconditions · exact state transition · persistence/transaction boundary · external dependencies · observable result
- Five stages: `client intent → local prediction → authoritative simulation → replicated visibility → durable account state`.

## 2. Authority, session state, boundary failures

| Attack objective | Failed boundary | Review focus |
|---|---|---|
| Read/alter another player's objects | Missing object/account authz | Per-op check of action + account + target object + title/tenant + workflow state |
| Inflate rewards via client claims | Accepts untrusted client assertions | Reward provenance, server-side rules, legal transitions |
| Duplicate or corrupt economy | Concurrent/retried calls escape txn semantics | Logical-op identity, state versions, atomicity, reconciliation |
| Unearned/misassigned purchases | Unverified/pending/unbound receipt trusted | Backend provider verification, purchase state, intended-account binding |
| Act on unverified/stale session | Weak session lifecycle | Explicit state machine: `pending`/`validated`/`invalid`/`expired`/`revoked` |
| Exhaust server CPU/memory/queues | Unbounded work or amplification | Per-op budgets, queue caps, congestion-aware retries |

- **Authentication ≠ authorization:** verify Steamworks (or platform) ticket contracts — an initial synchronous ticket result may precede the authoritative verification callback, and account identity vs game ownership are separate. Include account linking, support/admin tools, internal service credentials in the map. Never rely on hidden UI controls or opaque IDs for authz.

## 3. Economy, inventory, purchase lifecycles
1. Enumerate **every** balance/item path — `grant`, `spend`, `transfer`, `consume`, `mint`, `burn`, `refund`, `admin adjust` — before asserting conservation/non-negative invariants. Define transaction boundaries, partial-failure handling, reconciliation owner, audit trail.
2. **Separate retry deduplication from stale-write rejection:** check the exact backend API contract rather than mixing patterns (e.g. PlayFab Economy v2 distinguishes `IdempotencyId` from ETags and advises **not** combining both on one request — conflicting retry semantics).
3. Model IAP stages separately: `UI result → provider backend verification → eligible ownership → durable entitlement grant (bound to intended account) → ack/consumption → renewal → refund → revocation`. On Google Play Billing, a `PENDING` purchase must **not** grant entitlement — wait for verified completion.

## 4. Network failure, timelines, ordering scopes
- **Network failure model:** treat loss, duplication, reordering, delay, disconnect/reconnect, ambiguous responses as normal inputs. **A timeout does not prove a write failed.** Distinguish retry of one logical operation, a brand-new operation, a stale write, a repeated webhook/notification; record dedup key scope + retention TTL. UDP gives no delivery/ordering/security guarantees — apply transport security + congestion-aware retry limits (RFC 8085). Packet irregularity alone ≠ malicious intent.
- **Separate timelines/clock domains:** distinguish `input sample`, `local prediction`, `server receipt`, `authoritative simulation`, `durable commit`, `replication`, `presentation`, `replay playback`. Never mix simulation ticks, network ticks, render frames, monotonic durations, UTC wall-clock without a documented mapping. Record source, units, epoch/origin, resolution, sync uncertainty (`QueryPerformanceCounter` measures local monotonic intervals independently of UTC — higher resolution ≠ tighter cross-machine sync). Don't assert event order when sync uncertainty exceeds event separation. Pin the networking package contract (e.g. Unity Netcode for GameObjects 2.13 local/server time vs Netcode for Entities 1.4 prediction, partial ticks, repeated simulation).
- **Scope every ordering guarantee:** per connection, channel, actor, object, or workflow. Example: Unreal reliable RPC ordering holds *within an actor*, not across actors; mixed reliable/unreliable + independent `RepNotify` give no global order. Client callback/VFX/log arrival orders are not committed gameplay-effect orders.
- **Prediction, correction, resimulation:** client movement (e.g. Unreal `CharacterMovementComponent`) combines moves, applies server corrections, replays saved moves, smooths remote actors. **A correction alone is not cheating.** Record simulation tick, prediction pass, move aggregation, missing-input flags; ensure revisited ticks or multiple sim steps per frame can't emit duplicate persistent rewards/counters/notifications.

## 5. Classify recordings before reconstructing replay state
Pin capture type (`authoritative event log`, `server-origin replication replay`, `client-origin replay`, `raw-input trace`, `video`), source perspective, network relevance/culling, schema, sampling rate, checkpoints, quantization, playback transforms, build match.
- Example caveats (Unreal `DemoNetDriver`): amortized checkpoints can blend actor data across frames (playback artifacts), and replay actors can mutate shared live objects unless execution contexts are isolated.
- Keep four visibility definitions distinct for line-of-sight/reaction time: **server world visibility** · **replicated availability** · **replay visibility** · **player's displayed visibility**.
- Check temporal/replay failure modes: client-asserted time/state acceptance, cross-object ordering assumptions exceeding delivery guarantees, resimulation duplicating durable effects, incomplete/interpolated recordings treated as ground truth, replay playback mutating live state.

## 6. Verify and report
Test against owned source, logs, internal concurrency/retry fixtures, provider billing/auth sandboxes (duplicate delivery, races, pending auth, pending→completed→refunded IAPs, partial failures). Deliver: **operation map**, **authoritative-state inventory**, **invariant ledger**, **observed vs expected durable effects**, **unresolved questions**. Keep backend correctness defects separate from cheating attribution; grade consequential claims with [research-rigor](../research-rigor/SKILL.md).

## Constraints
- Operate **only** on authorized servers, sandboxes, owned source, or supplied logs/replays; if scope is unclear, ask before sending concurrent/replay requests.
- Don't generalize one provider/engine version's contract (Steamworks, PlayFab v2, Google Play, Unreal, Unity NGO/Entities) onto another without verifying current docs for the exact version.
- Don't infer client maliciousness from packet loss, jitter, server movement corrections, cross-actor callback order, or double-claim bugs caused by missing server idempotency.
- Don't assume timeouts indicate aborted writes or that a server replication replay equals a synchronous world snapshot or the player's rendered monitor frame.
