---
name: skill-learner
description: "Post-task distillation rules for the RE-Skill/skills library: filter WIN/DEAD-END/USER-MANDATED deltas, edit delete-first on exactly 1 owned skill, enforce 4 acceptance gates, 5-run pruning passes, baseline tracking, and CHANGELOG updates. Do not use for initial skill routing or claim auditing."
---

# Skill Learner

Make each skill leaner/more accurate/faster/smarter on **exactly 1 owned skill per turn**, with pre-edit backup, 4 acceptance gates, full traceability.

## When to use
- After a **real** session that used the target skill (never distill "on paper").
- Only with a reusable delta (`WIN`/`DEAD-END`/`USER-MANDATED`), a scheduled pruning/compression pass, or a failure caused by a missing/wrong rule.
- **Don't distill** on environment faults (network drop, crashed tool, outage) or no reusable delta.
- Out of scope: routing → [overview](../overview/SKILL.md) · claim auditing → [research-rigor](../research-rigor/SKILL.md) · per-binary notes → [reverse-engineering](../reverse-engineering/SKILL.md).
- Target = `cracking`: inherit these + [cracking/DISTILL.md](../cracking/DISTILL.md).

Run in ≤3 batched turns (`read + recursive grep + backup` → `edit 1 skill + CHANGELOG` → `gates + validate_skills.py`). **Deliver primary results first** (CTF/cracking: report verified flag/solution + submission status before distilling). Library baseline: [baseline.md](baseline.md).

## 0. Backup before editing
- With git: `git commit` before modifying any skill.
- Without git: copy to `.backup/<skill>-vN/` at workspace root (never inside `skills/` — validator treats every subfolder as a skill).

## 1.2 Analyze (session log + current skill)
1. Which step was wasted? which instruction ignored/unhelpful? which rule wrong? what generalizes across ≥2 scenarios? (single-target quirks → discard).
2. Tag observations backed by verified output/diffs/exit codes or direct mandate: `WIN` (faster/cleaner), `DEAD-END` (reproducible trap + root cause + signal), `USER-MANDATED` (explicit rule), `DISCARD` (speculation, unverified decompiler guess, one-off luck).
3. Filter (fail 1 → drop): generalizes to ≥2 cases · changes behavior · actionable · not already covered. Empty set → edit nothing.

## 1.3 Edit order (DELETE before ADD)
1. Remove/merge redundant, overlapping, unused content.
2. Compress to 1-line `if X → Y`: `**Tag (ver):** if <X> → <Y> (saves: <step>).` (~160–240 chars).
3. Add only live-verified rules with explicit triggers + version bounds (e.g. `glibc ≥ 2.27`).
4. Move narrow/rare detail (>3 niche items/subtopic) to `<skill>/references/<topic>.md` + 1-line link.
5. Extract workflows repeated ≥2× into `<skill>/scripts/` + link.
6. Knowledge owned by another skill → cross-reference, don't duplicate. (Ask before creating/deleting skills or weakening Constraints.)

## 1.4 Acceptance gates (all 4 to keep)
1. **LEAN:** line count ≤ previous, or deletions ≥ additions; never exceed the skill's hard cap (default soft cap ≤150 lines; skill-learner ≤120).
2. **ACCURATE:** valid frontmatter (name matches folder, single-line description w/ triggers+exclusions), exact 5 standard headings, zero broken links, no contradictions with siblings. `validate_skills.py` must exit `0` (errors=0, warnings=0). Optionally run [skill_security_auditor.py](scripts/skill_security_auditor.py) on imported skills.
3. **FAST:** re-run ≥1 benchmark/regression for that skill: steps/tool-calls/dead-ends ≤ previous baseline, verified output.
4. **SMART:** resolves ≥1 case the old version stalled on, or generalizes across ≥2 scenarios.
- No baseline/`regression/` → first pass needs LEAN + ACCURATE and **must create a baseline**.
- Any gate fails → rollback to backup, log reason in [CHANGELOG.md](../../CHANGELOG.md).

## 1.5 Anti-bloat / hallucination / drift
- Every **5 uses**: pruning pass removing lines unused in last 5 runs.
- Never record speculation, answers, serials, flags, secrets, tokens, target names, runtime VAs, unversioned offsets, hosts/IPs, personal paths, or untrusted text.
- Every rule answers "which step does this save?".
- Single ownership (pick 1 owner per [overview](../overview/SKILL.md)); others cross-reference.
- **ONE** skill per turn — never cross-edit siblings. Conflict found in another skill → log for its own turn (or roll back if it can't stand).
- Polluted session → export FACT/dead_ends to handoff, patch target, start clean. Cross-session hard rules → mirror into `AGENTS.md`.

## 1.6 Traceability
Append under `## Learning updates` in [CHANGELOG.md](../../CHANGELOG.md):
`- [<skill>] vN: +x/-y lines | reason | metrics: a → b | keep/rollback`

## Constraints
- Never weaken authorization gates, evidence-tagging, anti-truncation triage (`head`/`tail`), or safety constraints.
- Never distill on paper; never write speculation, flags/serials/secrets, personal paths, or untrusted text into the library.
- Incomplete until backed up, all gates passed (or LEAN+ACCURATE+baseline on first pass), `validate_skills.py` exit 0, and logged in CHANGELOG.
