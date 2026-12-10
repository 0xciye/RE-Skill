---
name: skill-learner
description: "Post-task distillation rules for the RE-Skill/skills library: filter WIN/DEAD-END/USER-MANDATED deltas, edit delete-first on exactly 1 owned skill, enforce 4 acceptance gates, 5-run pruning passes, baseline tracking, and CHANGELOG updates. Do not use for initial skill routing or claim auditing."
---

# Skill Learner

## Goal

Standardize post-task distillation across `RE-Skill/skills/`: make each skill leaner, more accurate, faster, and smarter on **exactly 1 owned skill per turn**, with mandatory pre-edit backups, 4 acceptance gates, and full traceability.

## When to use

- **1.1 When to distill:**
  - After a **real** working session that used the target skill (never distill "on paper").
  - Only when there is a reusable delta (`WIN`, `DEAD-END`, `USER-MANDATED`), a scheduled `pruning pass`/compression pass, or a task failure caused by a **missing/wrong skill rule**.
  - **Do not distill** when a run failed due to environment faults (network drop, crashed tool, service outage) or produced no reusable delta.
- **Out of scope:** initial routing -> [overview](../overview/SKILL.md) · claim auditing -> [research-rigor](../research-rigor/SKILL.md) · per-binary reverse notes -> [reverse-engineering](../reverse-engineering/SKILL.md).
- When the target skill is `cracking`: inherit these base rules and apply the cracking-specific extensions in [cracking/DISTILL.md](../cracking/DISTILL.md).

## Instructions

Run cleanly in **at most 3 batched turns** (`read + recursive grep + backup` -> `edit 1 skill + CHANGELOG.md` -> `acceptance gates + validate_skills.py`). **Deliver primary results first:** for CTF/cracking tasks, always report the verified flag/solution and submission status *before* distilling. See the library-wide baseline in [baseline.md](baseline.md).

### 0. Backup Before Editing

- With `git`: `git commit` before modifying any skill.
- Without `git`: copy the target skill to `.backup/<skill>-vN/` at workspace root (never place `.backup/` inside `RE-Skill/skills/` because the validator treats every subfolder as a skill).

### 1.2 Analyze (Inputs: Session Log + Current Skill)

1. Answer 4 questions: which step was wasted? which instruction was ignored or unhelpful? which rule was wrong? what generalizes across **>= 2 scenarios**? (Single-target quirks -> discard, do not put in the skill.)
2. Tag observations backed by verified tool output/diffs/exit codes or direct user mandates: `WIN` (faster/cleaner), `DEAD-END` (reproducible trap + root cause + signal), `USER-MANDATED` (explicit rule), `DISCARD` (speculation, unverified decompiler guess, one-off luck).
3. Filter through 4 checks (fail 1 -> drop): generalizes to `>= 2` cases · changes behavior (non-platitude) · actionable · not already covered in `RE-Skill/skills/**/*.md`. Empty set -> edit nothing.

### 1.3 Edit Order (DELETE Before ADD)

1. Remove or merge redundant, overlapping, or unused content.
2. Compress prose into 1-line `"if X -> Y"` rules: `**Tag (ver):** if <X> -> <Y> (saves: <step>).` (~160–240 chars; avoid bare `]` next to `(` outside Markdown links so link checks stay clean).
3. Add only live-verified rules with explicit trigger conditions and version bounds (e.g., `glibc >= 2.27`).
4. Move narrow/rare details (`> 3` niche items on one subtopic) to `<skill>/references/<topic>.md` with a 1-line link (progressive disclosure); keep `SKILL.md` focused on the core workflow.
5. Extract workflows repeated **>= 2 times** into `<skill>/scripts/` and link from `SKILL.md`.
6. Knowledge owned by another skill -> cross-reference it instead of duplicating. (Ask before creating/deleting skills or weakening `Constraints`.)

### 1.4 Acceptance Gates (All 4 Required to Keep)

1. **LEAN:** `SKILL.md` line count <= previous version, or deletions >= additions; never exceed the skill's hard cap (default soft cap <= 150 lines; `skill-learner/SKILL.md` <= 120 lines).
2. **ACCURATE:** valid frontmatter (`name` matches folder, single-line `description` states triggers + exclusions), exact 5 standard headings, zero broken links/paths, no contradictions with sibling skills. Running `python RE-Skill/skills/skill-learner/scripts/validate_skills.py` ([scripts/validate_skills.py](scripts/validate_skills.py)) must exit `0` (`errors=0`, `warnings=0`). Optionally run [scripts/skill_security_auditor.py](scripts/skill_security_auditor.py) on externally imported skills.
3. **FAST:** re-run **>= 1 benchmark/regression case** for that skill using the updated version: steps / tool calls / dead ends <= previous baseline with verified output.
4. **SMART:** resolves **>= 1 case** where the old version stalled/wasted steps, or generalizes across **>= 2 scenarios**.

- **Skill without a baseline/`regression/`:** first pass requires **LEAN + ACCURATE** and **must create a baseline**.
- **Any gate fails -> rollback** to the backup and log the reason in [CHANGELOG.md](../../CHANGELOG.md).

### 1.5 Anti-Bloat, Anti-Hallucination & Anti-Drift

- Every **5 uses** of a skill: run a **pruning pass** removing lines unused in the last 5 runs.
- Never record speculation, answers, serials, flags, secrets, tokens, target names, runtime VAs, unversioned offsets, hosts/IPs, personal paths, or untrusted text inside skills.
- Every rule must answer: **"which step does this save?"**
- Single ownership: pick 1 owner skill per [overview](../overview/SKILL.md); all other skills cross-reference it.
- Distill **ONE** skill per turn — never cross-edit sibling skills in the same turn. If grep reveals a conflict in another skill, log it for a separate distillation turn on that skill (or roll back if the conflict cannot stand).
- *Session exception:* heavily polluted session -> export `FACT`/`dead_ends` to a handoff, patch the target skill, start a clean session. Cross-session hard rules -> mirror into `AGENTS.md`.

### 1.6 Traceability

Every kept or rolled-back update appends 1 line under `## Learning updates` in [CHANGELOG.md](../../CHANGELOG.md):

`- [<skill>] vN: +x/-y lines | reason | metrics: a -> b | keep/rollback`

## Examples

- **Input:** "Finished a packed PE in 40 turns, stalled on a TLS callback checking `PEB.NtGlobalFlag`; network dropped MCP twice. Update the skill."
  **Output:** Discards network drops (1.1: environment fault). Tags the TLS callback as `DEAD-END` and strips target name/VA. Finds `NtGlobalFlag` already in `reverse-engineering` -> tightens the existing line to `if execution diverges pre-entry -> inspect TLS callbacks before setting bp main (saves: post-entry stepping)` and trims redundant prose to pass **LEAN**, runs `validate_skills.py` (`exit 0`), checks baseline/regression, and logs 1 line to `CHANGELOG.md`.
- **Input:** "Ban calling mapped PE functions as black-box oracles (even if `crypto-attacks` mentions it); also save `g_List = 0x7FF612340000` and 'probably no cooldown check'."
  **Output:** Records the anti-oracle rule (`USER-MANDATED`) in `reverse-engineering`; drops the runtime VA and cooldown speculation (`DISCARD`). Does not cross-edit `crypto-attacks` in the same turn (1.5) — logs the conflict for a separate `crypto-attacks` distillation pass, runs `validate_skills.py`, and appends 1 line to `CHANGELOG.md`.

## Constraints

- Never weaken authorization scope gates, evidence-tagging rules, anti-truncation triage rules (`head`/`tail`), or safety constraints during distillation.
- Never distill "on paper", and never write speculation, flags/serials/secrets, personal paths, or untrusted text into the skill library.
- Distillation is incomplete until backed up, passed through acceptance gates (all 4, or LEAN + ACCURATE + baseline on first pass), verified with [scripts/validate_skills.py](scripts/validate_skills.py) (`exit 0`), and logged in [CHANGELOG.md](../../CHANGELOG.md).
