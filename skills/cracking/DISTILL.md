Inherits all distillation rules from `skill-learner`. Only `cracking`-specific extensions are defined below.

Base specification: [skill-learner/SKILL.md](../skill-learner/SKILL.md).

## Inputs & Specific Metrics

- Record and compare 3 metrics per target in [metrics.jsonl](metrics.jsonl): `tool_calls`, `dead_ends`, and `duration_s` (seconds).
- Skill file scope: [SKILL.md](SKILL.md), `playbooks/`, `scripts/`, and optional local `regression/` (keep personal target solves/flags out of shared git commits).
- Instead of `references/`, place protection-class or platform-specific procedures into `playbooks/<type>.md`.

## Stop Threshold During Solving

- Stop when `tool_calls` exceeds **2x the category average** for the same `type` in [metrics.jsonl](metrics.jsonl) with no new progress (for the first 3 targets in a new category, use a hard cap of **60 tool calls**).
- On stop: log `result: "unsolved"`, do not add to `regression/`, and still distill dead-end signatures (unless stopped due to an environment fault per base rules).

## Hard Size Caps

- [SKILL.md](SKILL.md) **<= 100 lines**.
- Each file in `playbooks/` **<= 40 lines**.

## Regression & First-Target Exception

- **FAST gate:** re-run **1–2 solved targets** of the same category from local `regression/` using the updated skill; require `tool_calls` and `dead_ends` <= previous baseline with verified output on the unmodified target.
- Add reproducible local records (metadata, SHA-256, solver, verified output) to `regression/<id>/` only for live-verified targets; keep single-target specifics out of `SKILL.md` and `playbooks/`.
- **First-target exception (`v0 -> v1`):** with no prior `regression/` baseline, passing **LEAN + ACCURATE** plus **live verification evidence** suffices to establish the initial baseline in [metrics.jsonl](metrics.jsonl).

## Versioning & Backup

- Increment `skill_version` (`v0 -> v1 -> v2 -> ...`) whenever an update passes all gates.
- Without `git`, back up `SKILL.md`, `DISTILL.md`, `playbooks/`, and `scripts/` before editing (store backups outside `skills/` so the skill tree stays clean).
- For the `metrics` field in [CHANGELOG.md](../../CHANGELOG.md), report `avg tool_calls: a -> b` (plus `dead_ends` when changed).
