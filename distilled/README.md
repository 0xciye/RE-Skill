# RE-Skill — Distilled (lean) edition

A condensed rewrite of the top-level `SKILL.md` entry point for every skill in
[0xciye/RE-Skill](https://github.com/0xciye/RE-Skill). The goal: a Claude/agent loads a
skill faster, with the same technical substance and no invented content.

## What this is
- One distilled `SKILL.md` per skill, same folder layout as the repo (`skills/<name>/SKILL.md`).
- **30/30 skills** rewritten. The 29 skills with upstream originals went **2241 → 1614 lines (~27% leaner)**; the added `anti-agent-hardening` skill brings the distilled library to **1700 lines**.
- Only the top-level `SKILL.md` was touched. **`references/`, `scripts/`, `playbooks/`, `assets/` are kept as-is** — they are the deep catalogs the SKILL.md links into (progressive disclosure), so shrinking them would lose real content. Every link in the distilled files still points at the original `references/…` and `scripts/…` paths.

## Distillation rules
**KEPT (verbatim or tightly condensed):**
- Frontmatter `name` + `description` (unchanged — these drive skill routing/triggering).
- The "Use when" / "When to use" intent line and every **Route** / **Route elsewhere** link to sibling skills (the routing graph is load-bearing).
- All **techniques, decision tables, constant/offset/magic-value tables, technique lists**, and "if X → Y" rules.
- Code/command blocks, API names, CVE IDs, VID/PIDs, byte offsets, formulas.
- Relative links to `references/`, `scripts/`, `playbooks/`.
- One short authorization line in **Constraints** (and any safety rule unique to that skill).

**CUT:**
- Verbose `## Goal` prose (the "When to use" + instructions already say it).
- Worked `## Examples` (Input/Output walkthroughs) — the rules they illustrate are kept.
- Repeated boilerplate ("operate only on authorized…" collapsed to one line; identical cross-skill warnings not re-stated).

**Not changed:** no new techniques, tools, or claims were added. This is condensation of what already exists, nothing more.

## Layout
```
RE-Skill-distilled/
  README.md              ← this file
  skills/<name>/SKILL.md  ← 30 distilled entry points
```
To use: drop a distilled `SKILL.md` over the original in a working copy of the repo (the `references/`/`scripts/` beside it are unchanged and still resolve), or keep both and compare.

## Skills (30)
`overview` · `research-rigor` · `skill-learner` · `reverse-engineering` · `cracking` ·
`cracking-license-re` · `vm-protector-re` · `anti-agent-hardening` · `binary-exploitation` · `crypto-attacks` ·
`malware-analysis` · `ctf-workflow` · `pentest` · `web-security` · `network-recon-osint` ·
`digital-forensics-ir` · `cloud-security` · `secops-purple-grc` · `ai-llm-security` ·
`ot-ics-security` · `windows-kernel` · `dma-attack` · `anti-cheat` · `linux-platform-security` ·
`mobile-security` · `game-hacking` · `game-engine` · `graphics-api` · `game-server-security` ·
`game-supply-chain-security`
