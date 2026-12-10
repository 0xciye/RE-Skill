---
name: secops-purple-grc
description: "Plan authorized adversary-emulation and purple-team exercises (ATT&CK, Atomic Red Team, CALDERA, detect-tune-validate ladder, Navigator coverage heatmaps, MTTD drift), run Linux/Windows CIS baseline hardening, and draft risk registers or NIST CSF 2.0/ISO 27001/SOC 2/CIS v8/PCI DSS 4.0 control crosswalks. Route active vulnerability hunting to pentest."
---

# Security Operations, Purple-Team Validation, Hardening, and GRC

## Goal

Turn threat intelligence and security findings into prioritized host hardening, measurable purple-team detection/prevention coverage, scoped adversary-emulation plans, and cross-framework risk and compliance artifacts.

## When to use

- Planning or scoring a purple-team exercise or adversary emulation (tabletop, micro-emulation, full-campaign, or continuous BAS) using MITRE ATT&CK, Atomic Red Team, CALDERA, CTID library, DeTT&CT, or ATT&CK Navigator.
- Drafting formal red-team campaign plans (objectives, threat profile, kill chain, RoE, deconfliction channel, emergency abort procedure).
- Producing Linux or Windows host hardening baselines (SSH, `sysctl`, `iptables`/`nftables`, `auditd`, filesystem, Windows CIS checks) and P1–P4 post-engagement patch/remediation roadmaps.
- Running qualitative (`1–5 × 1–5`) or quantitative (ALE/SLE/ARO, FAIR-style) risk assessments, cross-framework control crosswalks, ISO 27001 Statements of Applicability (SoA), audit evidence indexes, security policy drafts, or vendor risk tiering.
- **Route elsewhere:** live vulnerability hunting & exploit verification → [pentest](../pentest/SKILL.md) / [web-security](../web-security/SKILL.md); writing SIEM/Sigma queries, alert triage, live PICERL IR, or CTI/STIX production → [digital-forensics-ir](../digital-forensics-ir/SKILL.md); cloud/Docker/K8s/CI-CD/SBOM hardening → [cloud-security](../cloud-security/SKILL.md); Suricata/Snort/Zeek IDS rules → [network-recon-osint](../network-recon-osint/SKILL.md); OT/ICS physical-safety controls & IEC 62443 → [ot-ics-security](../ot-ics-security/SKILL.md); statistical ML detector calibration → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Gate live-fire authorization & pick the lightest model

Before any live adversary-emulation or red-team execution step, verify: *(a)* current written authorization naming exact hosts/env, *(b)* allowed techniques and exclusions (fragile prod, safety/OT systems), *(c)* active SOC/blue-team deconfliction POC + channel, *(d)* single abort signal + rollback plan, *(e)* destructive/DoS techniques excluded unless separately signed off, and *(f)* synthetic test accounts/data only. **If authorization cannot be confirmed, restrict output strictly to tabletop planning, coverage analysis, hardening, and detection engineering.**

Default to the least invasive collaboration tier: `tabletop` (walk kill chain on paper; zero execution) → `micro-emulation` (targeted atomic tests for one gap/new rule) → `full-campaign` (end-to-end actor emulation with SOC observing) → `continuous BAS` (regression checks).

### 2. Plan emulation & run the detect–tune–validate loop

1. **Threat-informed plan** (driven by sector/crown-jewel CTI from [digital-forensics-ir](../digital-forensics-ir/SKILL.md), not arbitrary tests): list tactic, ATT&CK technique ID, concrete procedure (Atomic Red Team / CALDERA ability / manual step), expected data source, expected detection, and success criterion. For formal red-team RoE & kill-chain campaign plans (incl. AD campaign structure & abort criteria), use [engagement_planner.py](scripts/engagement_planner.py) (`--scope scope.json --output plan.md`) and [14-red-team-ops](references/red-team-ops.md).
2. **Execute announced tests with full logging** (UTC timestamp, operator, command, host, expected vs observed) and walk each technique up the four-rung maturity ladder:
   - `none` (no telemetry) → onboard missing log source
   - `telemetry` (raw events present, no alert) → write/tune Sigma/SIEM rule via [digital-forensics-ir](../digital-forensics-ir/SKILL.md)
   - `detection` (alert fires) → record time-to-detect (TTD), tune FPs, add prevention backlog item
   - `prevention` (blocked) → verify enforcement & alert; re-test after every tuning edit
3. **Score coverage, MTTD & drift** using [detection_validator.py](scripts/detection_validator.py) (`--plan results.json --navigator navigator_layer.json --output report.json`; add `--baseline prior.json` to flag regressions such as `detection → telemetry`; `--demo` for offline sample). *Contract:* the script scores supplied results only (it executes zero techniques); inputs require boolean `executed`, valid IDs, valid ladder `outcome`, and non-negative finite `time_to_detect_seconds`; `--attack-version` labels Navigator metadata (default 15) without validating IDs. Avoid coverage theater — flag brittle single-signature or noisy rules. Reference: [22-purple-team](references/purple-team.md).

### 3. Harden host baselines & prioritize remediation

- Run read-only checks with [hardening_checker.py](scripts/hardening_checker.py) (`--os ubuntu|centos|windows|auto --output report.json`; `--demo` for offline self-test; inspect `--help` before adding flags).
- Review six pillars using [15-blue-team-defense](references/blue-team-defense.md):
  1. **Linux:** SSH hardening (key-only, no root login, `AllowUsers`, modern ciphers), kernel `sysctl` (ASLR, `rp_filter`, `kptr_restrict`, `yama.ptrace_scope`), host firewall (`nftables`/`iptables` default-deny inbound), filesystem mount options (`noexec`/`nosuid`/`nodev` on `/tmp`) & SUID minimization, `auditd` rules.
  2. **Windows:** least-privilege admin separation, credential hygiene, PowerShell script-block logging & Sysmon/audit policy, attack-surface reduction, SMB signing, host firewall.
  3. **Baselines & drift:** document normal listening ports, services, scheduled tasks, and privileged group members so changes surface rapidly.
  4. **Post-engagement remediation tiers:** `P1` Immediate (≤48 h: active exposure/critical auth bypass) · `P2` This week (high-impact detections & hardening) · `P3` This month (structural segmentation/IAM cleanup) · `P4` Next quarter (architectural resilience). Always test hardening edits on staging to avoid locking out admin/app flows.

### 4. Quantify risk, map frameworks & prepare audit evidence (advisory)

State clearly that GRC deliverables are **decision-support drafts**, not legal advice or formal certification (require qualified counsel/auditor review before attestation).
- **Risk register:** identify asset, owner, CIA impact, threat (ATT&CK ID where useful), and existing controls; score `Likelihood (1–5) × Impact (1–5)` = inherent risk → residual risk (or quantitative ALE from SLE × ARO), then assign treatment (`Mitigate` / `Transfer` / `Avoid` / `Accept`), owner, and due date using [risk_register.py](scripts/risk_register.py) (`--input risks.yaml --output risk_register.json`; optional `--quant`; `--demo`; out-of-range scores are clamped to `1–5` and logged).
- **Cross-framework control mapping:** maintain one canonical control mapped outward from **NIST CSF 2.0** (`GV/ID/PR/DE/RS/RC`) to **ISO/IEC 27001:2022** (Annex A, 93 controls), **SOC 2** (TSC `CC1–CC9`, `A/C/PI/P`), **NIST SP 800-53r5** (20 families), **CIS Controls v8** (`18` controls, `IG1–IG3`), and **PCI DSS 4.0** (`12` reqs) using the 15-domain starter crosswalk [control_mapper.py](scripts/control_mapper.py) (`--control "access control" --frameworks all`, `--csf PR.AA`, `--list`, `--demo`). Validate citations against authoritative standards before an audit.
- **Gap analysis, SoA, evidence & policies:** grade controls `Implemented` / `Partial` / `Not Implemented` / `Not Applicable` with evidence ref, build an evidence index (`control → artifact → owner → cadence`), check frequent audit failure points (stale access reviews, missing change tickets, untested IR/BCP drills, unverified log retention, unowned exceptions), tier third-party vendors by data access/criticality (SOC 2/ISO/SIG/CAIQ), and structure policy drafts consistently (`Purpose, Scope, Policy Statements, Roles, Enforcement, Exceptions, Review Cadence, Mapped Controls`). Reference: [19-grc-compliance](references/grc-compliance.md).

## Examples

- **Input:** "Score our Q4 purple-team `results.json` against `q3_baseline.json`, export an ATT&CK Navigator heatmap, and prioritize gaps."
  **Output:** Runs `detection_validator.py --plan results.json --baseline q3_baseline.json --navigator q4_layer.json --output q4_report.json`. Reports executed count, detection/prevention rates, per-technique and mean TTD, highlights any regressions (e.g. `detection → telemetry`), buckets `none` gaps to log onboarding and `telemetry` gaps to Sigma engineering (`digital-forensics-ir`), and assigns P1–P4 owners.
- **Input:** "Map our enforced MFA + quarterly access-review controls across NIST CSF 2.0, ISO 27001:2022, SOC 2, and CIS v8 for audit readiness."
  **Output:** Runs `control_mapper.py --control "mfa" --frameworks all` and `--control "access control" --frameworks all`, outputs one unified control narrative paired with reusable audit artifacts (IdP policy export, quarterly review sign-off ticket, cadence, owner), notes starter-crosswalk caveat requiring check against official framework text, and flags advisory (non-certification) scope.

## Constraints

- Confirm full written authorization, deconfliction POC, and abort/rollback plan before providing live-fire red/purple-team execution steps; without it, remain in tabletop/planning/hardening mode. If a real intrusion surfaces mid-exercise, halt emulation immediately and hand off to [digital-forensics-ir](../digital-forensics-ir/SKILL.md).
- Never represent `detection_validator.py` scoring as live technique execution, simulated `--demo` output as real evidence, or a single brittle alert rule as complete tactic coverage.
- Never apply automated OS hardening changes directly to production without staging verification and admin-access rollback protection.
- Never present GRC mappings, risk scores, or policy drafts as legal opinions or formal ISO/SOC 2/PCI DSS certifications.
