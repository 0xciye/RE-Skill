---
name: secops-purple-grc
description: "Plan authorized adversary-emulation and purple-team exercises (ATT&CK, Atomic Red Team, CALDERA, detect-tune-validate ladder, Navigator coverage heatmaps, MTTD drift), run Linux/Windows CIS baseline hardening, and draft risk registers or NIST CSF 2.0/ISO 27001/SOC 2/CIS v8/PCI DSS 4.0 control crosswalks. Route active vulnerability hunting to pentest."
---

# Security Operations, Purple-Team Validation, Hardening, and GRC

Turn threat intel + findings into prioritized host hardening, measurable purple-team detection/prevention coverage, scoped adversary-emulation plans, and cross-framework risk/compliance artifacts.

**Use when:** planning/scoring purple-team or adversary emulation (tabletop, micro-emulation, full-campaign, continuous BAS) via ATT&CK, Atomic Red Team, CALDERA, CTID, DeTT&CT, Navigator; formal red-team campaign plans (objectives, threat profile, kill chain, RoE, deconfliction, abort); Linux/Windows CIS hardening baselines + P1–P4 remediation; qualitative (1–5×1–5) or quantitative (ALE/SLE/ARO, FAIR) risk, control crosswalks, ISO 27001 SoA, audit evidence, policy drafts, vendor tiering.
**Route:** live vuln hunting/exploit verification → [pentest](../pentest/SKILL.md)/[web-security](../web-security/SKILL.md) · SIEM/Sigma, alert triage, live PICERL, CTI → [digital-forensics-ir](../digital-forensics-ir/SKILL.md) · cloud/Docker/K8s/CI/SBOM → [cloud-security](../cloud-security/SKILL.md) · Suricata/Snort/Zeek → [network-recon-osint](../network-recon-osint/SKILL.md) · OT safety/IEC 62443 → [ot-ics-security](../ot-ics-security/SKILL.md) · ML detector calibration → [research-rigor](../research-rigor/SKILL.md).

## 1. Gate live-fire authorization & pick lightest model
Before any live emulation/red-team step verify: (a) written authorization naming hosts/env, (b) allowed techniques + exclusions (fragile prod, safety/OT), (c) SOC/blue-team deconfliction POC + channel, (d) single abort signal + rollback, (e) destructive/DoS excluded unless separately signed off, (f) synthetic accounts/data only. **No confirmed authorization → restrict output to tabletop planning, coverage analysis, hardening, detection engineering.**
Least invasive tier: `tabletop` (paper, zero execution) → `micro-emulation` (targeted atomics for one gap/rule) → `full-campaign` (end-to-end actor, SOC observing) → `continuous BAS` (regression).

## 2. Plan emulation & run detect–tune–validate loop
1. **Threat-informed plan** (driven by sector/crown-jewel CTI from [digital-forensics-ir](../digital-forensics-ir/SKILL.md), not arbitrary tests): tactic, ATT&CK technique ID, concrete procedure (Atomic/CALDERA/manual), expected data source, expected detection, success criterion. Formal RoE/kill-chain plans: [engagement_planner.py](scripts/engagement_planner.py), [red-team-ops.md](references/red-team-ops.md).
2. **Execute announced tests w/ full logging** (UTC, operator, command, host, expected vs observed); walk each technique up the 4-rung ladder:
   - `none` (no telemetry) → onboard log source
   - `telemetry` (events, no alert) → write/tune Sigma/SIEM via [digital-forensics-ir](../digital-forensics-ir/SKILL.md)
   - `detection` (alert fires) → record TTD, tune FPs, add prevention backlog
   - `prevention` (blocked) → verify enforcement + alert; re-test after every tuning edit
3. **Score coverage, MTTD, drift:** [detection_validator.py](scripts/detection_validator.py) (`--plan results.json --navigator layer.json`; `--baseline prior.json` flags regressions like `detection→telemetry`; `--demo`). *Contract:* scores supplied results only (executes zero techniques); inputs need boolean `executed`, valid IDs, valid ladder `outcome`, non-negative finite `time_to_detect_seconds`; `--attack-version` labels Navigator metadata (default 15). Flag brittle single-signature/noisy rules (no coverage theater). Ref: [purple-team.md](references/purple-team.md).

## 3. Harden host baselines & prioritize remediation
- Read-only checks: [hardening_checker.py](scripts/hardening_checker.py) (`--os ubuntu|centos|windows|auto`; `--demo`).
- Six pillars ([blue-team-defense.md](references/blue-team-defense.md)):
  1. **Linux:** SSH (key-only, no root login, AllowUsers, modern ciphers), sysctl (ASLR, rp_filter, kptr_restrict, yama.ptrace_scope), host firewall (nftables/iptables default-deny inbound), mount options (noexec/nosuid/nodev on /tmp) + SUID minimization, auditd.
  2. **Windows:** least-priv admin separation, credential hygiene, PowerShell script-block logging + Sysmon/audit policy, ASR, SMB signing, host firewall.
  3. **Baselines & drift:** document normal listening ports, services, scheduled tasks, privileged group members so changes surface fast.
  4. **Remediation tiers:** P1 Immediate (≤48h: active exposure/critical auth bypass) · P2 This week (high-impact detections + hardening) · P3 This month (segmentation/IAM cleanup) · P4 Next quarter (architectural resilience). Test hardening on staging to avoid locking out admin/app flows.

## 4. Quantify risk, map frameworks, audit evidence (advisory)
State GRC deliverables are **decision-support drafts**, not legal advice/certification (require counsel/auditor review before attestation).
- **Risk register:** asset, owner, CIA impact, threat (ATT&CK ID), existing controls; `Likelihood(1–5)×Impact(1–5)` → residual (or quantitative ALE = SLE×ARO), then treatment (Mitigate/Transfer/Avoid/Accept), owner, due date: [risk_register.py](scripts/risk_register.py) (`--input risks.yaml`; `--quant`; `--demo`; out-of-range scores clamped 1–5).
- **Cross-framework mapping:** one canonical control mapped from **NIST CSF 2.0** (GV/ID/PR/DE/RS/RC) → **ISO 27001:2022** (Annex A, 93), **SOC 2** (CC1–CC9, A/C/PI/P), **NIST SP 800-53r5** (20 families), **CIS v8** (18, IG1–IG3), **PCI DSS 4.0** (12 reqs): [control_mapper.py](scripts/control_mapper.py) (`--control "access control" --frameworks all`, `--csf PR.AA`, `--list`, `--demo`). Validate citations vs authoritative standards before an audit.
- **Gap/SoA/evidence/policies:** grade Implemented/Partial/Not Implemented/N/A with evidence ref; evidence index (control→artifact→owner→cadence); check audit failure points (stale access reviews, missing change tickets, untested IR/BCP drills, unverified log retention, unowned exceptions); tier vendors by data access/criticality (SOC 2/ISO/SIG/CAIQ); policy drafts (Purpose, Scope, Statements, Roles, Enforcement, Exceptions, Review Cadence, Mapped Controls). Ref: [grc-compliance.md](references/grc-compliance.md).

## Constraints
- Confirm written authorization + deconfliction POC + abort/rollback before live-fire steps; without it stay tabletop/planning/hardening. Real intrusion surfaces mid-exercise → halt emulation, hand off to [digital-forensics-ir](../digital-forensics-ir/SKILL.md).
- Never represent detection_validator scoring as live execution, `--demo` as real evidence, or a single brittle rule as complete tactic coverage.
- Never apply automated OS hardening to production without staging verification + admin-access rollback protection.
- Never present GRC mappings/risk scores/policy drafts as legal opinions or formal certifications.
