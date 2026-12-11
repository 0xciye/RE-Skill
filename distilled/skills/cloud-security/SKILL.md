---
name: cloud-security
description: "Review AWS, Azure, and GCP identity/storage/network attack paths, IMDSv2, Docker and Kubernetes hardening (RBAC, PSA, NetworkPolicy, digest pinning), Terraform/IaC policies, and generic software CI/CD, GitHub Actions, SBOM, typosquatting, and Sigstore/cosign provenance. Route game updaters, SteamPipe, TUF, and mods to game-supply-chain-security."
---

# Cloud, Container, Kubernetes, IaC, and Software Supply-Chain Security

Identify privilege-escalation paths + misconfigs across cloud accounts, containers, K8s, IaC, package deps, CI/CD; deliver reproducible CLI/IaC fixes and digest-bound supply-chain controls.

**Use when:** auditing AWS/Azure/GCP IAM/RBAC, cross-account/OIDC trusts, public storage, SG/NSG, IMDSv2, flow logs, audit trails; hardening Dockerfiles/images/K8s (PSA, RBAC, workload identity, default-deny NetworkPolicy, secrets/etcd encryption, OPA/Gatekeeper/Kyverno, Falco/Tetragon); scanning Terraform/CFN/K8s YAML/Dockerfiles; non-game supply chains (CycloneDX/SPDX SBOM, syft/grype/osv-scanner, npm/PyPI/Cargo/Go typosquatting, dependency confusion, preinstall/postinstall, GitHub Actions/GitLab CI, Sigstore/cosign, in-toto, SLSA/slsa-verifier).
**Route:** game release authority (SteamPipe)/launcher TUF/mods/asset ingestion → [game-supply-chain-security](../game-supply-chain-security/SKILL.md) · host Linux hardening/CIS → [secops-purple-grc](../secops-purple-grc/SKILL.md) · userns/cap/seccomp kernel → [linux-platform-security](../linux-platform-security/SKILL.md) · SSRF/bucket exploitation in pentest → [pentest](../pentest/SKILL.md)/[web-security](../web-security/SKILL.md) · ML pickle/weight → [ai-llm-security](../ai-llm-security/SKILL.md) · single-host nginx/sshd or CVSS → [network-recon-osint](../network-recon-osint/SKILL.md).

## 1. Frame cloud audits around identity attack paths
Think **misconfig → reachable identity/data → blast radius**, not flat alert lists. Confirm read-only vs remediation authorization, target account/subscription/project/cluster IDs, environment before CLI.
- **AWS:** *Identity:* root MFA + zero root keys (`iam get-account-summary`), per-user MFA, no stale keys (>90d), short-lived roles/OIDC over static keys; escalation edges (`iam:PassRole`, `*` actions/resources, broad trust policies, CI OIDC `sub` wildcards). *Storage/compute:* account-level S3 Block Public Access, SSE-S3/KMS, HTTPS-only policy, versioning/MFA Delete on critical buckets, **IMDSv2 enforced hop-limit 1** (mitigates SSRF cred theft). *Network/telemetry:* flag `0.0.0.0/0` on 22/3389, avoid default VPCs in prod, DBs in private subnets, multi-region CloudTrail + log-file integrity + VPC Flow Logs + GuardDuty + Security Hub.
- **Azure:** Global Admin MFA + count (≤3–5), PIM, Conditional Access blocking legacy auth, audit Owner/Contributor (`az role assignment list --all --include-inherited`), `allowBlobPublicAccess==false` + HTTPS-only + private endpoints, NSGs blocking `*→22/3389`, Key Vault RBAC, Diagnostic Settings + Defender for Cloud.
- **GCP/multi-cloud:** workload identity federation, no allUsers/allAuthenticatedUsers GCS, shielded VMs + metadata concealment (`Metadata-Flavor: Google`), audit logs.
- Helper: [cloud_auditor.py](scripts/cloud_auditor.py) (`--provider aws|azure|gcp`; `--demo`).

## 2. Harden Docker, Kubernetes, IaC
- **Dockerfiles/images:** pin base digests (never `:latest`), multi-stage, `.dockerignore` (exclude .env/*.key; avoid blind `COPY . .`), drop caches, non-root `USER`, strip setuid/setgid, no `chmod 777`, no secrets in RUN/ENV/ARG, minimal ports, HEALTHCHECK, read-only rootfs, **never mount `/var/run/docker.sock`** (= host root). Scan `trivy image <img@digest> --severity HIGH,CRITICAL`.
- **Kubernetes:**
  - *RBAC/identity:* dedicated SA per workload, `automountServiceAccountToken: false` default, zero `*` in ClusterRole, no cluster-admin on app/default SAs, cloud workload identity.
  - *Pod Security:* enforce PSA (baseline/restricted): `runAsNonRoot:true`, `allowPrivilegeEscalation:false`, `readOnlyRootFilesystem:true`, `capabilities:{drop:[ALL]}`, `seccompProfile.type:RuntimeDefault`, CPU/mem limits, **no** privileged/hostPID/hostIPC/hostNetwork/arbitrary hostPath. Spot-check: `kubectl get pods -A -o json` filter `privileged==true`/`runAsUser==0`; `kubectl get clusterrolebindings -o json` filter cluster-admin.
  - *Network/secrets/admission/runtime:* default-deny ingress **and** egress NetworkPolicy per ns; secrets out of ConfigMaps/env (external store + etcd encryption); pin digests via OPA/Gatekeeper or Kyverno; `kube-bench`; eBPF escapes (Falco/Tetragon).
- **IaC:** Terraform state (remote, encrypted, locked, zero committed secrets) + [iac_scanner.py](scripts/iac_scanner.py) (`--path ./terraform/` or `--type kubernetes`), alongside trivy config/checkov/tfsec.

## 3. Audit packages, CI/CD, provenance
[supply_chain_auditor.py](scripts/supply_chain_auditor.py) (`--project-dir .`; `--check-registry` only when live lookups authorized; `--demo`) over package.json/requirements.txt/Cargo.toml/go.mod/.github/workflows/.
- **SBOM & packages:** CycloneDX/SPDX (`syft dir:. -o cyclonedx-json`) + CVE reachability (grype/osv-scanner/VEX). Lockfile enforcement (no floating ranges), **typosquatting** (edit distance, swapped separators, homoglyphs — heuristic leads to verify), **dependency confusion** (scope `@org/pkg`, pin private registries), **malicious red flags** (preinstall/install/postinstall fetching remote code or reading NPM_TOKEN/GITHUB_TOKEN/cloud creds, obfuscation, raw-IP egress, suspicious patch-bump diffs, single-maintainer takeover).
- **GitHub Actions/CI checklist:**
  - Pin every third-party Action to full **commit SHA** (or `sha256:` for docker:// — never mutable tags like `@v4`).
  - Explicit minimal top-level/job `permissions:`; scope secrets to jobs/environments, never global.
  - **Never** combine `pull_request_target` with checking out untrusted PR head + executing it.
  - Ephemeral runners; **never** bind self-hosted runners to public-repo PR workflows.
  - Branch protection + reviews on release branches, MFA/short-lived OIDC publish tokens, separate auditable publish job.
- **Signing/provenance:** SLSA Build L2/L3, keyless OIDC **cosign** (`cosign verify` on deploy), in-toto step attestations, `slsa-verifier`, `npm publish --provenance`.

## 4. Report with blast radius + copy-ready fixes
Per finding: resource/manifest path+line, compliance anchor (CIS/SOC 2/PCI DSS — crosswalk via [secops-purple-grc](../secops-purple-grc/SKILL.md)), attack path (misconfig → reachable identity/data → blast radius), ATT&CK for Cloud/Containers technique, exact CLI/IaC patch, re-verification command. Deep: [cloud-security-ref.md](references/cloud-security-ref.md), [supply-chain-security.md](references/supply-chain-security.md).

## Constraints
- Authorized accounts/clusters/images/repos/IaC only; read-only creds during audit; approval before mutating live infra.
- Treat iac_scanner/cloud_auditor/supply_chain_auditor typosquat/config findings as heuristic leads until verified vs effective runtime policy (SCPs, permission boundaries, network reachability).
- Never print/commit/retain retrieved cloud session tokens, .tfstate secrets, or private keys.
- Don't enable `--check-registry`/external lookups in strict offline mode without authorization.
