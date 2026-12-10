---
name: cloud-security
description: "Review AWS, Azure, and GCP identity/storage/network attack paths, IMDSv2, Docker and Kubernetes hardening (RBAC, PSA, NetworkPolicy, digest pinning), Terraform/IaC policies, and generic software CI/CD, GitHub Actions, SBOM, typosquatting, and Sigstore/cosign provenance. Route game updaters, SteamPipe, TUF, and mods to game-supply-chain-security."
---

# Cloud, Container, Kubernetes, IaC, and Software Supply-Chain Security

## Goal

Identify privilege-escalation attack paths and misconfigurations across cloud accounts, containers, Kubernetes clusters, IaC manifests, package dependencies, and CI/CD pipelines, delivering reproducible CLI/IaC fixes and digest-bound supply-chain controls.

## When to use

- Auditing AWS, Azure, or GCP IAM/RBAC, cross-account/OIDC federation trusts, public object storage, Security Groups/NSGs, IMDSv2, VPC flow logs, or audit trails (CloudTrail/GuardDuty/Defender for Cloud).
- Hardening Dockerfiles, container images, or Kubernetes manifests/clusters (Pod Security Admission, RBAC, workload identity, default-deny `NetworkPolicy`, secrets/etcd encryption, OPA/Gatekeeper/Kyverno, Falco/Tetragon).
- Scanning Terraform, CloudFormation, Kubernetes YAML, or Dockerfiles (`iac_scanner.py`, `trivy config`, `checkov`, `tfsec`).
- Reviewing non-game software supply chains: CycloneDX/SPDX SBOM generation (`syft`/`grype`/`osv-scanner`), npm/PyPI/Cargo/Go typosquatting, dependency confusion, suspicious `preinstall`/`postinstall` scripts, GitHub Actions/GitLab CI hardening, Sigstore/`cosign`, `in-toto`, and SLSA provenance (`slsa-verifier`).
- **Route elsewhere:** game-specific release authority (SteamPipe), launcher updaters/TUF freshness, game mods/Workshop, and game-asset ingestion → [game-supply-chain-security](../game-supply-chain-security/SKILL.md); host Linux OS hardening (SSH/sysctl/nftables/auditd) & CIS baselines → [secops-purple-grc](../secops-purple-grc/SKILL.md); Linux userns/capabilities/seccomp kernel semantics → [linux-platform-security](../linux-platform-security/SKILL.md); web/API SSRF or exposed bucket exploitation inside a pentest → [pentest](../pentest/SKILL.md) / [web-security](../web-security/SKILL.md); ML model `pickle`/weight supply chains → [ai-llm-security](../ai-llm-security/SKILL.md); single-host `nginx`/`sshd` config or CVSS math → [network-recon-osint](../network-recon-osint/SKILL.md).

## Instructions

### 1. Frame cloud audits around identity attack paths

Think **misconfig → reachable identity/data → blast radius**, not flat alert lists. Confirm explicit read-only vs remediation authorization, target account/subscription/project/cluster IDs, and environment before executing CLI commands.

- **AWS checks:**
  - *Identity:* verify root MFA enabled & zero root access keys (`aws iam get-account-summary`), per-user MFA, no shared/stale keys (>90 d), prefer short-lived IAM roles/OIDC federation over static keys; trace escalation edges (`iam:PassRole`, `*` actions/resources, overly broad trust policies, CI/CD OIDC `sub` claim wildcards).
  - *Storage & compute:* account-level S3 Block Public Access (`get-bucket-acl` / `get-bucket-policy-status`), SSE-S3/KMS encryption, HTTPS-only bucket policy, versioning/MFA Delete on critical buckets, **IMDSv2 enforced with hop-limit 1** (mitigates SSRF credential theft).
  - *Network & telemetry:* flag `0.0.0.0/0` on management/DB ports (`22`, `3389`), avoid default VPCs in prod, place DBs in private subnets, verify multi-region CloudTrail + log-file integrity validation + VPC Flow Logs + GuardDuty + Security Hub.
- **Azure checks:** Global Admin MFA & count (≤3–5), PIM for privileged elevation, Conditional Access blocking legacy auth, audit `Owner`/`Contributor` assignments (`az role assignment list --all --include-inherited`), `allowBlobPublicAccess == false` + HTTPS-only + private endpoints, NSGs blocking `* → 22/3389`, Key Vault RBAC/access policies, Diagnostic Settings + Defender for Cloud.
- **GCP / multi-cloud runner:** verify workload identity federation, no `allUsers`/`allAuthenticatedUsers` GCS buckets, shielded VMs & metadata concealment (`Metadata-Flavor: Google`), audit logs enabled.
- Helper: [cloud_auditor.py](scripts/cloud_auditor.py) (`--provider aws|azure|gcp --output out.json`; supports `--demo`).

### 2. Harden Docker, Kubernetes, and IaC

- **Dockerfiles & images:** pin immutable base tags/digests (never `:latest`), use multi-stage builds, ship a `.dockerignore` excluding `.env`/`*.key`/secrets (avoid blind `COPY . .`), drop package caches, create and switch to a non-root `USER`, strip unused setuid/setgid bits, avoid `chmod 777` and secrets inside `RUN`/`ENV`/`ARG`, expose minimal ports, set `HEALTHCHECK`, prefer read-only rootfs, and **never mount `/var/run/docker.sock`** into untrusted workloads (equivalent to host root). Scan with `trivy image <img@digest> --severity HIGH,CRITICAL` (and `docker-bench-security` where authorized).
- **Kubernetes:**
  - *RBAC & identity:* dedicated ServiceAccount per workload, `automountServiceAccountToken: false` by default, zero wildcards (`*`) in `ClusterRole`, no `cluster-admin` bound to app/default SAs, use cloud workload identity (EKS Pod Identity / GKE Workload Identity / AKS).
  - *Pod Security:* enforce Pod Security Admission (`baseline`/`restricted`): `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities: { drop: [ALL] }`, `seccompProfile.type: RuntimeDefault`, explicit CPU/memory limits, **no** `privileged: true`, `hostPID`, `hostIPC`, `hostNetwork`, or arbitrary `hostPath`. Quick spot-checks: `kubectl get pods -A -o json` filtering `privileged==true` or `runAsUser==0`; `kubectl get clusterrolebindings -o json` filtering `cluster-admin`.
  - *Network, secrets, admission & runtime:* default-deny ingress **and** egress `NetworkPolicy` per namespace; keep secrets out of ConfigMaps/env vars (external secret store + etcd encryption at rest); pin image digests enforced via OPA/Gatekeeper or Kyverno; benchmark with `kube-bench`; monitor runtime container escapes via eBPF (Falco / Tetragon).
- **IaC scanning:** inspect Terraform state handling (remote, encrypted, locked, zero secrets committed) and run [iac_scanner.py](scripts/iac_scanner.py) (`--path ./terraform/ --output findings.json`, or `--path ./k8s-manifests/ --type kubernetes`), alongside `trivy config`, `checkov`, or `tfsec` when installed.

### 3. Audit software packages, CI/CD pipelines, and provenance

Run [supply_chain_auditor.py](scripts/supply_chain_auditor.py) (`--project-dir . --output audit.json`; add `--check-registry` only when live network lookups are authorized; `--demo` for offline self-test) covering `package.json`, `requirements.txt`, `Cargo.toml`, `go.mod`, and `.github/workflows/`.
- **SBOM & packages:** generate CycloneDX/SPDX SBOM (`syft dir:. -o cyclonedx-json`) paired with CVE reachability (`grype` / `osv-scanner` / VEX). Check lockfile enforcement (no floating ranges), **typosquatting** (edit distance, swapped separators, homoglyphs — treat hits as heuristic leads to verify manually), **dependency confusion** (scope private names like `@org/pkg` and pin private registries), and **malicious package red flags** (`preinstall`/`install`/`postinstall` fetching remote code or reading `NPM_TOKEN`/`GITHUB_TOKEN`/cloud creds, unexpected obfuscation, raw-IP egress, suspicious patch-bump diffs, single-maintainer takeover signals).
- **GitHub Actions & CI/CD checklist:**
  - Pin every third-party Action to a full **commit SHA** (or `sha256:` digest for `docker://` steps — never mutable tags like `@v4`).
  - Declare explicit minimal top-level/job `permissions:` blocks; scope secrets to dedicated jobs/environments, never global.
  - **Never** combine `pull_request_target` with checking out untrusted PR head ref + executing its code/scripts.
  - Keep runners ephemeral; **never** bind self-hosted runners to public-repo PR workflows.
  - Require branch protection + reviews on release branches, MFA / short-lived OIDC publish tokens, and a separate auditable publish job.
- **Signing & provenance:** target SLSA Build L2/L3 (hosted authenticated provenance → isolated hardened builder), sign images/artifacts with keyless OIDC **Sigstore `cosign`** (`cosign verify` on deploy), attach `in-toto` step attestations where multi-stage, verify with `slsa-verifier`, and enable `npm publish --provenance` for CI-built npm packages.

### 4. Report with exact blast radius and copy-ready fixes

For each confirmed finding record: resource/manifest path + line, compliance anchor if relevant (CIS, SOC 2, PCI DSS — crosswalk via [secops-purple-grc](../secops-purple-grc/SKILL.md)), attack path (`misconfig → reachable identity/data → blast radius`), ATT&CK for Cloud/Containers technique, exact CLI or IaC patch, and re-verification command. Deep checklists: [10-cloud-security](references/cloud-security-ref.md) and [20-supply-chain-security](references/supply-chain-security.md).

## Examples

- **Input:** "Review `.github/workflows/pr-label.yml` using `on: pull_request_target`, `actions/checkout@v4` with `ref: ${{ github.event.pull_request.head.sha }}`, and `npm ci`."
  **Output:** Flags Critical CI pwn-request path: `pull_request_target` executes with base-repo write token/secrets context while checking out attacker-controlled PR code and invoking `npm ci` (runs `postinstall` hooks), plus mutable tag `@v4`. Provides exact patch: split into unprivileged `pull_request` build job uploading a plain artifact + privileged `workflow_run` labeling job with explicit minimal `permissions:`, pin Actions to full 40-char commit SHAs, and pass `--ignore-scripts` where feasible.
- **Input:** "Audit an EC2 web workload that exposes an SSRF endpoint and runs with IMDSv1 enabled and an instance role carrying `s3:*`."
  **Output:** Links the full attack path (`SSRF → 169.254.169.254 IMDSv1 role creds → read/write/delete across all account S3 buckets`), not two isolated low/medium items. Recommends requiring IMDSv2 (`HttpTokens=required`, `HttpPutResponseHopLimit=1`), scoping IAM role policy strictly to the single bucket ARN + needed actions, enabling CloudTrail S3 data events, and fixing SSRF at the app layer via [web-security](../web-security/SKILL.md).

## Constraints

- Operate **only** on explicitly authorized cloud accounts, clusters, images, repos, and IaC trees; use read-only credentials during auditing and obtain approval before mutating live infrastructure.
- Treat `iac_scanner.py`, `cloud_auditor.py`, and `supply_chain_auditor.py` typosquat/config findings as heuristic leads until verified against effective runtime policy (e.g. SCPs, permission boundaries, network reachability).
- Never print, commit, or retain retrieved cloud session tokens, Terraform `.tfstate` secrets, or private keys in reports.
- Do not enable `--check-registry` or external network lookups in strict `offline` mode without authorization.
