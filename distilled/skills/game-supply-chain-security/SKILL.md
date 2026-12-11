---
name: game-supply-chain-security
description: "Review game build pipelines, release authority (SteamPipe), signed update metadata and freshness recovery (TUF), artifact provenance and CI isolation (SLSA), SBOMs, mod/Workshop execution boundaries, and archive/asset file ingestion limits. Route runtime engine models to game-engine and driver signing to windows-kernel."
---

# Game Build, Update, and Mod Supply-Chain Security

## When to use
- Auditing CI/CD build isolation, secret scoping, build provenance (e.g. SLSA), or dependency/SBOM hygiene (e.g. CycloneDX).
- Reviewing launcher self-updaters, patch channels, depot publishing (e.g. SteamPipe), metadata signing, anti-rollback, or expired-metadata recovery (e.g. TUF).
- Assessing mod/plugin/Workshop/UGC ingestion (archives, maps, saves, textures, scripts, native DLLs/SOs).
- **Route elsewhere:** runtime engine object models & plugin API → [game-engine](../game-engine/SKILL.md); mobile APK/IPA signing + Play Integrity → [mobile-security](../mobile-security/SKILL.md); Windows driver signing/DSE/blocklists → [windows-kernel](../windows-kernel/SKILL.md); live backend authority/economy → [game-server-security](../game-server-security/SKILL.md); generic non-game CI/CD, GitHub Actions, SBOM/typosquatting, Sigstore/`cosign` → [cloud-security](../cloud-security/SKILL.md); multi-stage app pentests → [pentest](../pentest/SKILL.md); evidence calibration → [research-rigor](../research-rigor/SKILL.md).

## 1. Map the release-authority chain
```text
Source + deps → build → artifact + provenance → signing
  → publication / channel → delivery → updater / install → game or plugin load
```
For the target component, record who can modify: source repo · build definitions/scripts · signing policy & keys · uploaded artifacts · live release channels · client-installed files. Keep **release credentials**, **signing keys**, **build identities**, **player sessions** separate. (Distribution platforms are one link — e.g. Valve SteamPipe separates builds, depot manifests, live branches; recommends dedicated restricted build accounts.)

## 2. Six supply-chain threat boundaries

| Attack objective | Boundary to inspect | Required evidence |
|---|---|---|
| Substitute a release or dependency | Producer/build identity + artifact binding | Source revision, build inputs, provenance, artifact SHA-256 |
| Publish an unauthorized channel update | Signing + publication authority | Release approvals, credential scope, channel promotion log |
| Freeze client on stale/mixed metadata | Freshness, version monotony, snapshot consistency | Trusted metadata versions, expiry, role/target bindings |
| Pivot across build jobs to tamper another release | Worker isolation + secret boundary | Ephemeral worker lifecycle, cache provenance, signing separation |
| Execute code via mod/plugin/Workshop item | Content import + execution permissions | Exact content version, detected format, validation, capability sandbox |
| Overwrite protected files / exhaust disk-CPU on import | Extraction path + resource budgets | Isolated staging dir, canonical destination check, expanded size & file count |

## 3. Verify updater metadata, anti-rollback, recovery
- Check trust roots, delegated roles, signature thresholds, target hashes + exact lengths, monotonic metadata versions, expiry timestamps, cross-file snapshot consistency (pin the implementation's actual spec/version; e.g. TUF 1.0.36 is a versioned reference). HTTPS transport or a single PE Authenticode signature alone does **not** protect against freeze/rollback/mix-and-match.
- Distinguish attacker-induced **metadata rollback** from an **operator-authorized application rollback** re-published under newly signed, higher-version metadata.
- Document offline-client behavior, clock uncertainty, owner of authenticated expiry recovery. **Expired metadata alone does not prove a freeze attack** — never silently bypass freshness checks to clear an outage. TUF governs update metadata trust/freshness only, not runtime behavior, version compatibility, or transactional disk installation.

## 4. Build provenance, CI isolation, SBOMs
- **Provenance (e.g. SLSA 1.2 reference):** bind the attestation to the **exact artifact digest**; verify trusted builder identity, canonical source URI/commit, build type, expected parameters. Record *where* verification runs and which compromised step it catches. A signed attestation alone is insufficient, and provenance is not a code-security audit.
- **Build inputs & isolation:** inspect scripts, plugins, compilers, shared caches, user/PR-controlled inputs independently. Verify job isolation, ephemeral/transient workers, cross-branch cache boundaries, separation of signing keys/secrets from untrusted build steps. State the actually achieved assurance level (even SLSA Build L3 doesn't eliminate insider, upstream-dependency, or platform risks).
- **SBOM (e.g. CycloneDX):** attach per shipped artifact + platform, keeping build-only deps, bundled runtime libs, native SDKs, editor plugins, launchers, backend services distinct (record identity, version, digest, source, relationship, owner). Verify completeness and vulnerability reachability separately — an SBOM is an inventory, not a clean bill of health.

## 5. Mod, Workshop, file-ingestion boundaries
- Classify user/third-party content strictly by **import and execution permission**: pure data assets · sandboxed scripts · native binaries · editor-only tools. Bind reviews to an immutable content version; reassess on material updates.
- Don't assume platform hosting implies review or sandboxing (e.g. Steam Workshop offers ready-to-use and curated models; delivery ≠ runtime isolation).
- For archives, maps, saves, textures, manifests: validate actual magic/format (never extension, MIME type, or compressed download size alone), extract inside an **isolated staging directory**, reject path traversal / symlink escapes / protected-file overwrites after canonicalization, pin parser versions (triage parser crashes with ASan/UBSan via [research-rigor](../research-rigor/SKILL.md)), enforce **expanded-byte size, file-count, nesting-depth, time budgets**.

## 6. Report five separate conclusions
Deliver: artifact/build/channel/platform · producer + source revision · build + release authorities · expected verification policy · observed checks · affected boundary · compatibility alternatives · recovery owner · unresolved scope. State these five independently: (1) signature validity, (2) authorized publication, (3) freshness, (4) compatibility, (5) runtime safety.

Broader non-game supply-chain checklist + CLI (dependency pinning, lockfiles, typosquatting, container digests): [supply-chain-security.md](../cloud-security/references/supply-chain-security.md), [supply_chain_auditor.py](../cloud-security/scripts/supply_chain_auditor.py), [cloud-security](../cloud-security/SKILL.md).

## Constraints
- Operate **only** on authorized repositories, CI configs, artifacts, updaters, or mod packages; if scope is unclear, ask.
- Don't silently disable metadata expiry, signature, or freshness verification as an operational workaround for expired caches or skewed clocks.
- Don't conflate TUF/SLSA example references with the target's actual chosen spec version, or treat an SBOM, code signature, or Steam Workshop host URL as proof of safe runtime behavior.
- Keep suspected rollback/freeze observations separate from compromise attribution; grade disputed claims with [research-rigor](../research-rigor/SKILL.md).
