---
name: overview
description: "Route a security, reverse-engineering, cracking, CTF, or game-security request to the single best skill in RE-Skill/skills and companion MCP server based on target artifact and desired deliverable. Use when selecting among multiple skills or starting an unclassified task."
---

# Skill Library Router

## Goal

Select the minimal set of domain skills, bundled skill scripts/references, and companion RE MCP servers needed for the target artifact and deliverable without loading redundant context.

## When to use

- The request spans multiple domains or names only an artifact without a clear primary workflow (if a single domain row below clearly fits, load it directly).
- Mapping a local RE tool to its companion MCP server in [MCP-CATALOG.md](../../MCP-CATALOG.md).

## Instructions

1. Identify two things before loading any domain skill:
   - **Target object:** binary, VM-protected executable, license/keygen target, driver, memory dump, APK/IPA, packet capture, disk/log timeline, web app/API, cloud/K8s/IaC, LLM/MCP app, OT/ICS traffic, PCIe/IOMMU state, telemetry log, game build, CI pipeline, CTF challenge, or disputed claim.
   - **Deliverable:** triage, keygen/solver, vulnerability report, PoC, decryptor, YARA/IoCs, SDK dump, architecture review, or detector evaluation.
2. Confirm explicit authorization when a task involves active testing, live debugging, or non-offline inspection; if scope is unclear, ask before running tools.
3. Load **one** primary skill from the table below.

| Target object or task | Primary skill | Common add-on skill |
|---|---|---|
| General cross-platform reverse engineering: disasm, decompile, unpack, protocols, diffs, input-to-sink | [reverse-engineering](../reverse-engineering/SKILL.md) | `cracking`, `binary-exploitation`, `research-rigor` |
| Cross-platform cracking, license/activation checks, keygen, patching (measured distill loop) | [cracking](../cracking/SKILL.md) | `cracking-license-re`, `reverse-engineering`, `skill-learner` |
| Deep cracking primitives: honeypot filtering, env-token capture, custom VM devirt, bijective inverses | [cracking-license-re](../cracking-license-re/SKILL.md) | `cracking`, `reverse-engineering`, `crypto-attacks` |
| Commercial VM-based protectors (VMProtect 2/3, Themida/WinLicense 2/3, Code Virtualizer, Enigma) | [vm-protector-re](../vm-protector-re/SKILL.md) | `reverse-engineering`, `cracking`, `research-rigor` |
| Turning native memory corruption into a PoC (stack/heap/fmtstr/ROP/seccomp) | [binary-exploitation](../binary-exploitation/SKILL.md) | `reverse-engineering`, `linux-platform-security`, `windows-kernel` |
| Identifying or breaking weak embedded cryptography and RNGs | [crypto-attacks](../crypto-attacks/SKILL.md) | `reverse-engineering`, `anti-cheat` |
| Suspicious sample/script/doc triage, sandbox reports, YARA, IoCs, Volatility 3 | [malware-analysis](../malware-analysis/SKILL.md) | `reverse-engineering`, `crypto-attacks`, `digital-forensics-ir` |
| Timed CTF orchestration, difficulty triage, misc challenges, and writeup format | [ctf-workflow](../ctf-workflow/SKILL.md) | matching domain skill (`web-security`, `reverse-engineering`, `binary-exploitation`, `crypto-attacks`) |
| Multi-stage web, API, network, or full-app bug hunt | [pentest](../pentest/SKILL.md) | `web-security`, `network-recon-osint`, `reverse-engineering`, `research-rigor` |
| Web app, REST/GraphQL/WS API vulns, JWT/OAuth, SSRF, smuggling, PATT sheets | [web-security](../web-security/SKILL.md) | `pentest`, `crypto-attacks`, `network-recon-osint` |
| Passive OSINT, DNS/subdomain recon, port/CVSS triage, and PCAP carving | [network-recon-osint](../network-recon-osint/SKILL.md) | `pentest`, `web-security`, `digital-forensics-ir` |
| Incident response, disk/log/timeline DFIR, threat hunting, SIGMA, STIX/MISP CTI | [digital-forensics-ir](../digital-forensics-ir/SKILL.md) | `malware-analysis`, `network-recon-osint`, `secops-purple-grc` |
| AWS/Azure/GCP IAM, Kubernetes, Terraform/Docker IaC, generic CI/CD, SBOM/Sigstore | [cloud-security](../cloud-security/SKILL.md) | `pentest`, `linux-platform-security`, `game-supply-chain-security` |
| ATT&CK adversary emulation, purple-team scoring, host hardening, GRC compliance | [secops-purple-grc](../secops-purple-grc/SKILL.md) | `digital-forensics-ir`, `cloud-security`, `research-rigor` |
| LLM prompt injection, RAG/agent/MCP security, jailbreaks, ML pickle supply chain | [ai-llm-security](../ai-llm-security/SKILL.md) | `web-security`, `cloud-security`, `pentest` |
| OT/ICS SCADA protocols (Modbus, S7comm, DNP3) and Purdue-model segmentation | [ot-ics-security](../ot-ics-security/SKILL.md) | `network-recon-osint`, `reverse-engineering`, `pentest` |
| Windows drivers, IOCTLs, callbacks, ETW, Segment Heap pools, DSE/PG/VBS/HVCI/WHP, EFI | [windows-kernel](../windows-kernel/SKILL.md) | `dma-attack`, `reverse-engineering`, `research-rigor` |
| PCIe DMA vs host-mediated capture (USB bridges, LeechCore, WinPmem), IOMMU/KDP/DMAR/IVRS, ACS | [dma-attack](../dma-attack/SKILL.md) | `windows-kernel`, `research-rigor` |
| Layered anti-cheat architecture, AI-aimbot telemetry/ML, HID signals, input provenance, rollout | [anti-cheat](../anti-cheat/SKILL.md) | `windows-kernel`, `dma-attack`, `game-server-security`, `research-rigor` |
| Cross-layer game-cheat taxonomy, YOLO/TensorRT pipeline, driver comm, KMBox/HID, HWID/stack spoof | [game-hacking](../game-hacking/SKILL.md) | narrow surface skill (`graphics-api`, `game-engine`, `windows-kernel`, `dma-attack`) |
| Unreal, Unity (IL2CPP/Mono), Source/Source 2, or Godot internals and SDK extraction | [game-engine](../game-engine/SKILL.md) | `reverse-engineering`, `game-server-security`, `graphics-api` |
| Direct3D 9/11/12, DXGI, OpenGL, or Vulkan hooks, ImGui, W2S, shader/depth state, screenshot/OBS paths | [graphics-api](../graphics-api/SKILL.md) | `game-hacking`, `game-engine` |
| Multiplayer authority, RPC/object authz, sessions, economy/purchases, clocks, ordering, replay | [game-server-security](../game-server-security/SKILL.md) | `game-engine`, `anti-cheat`, `research-rigor` |
| Build pipelines, SteamPipe release authority, TUF updates, SLSA provenance, SBOMs, mods, file ingestion | [game-supply-chain-security](../game-supply-chain-security/SKILL.md) | `cloud-security`, `game-server-security`, `research-rigor` |
| Native Linux, SteamOS/Steam Deck, Wine/Proton, WSL/WSL2, capabilities, userns, seccomp, LSMs | [linux-platform-security](../linux-platform-security/SKILL.md) | `reverse-engineering`, `graphics-api`, `binary-exploitation` |
| Android APK/DEX/smali/JNI/Zygisk/root/eBPF, iOS IPA/ObjC/Logos, HarmonyOS `.abc`, attestation | [mobile-security](../mobile-security/SKILL.md) | `game-engine`, `game-server-security`, `reverse-engineering` |
| Disputed claims, citation reconciliation, detector metrics/calibration, ASan/UBSan/TSan triage | [research-rigor](../research-rigor/SKILL.md) | domain skill supplying the technical contract |
| Post-task distillation of reusable wins, dead ends, poisoning traps, or skill pruning | [skill-learner](../skill-learner/SKILL.md) | owning domain skill being updated |

4. Add [research-rigor](../research-rigor/SKILL.md) whenever the output supports a consequential decision, product/vendor claim, detector evaluation, or attribution dispute.
5. Add a second domain skill only when a boundary owned by that skill dominates part of the artifact.
6. If driving a local RE tool via MCP (IDA Pro, Ghidra, Binary Ninja, radare2, x64dbg, Frida, or ILSpy), check [MCP-CATALOG.md](../../MCP-CATALOG.md) for server capabilities and wiring.
7. Follow progressive disclosure: load nested `scripts/`, `references/`, or `playbooks/` only when linked by the active domain skill.

## Examples

- **Input:** "Check whether this signed Windows `.sys` file exposes an arbitrary physical memory IOCTL and estimate whether HVCI stops it."
  **Output:** Load `windows-kernel` (primary: driver surface, IOCTL review, HVCI W->X vs data boundary) + `reverse-engineering` (add-on: disassemble dispatch routine and trace IOCTL input to sink) + `ida-pro-mcp` or `GhidraMCP`.
- **Input:** "Unpack a VMProtect 3.x Windows PE64 binary and recover its deterministic license key."
  **Output:** Load `vm-protector-re` (primary: DIE triage, ScyllaHide unpacking, handler/trace lifting) + `cracking` (add-on: measured solve loop, native verification, playbook distillation).
- **Input:** "Audit our staging REST + WebSocket backend and accompanying desktop Electron client before launch."
  **Output:** Load `pentest` (primary: end-to-end scope, recon, API/WS dynamic tests, report) + `web-security` (HTTP/WS checks) + `reverse-engineering` (unpack `app.asar` and extract client endpoints/secrets).

## Constraints

- Do not bulk-load multiple domain skills or nested `references/` catalogs up front; rely on progressive disclosure.
- Do not force a security audit onto ordinary graphics programming, engine usage, or library lookup questions.
- Do not construct nonexistent local `wiki/`, `description/`, or `archive/` paths; verify local presence first and link immutable upstream revisions otherwise.
- Do not treat collection membership, repo star counts, or generated summaries as proof of tool safety, compatibility, or effectiveness.
