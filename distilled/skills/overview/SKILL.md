---
name: overview
description: "Route a security, reverse-engineering, cracking, CTF, or game-security request to the single best skill in skills/ and companion MCP server based on target artifact and deliverable. Use when selecting among skills or starting an unclassified task."
---

# Skill Library Router

**Goal:** Pick the minimal set of domain skills + MCP servers for the target artifact and deliverable; avoid bulk-loading context.

**Use when:** request spans domains or names only an artifact with no clear workflow (if one row below fits, load it directly), or when mapping a local RE tool to its MCP server in [MCP-CATALOG.md](../../MCP-CATALOG.md).

## Procedure

1. Identify **target object** (binary, VM-protected PE, license/keygen, driver, memory dump, APK/IPA, PCAP, disk/log, web app/API, cloud/IaC, LLM/MCP, OT/ICS, PCIe/IOMMU, telemetry, game build, CI pipeline, CTF, disputed claim) and **deliverable** (triage, keygen/solver, vuln report, PoC, decryptor, YARA/IoCs, SDK dump, arch review, detector eval).
2. Confirm authorization for any active/live/non-offline action; ask if scope unclear.
3. Load **one** primary skill:

| Target / task | Primary | Common add-on |
|---|---|---|
| General cross-platform RE: disasm/decompile/unpack/protocols/diffs/input-to-sink | reverse-engineering | cracking, binary-exploitation, research-rigor |
| Cracking, license/activation, keygen, patching (measured loop) | cracking | cracking-license-re, reverse-engineering, skill-learner |
| Deep cracking: honeypot filter, env-token capture, custom VM devirt, bijective inverses | cracking-license-re | cracking, reverse-engineering, crypto-attacks |
| Commercial VM protectors (VMProtect, Themida/WinLicense, Code Virtualizer, Enigma) | vm-protector-re | reverse-engineering, cracking, research-rigor |
| Analyst-directed anti-AI/anti-RE hardening: evidence poison/decoys, drifting values, analyzer-OOM exhaustion traps, cross-artifact entanglement, runtime anti-debug shields | anti-agent-hardening | reverse-engineering, cracking-license-re, vm-protector-re |
| Native memory-corruption → PoC (stack/heap/fmtstr/ROP/seccomp) | binary-exploitation | reverse-engineering, linux-platform-security, windows-kernel |
| Weak embedded crypto / RNG ID & breaking | crypto-attacks | reverse-engineering, anti-cheat |
| Suspicious sample/script/doc triage, sandbox, YARA, IoCs, Volatility 3 | malware-analysis | reverse-engineering, crypto-attacks, digital-forensics-ir |
| Timed CTF orchestration, difficulty triage, misc, writeups | ctf-workflow | matching domain skill |
| Multi-stage web/API/network/full-app bug hunt | pentest | web-security, network-recon-osint, reverse-engineering |
| Web/API vulns, JWT/OAuth, SSRF, smuggling, PATT sheets | web-security | pentest, crypto-attacks, network-recon-osint |
| Passive OSINT, DNS/subdomain, port/CVSS, PCAP carving | network-recon-osint | pentest, web-security, digital-forensics-ir |
| IR, disk/log/timeline DFIR, threat hunting, SIGMA, STIX/MISP | digital-forensics-ir | malware-analysis, network-recon-osint, secops-purple-grc |
| Cloud IAM, K8s, Terraform/Docker IaC, generic CI/CD, SBOM/Sigstore | cloud-security | pentest, linux-platform-security, game-supply-chain-security |
| ATT&CK emulation, purple-team scoring, host hardening, GRC | secops-purple-grc | digital-forensics-ir, cloud-security, research-rigor |
| LLM prompt injection, RAG/agent/MCP, jailbreaks, ML pickle supply chain | ai-llm-security | web-security, cloud-security, pentest |
| OT/ICS SCADA protocols + Purdue segmentation | ot-ics-security | network-recon-osint, reverse-engineering, pentest |
| Windows drivers, IOCTLs, callbacks, ETW, Segment Heap, DSE/PG/VBS/HVCI, EFI | windows-kernel | dma-attack, reverse-engineering, research-rigor |
| PCIe DMA vs host capture, IOMMU/KDP/DMAR/IVRS, ACS | dma-attack | windows-kernel, research-rigor |
| Layered anti-cheat, AI-aimbot telemetry/ML, HID signals, rollout | anti-cheat | windows-kernel, dma-attack, game-server-security |
| Cross-layer cheat taxonomy, YOLO/TensorRT, driver comm, KMBox/HID, HWID spoof | game-hacking | graphics-api, game-engine, windows-kernel, dma-attack |
| Unreal/Unity(IL2CPP/Mono)/Source/Godot internals + SDK extraction | game-engine | reverse-engineering, game-server-security, graphics-api |
| D3D 9/11/12, DXGI, OpenGL, Vulkan hooks, ImGui, W2S, capture/OBS | graphics-api | game-hacking, game-engine |
| Multiplayer authority, RPC/authz, sessions, economy/IAP, clocks, ordering, replay | game-server-security | game-engine, anti-cheat, research-rigor |
| Build pipelines, SteamPipe, TUF, SLSA, SBOM, mods, file ingestion | game-supply-chain-security | cloud-security, game-server-security |
| Native Linux/SteamOS/Wine-Proton/WSL, caps, userns, seccomp, LSM | linux-platform-security | reverse-engineering, graphics-api, binary-exploitation |
| Android APK/DEX/JNI/Zygisk/eBPF, iOS IPA, HarmonyOS, attestation | mobile-security | game-engine, game-server-security, reverse-engineering |
| Disputed claims, citation checks, detector calibration, ASan/UBSan/TSan triage | research-rigor | domain skill supplying the technical contract |
| Post-task distillation of wins/dead-ends/pruning | skill-learner | owning domain skill |

4. Add **research-rigor** whenever output drives a consequential decision, vendor claim, detector eval, or attribution dispute.
5. Add a 2nd domain skill only when it owns a boundary dominating part of the artifact.
6. Driving a local RE tool via MCP → check [MCP-CATALOG.md](../../MCP-CATALOG.md).
7. Progressive disclosure: load nested `scripts/`/`references/`/`playbooks/` only when the active skill links them.

## Don't
- Bulk-load multiple domain skills or nested catalogs up front.
- Force a security audit onto ordinary graphics/engine/library questions.
- Construct nonexistent local paths; verify presence or link an immutable upstream revision.
- Treat collection membership, stars, or generated summaries as proof of tool safety/effectiveness.
