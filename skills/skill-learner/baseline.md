# Skill Library Baseline (`RE-Skill/skills/`)

Snapshot taken `2026-12-10` across all **29 skills** in `RE-Skill/skills/` after full English normalization, removal of `_distilled/`, self-contained `MCP-CATALOG.md` wiring, and progressive-disclosure distillation.

Validation gate: `python RE-Skill/skills/skill-learner/scripts/validate_skills.py` -> `skills=29`, `links_checked=566`, `warnings=0`, `errors=0`, `max_desc_jaccard=0.153`.

| Skill | `SKILL.md` lines | `SKILL.md` bytes | Subfiles | Exclusion in `description` | Notes / Offloads |
|---|---:|---:|---:|---|---|
| `ai-llm-security` | 73 | 10,871 | 5 | yes | OWASP LLM Top 10, MITRE ATLAS, static pickle scan, Keras/weight attacks |
| `anti-cheat` | 91 | 12,626 | 1 | yes | 23 ML replay features & RFC network claims in `references/ml-features-and-network-claims.md` |
| `binary-exploitation` | 89 | 9,689 | 72 | yes | Narrow heap/kernel/QEMU edge cases in `references/field-edge-cases.md` |
| `cloud-security` | 71 | 11,075 | 5 | yes | AWS/Azure/GCP IAM, Docker/K8s, IaC, CI/CD, SBOM, Sigstore/`cosign` |
| `cracking` | 52 | 6,924 | 9 | yes | <= 100L hard cap; 6 playbooks each <= 40L; clean `metrics.jsonl` |
| `cracking-license-re` | 54 | 7,225 | 1 | yes | Honeypot filtering, env-token capture, custom VM devirt, bijective inverses |
| `crypto-attacks` | 85 | 9,983 | 23 | yes | Specialized CTF/cryptanalysis recipes in `references/advanced-cryptanalysis.md` |
| `ctf-workflow` | 69 | 12,275 | 17 | yes | CTFd/browser dispatch, 3-strike stop-loss, misc toolboxes, writeups |
| `digital-forensics-ir` | 68 | 12,320 | 25 | yes | Specialized archive/AD/Windows/CRIU formats in `references/field-edge-cases.md` |
| `dma-attack` | 78 | 13,091 | 1 | yes | Bit-level PCIe/IOMMU/ACS tables in `references/pcie-iommu-ref.md` |
| `game-engine` | 79 | 10,227 | 0 | yes | Single owner of Unreal, Unity (IL2CPP/Mono), Source/Source 2, Godot SDKs |
| `game-hacking` | 83 | 11,864 | 1 | yes | YOLO/TensorRT lab workflow & KMBox/HID wire specs in `references/ai-aimbot-and-hid-specs.md` |
| `game-server-security` | 79 | 11,006 | 0 | yes | Multiplayer authority, RPC/economy authz, clocks, ordering, replay |
| `game-supply-chain-security` | 77 | 9,499 | 0 | yes | Game CI/CD, SteamPipe, TUF, SLSA, SBOM, mod/archive ingestion |
| `graphics-api` | 98 | 11,342 | 0 | yes | Single owner of D3D9-12/DXGI/OpenGL/Vulkan hooks, ImGui, W2S, OBS backends |
| `linux-platform-security` | 72 | 11,098 | 0 | yes | Native Linux, SteamOS/Proton, namespaces, capabilities, seccomp, LSMs |
| `malware-analysis` | 81 | 10,049 | 36 | yes | Reuses PE triage from `reverse-engineering`; YARA, IoCs, Volatility 3 |
| `mobile-security` | 92 | 14,484 | 19 | yes | Multi-ABI/Flutter/MAUI/Android notes in `references/android/runtime-and-dfir-notes.md` |
| `network-recon-osint` | 72 | 10,282 | 14 | yes | Client/tunnel quirks in `references/field-edge-cases.md` |
| `ot-ics-security` | 78 | 9,893 | 2 | yes | Passive-first Purdue L0-L5, Modbus/S7comm/DNP3/OPC-UA, IEC 62443 |
| `overview` | 75 | 9,312 | 0 | yes | 29-skill router + [MCP-CATALOG.md](../../MCP-CATALOG.md) |
| `pentest` | 84 | 10,579 | 1 | yes | Windows/AD/MSSQL/C2 field patterns in `references/windows-ad-c2-patterns.md` |
| `research-rigor` | 83 | 9,832 | 5 | yes | 4-layer reasoning model, claim ledgers, calibration, sanitizer triage |
| `reverse-engineering` | 80 | 14,801 | 62 | yes | Core cross-platform RE; edge cases in `references/field-edge-cases.md` |
| `secops-purple-grc` | 66 | 10,304 | 9 | yes | ATT&CK purple-team scoring, host CIS hardening, NIST/ISO/SOC2/PCI crosswalks |
| `skill-learner` | 81 | 7,809 | 3 | yes | <= 120L hard cap; 4 acceptance gates; `validate_skills.py` |
| `vm-protector-re` | 74 | 11,168 | 11 | yes | VMProtect 2/3, Themida/WinLicense 2/3, Code Virtualizer, Enigma |
| `web-security` | 75 | 11,447 | 94 | yes | Offline PATT index + 15 CVE/parser notes in `references/field-edge-cases.md` |
| `windows-kernel` | 82 | 13,152 | 0 | yes | Single owner of Segment Heap, callbacks, ETW, BYOVD, DSE/HVCI/EPT |
