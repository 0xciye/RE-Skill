# RE-Skill

Self-contained, distilled library of **29 reverse-engineering, cracking, exploitation, offensive/defensive security, CTF, and game-security skills** for AI coding agents.

Every skill enforces progressive disclosure (`SKILL.md` <= 100 lines, deep catalogs and CLI tools in `references/`, `playbooks/`, and `scripts/`), single-owner boundaries (zero cross-skill duplication), and automated structural/link/asset validation.

## Layout

```text
RE-Skill/
├── README.md
├── CHANGELOG.md
├── MCP-CATALOG.md               Companion RE MCP server catalog (IDA, Ghidra, BN, r2, x64dbg, Frida, ILSpy)
└── skills/
    ├── overview/                ★ Entry router across all 29 skills
    ├── research-rigor/          4-layer reasoning, claim ledgers, detector calibration, sanitizers
    ├── skill-learner/           Post-task distillation rules, baseline, and validate_skills.py
    │
    ├── reverse-engineering/     Cross-platform static/dynamic RE, unpacking, diffing, input-to-sink
    ├── cracking/                Measured cracking & license-check loop + 6 playbooks
    ├── cracking-license-re/     Honeypot filtering, env-token capture, custom VM devirt, inverses
    ├── vm-protector-re/         Commercial VM protectors (VMProtect, Themida/WinLicense, Enigma)
    ├── binary-exploitation/     Memory corruption, ROP, heap, kernel & seccomp PoCs
    ├── crypto-attacks/          Embedded cipher ID, cryptanalysis, padding/RSA/ECC/lattice attacks
    ├── malware-analysis/        Suspicious sample triage, YARA, IoCs, Volatility 3
    ├── mobile-security/         Android APK/DEX/JNI/Frida/Zygisk/eBPF, iOS IPA, attestation
    ├── ctf-workflow/            Timed CTF dispatch, 3-strike stop-loss, misc toolboxes, writeups
    │
    ├── anti-cheat/              Layered AC architecture, behavioral/ML telemetry, staged rollout
    ├── game-hacking/            Cross-layer cheat threat modeling, covert driver comms, HID/CV
    ├── game-engine/             Unreal, Unity (IL2CPP/Mono), Source/Source 2, Godot internals
    ├── graphics-api/            D3D9-12/DXGI/OpenGL/Vulkan hooks, ImGui, W2S, capture surfaces
    ├── game-server-security/    Multiplayer authority, RPC/economy authz, clocks, replay
    ├── game-supply-chain-security/ Game CI/CD, SteamPipe, TUF, SLSA, SBOM, mod ingestion
    ├── windows-kernel/          Drivers, IOCTLs, callbacks, ETW, Segment Heap, DSE/HVCI/EPT
    ├── dma-attack/              PCIe DMA vs host capture, IOMMU/DMAR/IVRS, ACS
    ├── linux-platform-security/ Linux, SteamOS/Proton, namespaces, capabilities, seccomp, LSMs
    │
    ├── pentest/                 Target-agnostic end-to-end pentest & AD/C2 field patterns
    ├── web-security/            Web/API/GraphQL/JWT/SSRF/XSS/deser/smuggling + offline PATT sheets
    ├── network-recon-osint/     Passive OSINT, DNS/port/CVSS triage, PCAP carving, IDS rules
    ├── digital-forensics-ir/    PICERL IR, log/Sigma hunting, STIX/MISP CTI, disk/EVTX forensics
    ├── cloud-security/          AWS/Azure/GCP IAM, Docker/K8s, Terraform IaC, CI/CD, Sigstore
    ├── secops-purple-grc/       ATT&CK purple-team validation, CIS hardening, NIST/ISO/SOC2 GRC
    ├── ai-llm-security/         OWASP LLM Top 10, MITRE ATLAS, RAG/MCP agents, pickle/weight attacks
    └── ot-ics-security/         Purdue L0-L5, passive Modbus/S7comm/DNP3/OPC-UA, IEC 62443
```

## Quick Start

1. Point your agent's skill directory at `skills/` (or symlink individual `skills/<name>/` folders).
2. Route unclassified tasks through [skills/overview/SKILL.md](skills/overview/SKILL.md) to load **one** primary domain skill.
3. Wire local reverse-engineering tools via MCP using [MCP-CATALOG.md](MCP-CATALOG.md).
4. Validate format, relative links, referenced assets, Python syntax, and description overlap after any edit:

```bash
python skills/skill-learner/scripts/validate_skills.py
```

## Scope & Authorization

All skills, scripts, and references in this repository are strictly for **authorized** security assessments, reverse engineering of owned/licensed software, isolated lab research, CTF/crackme training, and defensive engineering.
