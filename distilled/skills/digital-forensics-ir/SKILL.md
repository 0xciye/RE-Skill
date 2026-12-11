---
name: digital-forensics-ir
description: "Conduct PICERL incident response, chain-of-custody collection, timeline/log normalization (SPL/KQL/EQL/Sigma), SOC alert triage, MITRE ATT&CK threat hunting, CTI/STIX/MISP intelligence production (Diamond/ACH/Admiralty/TLP 2.0), and disk/EVTX/USB-HID/stego/signal artifact forensics. Route file-level malware triage and YARA to malware-analysis."
---

# Digital Forensics, Incident Response, Logging, and CTI

Preserve/inspect disk, log, OS, peripheral, media artifacts under chain-of-custody, run PICERL response + threat hunts, engineer verifiable SIEM/Sigma queries, publish calibrated threat intel.

**Use when:** IR workflow (PICERL: ransomware, phishing, breach, BEC, account/cloud/supply-chain), volatile-first collection, chain of custody, super-timeline; parsing/normalizing logs (ECS, syslog, auth, web, EVTX), hunting, SOC triage, SPL/KQL/EQL/Sigma, shift reports; CTI (PIRs, refang/defang/dedup IoCs, STIX 2.1/MISP, Diamond, Kill Chain, ACH, Admiralty, TLP 2.0, UNC clustering); disk/VM/container/git/browser/DB/Windows artifacts, USB/HID, hardware signals, PDFs, stego.
**Route:** suspicious binary/script/doc triage, YARA, Volatility 3 → [malware-analysis](../malware-analysis/SKILL.md) · PCAP carving/TLS/Suricata → [network-recon-osint](../network-recon-osint/SKILL.md) · deep RE of recovered exe → [reverse-engineering](../reverse-engineering/SKILL.md) · kernel pool/ETW/callback → [windows-kernel](../windows-kernel/SKILL.md) · Linux memory imaging (LiME/AVML)/container/userns → [linux-platform-security](../linux-platform-security/SKILL.md) · OT/ICS (safety over evidence) → [ot-ics-security](../ot-ics-security/SKILL.md) · purple-team scoring → [secops-purple-grc](../secops-purple-grc/SKILL.md) · disputed claims → [research-rigor](../research-rigor/SKILL.md).

## 1. Preserve integrity & run PICERL
1. **Order of volatility & immutability:** do **not** reboot a compromised host before authorized volatile capture (RAM, processes, sockets, logged-on users). Hash every artifact immediately (SHA-256), record collector/UTC/source/custodian, analyze **read-only copies** (`mount -o loop,ro image.dd /mnt/evidence`).
2. **PICERL:** Preparation (access/comms/playbooks) → Identification (confirm TP, initial vector, patient zero, blast radius, severity) → Containment (short-term isolation/VLAN quarantine, cred/session revocation before long-term block) → Eradication (remove persistence, rotate keys, patch root cause) → Recovery (verified pre-infection backups or gold rebuild, phased restore, heightened monitoring) → Lessons (full UTC timeline, RCA, detection/hardening backlog).
3. Helpers (`--help`/`--demo` first; demo output ≠ live): [evidence_collector.py](scripts/evidence_collector.py), [timeline_builder.py](scripts/timeline_builder.py).

## 2. Inspect disk/OS/app/peripheral/media artifacts
Start: `file`, `sha256sum`, `exiftool`, `binwalk`, filtered `strings -a -n 8`, magic bytes (OggS, RIFF, %PDF, GCDE G-code). Deep walkthroughs [references/ctf-forensics/](references/ctf-forensics/):
- **Disk/VM/containers/archives:** Sleuth Kit `fls -r -d`/`icat` (FAT16 `0xE5` deleted, NTFS `$J`/ADS `:` invisible to dir), testdisk/kpartx (deleted partitions), e2fsck/`debugfs lsdel` (ext2 orphaned inodes), BTRFS subvolumes, APFS snapshots, ZFS, RAID-5 missing disk (`a^b`), OVA (`tar xf`)/VMDK (`7z x`), TrueCrypt/VeraCrypt (`cryptsetup open --type tcrypt`), corrupted ZIP filename lengths (LFH off 26, CD off 28), legacy ZipCrypto `bkcrack` known-plaintext (≥12 known bytes incl. 8 contiguous; `-C enc.zip -c cipher -P plain.zip -p plain` → `-k k1 k2 k3 -D unlocked.zip`). Docker: `docker save` layers + `docker history --no-trunc` keep deleted files/build secrets. Cloud: object versioning (`list-object-versions`). Volatility fails on raw RAM → string carving, `gdb -c core`, raw-RGB scan in GIMP.
- **Windows triage** (KAPE order: PS history → Amcache → MFT → registry hives):
  - EVTX IDs: 1001 (bugcheck), 1102 (log cleared), 4720 (acct created), 4781 (renamed); RDP 21 (logon), 24 (disconnect), 1149 (auth w/ source IP).
  - Sysmon EIDs: 1 (proc create+cmdline+hashes), 3 (net connect), 7 (image load), 8 (CreateRemoteThread), 10 (ProcessAccess — LSASS reads), 11 (FileCreate), 22 (DNS), 25 (ProcessTampering/hollowing); ransomware recovery-inhibition (ATT&CK T1490): `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit /set {default} recoveryenabled No`.
  - **Logs cleared → pivot to:** NTFS USN `$J`, SAM hive key `last_modified`, ConsoleHost_history.txt, Defender MPLog, Prefetch, profile-dir creation times.
  - Persistence/creds: WMI OBJECTS.DATA (FilterToConsumerBindings / CommandLineEventConsumer), SAM+SYSTEM offline (impacket → `hashcat -m 1000`), Recycle Bin `$R`.
- **Linux/Git/DBs/browsers:** auth.log, shell histories, auditd/journal, exposed `.git` / squash-orphaned blobs (`git fsck --unreachable --no-reflogs`), SQLite edit-history/WAL (Firefox places.sqlite; Chromium DPAPI AES-GCM Login Data), KeePass v4 (Argon2 keepass2john fork).
- **Specialized format mechanics** (WinZip AES 0x9901, CRIU checkpoints, FTK AD1 v4 & NTFS Dedup, RAR5 STM ADS CVE-2025-8088 & CryptnetUrlCache, KAPE/Prefetch MAM/SRUDB.dat/DPAPI/RDP8bmp/.NET MDMP, EVTX+PCAPng AD Shadow Credentials/S4U2Proxy/DCSync) → [references/field-edge-cases.md](references/field-edge-cases.md).
- **Peripherals/hardware/stego:** 8-byte USB HID keyboard reports (byte 0 modifier, byte 2 keycode), relative mouse deltas (skip pen lifts, cumsum), Bluetooth RFCOMM, 24-byte Linux `struct input_event` (`type==1,value==1`); VGA/HDMI/DP, Saleae UART, I2C, Flipper `.sub`, DPA power traces; images (zsteg, steghide, bitplanes 0–2, PNG IHDR height/CRC & post-IEND overlays, unused PLTE/JPEG DQT LSB, 2D FFT), PDF (pdfinfo, pdftotext, `mutool clean -d`, unreferenced objects, metadata), audio/video (ffprobe secondary streams, sox spectrogram & track-inversion diff, reversed audio, DTMF multimon-ng, frame XOR/max accumulation). Bitcoin peel chains: `mempool.space/api/tx/<TXID>` (follow larger non-round change output).

## 3. Logs, SOC triage, hunt & detections
- Normalize logs (timestamps UTC, note skew), detect baseline deviations: [log_parser.py](scripts/log_parser.py), [anomaly_detector.py](scripts/anomaly_detector.py).
- Every hunt = **falsifiable hypothesis** (actor/TTP → ATT&CK ID → telemetry source → expected artifacts → benign FPs → query → outcome). Translate via **Sigma** + Splunk SPL/Sentinel KQL/Elastic EQL ([log-analysis.md](references/log-analysis.md)); verify telemetry health so silent ingest drops aren't read as "no hits".
- SOC queue/metrics: [alert_triager.py](scripts/alert_triager.py), [report_generator.py](scripts/report_generator.py).
- Hunt scripts: [ioc_extractor.py](scripts/ioc_extractor.py), [mitre_mapper.py](scripts/mitre_mapper.py) *(contract: limited ATT&CK v14 subset, no `--actor`; `--attack-version` = Navigator metadata only — supply external technique IDs via `--input`)*.

## 4. Calibrated CTI
Anchor to the 6-stage cycle (Direction/PIR → Collection → Processing → Analysis → Dissemination → Feedback); match format to audience (tactical IoCs, operational TTPs, strategic BLUF):
1. Extract/refang/normalize/dedup, drop RFC 1918/doc noise, export via [cti_processor.py](scripts/cti_processor.py). Preserve contract: `extraction_confidence` = pattern only, `maliciousness_confidence` null until vetted, `detection_readiness` needs-review, MISP `to_ids` false until reviewed.
2. Layered models: **Diamond** (adversary, capability, infrastructure, victim + meta), **Kill Chain** (earliest detection phase), **MITRE ATT&CK**, **ACH** (score by how strongly evidence *disconfirms*).
3. Separate source trust from assessment confidence: **Admiralty** (reliability A–F × credibility 1–6), estimative-probability words, low/med/high confidence with drivers/gaps, **TLP 2.0** (RED/AMBER+STRICT/AMBER/GREEN/CLEAR).
4. **Attribution discipline:** cluster into UNC-style activity groups on durable TTPs before naming a public actor; keep technical vs actor vs sponsor separate; account for shared tooling/false flags; expire stale feeds, exclude CDNs/sinkholes before blocking.

## Constraints
- Authorized hosts/images/logs/reports only; confirm approval before containment that alters live production.
- Never mount forensic images read-write, run macros inside recovered docs (reimplement byte transforms in Python), or auto-push unvetted CTI to production blocking.
- Defang hostile indicators (hxxp://, [.]) in prose, mark TLP 2.0, keep extraction_confidence separate from maliciousness_confidence.
- Mark every generated SPL/KQL/EQL/Sigma rule `unverified` until validated vs the SIEM + positive/negative fixtures; never equate cleared/missing logs or silent ingest with absence of activity.
