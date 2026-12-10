---
name: digital-forensics-ir
description: "Conduct PICERL incident response, chain-of-custody collection, timeline/log normalization (SPL/KQL/EQL/Sigma), SOC alert triage, MITRE ATT&CK threat hunting, CTI/STIX/MISP intelligence production (Diamond/ACH/Admiralty/TLP 2.0), and disk/EVTX/USB-HID/stego/signal artifact forensics. Route file-level malware triage and YARA to malware-analysis."
---

# Digital Forensics, Incident Response, Logging, and CTI

## Goal

Preserve and inspect disk, log, OS, peripheral, and media artifacts under chain-of-custody discipline, execute structured PICERL response and threat hunts, engineer verifiable SIEM/Sigma queries, and publish calibrated threat intelligence.

## When to use

- Running an incident-response workflow (PICERL playbooks: ransomware, phishing, breach, BEC, account/cloud/supply-chain compromise), volatile-first collection, chain of custody, or super-timeline construction.
- Parsing/normalizing logs (ECS, syslog, auth, web access, EVTX), hunting anomalies, triaging SOC alert queues, writing SPL/KQL/EQL or Sigma/correlation rules, and building shift reports.
- Producing threat intelligence (PIRs, refang/defang/dedup IoCs, STIX 2.1 / MISP export, Diamond Model, Kill Chain, ACH, Admiralty source grading, TLP 2.0 marking, UNC-first campaign clustering).
- Inspecting forensic disk/VM/container/git/browser/database/Windows artifacts, USB/HID peripheral captures, hardware signals, PDFs, or steganography (including DFIR CTFs).
- **Route elsewhere:** static/dynamic triage of a suspicious binary/script/doc, YARA authoring, and Windows Volatility 3 memory commands → [malware-analysis](../malware-analysis/SKILL.md); PCAP carving, TLS decryption, and Suricata/Zeek IDS rules → [network-recon-osint](../network-recon-osint/SKILL.md); deep reverse engineering of recovered executables → [reverse-engineering](../reverse-engineering/SKILL.md); Windows kernel pool/ETW/callback internals → [windows-kernel](../windows-kernel/SKILL.md); Linux memory imaging (`LiME`/`AVML`) and container/userns boundaries → [linux-platform-security](../linux-platform-security/SKILL.md); OT/ICS incidents (where physical safety overrides evidence preservation) → [ot-ics-security](../ot-ics-security/SKILL.md); purple-team coverage scoring → [secops-purple-grc](../secops-purple-grc/SKILL.md); disputed claims → [research-rigor](../research-rigor/SKILL.md).

## Instructions

### 1. Preserve integrity & run PICERL (live/enterprise IR)

1. **Order of volatility & immutability:** do **not** reboot a compromised host before authorized volatile capture (RAM image, processes, sockets, logged-on users). Hash every artifact immediately (SHA-256), record collector/UTC timestamp/source/custodian, and analyze **read-only copies** (`mount -o loop,ro image.dd /mnt/evidence`).
2. Follow **PICERL**: **P**reparation (access, comms, playbooks) → **I**dentification (confirm true positive, initial vector, patient zero, blast radius, severity) → **C**ontainment (short-term network isolation/VLAN quarantine, credential/session revocation, before long-term blocking) → **E**radication (remove persistence, rotate keys, patch root cause) → **R**ecovery (verified pre-infection backups or gold-image rebuild, phased restore, heightened monitoring) → **L**essons Learned (full UTC timeline, RCA, detection/hardening backlog).
3. Helper scripts (inspect `--help` / `--demo` first; never treat demo/simulated output as live):
   - [evidence_collector.py](scripts/evidence_collector.py) · [timeline_builder.py](scripts/timeline_builder.py) (`--logs <dir> --output timeline.csv`, supports `--format html --start --end`).

### 2. Inspect disk, OS, application, peripheral & media artifacts

Start with `file`, `sha256sum`, `exiftool`, `binwalk`, filtered `strings -a -n 8`, and magic bytes (`OggS`, `RIFF`, `%PDF`, `GCDE` binary G-code). Route by artifact (deep walkthroughs in [references/ctf-forensics/](references/ctf-forensics/)):
- **Disk, VM, containers & archives** (`disk-and-memory.md`, `disk-advanced.md`, `disk-recovery.md`): Sleuth Kit `fls -r -d` / `icat` (FAT16 `0xE5` deleted entries, NTFS `$J` / Alternate Data Streams `:` invisible to `dir`), `testdisk`/`kpartx` (deleted partitions), `e2fsck`/`debugfs lsdel` (ext2 orphaned inodes), BTRFS subvolumes (`mount -o subvol=...`), APFS snapshots, ZFS, RAID-5 missing disk (`a ^ b`), OVA (`tar xf`) / VMDK (`7z x`), TrueCrypt/VeraCrypt (`cryptsetup open --type tcrypt`), corrupted ZIP filename lengths (LFH offset `26`, CD offset `28`). Docker: `docker save` layers + `docker history --no-trunc` keep deleted files/build secrets. Cloud buckets: check object versioning (`list-object-versions`). When Volatility fails on a raw RAM dump, try string carving, GDB on coredumps (`gdb -c core`), or visual raw-RGB scan in GIMP.
- **Windows triage** (`windows.md`; KAPE order: PowerShell history -> Amcache -> MFT -> registry hives):
  - Key EVTX IDs: `1001` (bugcheck/reboot), `1102` (audit log cleared), `4720` (account created), `4781` (renamed); RDP `21` (logon), `24` (disconnect), `1149` (auth w/ source IP).
  - **When EVTX logs are cleared, pivot to:** NTFS USN Journal (`$J`), SAM hive key `last_modified` timestamps, `ConsoleHost_history.txt`, Windows Defender `MPLog`, Prefetch, and profile-dir creation timestamps.
  - Persistence & creds: WMI `OBJECTS.DATA` (`PyWMIPersistenceFinder.py` — check `FilterToConsumerBindings` / `CommandLineEventConsumer`), SAM+SYSTEM offline dump (`impacket` -> `hashcat -m 1000`), Recycle Bin `$R` files.
- **Linux, Git, DBs & browsers** (`linux-forensics.md`): `auth.log`, shell histories, `auditd`/journal, exposed `.git` / squash-orphaned blobs (`git fsck --unreachable --no-reflogs`), SQLite edit-history/WAL (`places.sqlite` for Firefox; DPAPI-protected AES-GCM `Login Data` for Chromium), KeePass v4 (use Argon2-capable `keepass2john` fork).
- **Specialized format & artifact mechanics** (WinZip AES `0x9901`, offline CRIU checkpoints, FTK AD1 v4 & NTFS Dedup, RAR5 `STM` ADS `CVE-2025-8088` & `CryptnetUrlCache`, KAPE/Prefetch `MAM`/`SRUDB.dat`/DPAPI/`RDP8bmp`/`.NET` MDMP, missing Chromium extensions, EVTX+PCAPng AD Shadow Credentials/S4U2Proxy/DCSync): [references/field-edge-cases.md](references/field-edge-cases.md).
- **Peripherals, hardware & stego** (`peripheral-capture.md`, `signals-and-hardware.md`, `steganography.md`, `stego-image.md`, `stego-advanced.md`, `stego-advanced-2.md`, `3d-printing.md`): 8-byte USB HID keyboard reports (byte `0` modifier, byte `2` keycode), relative mouse deltas (skip pen lifts, cumsum), Bluetooth RFCOMM, 24-byte Linux `struct input_event` (`type==1, value==1`); VGA/HDMI/DisplayPort, Saleae UART, I2C, Flipper `.sub`, DPA power traces; images (`zsteg`, `steghide`, bitplanes 0–2, PNG IHDR height/CRC & post-IEND overlays, unused PLTE/JPEG DQT LSB, 2D FFT), PDF (`pdfinfo`, `pdftotext`, `mutool clean -d`, unreferenced objects, metadata), audio/video (`ffprobe` secondary streams, `sox` spectrogram & track-inversion diff, reversed audio, DTMF `multimon-ng`, frame XOR/max accumulation). Bitcoin peel chains: trace via `mempool.space/api/tx/<TXID>` (typically follow the larger non-round change output).

### 3. Parse logs, triage SOC alerts, hunt & write detections

- Normalize disparate logs (timestamps strictly UTC, note clock skew) and detect baseline deviations using [log_parser.py](scripts/log_parser.py) (`--input <file> --format auto --output parsed.json`) and [anomaly_detector.py](scripts/anomaly_detector.py) (for JSON keyset outlier grouping and `wevtutil` UTF-16LE / EVTX+PCAPng AD triage notes, see [references/field-edge-cases.md](references/field-edge-cases.md)).
- Structure every threat hunt as a **falsifiable hypothesis** (actor/TTP → ATT&CK ID → required telemetry source → expected artifacts → benign false positives → query → outcome). Translate cross-platform detections using **Sigma** plus backend-specific Splunk SPL / Sentinel KQL / Elastic EQL templates in [12-log-analysis](references/log-analysis.md) (verify telemetry source health so silent ingest drops aren't read as "no hits").
- SOC queue triage & shift metrics: [alert_triager.py](scripts/alert_triager.py) · [report_generator.py](scripts/report_generator.py).
- Threat-hunting scripts: [ioc_extractor.py](scripts/ioc_extractor.py) · [mitre_mapper.py](scripts/mitre_mapper.py) *(note contract: bundled mapper is a limited legacy **ATT&CK v14 subset** with no `--actor` lookup; `--attack-version` changes Navigator metadata only — supply externally sourced technique IDs via `--input`)*.

### 4. Produce calibrated threat intelligence (CTI)

Anchor outputs to the 6-stage intelligence cycle (`Direction/PIR → Collection → Processing → Analysis → Dissemination → Feedback`) and match format to audience (tactical IoCs/detections, operational TTPs/campaigns, strategic brief with BLUF):
1. Extract, refang, normalize, deduplicate, drop RFC 1918/documentation noise, and export using [cti_processor.py](scripts/cti_processor.py) (`--input report.txt --stix iocs_stix.json --misp event.json --tlp AMBER --source-score B2`). Preserve its contract: `extraction_confidence` is pattern recognition only, `maliciousness_confidence` stays `null` until independently vetted, `detection_readiness` is `needs-review`, and MISP `to_ids` stays `false` until reviewed.
2. Apply layered analytic models: **Diamond Model** (adversary, capability, infrastructure, victim + meta-features), **Cyber Kill Chain** (note earliest detection phase), **MITRE ATT&CK**, and **Analysis of Competing Hypotheses (ACH)** (score evidence by how strongly it *disconfirms* hypotheses).
3. Separate source trust from assessment confidence: **Admiralty/NATO code** (source reliability `A`–`F` × credibility `1`–`6`), calibrated **words of estimative probability**, low/medium/high confidence with stated drivers/gaps, and **TLP 2.0** marking (`RED` / `AMBER+STRICT` / `AMBER` / `GREEN` / `CLEAR`).
4. **Attribution discipline:** cluster into unnamed activity groups (`UNC`-style) on durable TTPs before naming a public actor; keep *technical* vs *actor* vs *sponsor* attribution separate; account for shared tooling and false flags; expire stale feeds and exclude CDNs/sinkholes before blocking.

## Examples

- **Input:** "Windows `Security.evtx` shows Event ID `1102` (cleared) after a suspected RDP intrusion — reconstruct initial access and commands."
  **Output:** Preserves hashes and analyzes read-only copies. Checks `TerminalServices-LocalSessionManager` (EID `21`/`24`) and `RemoteConnectionManager` (EID `1149` for source IP), pivots past cleared Security log to NTFS `$J` USN journal, SAM key timestamps, `ConsoleHost_history.txt`, Defender `MPLog`, Prefetch, Amcache, and WMI `OBJECTS.DATA`, merges into a UTC timeline via `timeline_builder.py`, tags missing intervals explicitly, and outputs containment/eradication actions under PICERL.
- **Input:** "Extract IoCs from this vendor advisory PDF into a STIX 2.1 bundle ready to auto-block on our firewall."
  **Output:** Runs `cti_processor.py --input advisory.txt --stix out.stix.json --tlp <appropriate>` (defanging indicators in prose), flags that extracted candidates carry `maliciousness_confidence: null` / `to_ids: false`, screens out CDN/shared hosting/documentation IPs, attaches Admiralty grading + PIR/TTL decay recommendation, and withholds direct auto-blocking until analyst vetting confirms each indicator.

## Constraints

- Operate **only** on explicitly authorized hosts, disk/memory images, logs, and reports; confirm approval before containment actions that alter live production state.
- Never mount forensic disk images read-write, run macros inside recovered documents (reimplement byte transforms in Python), or auto-push unvetted CTI feeds straight to production blocking.
- Defang external hostile indicators (`hxxp://`, `[.]`) in prose, label sharing scope with TLP 2.0, and keep `extraction_confidence` separate from `maliciousness_confidence`.
- Mark every generated SPL/KQL/EQL/Sigma rule `unverified` until validated against the target SIEM and positive/negative fixtures; never equate cleared/missing logs or silent ingest pipelines with absence of attacker activity.
