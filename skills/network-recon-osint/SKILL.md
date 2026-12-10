---
name: network-recon-osint
description: "Run passive OSINT (DNS, subdomains, CT/WHOIS/ASN, Shodan/Censys, Wayback, usernames, media/EXIF geolocation, Snowflake IDs), port/banner/config/dependency scanning with CVSS v3.1 scoring, PCAP traffic dissection, and Suricata/Snort 3/Zeek IDS or firewall audits. Route binary protocol hooking to reverse-engineering."
---

# Network Analysis, Reconnaissance, and OSINT

## Goal

Collect external OSINT and authorized infrastructure inventory, score dependency/configuration vulnerabilities with CVSS v3.1, dissect PCAP traffic (including covert channels and Windows auth traces), and draft verifiable IDS/firewall rules.

## When to use

- Passive reconnaissance and OSINT: DNS records (`TXT`, `CNAME`, `MX`, `NS`), WHOIS/ASN, certificate transparency, passive subdomain discovery, Wayback Machine, Shodan/Censys exposure checks, GitHub metadata, username correlation, media EXIF, reverse-image / geolocation investigation, or Snowflake ID decoding.
- Active host/service discovery (`nmap -sV`), banner verification, dependency CVE auditing, single-host service config checks (`nginx`, `sshd`, `Dockerfile`), and CVSS v3.1 base scoring.
- PCAP / `pcapng` network traffic inspection, repair, object carving, beaconing checks, TLS decryption (via keylog or weak cert), covert-channel detection, or Suricata / Snort 3 / Zeek rule and firewall configuration review.
- **Route elsewhere:** full-scope penetration test orchestration & dynamic exploitation → [pentest](../pentest/SKILL.md); HTTP/API vulnerability testing → [web-security](../web-security/SKILL.md); correlating wire frames with compiled binary hooks/parsers → [reverse-engineering](../reverse-engineering/SKILL.md); TLS cipher/handshake cryptanalysis & RSA factoring → [crypto-attacks](../crypto-attacks/SKILL.md); host/disk/EVTX/log forensics, IR, and CTI/STIX production → [digital-forensics-ir](../digital-forensics-ir/SKILL.md); industrial Modbus/DNP3/S7comm/OPC-UA captures → [ot-ics-security](../ot-ics-security/SKILL.md); shared-NAT anti-cheat ban attribution → [anti-cheat](../anti-cheat/SKILL.md).

## Instructions

### 1. Choose mode and respect contact boundaries

Declare `offline` (local PCAP/config/image/manifest), `passive` (public third-party lookups — zero direct packets to target), or `authorized-active` (explicit written target list & rate cap). If scope for active scans (`nmap`, brute-force DNS, zone transfer `AXFR`/`IXFR`) is unclear, ask before sending traffic. Never assume a port number identifies the real service — always inspect the actual banner/probe response.

### 2. Passive recon & OSINT

- **Domain, DNS & internet inventory:** query `dig +short -t txt|cname|mx <domain>`, `whois <domain>`, historical/reverse WHOIS, IP/ASN, Wayback CDX (`web.archive.org`), Shodan (`hostname:<d>`, `fingerprint:<ssh_fp>`), Censys, and Tor Relay Search (40-hex SHA-1 fingerprint). On authorized DNS servers only, test `dig axfr @<ns> <domain>` or `IXFR=0`; note DNSSEC `NSEC` walking when auditing zone enumeration exposure.
- **Public accounts, docs & artifacts:**
  - *X/Twitter:* persistent `https://x.com/i/user/<id>` survives renames; Snowflake timestamp `(id >> 22) + 1288834974657` = Unix ms. (Do not rely on defunct Nitter mirrors.)
  - *BlueSky:* unauthenticated `public.api.bsky.app/xrpc/app.bsky.feed.{searchPosts,getAuthorFeed}` and `app.bsky.actor.searchActors`.
  - *Usernames:* cross-check with `WebBreacher/WhatsMyName` dataset (`whatsmyname.app` is browser-only — expect platform false positives and verify each hit manually). Check GitHub issues/PRs/commits via `gh api`, and inspect public Google Docs/Sheets exports (`/export?format=csv`, `/htmlview`) when in scope.
  - *Unicode homoglyphs:* visually identical Cyrillic/Greek/Math codepoints mixed with ASCII in posts/handles can hide data or spoof identities — dump `[hex(ord(c)) for c in s]`.
- **Media metadata & geolocation:** run `exiftool`, `pdfinfo`, and `mediainfo` (note platforms like X strip EXIF). For geolocation, isolate and reverse-search **cropped** distinctive landmarks (Google Lens, TinEye, Yandex), flip mirrored/reflected text horizontally, inspect driving side/road signs/scripts, infrastructure maps (OpenRailwayMap, OpenInfraMap, Overpass Turbo), Street View matching, MGRS (`4V FH 246 677`), and Google Plus Codes (`XXXX+XXX`).
- **Helper scripts & refs** (inspect `--help` / `--demo` first; keep flags within active mode):
  - [subdomain_enum.py](scripts/subdomain_enum.py) (`--domain <d> --passive-only --output results.json`)
  - [dns_recon.py](scripts/dns_recon.py) (`--domain <d> --output dns_report.json`)
  - [tech_fingerprint.py](scripts/tech_fingerprint.py) (`--url <url> --output tech_report.json`)
  - Deep OSINT guides (`social-media.md`, `geolocation-and-media.md`, `web-and-dns.md`, `tools-mcp.md`): [references/ctf-osint/](references/ctf-osint/) and [01-recon-osint](references/recon-osint.md).
- **Windows client/tunnel quirks** (`OpenVPN 2.7` IPv6 pull-filters, threaded `socket.connect_ex` sweeps, headless `aardwolf` slow-path `xrdp` bitmaps, Windows `SSH_ASKPASS` `.cmd` exit codes): [references/field-edge-cases.md](references/field-edge-cases.md).

### 3. Vulnerability hygiene, config auditing & CVSS scoring

- Scan project dependencies offline/from lockfiles and separate *listed CVE* from *reachable exposure*: [dependency_auditor.py](scripts/dependency_auditor.py) (`--project-dir <dir> --format json --output audit.json`, or `--requirements`).
- Audit standalone service configs before deployment (`nginx`, `sshd`, `dockerfile`): [config_auditor.py](scripts/config_auditor.py) (`--type <t> --config <path>`). (For full cloud/K8s/Terraform IaC, route to [cloud-security](../cloud-security/SKILL.md).)
- Compute deterministic CVSS v3.1 scores strictly from verified vector metrics (supplement with EPSS/KEV for remediation priority): [cvss_calculator.py](scripts/cvss_calculator.py) (`--vector "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`).

### 4. PCAP dissection, covert channels & IDS/firewall review

1. If a capture is truncated or fails to open, repair a **copy** with `pcapfix -d corrupted.pcap`.
2. Summarize protocol hierarchy, top talkers, DNS/HTTP, and periodic beaconing first using [pcap_analyzer.py](scripts/pcap_analyzer.py) (`--file capture.pcap --dns --http --top-talkers 20`, `--detect-beaconing`) or `tshark -r cap.pcap -q -z io,phs -z conv,ip`.
3. Carve & decrypt artifacts:
   - Export transferred files immediately: `tshark -r cap.pcap --export-objects http,./out_http` (also `smb`, `tftp`, `imf`). For corrupted binary TFTP `netascii` transfers, reverse `b'\r\n' → b'\n'` and `b'\r\x00' → b'\r'`.
   - Decrypt TLS via `SSLKEYLOGFILE` or an authorized/recovered private key (`tshark -o tls.keylog_file:keys.log`); if a matching process coredump exists, the 48-byte TLS master secret may sit adjacent to the handshake session ID (see `network.md`).
   - Extract Windows/enterprise auth artifacts when investigating intrusions/CTFs: NTLMv2 (`NTLMSSP_AUTH` challenge + `NTProofStr` + blob), SMB3 decryption, LSARPC RID recycling (`dcerpc.cn_bind_to_str contains lsarpc`), and MS-SNTP Timeroasting (`ntp && ip.src == <DC_IP>`, `hashcat -m 31300`).
4. Inspect covert channels when standard streams look benign: inter-packet interval deltas (bimodal latency encoding bits), anomalous 6-bit TCP flag combinations, DNS subdomain/trailing-byte tunneling (`dnscat2` hex/base32 labels with 9-byte header), ICMP payload rotation or ping timing, and mDNS TXT side-channels.
5. **IDS & firewall auditing:** draft Suricata / Snort 3 signatures (pin protocol keywords, `flow:established,to_server`, `fast_pattern`, specific `content`/`pcre`, explicit `sid`/`rev`) or Zeek scripts using templates in [08-network-security](references/network-security.md). Mark all newly authored rules `unverified` until tested against positive PCAPs and benign baseline traffic. Audit firewall rulesets for `any→any`, internet-exposed management ports, shadowed rules, missing egress controls, and disabled logging.

Deep PCAP references (`network.md`, `network-advanced.md`): [../digital-forensics-ir/references/ctf-forensics/](../digital-forensics-ir/references/ctf-forensics/).

## Examples

- **Input:** "Triage `office_egress.pcapng` for suspected DNS tunneling or beaconing and draft a Suricata rule."
  **Output:** Runs in `offline` mode. Executes `pcap_analyzer.py --file office_egress.pcapng --dns --top-talkers 20 --detect-beaconing` and `tshark` summary, checks high-entropy/long subdomain labels, record types (`TXT`/`NULL`/`CNAME`), NXDOMAIN ratios, and regular inter-packet intervals, separates benign telemetry/CDN lookups from anomalies, extracts defanged suspicious domains, emits a scoped Suricata rule labeled `unverified pending replay against benign + target PCAPs`, and hands off any extracted payload to [malware-analysis](../malware-analysis/SKILL.md).
- **Input:** "Passive-only recon on `example.org` — list exposed DNS records, subdomains, and TLS cert history without touching their hosts."
  **Output:** Stays strictly in `passive` mode (no `nmap`, no `ffuf`, no `AXFR`, no direct HTTP fetch). Runs `dns_recon.py` (resolver queries) and `subdomain_enum.py --domain example.org --passive-only`, checks CT logs/WHOIS/ASN/Shodan metadata if available, records collection timestamp and coverage limits, and reports unverified passive candidates separately from confirmed live hosts.

## Constraints

- Operate **only** within explicitly authorized scope and declare `offline` / `passive` / `authorized-active`; never launch active scans, brute-force subdomain sweeps, or `AXFR`/`IXFR` requests against unauthorized domains or hosts.
- Do not present passive OSINT, username string matches, Shodan cache snapshots, or banner-based CVE hits as confirmed live identity or exploitable flaws without independent verification.
- Never deploy generated Suricata, Snort 3, Zeek, or firewall changes as verified without testing against both positive captures and clean baseline traffic.
- Respect privacy and legal limits during OSINT: use only lawful public sources within scope and redact personal data irrelevant to the objective.
