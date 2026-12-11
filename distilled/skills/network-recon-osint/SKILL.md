---
name: network-recon-osint
description: "Run passive OSINT (DNS, subdomains, CT/WHOIS/ASN, Shodan/Censys, Wayback, usernames, media/EXIF geolocation, Snowflake IDs), port/banner/config/dependency scanning with CVSS v3.1 scoring, PCAP traffic dissection, and Suricata/Snort 3/Zeek IDS or firewall audits. Route binary protocol hooking to reverse-engineering."
---

# Network Analysis, Reconnaissance, and OSINT

Collect external OSINT + authorized infra inventory, score dependency/config vulns with CVSS v3.1, dissect PCAP traffic (incl. covert channels + Windows auth traces), draft verifiable IDS/firewall rules.

**Use when:** passive recon/OSINT (DNS TXT/CNAME/MX/NS, WHOIS/ASN, CT logs, passive subdomains, Wayback, Shodan/Censys, GitHub metadata, username correlation, EXIF, reverse-image/geolocation, Snowflake ID decode); active discovery (`nmap -sV`), banner verification, dependency CVE audit, single-host config checks (nginx/sshd/Dockerfile), CVSS v3.1; PCAP/pcapng inspection/repair/carving, beaconing, TLS decryption, covert-channel detection, Suricata/Snort 3/Zeek + firewall review.
**Route:** full pentest/exploitation → [pentest](../pentest/SKILL.md) · HTTP/API testing → [web-security](../web-security/SKILL.md) · wire↔binary hooks/parsers → [reverse-engineering](../reverse-engineering/SKILL.md) · TLS cryptanalysis/RSA → [crypto-attacks](../crypto-attacks/SKILL.md) · host/disk/EVTX/log forensics + CTI → [digital-forensics-ir](../digital-forensics-ir/SKILL.md) · Modbus/DNP3/S7comm/OPC-UA → [ot-ics-security](../ot-ics-security/SKILL.md) · shared-NAT ban attribution → [anti-cheat](../anti-cheat/SKILL.md).

## 1. Mode & contact boundaries
Declare `offline` (local PCAP/config/image/manifest), `passive` (public lookups, zero direct packets), or `authorized-active` (written target list + rate cap). Active scans (nmap, brute DNS, AXFR/IXFR) unclear → ask first. Never assume a port number = the real service; inspect the actual banner.

## 2. Passive recon & OSINT
- **Domain/DNS/internet inventory:** `dig +short -t txt|cname|mx`, `whois`, historical/reverse WHOIS, IP/ASN, Wayback CDX, Shodan (`hostname:`, `fingerprint:`), Censys, Tor Relay Search (40-hex SHA-1 fp). Authorized DNS only: `dig axfr @<ns> <domain>` or `IXFR=0`; note DNSSEC NSEC walking.
- **Public accounts/docs/artifacts:**
  - *X/Twitter:* `https://x.com/i/user/<id>` survives renames; Snowflake ts `(id>>22)+1288834974657` = Unix ms.
  - *BlueSky:* unauth `public.api.bsky.app/xrpc/app.bsky.feed.{searchPosts,getAuthorFeed}` + `app.bsky.actor.searchActors`.
  - *Usernames:* WhatsMyName dataset (browser-only — verify each hit; expect false positives). GitHub issues/PRs/commits via `gh api`; public Google Docs/Sheets exports (`/export?format=csv`, `/htmlview`) when in scope.
  - *Unicode homoglyphs:* Cyrillic/Greek/Math codepoints mixed with ASCII hide data/spoof identity — dump `[hex(ord(c)) for c in s]`.
- **Media/geolocation:** `exiftool`, `pdfinfo`, `mediainfo` (X strips EXIF). Geolocation: reverse-search **cropped** landmarks (Lens, TinEye, Yandex), flip mirrored text, driving side/road signs/scripts, infrastructure maps (OpenRailwayMap, OpenInfraMap, Overpass Turbo), Street View, MGRS (`4V FH 246 677`), Plus Codes (`XXXX+XXX`).
- **Helpers** (`--help`/`--demo` first; keep flags within mode): [subdomain_enum.py](scripts/subdomain_enum.py), [dns_recon.py](scripts/dns_recon.py), [tech_fingerprint.py](scripts/tech_fingerprint.py). Deep guides: [references/ctf-osint/](references/ctf-osint/), [recon-osint.md](references/recon-osint.md).
- **Windows client/tunnel quirks** (OpenVPN 2.7 IPv6 pull-filters, threaded `socket.connect_ex` sweeps, aardwolf xrdp bitmaps, SSH_ASKPASS .cmd exit codes) → [references/field-edge-cases.md](references/field-edge-cases.md).

## 3. Vuln hygiene, config audit & CVSS
- Scan deps offline/from lockfiles; separate *listed CVE* from *reachable exposure*: [dependency_auditor.py](scripts/dependency_auditor.py).
- Audit standalone configs (nginx/sshd/dockerfile): [config_auditor.py](scripts/config_auditor.py). (Full cloud/K8s/Terraform → [cloud-security](../cloud-security/SKILL.md).)
- Deterministic CVSS v3.1 from verified vector metrics (+ EPSS/KEV for priority): [cvss_calculator.py](scripts/cvss_calculator.py) (`--vector "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`).

## 4. PCAP dissection, covert channels & IDS/firewall
1. Truncated/won't open → repair a **copy** with `pcapfix -d`.
2. Summarize protocol hierarchy, top talkers, DNS/HTTP, periodic beaconing first: [pcap_analyzer.py](scripts/pcap_analyzer.py) (`--dns --http --top-talkers 20 --detect-beaconing`) or `tshark -r cap -q -z io,phs -z conv,ip`.
3. Carve & decrypt:
   - Export files: `tshark -r cap --export-objects http,./out` (also smb, tftp, imf). Corrupted TFTP netascii: reverse `\r\n → \n`, `\r\x00 → \r`.
   - Decrypt TLS via SSLKEYLOGFILE or authorized/recovered key (`tshark -o tls.keylog_file:keys.log`); matching coredump → 48-byte TLS master secret may sit adjacent to the handshake session ID.
   - Windows/enterprise auth: NTLMv2 (NTLMSSP_AUTH + NTProofStr + blob), SMB3 decryption, LSARPC RID recycling (`dcerpc.cn_bind_to_str contains lsarpc`), MS-SNTP Timeroasting (`ntp && ip.src==<DC>`, `hashcat -m 31300`).
4. Covert channels when streams look benign: inter-packet interval deltas (bimodal latency bits), anomalous 6-bit TCP flag combos, DNS subdomain/trailing-byte tunneling (dnscat2 hex/base32 labels, 9-byte header), ICMP payload rotation/ping timing, mDNS TXT side-channels.
5. **IDS & firewall:** draft Suricata/Snort 3 sigs (pin protocol keywords, `flow:established,to_server`, `fast_pattern`, specific content/pcre, explicit sid/rev) or Zeek ([network-security.md](references/network-security.md)). Mark new rules `unverified` until tested vs positive PCAPs + benign baseline. Audit firewall for any→any, exposed mgmt ports, shadowed rules, missing egress, disabled logging.

Deep PCAP refs: [../digital-forensics-ir/references/ctf-forensics/](../digital-forensics-ir/references/ctf-forensics/).

## Constraints
- Authorized scope only; declare offline/passive/authorized-active; never active-scan/brute-sweep/AXFR/IXFR unauthorized domains or hosts.
- Don't present passive OSINT, username matches, Shodan cache, or banner CVE hits as confirmed live identity/exploitable flaws without independent verification.
- Never deploy generated Suricata/Snort 3/Zeek/firewall changes as verified without testing vs positive + clean baseline traffic.
- Respect privacy/legal limits: lawful public sources within scope; redact irrelevant personal data.
