---
name: ctf-workflow
description: "Manage timed CTF solving end to end: CTFd API or Playwright navigation, evidence-based difficulty routing with three-strike stop-loss and escalation packets, flag submission gating, similar-writeup search, misc challenges (pyjails, bashjails, esoteric/Unicode/float encodings, RF/SDR IQ, quick Linux privesc), and concise single-script writeups. Route clear category tasks to the matching domain skill."
---

# CTF Challenge Dispatch, Misc Techniques, and Writeups

Triage unclassified CTF challenges under evidence-based stop-loss + submission rules, solve cross-category/misc (jails, encodings, RF/SDR, constraints, quick Linux privesc), retrieve similar writeups when stuck, output concise single-script writeups.

**Use when:** unknown bundle or remote `nc` service, category unclear; list/download/submit on CTFd (API-first) or JS-rendered platforms (Playwright MCP); escalation on a tough timed challenge; misc puzzles (pyjails, bashjails, esoteric/multi-layer encodings, IEEE-754 bytes, invisible Unicode, QR/barcode, audio Morse/DTMF, RF/SDR IQ, toy VMs/Z3, standard Linux privesc); similar-writeup search or writing `writeup.md`.
**Route when category clear:** web/API → [web-security](../web-security/SKILL.md) · native reversing/unpack/VM → [reverse-engineering](../reverse-engineering/SKILL.md) · license/keygen/crackmes → [cracking](../cracking/SKILL.md) · commercial protectors → [vm-protector-re](../vm-protector-re/SKILL.md) · memory corruption/ROP/heap/seccomp → [binary-exploitation](../binary-exploitation/SKILL.md) · crypto/math/RSA/AES/lattice → [crypto-attacks](../crypto-attacks/SKILL.md) · disk/EVTX/stego/hw signals → [digital-forensics-ir](../digital-forensics-ir/SKILL.md) · PCAP/OSINT → [network-recon-osint](../network-recon-osint/SKILL.md) · suspicious scripts/malware/Volatility → [malware-analysis](../malware-analysis/SKILL.md) · ML weights/LoRA/LLM jailbreaks → [ai-llm-security](../ai-llm-security/SKILL.md) · APK/IPA → [mobile-security](../mobile-security/SKILL.md).

## 1. Platform access (authorized event only)
- **CTFd (API-first):** check `GET $CTF_URL/api/v1/` and `/themes/core/`. **Ask the user for their CTFd API token** (never guess/scrape), then `Authorization: Token $CTF_TOKEN` on `/api/v1/challenges` and `/api/v1/challenges/attempt`. Client: [references/ctf-misc/ctfd-navigation.md](references/ctf-misc/ctfd-navigation.md).
- **Non-CTFd/JS-gated:** browser automation (authenticate once, keep session, `browser_find` over full snapshots for one verdict string).
- Bulk tool installer (only if requested): [scripts/install_ctf_tools.sh](scripts/install_ctf_tools.sh).

## 2. Fast triage & evidence-based dispatch
1. `file *`, headers/magic, `checksec` on ELFs, `binwalk` on blobs, fetch URLs, probe `nc` services (raw TCP returning 0 bytes before timeout → one read-only `GET / HTTP/1.0`, inspect inline `<script>`/API-metadata before a browser), read full description/filenames/comments, grep (never `head`-truncate) flag format: `grep -rniE '(flag|ctf|htb|pico)\{' .`.
   - *Hybrid text/binary TCP wrappers:* compare replies with vs without half-close (SHUT_WR) across 1–4-byte magic prefixes (blocking w/o prompt = binary read-to-EOF); probe minimal nonzero header length/version (`1` vs `0`) when failures masked by generic error.
2. Route by artifact: `.pcap(ng)` → network-recon-osint · `.evtx/.dd/.raw/.E01`/images/audio/PDF → digital-forensics-ir · ELF/PE w/ remote crash → binary-exploitation (else reverse-engineering/cracking) · VM-protected → vm-protector-re · `.py/.sage`/number blobs → crypto-attacks · `.safetensors/.pt/.pth/.onnx` → ai-llm-security · `.apk/.ipa` → mobile-security · HTTP URL → web-security · jails/encodings/RF/IQ/logic → §3.
3. **Adaptive difficulty & 3-strike stop-loss** ([difficulty-routing.md](references/difficulty-routing.md); apply manually, no ctf_router.py bundled):
   - Verified simplicity (common_encoding, direct_flag_path, metadata_leak, verified_primitive) overrides organizer labels immediately.
   - Real progress = new verified fact, eliminated hypothesis, working primitive, measured search-space cut, reproducible flag candidate, or narrower exact blocker. Re-wording output / punctuation tweaks / re-running unchanged commands = not progress.
   - **After 3 no-progress actions:** pivot to a 2nd evidence-backed family (check hybrids: Forensics+Crypto, Web+WASM, Web+JWT, OSINT+homoglyphs). Escalating/handing off → compress to ~1k-token **CTF Case File** (Goal/flag format/attempts left, VERIFIED FACTS, ATTACKS TESTED, WORKING PRIMITIVES, REJECTED IDEAS, HYPOTHESES + cheapest next test, EXACT BLOCKER, FILES/SCRIPTS, NEXT TASK) not repetitive logs.
   - **Similar-writeup lookup (recognized public pattern):** query unique strings/errors/fn names — not generic terms — via [scripts/search.py](scripts/search.py) (needs TAVILY_API_KEY; never during live competitions where external search violates rules).

## 3. Misc quick toolbox
Deep scripts/writeups: [references/ctf-misc/](references/ctf-misc/).
- **Encodings & invisible text:** Base64 (`A-Za-z0-9+/=`), Base32 (`A-Z2-7=`), hex, ROT13/ROT18, Atbash, keyboard-shift, numeric CSV ASCII cols, IEEE-754 (`struct.pack('>f'|'<f'|'>d',val)`), UTF-16 endian mojibake (`s.encode('utf-16-be').decode('utf-16-le')`), Unicode Variation Selectors U+E0100–U+E01EF (`chr(ord(c)-0xE0100+16)`), Unicode Tags U+E0000–U+E007F (`chr(ord(c)-0xE0000)`), QR/barcodes (zbarimg; MaxiCode→zxing), nested archives (`7z x` loop, check expanded size first), wasm2wat/wat2wasm, `marshal.load`+`dis.dis`.
- **Sandboxes & jails:**
  - *Python:* MRO/`__subclasses__()`/func_globals chains, walrus `(x:=...)`, no-call/no-quote decorators (`@__import__`), `''.join(...)` w/o `+`, repunit sums for tiny charsets, f-string stored-eval keys, env gadget (PYTHONWARNINGS+BROWSER).
  - *Bash/editors:* `HISTFILE=/path /bin/bash && history`, `bash -v file`, `ctypes.sh` dlcall, rvim (`:version` for +python3/+lua/+ruby).
  - *Node vm2/Lua:* `npm ls vm2` (CVE-2023-37466 via `Promise[@@species]` + `nesting:true`); Lua `os["execute"]`/loadstring aliases.
  - *Custom VM/DSL verifiers:* before fuzzing, diff verifier vs runtime for (a) visited-once memoization across cycles (bump counter to diverge run ≥2), (b) bounds checked before `%size`/mask/`bank*stride+off` wrap, (c) zeroed dry-run vs populated memory, (d) cross-cycle state retention; fetch metadata, verify locally first.
- **Signals, RF/SDR & puzzles:** `cf32` (`np.fromfile(p,dtype=np.complex64)`), `cs16` (int16 reshape(-1,2)), `cu8` (RTL-SDR) — constellation circles=constant freq offset, spirals=drift/gain, try 0/90/180/270° DD carrier-recovery; audio spectrogram (`sox in.wav -n spectrogram ...`), Morse RMS envelope across L/R; DNS `ECS +subnet=`, `IXFR=0`, NSEC walk; Z3 BitVec/boolean SAT; Levenshtein distance oracle (length from "", alphabet from repeats, binary search positions); De Bruijn `B(k,n)`; cookie checkpoint replay & `flask-unsign -d`.
- **CTF Linux privesc** (authorized boxes only): `id` (docker group/docker.sock → root), `sudo -l` (GTFObins + fnmatch `*` wildcard injection), `find / -perm -4000 2>/dev/null` (SUID), getfacl, /etc/passwd GECOS, writable backup cronjobs preserving SUID (`bash -p`), PostgreSQL `COPY ... TO PROGRAM`/`pg_read_file`.

## 4. Gate submissions & concise writeups
- **Flag governor:** match exact declared prefix/format; confirm reproducibility, rule out decoy/metadata via corpus check. ≤10 attempts → independent consistency check first; ≤3 attempts → explicit user approval. Record every rejected flag verbatim; never burn attempts on cosmetic permutations.
- **Writeup** (`writeup-<slug>.md`, template [ctf-writeup.md](references/ctf-writeup.md)): print the verified flag + submit result **before** docs or [skill-learner](../skill-learner/SKILL.md). Format: YAML frontmatter → `## Summary` (1–2 sentences) → `## Solution` (1–3 steps with **one complete runnable solve script** input→flag; omit dead ends unless pivotal) → `## Flag` + truncated proof output, tool versions, zero real creds/private infra.

## Constraints
- Authorized CTF challenges/infra/owned boxes only; follow competition rules (no attacking scoring infra/other teams, no forbidden external lookups during live events).
- Never submit unverified/cosmetic/decoy flags; always request approval when ≤3 attempts remain.
- Never solve third-party CAPTCHAs or scrape CTFd tokens — ask the user for the API token.
- Keep category-specific deep work in the owning skill; for native binary challenges preserve reverse-engineering's no-black-box-oracle, no-blind-guessing, single-script rules.
