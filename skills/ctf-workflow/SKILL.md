---
name: ctf-workflow
description: "Manage timed CTF solving end to end: CTFd API or Playwright navigation, evidence-based difficulty routing with three-strike stop-loss and escalation packets, flag submission gating, similar-writeup search, misc challenges (pyjails, bashjails, esoteric/Unicode/float encodings, RF/SDR IQ, quick Linux privesc), and concise single-script writeups. Route clear category tasks to the matching domain skill."
---

# CTF Challenge Dispatch, Misc Techniques, and Writeups

## Goal

Triage unclassified CTF challenges rapidly under evidence-based stop-loss and submission rules, solve cross-category/misc challenges (jails, encodings, RF/SDR, constraints, quick Linux privesc), retrieve similar past writeups when stuck, and output concise single-script submission writeups.

## When to use

- Starting an unknown CTF challenge bundle or remote `nc` service where the dominant category is not yet clear.
- Listing, downloading, or submitting flags on **CTFd** (API-first) or JS-rendered CTF platforms (Playwright MCP).
- Managing escalation/pivoting on a tough timed challenge (3-strike no-progress stop-loss, compressed case-file packet, attempt-limited flag submission governor).
- Solving **misc** puzzles: Python jails (`pyjails`), restricted Bash (`bashjails`), esoteric/multi-layer encodings, IEEE-754 float bytes, invisible Unicode stego, QR/barcodes, audio Morse/DTMF, RF/SDR IQ captures, toy VMs/Z3 SAT gates, or standard CTF Linux privilege escalation.
- Searching similar historical CTF writeups or writing a standardized competition `writeup.md`.
- **Route immediately when the category is clear:** web/API -> [web-security](../web-security/SKILL.md) · native binary reversing/unpack/VM -> [reverse-engineering](../reverse-engineering/SKILL.md) · license/keygen/crackmes -> [cracking](../cracking/SKILL.md) · commercial VM protectors -> [vm-protector-re](../vm-protector-re/SKILL.md) · memory corruption/ROP/heap/seccomp -> [binary-exploitation](../binary-exploitation/SKILL.md) · crypto/math/RSA/AES/lattice -> [crypto-attacks](../crypto-attacks/SKILL.md) · disk/EVTX/stego/hardware signals -> [digital-forensics-ir](../digital-forensics-ir/SKILL.md) · PCAP/OSINT -> [network-recon-osint](../network-recon-osint/SKILL.md) · suspicious scripts/malware/Volatility 3 -> [malware-analysis](../malware-analysis/SKILL.md) · ML weights/LoRA/LLM jailbreaks -> [ai-llm-security](../ai-llm-security/SKILL.md) · Android APK/iOS IPA -> [mobile-security](../mobile-security/SKILL.md).

## Instructions

### 1. Platform access (optional, authorized event only)

- **CTFd (API-first — faster than browser):** check `GET $CTF_URL/api/v1/` and `/themes/core/`. **Ask the user for their CTFd API token** (never guess/scrape creds), then use `Authorization: Token $CTF_TOKEN` on `/api/v1/challenges` and `/api/v1/challenges/attempt`. Full Python client: [references/ctf-misc/ctfd-navigation.md](references/ctf-misc/ctfd-navigation.md).
- **Non-CTFd / JS-gated UI:** drive with browser automation (authenticate once, keep session, use `browser_find` instead of full snapshots when verifying one verdict string).
- Bulk local CTF tool installer (only run if requested/needed on Linux/macOS): [scripts/install_ctf_tools.sh](scripts/install_ctf_tools.sh).

### 2. Fast triage & evidence-based dispatch

1. Run `file *`, inspect headers/magic, `checksec` on ELFs, `binwalk` on blobs, fetch listed URLs, probe interactive services via `nc` (if a raw TCP `host:port` returns 0 bytes before timeout, send one read-only `GET / HTTP/1.0` and inspect inline `<script>` / API-metadata endpoints before spinning up a browser), read full challenge description/filenames/comments, and grep (never blindly truncate with `head`) for the declared flag format: `grep -rniE '(flag|ctf|htb|pico)\{' .`.
   - *Hybrid text/binary TCP wrappers:* compare replies with vs without half-close (`SHUT_WR`) across 1–4-byte magic prefixes (blocking with no prompt indicates binary read-to-EOF mode), and probe minimal nonzero header length/version fields (`1` vs `0`) when failures are masked behind a generic error.
2. Route to the dominant skill by artifact: `.pcap`/`.pcapng` -> `network-recon-osint` · `.evtx`/`.dd`/`.raw`/`.E01`/images/audio/PDF -> `digital-forensics-ir` · ELF/PE with remote interactive crash -> `binary-exploitation` (else `reverse-engineering` or `cracking`) · VM-protected PE/ELF -> `vm-protector-re` · `.py`/`.sage`/number blobs -> `crypto-attacks` · `.safetensors`/`.pt`/`.pth`/`.onnx` -> `ai-llm-security` · `.apk`/`.ipa` -> `mobile-security` · HTTP URL/web stack -> `web-security` · jails/encodings/RF/IQ/logic puzzles -> Step 3 below.
3. **Adaptive difficulty & 3-strike stop-loss** (full vocabulary in [difficulty-routing.md](references/difficulty-routing.md); apply rules manually since `ctf_router.py` is not bundled here):
   - Verified simplicity (`common_encoding`, `direct_flag_path`, `metadata_leak`, `verified_primitive`) overrides organizer point/difficulty labels immediately.
   - Real progress = new verified fact, eliminated plausible hypothesis, working primitive, measured search-space cut, reproducible flag candidate, or narrower exact blocker. Re-wording the same output, tweaking punctuation without mechanism, or re-running an unchanged command is **not** progress.
   - **After 3 consecutive no-progress actions:** pivot to a second evidence-backed attack family (check multi-category hybrids: Forensics+Crypto, Web+WASM, Web+JWT, OSINT+homoglyphs). If escalating tiers or handing off to a fresh context, compress state to a ~1,000-token **CTF Case File** (`Goal/flag format/attempts left`, `VERIFIED FACTS`, `ATTACKS TESTED`, `WORKING PRIMITIVES`, `REJECTED IDEAS`, `CURRENT HYPOTHESES + cheapest next test`, `EXACT BLOCKER`, `FILES/SCRIPTS`, `NEXT TASK`) instead of pasting repetitive logs.
   - **Similar-writeup lookup (when stuck on a recognized public pattern):** query unique strings/error text/function names — not generic terms like `"XSS"` — via [scripts/search.py](scripts/search.py) (requires `TAVILY_API_KEY`; never use during live active competitions where external search violates rules).

### 3. Misc challenge quick toolbox

Deep scripts/writeups live in [references/ctf-misc/](references/ctf-misc/):
- **Encodings & invisible text** (`encodings.md`, `encodings-advanced.md`): Base64 (`A-Za-z0-9+/=`), Base32 (`A-Z2-7=`), hex, ROT13/ROT18 (ROT13 letters + ROT5 digits), Atbash, keyboard-shift, numeric CSV ASCII columns, IEEE-754 float bytes (`struct.pack('>f'|'<f'|'>d', val)`), **UTF-16 endian mojibake** (`s.encode('utf-16-be').decode('utf-16-le')`), **Unicode Variation Selectors** `U+E0100–U+E01EF` (`chr(ord(c) - 0xE0100 + 16)`), **Unicode Tags** `U+E0000–U+E007F` (URL `%F3%A0%80`/`%F3%A0%81`; `chr(ord(c) - 0xE0000)`), QR/barcodes (`zbarimg`; MaxiCode → `zxing`), nested archives (`7z x` loop checking expanded size first), `wasm2wat`/`wat2wasm`, `marshal.load` + `dis.dis`.
- **Sandboxes & jails** (`pyjails.md`, `bashjails.md`, `games-and-vms*.md`):
  - *Python:* MRO/`__subclasses__()`/`func_globals` chains, walrus `(x := ...)`, no-call/no-quote decorators (`@__import__`), `''.join(...)` without `+`, repunit sums (`1`, `11`, ...) for tiny charsets, f-string stored-eval keys, Python env gadget (`PYTHONWARNINGS` + `BROWSER`).
  - *Bash / editors:* `HISTFILE=/path /bin/bash && history`, `bash -v file`, `ctypes.sh` `dlcall`, `rvim` (`:version` for `+python3`/`+lua`/`+ruby`).
  - *Node `vm2` / Lua:* always check `npm ls vm2` (CVE-2023-37466 via `Promise[@@species]` with `nesting: true`); Lua `os["execute"]` / `loadstring` aliases.
  - *Custom VM/DSL verifiers:* before fuzzing, diff verifier vs runtime for (a) visited-once call memoization across loops/cycles (bump persistent counter to diverge on run `≥ 2`), (b) bounds checked before `% size`/mask/`bank*stride+off` wrap, (c) zeroed dry-run vs populated memory, and (d) cross-cycle state retention; fetch live metadata and verify locally first.
- **Signals, RF/SDR & puzzles** (`audio.md`, `rf-sdr.md`, `dns.md`): `cf32` (`np.fromfile(p, dtype=np.complex64)`), `cs16` (`int16.reshape(-1, 2)`), `cu8` (RTL-SDR raw) — constellation circles = constant freq offset, spirals = drift/gain, try `0/90/180/270°` DD carrier-recovery rotations; audio spectrogram (`sox in.wav -n spectrogram -x 2048 -y 1025 -o spec.png`), Morse RMS envelope ratio across L/R channels; DNS `ECS +subnet=`, `IXFR=0`, `NSEC` walk; **Z3** `BitVec` / boolean gate-network SAT solving; Levenshtein distance oracle (length from `""`, alphabet from repeats, binary search positions); De Bruijn sequence `B(k, n)`; cookie checkpoint replay & `flask-unsign -d`.
- **CTF Linux privilege escalation** (`linux-privesc.md`; authorized lab/CTF boxes only): `id` (`docker` group / `docker.sock` mount → root), `sudo -l` (check GTFObins and `fnmatch` `*` wildcard flag injection), `find / -perm -4000 2>/dev/null` (SUID), `getfacl`, `/etc/passwd` GECOS field, writable backup cronjobs preserving SUID (`bash -p`), PostgreSQL `COPY ... TO PROGRAM` / `pg_read_file`.

### 4. Gate flag submissions & write concise submission writeups

- **Flag validation & submission governor:** match exact declared prefix/format; confirm reproducibility and rule out decoy/metadata matches via corpus check. With **≤10 attempts left**, run an independent consistency check first; with **≤3 attempts left**, ask explicit user approval. Record every rejected flag verbatim; never burn attempts on cosmetic permutations.
- **Submission writeup** (`writeup-<slug>.md`, template in [ctf-writeup/SKILL.md](references/ctf-writeup.md)): immediately print the verified flag and short submit result **before** writing docs or invoking [skill-learner](../skill-learner/SKILL.md) (so submission is never blocked by distillation). Format: YAML frontmatter (`title`, `ctf`, `date`, `category`, `difficulty`, `points`, `flag_format`, `author`) → `## Summary` (1–2 sentences) → `## Solution` (1–3 short steps with **one complete, runnable solve script** from challenge input to final printed flag — do not shatter into partial fragments; omit dead ends unless explaining a pivotal turn) → `## Flag` (keep real flag unless redaction requested) + actual truncated proof output, tool versions, and zero real credentials/private infra info.

## Examples

- **Input:** "Given `mystery.txt` containing a single emoji followed by 140 bytes of invisible UTF-8 starting with `%F3%A0%81%B5`."
  **Output:** Checks `[hex(ord(c)) for c in text]` without truncating, identifies Unicode Tags block (`U+E0000–U+E007F`), skips external search (`common_encoding` + `direct_flag_path` simplicity signals), decodes via `chr(ord(c) - 0xE0000)` in one Python command, verifies flag prefix/suffix match, and outputs a minimal 1-step submission writeup.
- **Input:** "Three approaches failed on a remote 500-pt service that has only 2 flag submission attempts left — keep guessing `flag{...}` variants."
  **Output:** Blocks guessing under both the 3-strike stop-loss and the ≤3-attempt submission governor. Outputs a compact ~1k-token CTF Case File separating `VERIFIED FACTS`, the 3 tested families + why rejected, and the exact blocker, pivots to a new evidence-backed hypothesis (or stops cleanly with `DEAD_END`), and requires explicit user approval before any submission.

## Constraints

- Operate **only** on authorized CTF challenges, event infrastructure, and owned lab boxes; follow competition rules (no attacking scoring infrastructure/other teams, no forbidden external writeup lookups or unauthorized sharing during live events).
- **Never** submit unverified, cosmetic-permutation, or decoy flags, and always request user approval when ≤3 submission attempts remain.
- Never solve third-party CAPTCHAs/anti-bot gates or scrape private CTFd tokens — ask the user for their API token when using CTFd automation.
- Keep category-specific deep work in the owning domain skill rather than duplicating reversing, exploitation, web, or crypto steps inside this workflow; for native binary challenges, preserve `reverse-engineering`'s no-black-box-oracle, no-blind-guessing, and single-script rules.
