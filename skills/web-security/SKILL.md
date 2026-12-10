---
name: web-security
description: "Audit and test HTTP applications, REST/GraphQL APIs, templates, browsers, and identity flows (SQLi/NoSQLi, XSS/CSP, SSTI, SSRF, XXE, deserialization, prototype pollution, JWT/OAuth/SAML, IDOR, smuggling, cache poisoning, uploads, races) plus secure web code checks. Route end-to-end multi-component engagement planning to pentest."
---

# Web and API Application Security

## Goal

Identify, verify minimally, and remediate server-side, client-side, API, parser-differential, and identity vulnerabilities across authorized web applications and their source code using structured triage and offline payload/reference catalogs.

## When to use

- Testing or reviewing an HTTP/HTTP2 web app, SPA, REST/GraphQL API, WebSocket handler, template engine, file uploader, webhook, or SSO/identity flow (JWT, OAuth/OIDC, SAML, Flask sessions).
- Drilling into specific web vulnerability classes after initial engagement scoping (SQLi/NoSQLi, XSS/DOM/CSP bypass, SSTI, SSRF, XXE, command injection, deserialization, prototype pollution, request smuggling, cache poisoning/deception, LFI/RFI/CSPT, upload-to-RCE, race conditions).
- Reviewing web application source code (Node/TypeScript/Python/PHP/Java/Go) for parameterized queries, input schemas, cookie flags, RBAC/RLS, and HTML sanitization.
- Selecting browser/proxy automation (`Playwright MCP`, `Burp Suite MCP`, `ffuf`, `httpx`) or offline PayloadsAllTheThings sheets → also load [references/payloads-index.md](references/payloads-index.md).
- **Route elsewhere:** full-scope RoE, multi-component pentest orchestration, and reporting format → [pentest](../pentest/SKILL.md); DNS/subdomain/port/PCAP/CVE-dependency scanning → [network-recon-osint](../network-recon-osint/SKILL.md); JWT/MAC/padding-oracle cryptanalysis → [crypto-attacks](../crypto-attacks/SKILL.md); game virtual-economy/tick/IAP authority → [game-server-security](../game-server-security/SKILL.md); LLM/RAG prompt injection → [ai-llm-security](../ai-llm-security/SKILL.md); WASM or native backend binary analysis → [reverse-engineering](../reverse-engineering/SKILL.md); CI/CD/npm supply chain → [cloud-security](../cloud-security/SKILL.md); raw HTTP/PCAP/log artifact forensics → [digital-forensics-ir](../digital-forensics-ir/SKILL.md).

## Instructions

### 1. Lock scope and capture a clean baseline

1. Confirm explicit authorization, target base URLs/hosts, environment (prefer staging/local), rate caps, and out-of-scope third-party dependencies before sending probes; ask if unclear.
2. Check security headers (`curl -sI <url>`): `HSTS` (`max-age`, `includeSubDomains`), **enforced** `CSP` (flag `Report-Only`), `X-Frame-Options`, `X-Content-Type-Options`, `CORS` (`Access-Control-Allow-Origin` + `Allow-Credentials`), and cookie attributes (`HttpOnly`, `Secure`, `SameSite`).
3. Inspect HTML, inline scripts, source maps, and JS bundles for hidden routes, optional parameters, and leaked client secrets (e.g. `sk_live_*`, service-role keys). Check `/robots.txt`, `/sitemap.xml`, `/.well-known/`, `/debug`, `/.git/`, `/.env` when authorized.
4. Capture **one clean baseline request/response pair** per major workflow for each role (unauth, User A, User B, Admin) before mutating. Compare UI-submitted fields against backend-accepted JSON/form/multipart/XML fields and alternate HTTP verbs (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `TRACE`).

### 2. Classify the boundary and pick the narrowest primitive first

Ask: *(a) where does the asset live* (browser DOM, API response, local disk, DB, internal service/metadata), *(b) which two parsers might disagree* (reverse proxy vs app server, URL parser vs HTTP fetcher, HTML sanitizer vs browser, serializer vs allowlist), and *(c) what is the smallest proof primitive* (single-file read, forged token, cross-tenant canary fetch, benign reflection, or arithmetic template eval `{{7*7}}`) before attempting full chains.

| Symptom / surface | Focus checks | Deep ref (see [payloads-index.md](references/payloads-index.md)) |
|---|---|---|
| DB errors, filtering, search/sort | SQLi (UNION, error, boolean/time blind, second-order, truncation), NoSQLi (`$ne`/`$regex`/`$where`), ORM leak, XPath/LDAP | `sql-injection.md`, `payloads-sqli`, `payloads-nosqli` |
| Templates, PDF/SVG export, file paths | SSTI (`{{7*7}}`, `${7*7}` — Jinja2/Twig/ERB/Mako/EJS/Smarty/Pongo2), LFI/`php://filter`, Nginx alias traversal, CSPT, XXE/SVG/DOCX, LaTeX/XSLT | `server-side.md`, `server-side-2.md`, `payloads-ssti`, `payloads-lfi-rfi`, `payloads-xxe` |
| URL fetcher, webhooks, redirects, CLI | SSRF (redirects, DNS rebinding, IP encodings, scheme gaps, CRLF smuggling into internal protocols, cloud IMDS), OS cmdi | `server-side-advanced*.md`, `payloads-ssrf`, `payloads-cmdi` |
| Serialized blobs, JS/Node backend | Java/Python/PHP deserialization (`ysoserial`, `pickle`, `SoapClient`), prototype pollution (`__proto__`/`constructor.prototype`), `vm2` (`npm ls vm2`) | `server-side-deser.md`, `node-and-prototype.md`, `payloads-deserial`, `payloads-proto-pollution` |
| Sessions, cookies, SSO, multi-tenant | JWT (decode payload, `alg`, missing sig verify, weak HMAC, `kid`/`jku`/`x5u`, key confusion), Flask cookie (`flask-unsign --decode`), OAuth/OIDC (`state`, PKCE, `redirect_uri`), SAML, CORS, IDOR/BOLA, mass assignment | `auth-and-access.md`, `auth-jwt.md`, `auth-infra.md`, `payloads-jwt`, `payloads-oauth`, `payloads-idor` |
| HTML render, SPA, admin bot, proxies | Reflected/stored/DOM XSS, CSP bypass, CSRF, DOM clobbering, `postMessage` origin check, XSSI/XS-Leaks, clickjacking, H1/H2 request smuggling, cache poisoning/deception, WebSockets (CSWSH) | `client-side.md`, `client-side-advanced.md`, `payloads-xss`, `payloads-smuggling`, `payloads-websocket` |
| Upload, archives, GraphQL, quotas | Content-type vs magic mismatch, double extension/polyglot, zip-slip, GraphQL introspection/batching/alias abuse, single-packet race conditions (TOCTOU) | `server-side-exec.md`, `payloads-file-upload`, `payloads-graphql`, `payloads-race-condition` |

- **Bundled helper scripts** (run `--help` / `--demo` first; treat scanner hits as **unverified leads** until replayed manually):
  - OWASP triage checks: [owasp_scanner.py](scripts/owasp_scanner.py) (`--url <url> --tests a01,a03,a07 --output report.json`)
  - OpenAPI/Swagger tester: [api_security_tester.py](scripts/api_security_tester.py) (`--spec openapi.yaml --base-url <url> --token <tok> --output results.json`)
  - Concurrent Intruder-style fuzzer (`FUZZ` marker, transform pipelines): [async_fuzz.py](scripts/async_fuzz.py)
- **Out-of-band (OOB) verification** (authorized egress only; synthetic canaries, never send secrets/flags/PII to public bins or tunnels): `interactsh` (preferred), Burp Collaborator, or disposable `webhook.site`.
- **Version-specific CVEs & niche parser notes** (PDF.js `CVE-2024-4367`, Firefox `resource://pdf.js` POST split, `curl 7.70.0` h2c gRPC over `gopher://`, CSPT prefix depth, Python lazy `.so` import `olefile.so`, PHP-FPM dynamic 404 throttling, Craft CMS `CVE-2026-31857`, BCBP length-prefixed SQLi / PG `$$`, Spring Boot HPROF `1.0.2`, async `Kafka`->`ClickHouse` XXE / `RawBLOB`, Tornado fat-GET & space-header Redis SSRF, WAC v2 Gateway, SmarterMail `CVE-2026-24423`, Go PDF SSTI, signed `encoding/gob` & `n8n` API) -> [references/field-edge-cases.md](references/field-edge-cases.md).
- **Web3 / smart-contract frontends** (when present): see [references/ctf-web/web3.md](references/ctf-web/web3.md).

### 3. Verify secure-coding controls during white-box review

When source is available, pair dynamic tests with sink-level checks (derived from [security-review](references/security-review.md) and [website-security-audit](references/website-security-audit.md)):
- **Queries:** 100% parameterized statements / safe ORM bindings; zero string interpolation into SQL, NoSQL `$where`, OS shell, or templates.
- **Validation & uploads:** strict allowlist schema validation (e.g. Zod/Pydantic) at every route boundary; enforce file size cap, verified magic bytes, randomized storage filename outside webroot, and canonical path checks rejecting `..`/symlinks.
- **Auth & sessions:** store browser session tokens in `HttpOnly; Secure; SameSite` cookies (not `localStorage` when XSS risk applies); verify object/tenant ownership server-side (and database Row-Level Security policies where direct client DB SDKs like Supabase/Firebase are exposed); verify webhook HMAC signatures using raw body + constant-time comparison.
- **Output & secrets:** context-appropriate encoding or DOM sanitization (e.g. `DOMPurify`) before HTML injection; secrets loaded strictly from runtime env/secret manager (never committed or bundled into public client chunks); enforce non-guessable anti-CSRF defenses on cookie-authenticated mutations.

### 4. Replay, deduplicate, and hand off findings

Confirm every candidate with a minimal, sanitized `curl` / `.http` / Python reproducer paired with a benign negative control, link the exact route + source line/sink + CWE + minimal code fix, and note any untested surfaces. Format multi-finding client deliverables using [pentest](../pentest/SKILL.md) Step 7 (or [ctf-workflow](../ctf-workflow/SKILL.md) for CTF submission writeups).

## Examples

- **Input:** "Audit `POST /api/export/pdf` on our authorized staging app that accepts an `html` field and uses WeasyPrint."
  **Output:** Baselines normal export (`200 application/pdf`), checks WeasyPrint version against known local-file/SSRF issues (e.g. CVE-2024-28184 in `server-side-advanced-4.md`), runs a single non-destructive synthetic canary probe (`<link>`/`<img>` to an authorized internal listener or benign allowed path — not credential harvesting), inspects backend URL-fetcher allowlist/disable flag in source, logs minimal `curl` repro + negative control, and recommends disabling arbitrary external/file URL fetchers (`url_fetcher` allowlist + isolated egress-blocked renderer).
- **Input:** "Our SPA stores a JWT in `localStorage` and calls `/api/v1/orders/{id}`; check for auth/session flaws."
  **Output:** Inspects decoded JWT header/claims (`alg`, `exp`, `iss`, `aud`, `kid`), tests missing/tampered signature and `alg: none`/key confusion with a single forged token against staging, replays User A's order ID using User B's token for IDOR/BOLA, checks reflected/stored/DOM XSS multipliers exposing `localStorage`, and recommends server-enforced algorithm allowlist + object-owner query scoping + migrating session state to `HttpOnly; Secure; SameSite` cookies.

## Constraints

- Operate **only** on explicitly authorized URLs, APIs, repos, and test accounts; if authorization, host scope, or active fuzzing limits are unclear, ask first.
- Never report raw `owasp_scanner.py`, `api_security_tester.py`, or `sqlmap` output as confirmed vulnerabilities without deterministic manual replay and a negative control.
- Never exfiltrate production user tables, real credentials, or private cloud keys to prove SQLi/SSRF/XSS — stop at the smallest synthetic canary or harmless scalar proof, and never bounce sensitive internal data through public third-party webhook hosts.
- Do not blindly assume hardcoded single usernames or fixed local wordlist paths during authorized credential tests — adapt strictly to the documented engagement rules and lockout limits.
