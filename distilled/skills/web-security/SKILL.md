---
name: web-security
description: "Audit and test HTTP applications, REST/GraphQL APIs, templates, browsers, and identity flows (SQLi/NoSQLi, XSS/CSP, SSTI, SSRF, XXE, deserialization, prototype pollution, JWT/OAuth/SAML, IDOR, smuggling, cache poisoning, uploads, races) plus secure web code checks. Route end-to-end multi-component engagement planning to pentest."
---

# Web and API Application Security

Identify, verify minimally, and remediate server-side, client-side, API, parser-differential, and identity vulnerabilities across authorized web apps and source code, using structured triage + offline payload catalogs.

**Use when:** testing/reviewing HTTP/HTTP2 app, SPA, REST/GraphQL API, WebSocket, template engine, uploader, webhook, or SSO flow (JWT, OAuth/OIDC, SAML, Flask sessions); drilling into a web vuln class; reviewing web source (Node/TS/Python/PHP/Java/Go); selecting browser/proxy automation (Playwright MCP, Burp MCP, ffuf, httpx) or offline PayloadsAllTheThings sheets → [references/payloads-index.md](references/payloads-index.md).
**Route:** full RoE/multi-component/report → [pentest](../pentest/SKILL.md) · DNS/subdomain/port/PCAP/CVE-dep → [network-recon-osint](../network-recon-osint/SKILL.md) · JWT/MAC/padding-oracle cryptanalysis → [crypto-attacks](../crypto-attacks/SKILL.md) · game economy/tick/IAP → [game-server-security](../game-server-security/SKILL.md) · LLM/RAG → [ai-llm-security](../ai-llm-security/SKILL.md) · WASM/native backend → [reverse-engineering](../reverse-engineering/SKILL.md) · CI/CD/npm supply chain → [cloud-security](../cloud-security/SKILL.md) · raw HTTP/PCAP/log forensics → [digital-forensics-ir](../digital-forensics-ir/SKILL.md).

## 1. Lock scope & clean baseline
1. Confirm authorization, base URLs/hosts, env (prefer staging/local), rate caps, out-of-scope deps before probing; ask if unclear.
2. Security headers (`curl -sI <url>`): HSTS (max-age, includeSubDomains), **enforced** CSP (flag Report-Only), X-Frame-Options, X-Content-Type-Options, CORS (ACAO + Allow-Credentials), cookie attrs (HttpOnly, Secure, SameSite).
3. Inspect HTML, inline scripts, source maps, JS bundles for hidden routes, optional params, leaked client secrets (`sk_live_*`, service-role keys). Check /robots.txt, /sitemap.xml, /.well-known/, /debug, /.git/, /.env when authorized.
4. Capture **one clean baseline req/resp** per workflow per role (unauth, A, B, Admin) before mutating. Compare UI fields vs backend-accepted JSON/form/multipart/XML fields and alternate verbs (GET/POST/PUT/PATCH/DELETE/TRACE).

## 2. Classify the boundary, pick the narrowest primitive first
Ask: (a) where the asset lives (DOM, API response, disk, DB, internal service/metadata), (b) which two parsers might disagree (reverse proxy vs app, URL parser vs fetcher, sanitizer vs browser, serializer vs allowlist), (c) smallest proof primitive (single-file read, forged token, cross-tenant canary, benign reflection, arithmetic template eval `{{7*7}}`) before full chains.

| Symptom / surface | Focus checks | Deep ref ([payloads-index.md](references/payloads-index.md)) |
|---|---|---|
| DB errors, filtering, search/sort | SQLi (UNION, error, boolean/time blind, second-order, truncation), NoSQLi (`$ne`/`$regex`/`$where`), ORM leak, XPath/LDAP | sql-injection.md, payloads-sqli/nosqli |
| Templates, PDF/SVG export, file paths | SSTI (`{{7*7}}`,`${7*7}` — Jinja2/Twig/ERB/Mako/EJS/Smarty/Pongo2), LFI/`php://filter`, Nginx alias traversal, CSPT, XXE/SVG/DOCX, LaTeX/XSLT | server-side(.md/-2.md), payloads-ssti/lfi-rfi/xxe |
| URL fetcher, webhooks, redirects, CLI | SSRF (redirects, DNS rebinding, IP encodings, scheme gaps, CRLF into internal protocols, cloud IMDS), OS cmdi | server-side-advanced*.md, payloads-ssrf/cmdi |
| Serialized blobs, JS/Node backend | Java/Python/PHP deserialization (ysoserial, pickle, SoapClient), prototype pollution (`__proto__`/`constructor.prototype`), vm2 (`npm ls vm2`) | server-side-deser.md, node-and-prototype.md, payloads-deserial/proto-pollution |
| Sessions, cookies, SSO, multi-tenant | JWT (decode, alg, missing sig, weak HMAC, kid/jku/x5u, key confusion), Flask (`flask-unsign --decode`), OAuth/OIDC (state, PKCE, redirect_uri), SAML, CORS, IDOR/BOLA, mass assignment | auth-and-access.md, auth-jwt.md, auth-infra.md, payloads-jwt/oauth/idor |
| HTML render, SPA, admin bot, proxies | Reflected/stored/DOM XSS, CSP bypass, CSRF, DOM clobbering, postMessage origin, XSSI/XS-Leaks, clickjacking, H1/H2 smuggling, cache poisoning/deception, WebSockets (CSWSH) | client-side(.md/-advanced.md), payloads-xss/smuggling/websocket |
| Upload, archives, GraphQL, quotas | Content-type vs magic mismatch, double-extension/polyglot, zip-slip, GraphQL introspection/batching/alias abuse, single-packet race (TOCTOU) | server-side-exec.md, payloads-file-upload/graphql/race-condition |

- **Helper scripts** (`--help`/`--demo` first; scanner hits = unverified leads until replayed): OWASP triage [owasp_scanner.py](scripts/owasp_scanner.py); OpenAPI tester [api_security_tester.py](scripts/api_security_tester.py); concurrent fuzzer [async_fuzz.py](scripts/async_fuzz.py).
- **OOB verification** (authorized egress only; synthetic canaries, never send secrets/flags/PII to public bins): interactsh (preferred), Burp Collaborator, disposable webhook.site.
- **Version-specific CVEs & niche parser notes** (PDF.js CVE-2024-4367, curl 7.70.0 h2c gRPC over gopher://, CSPT prefix depth, PHP-FPM 404 throttling, Craft CMS CVE-2026-31857, Spring Boot HPROF, Kafka→ClickHouse XXE, Tornado Redis SSRF, SmarterMail CVE-2026-24423, Go PDF SSTI, signed encoding/gob, n8n) → [references/field-edge-cases.md](references/field-edge-cases.md).
- **Web3/smart-contract frontends:** [references/ctf-web/web3.md](references/ctf-web/web3.md).

## 3. Secure-coding controls (white-box)
From [security-review.md](references/security-review.md) + [website-security-audit.md](references/website-security-audit.md):
- **Queries:** 100% parameterized / safe ORM bindings; zero string interpolation into SQL, NoSQL `$where`, shell, templates.
- **Validation & uploads:** strict allowlist schema (Zod/Pydantic) at every route boundary; size cap, verified magic bytes, randomized storage name outside webroot, canonical path checks rejecting `..`/symlinks.
- **Auth & sessions:** browser tokens in HttpOnly;Secure;SameSite cookies (not localStorage under XSS risk); server-side object/tenant ownership check (+ DB RLS where client DB SDKs like Supabase/Firebase exposed); verify webhook HMAC on raw body + constant-time compare.
- **Output & secrets:** context-appropriate encoding / DOM sanitization (DOMPurify) before HTML injection; secrets from runtime env/secret manager (never committed/bundled into public chunks); non-guessable anti-CSRF on cookie-authed mutations.

## 4. Replay, dedup, hand off
Confirm each candidate with a minimal sanitized curl/.http/Python reproducer + benign negative control; link exact route + source line/sink + CWE + minimal fix; note untested surfaces. Multi-finding deliverable → [pentest](../pentest/SKILL.md) §7 (or [ctf-workflow](../ctf-workflow/SKILL.md) for CTF writeups).

## Constraints
- Authorized URLs/APIs/repos/test accounts only; ask if authorization/host scope/fuzzing limits unclear.
- Never report raw owasp_scanner/api_security_tester/sqlmap output as confirmed without deterministic manual replay + negative control.
- Never exfiltrate production tables, real creds, or cloud keys to prove SQLi/SSRF/XSS — stop at the smallest synthetic canary; never bounce sensitive internal data through public webhook hosts.
- Don't assume hardcoded usernames or fixed wordlist paths during credential tests — adapt to engagement rules + lockout limits.
