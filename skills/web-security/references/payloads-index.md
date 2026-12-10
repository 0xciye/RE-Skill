# Web Payloads, Deep References, and MCP Gotchas

Companion index to [web-security](../SKILL.md). Open **only** the single file matching your confirmed bug class.

## 1. Local PayloadsAllTheThings sheets (63 offline files)

Path pattern: `payloads/<slug>.md` (browse directory: [references/payloads/](payloads/)).

| Bug family | Available `<slug>` values |
|---|---|
| Injection (DB / query / markup) | `sqli`, `nosqli`, `orm-leak`, `ldap`, `xpath`, `xslt`, `xxe`, `ssti`, `ssi`, `latex`, `csv`, `css-injection`, `regex` |
| Command / code / deserialization | `cmdi`, `deserial`, `java-rmi`, `proto-pollution`, `type-juggling`, `ext-var`, `insecure-random`, `prompt-injection` |
| Files / paths / archives | `lfi-rfi`, `path-traversal`, `cspt`, `file-upload`, `zip-slip`, `scm-exposure` |
| SSRF / routing / proxy / HTTP | `ssrf`, `dns-rebinding`, `smuggling`, `crlf`, `reverse-proxy`, `cache-deception`, `hpp`, `vhosts`, `open-redirect` |
| Auth / session / access control | `ato`, `idor`, `mass-assignment`, `jwt`, `oauth`, `saml`, `bruteforce`, `api-key-leaks`, `mgmt-interface` |
| Client-side / browser | `xss`, `csrf`, `cors`, `clickjacking`, `dom-clobbering`, `tabnabbing`, `xs-leak`, `headless` |
| APIs / discovery / general | `graphql`, `websocket`, `gwt`, `hidden-params`, `bizlogic`, `race-condition`, `encoding`, `dep-confusion`, `cve`, `methodology` |

## 2. Deep `ctf-web` technique notes (23 files)

Base directory: [ctf-web/](ctf-web/).
- **SQLi:** `sql-injection.md` (UNION, blind, second-order, truncation, race-assisted leaks, WAF bypasses)
- **Server-side:** `server-side.md` (PHP juggling, `php://filter`, SSTI, SSRF), `server-side-2.md` (XXE, cmdi, GraphQL), `server-side-exec.md`, `server-side-exec-2.md` (upload-to-RCE, polyglots, LaTeX), `server-side-deser.md` (Java/Python/PHP deser, `SoapClient`, races), `server-side-advanced.md` / `-2.md` / `-3.md` / `-4.md` (Nginx alias traversal, Docker API SSRF, rogue MySQL file read, `gopher://`, WeasyPrint CVE-2024-28184, Pongo2, RSC Flight CVE-2025-55182, CairoSVG XXE)
- **Client-side:** `client-side.md` (XSS, CSRF, cache poisoning, smuggling, admin bot), `client-side-advanced.md` (CSP bypasses, Unicode, XSSI, CSS exfil, `postMessage` null origin)
- **Auth & identity:** `auth-and-access.md`, `auth-and-access-2.md`, `auth-jwt.md` (JWT/JWE), `auth-infra.md` (OAuth/OIDC, SAML, CORS, CI secrets)
- **Runtime / misc:** `node-and-prototype.md`, `web3.md` (Solidity/Web3), `cves.md`, `field-notes.md`, `python-requests.md`, `pat-reference.md`, `tools-mcp.md`
- **Broader OWASP reference:** [09-web-security/SKILL.md](web-security-owasp.md)

## 3. Web MCP tool gotchas (from `tools-mcp.md`)

- **Playwright MCP** (DOM XSS, SPA client state, admin-bot repro): `browser_network_requests` returns endpoints only — request body/payload content requires `browser_network_request` with `part="response-body"`. Prefer `browser_find` over full `browser_snapshot` when checking one text/regex match.
- **Burp Suite MCP** (wire-level HTTP/1.1 & H2, Collaborator, proxy-history search): start Burp *before* the agent and review/adjust the MCP-tab approval gates so calls do not block silently on a modal dialog. Note contract limits: target triple separates TCP socket from `Host:` header; `normalizeHttpContent` can rewrite CR/LF in request preludes (use raw sockets when testing smuggling); map-based HTTP/2 API cannot send duplicate header names; `send_to_intruder` stages only; proxy-history entries truncate at 5,000 chars; Collaborator `payloadId`/`customData` require Burp Pro.
