# Scout — Website Security Audit Design

Tagline: *"Your website's scout — spots trouble before your users do."*

## Intent and why

Scout gives website owners and developers a quick, free **read-only security audit** of their site: 25 checks across headers and cookies, HTTPS/TLS, DNS and email, page content, and exposure/hardening. Many small teams shipping fast with AI treat security as an afterthought; Scout lowers the barrier to checking a baseline and explaining fixes in plain English.

Success: a visitor confirms they are allowed to scan a site, enters a public website URL, and within a few seconds sees 25 real read-only checks on one page and a small fixed list of public paths, with prioritized action items, summary counts, observed evidence, plain-English fixes, a timestamp, and a clear statement of what was not tested. If a check cannot run, it is shown as "Not checked" — never guessed, and never made-up findings.

Scout is a friendly coach, not a scary judge: findings explain what was seen and what to do next, and Scout never claims a website is "secure", "safe", or "clean".

## Goals

- **Real read-only audit:** one backend endpoint accepts a public website URL and runs 25 checks in 5 groups: the 12 HTTP header checks from `@mdn/mdn-http-observatory` (`1.7.2`, algorithm version 6), 2 TLS checks, 3 DNS/email checks, 3 page-content checks, and 5 exposure/hardening checks.
- **Prioritized, trustworthy output:** each check has an id, group, title, status (`action` / `good` / `neutral` / `not-checked`), outcome, summary, recommendation, evidence, and optional HTTPS learn-more link; action checks also have a severity (`critical` / `high` / `medium` / `low`). Results include `coverage` and a `summary` of counts.
- **Honest limits:** results always state that this read-only audit checked 25 items on the main page and fixed public paths, and that no action items does not mean the site is secure. The Observatory grade/score is kept but labeled **"Header baseline grade ... (12 checks only)"** — never presented as a score for all 25 checks.
- **Safe by construction:** authorization confirmation, public targets only, pinned DNS answers, redirect re-validation, fixed read-only probes (no enumeration), verified TLS, short timeouts, response caps, per-client rate limits, and a global concurrency cap.
- **No fake fallback:** failed optional checks become `not-checked` or neutral partial results; an unconfigured, unreachable, or erroring backend shows an error. The page never simulates findings.
- **Private by default:** no accounts, stored scans, database, cookies, analytics, or third-party calls. Targets, probe bodies, and results exist only in memory for the request.
- **Fit the site:** static HTML/CSS/JS (no build step), glass design system, Plus Jakarta Sans, blue + orange, inline SVG icons, light/dark themes, 44px targets, visible focus, and friendly copy.

## Pricing and plans

- **Free — $0:** 1 scan per month.
- **Pro Monthly — $19 / user / month:** unlimited scans.
- **Pro Yearly — $15 / user / month, billed yearly ($180/user/year, "Save 21%"):** same unlimited scans.
- **Enterprise:** custom pricing; contact link is `mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise`.

All plans include the same 25 read-only checks and fix guidance. Pro upgrades and downgrades are **browser-only Demo controls** stored in `localStorage`: they change only the browser's scan allowance (no payment, no account, no server entitlement). The server's own rate limit and concurrency cap apply to every plan, including Pro (Demo). The Free allowance is spent only after a successful `ok: true` scan; validation, blocked, unreachable, or rate-limited scans do not consume it.

## What one scan checks

- One public website root: `http://host/` and `https://host/` (default ports; a supplied path, query, or fragment is ignored and the normalized root is shown).
- After a usable primary response, the following run in parallel, bounded by the 5 s per-operation timeout and 25 s whole-scan deadline:
  - `GET /robots.txt` on the primary final URL, and one `OPTIONS` CORS preflight with a fixed Scout `Origin` and `Access-Control-Request-Method: GET`.
  - **Headers & cookies (12, MDN HTTP Observatory):** Content-Security-Policy, cookies (Secure, HttpOnly, SameSite), COEP, COOP, CORP, CORS, redirection, Referrer-Policy, Strict-Transport-Security, Subresource Integrity, X-Content-Type-Options, X-Frame-Options.
  - **HTTPS & TLS (2):** verified certificate (issuer, validity window, days remaining, public key type/size) and negotiated TLS configuration (TLS 1.3 preferred; one verified TLS 1.2 handshake probes the cipher suite). Runs only when the primary response came from verified HTTPS.
  - **DNS & email (3):** SPF, DMARC, and CAA on the registrable ("mail") domain derived with the Public Suffix List (MX presence helps set priority); CAA climbs parent labels per DNS lookup rules.
  - **Page content (3):** mixed content, forms (action scheme, method, password fields — forms are never submitted), and enforced-CSP strength, parsed from the primary final HTML (capped at 1 MiB).
  - **Exposure & hardening (5):** fixed GET probes to `/.git/HEAD`, `/.env`, `/.svn/wc.db`, `/backup.sql`, plus `/.git/config` only when `/.git/HEAD` matches a Git signature; directory-listing signature checks on the primary HTML and fixed probes `/uploads/` and `/backup/`; `/.well-known/security.txt` over the verified HTTPS origin (≤16 KiB); `Permissions-Policy` and `Server`/`X-Powered-By` disclosure headers on the primary final response.
- Probes use the same guarded fetch path as the root requests: URL validation, pinned public DNS answers, redirect re-validation, verified TLS, timeout, and a 64 KiB probe body cap. Bodies are inspected in memory and discarded; strong signatures only (never status alone, so SPA soft-404s are not false alarms). No file or content enumeration.
- Optional checks fail closed: a failed or non-applicable check is `not-checked`; partial probe coverage is `neutral`; the whole-scan deadline remains fatal.
- Requests are read-only (GET, OPTIONS, DNS lookups, TLS handshakes). Scout does not submit forms, guess passwords, send attack payloads, run page JavaScript, crawl other pages or subdomains, or scan custom ports or APIs.
- Checks are returned in a stable 25-item order with `group`, `status`, `outcome`, `summary`, `recommendation`, `evidence`, and optional `learnMore`; `severity` is present only on `action` checks. `summary` counts are `urgent` (critical/high actions), `recommended` (medium/low actions), `passed` (good), `informational` (neutral), `notChecked`, and `total: 25`. `coverage` records `{ kind: "read-only-audit", checksRun: 25, groups, mailDomain }`.

### What Scout does not do

- No XSS, broken authentication, SQL injection, input-validation, CSRF, brute-force, or fuzzing tests.
- No crawling, other pages, subdomains, APIs, custom ports, logged-in areas, or JavaScript-rendered content.
- No TLS 1.0/1.1 or weak-cipher support enumeration; no DKIM selector guessing, DNSSEC, or MTA-STS checks.
- No file/content brute forcing or enumeration outside the fixed probe paths.
- No accounts, payments, scan history, exports, scheduled scans, or server-side usage history.
- No claim that a site is secure: a read-only audit with no action items is not proof.

## Architecture

### Frontend (GitHub Pages)

Static `index.html`, `styles.css`, and `app.js` at `https://souichi7-tech.github.io/scout/`.

- The backend URL is read from `<meta name="scout-api-base" content="...">` in `index.html`. Empty or absent means the live scanner is not connected: the submit button is disabled and an inline message says so; nothing is requested and no result is invented.
- The scan form requires a URL and a checked authorization box ("I own this site or have permission to scan it."). There are no page-count or depth controls.
- On submit, the browser sends `POST <api-base>/api/scan` with `Content-Type: application/json` and only `{ "url": "<url>", "authorized": true }` (`credentials: "omit"`).
- While running, the submit button is disabled with `aria-busy`, and an indeterminate progress bar shows one honest message: "Running a read-only audit for `<host>`…". No fake step-by-step progress.
- Contract guard: accepts a `2xx` `{ ok: true, result }` only when `coverage.kind === "read-only-audit"`, `coverage.checksRun === 25`, `checks.length === 25`, and `summary.total === 25`. An older backend or unexpected payload shows the existing "unexpected response" error; no partial or fake report.
- URL and authorization errors (client-side or from the server) appear in the focusable error summary and inline field messages. Network/server failures appear in a focusable, non-blaming error panel and reset the button.
- Results show:
  - A focused heading naming the target: "Read-only security audit for `<host>`".
  - A top-line summary from `result.summary`: "X urgent · Y recommended · Z passed · W informational · V not checked (25 checks)" — text labels, not color alone.
  - Metadata: scan time, normalized target, MDN HTTP Observatory version/algorithm, "Header baseline grade X, Y/100 (12 checks only)", and a link explaining the grade.
  - **Action items** (`status: "action"`), sorted critical → high → medium → low: each shows a severity pill with text ("Critical", "High", "Medium", "Low"), its group label, and an expandable fix guide with summary, "What we saw" evidence, "What to do" recommendation, and optional generic "Learn more (opens in a new tab)" link (HTTPS only).
  - **Also checked** (`good` / `neutral` / `not-checked`): compact expandable rows labeled "No action needed for this check", "Informational only", and "Not checked". Not-checked rows have distinct dashed styling and do not look like passes.
  - **Limits, always visible:** "Scanned <date>. This read-only audit checked 25 items on the main page and fixed public paths: header baseline, HTTPS certificate and negotiated TLS, DNS/email/CAA records, HTML mixed content/forms/CSP rules, fixed sensitive-file probes, directory listing, security.txt, Permissions-Policy, and Server/X-Powered-By headers. It did not test for XSS, SQL injection, broken login or access control, other pages, subdomains, APIs, JavaScript-rendered content, form submissions, TLS 1.0/1.1 support, DKIM/DNSSEC/MTA-STS, or full file enumeration." plus "No action items does not mean your site is secure."
  - If there are no action items, the action group heading reads "No action items in these 25 read-only checks".
- Server data is written with `textContent` only; engine HTML is never injected. Unknown statuses are treated as neutral; raw outcomes are not shown.
- The "What a scan sends" section discloses the fixed probes and requests: DNS lookups for SPF/DMARC/CAA/MX on the mail domain, TLS handshakes, the exact fixed paths (including conditional `/.git/config` only when `/.git/HEAD` matches), one CORS preflight and `/robots.txt`; response bodies and probe results are not stored and forms are never submitted.
- Accessibility: skip link, sticky-header scroll padding, focusable error summary and error status, `aria-expanded`/`aria-controls` on disclosures, `aria-invalid` on fields, 44px controls, visible focus rings, light/dark AA contrast (including severity pills), and reduced-motion support.

### Backend (Node.js 24+, see `server/README.md`)

A small `node:http` service with no framework, database, or disk persistence:

- `POST /api/scan` — body limit 2 KiB, JSON only; validates fields and URL; requires `authorized: true`.
- `GET /healthz` — returns `{ "ok": true }`.
- CORS: exact configured origins only (default `https://souichi7-tech.github.io`), `POST` + `Content-Type` only, no credentials.
- Every response sends `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, JSON content type, and no cookies.
- Validation rejects non-HTTP(S) schemes, IP literals (including alternate numeric encodings), credentials, single-label hosts, non-default ports, and URLs over 2048 characters.
- Safety fetcher (`server/src/fetch.js`): resolves DNS itself, validates **all** A/AAAA answers as globally routable unicast, pins the chosen address while keeping the hostname for `Host`/TLS/SNI, and re-resolves/re-validates every redirect hop (max 5). Non-public ranges (loopback, private, link-local/cloud metadata, CGNAT, multicast, documentation, benchmark, reserved, IPv4-mapped IPv6) are blocked. HTTPS certificates are always verified; an untrusted certificate fails the scan with `TARGET_TLS_INVALID` and is never retried unverified. `fetchProbe` uses the same guarded chain with a 64 KiB body cap. Kept response headers include the Observatory headers plus `Permissions-Policy`, `Server`, and `X-Powered-By` for the hardening checks.
- Fixed request headers only; 1 MiB uncompressed body cap for HTML, 5 s per-operation timeout, 25 s whole-scan deadline, 2 KiB API body cap.
- TLS inspection (`server/src/tls.js`) validates all resolved addresses and pins a validated public address, verifies the certificate, and performs at most one extra verified TLS 1.2 handshake; sockets are destroyed on completion, timeout, or error.
- DNS checks (`server/src/dns-checks.js`) derive the registrable mail domain with `tldts` (Public Suffix List) and query only SPF/DMARC/MX/CAA via the configured resolver; DNS failures are non-fatal `not-checked`.
- Content checks (`server/src/content-checks.js`) parse the captured primary HTML with `htmlparser2`; forms are never submitted, and extracted URLs are sanitized (credentials, query, fragment dropped).
- Exposure checks (`server/src/exposure.js`) run fixed-path probes in parallel through `fetchProbe`, require strong content signatures (never status alone), cap `security.txt` at 16 KiB over verified HTTPS only, and keep only paths/finding types in evidence.
- Deep-audit orchestration (`server/src/deep-audit.js`) merges the 12 Observatory checks and 13 Scout checks in catalog order; optional failures become bounded, sanitized `not-checked` placeholders, except `TARGET_TIMEOUT` which propagates.
- Partial failures are honest: HTTP and HTTPS roots are fetched independently; a failed secondary scheme becomes evidence on affected checks. A failed `/robots.txt` is ignored; a failed CORS preflight becomes a neutral "could not check" outcome. Primary selection prefers HTTPS if it produced a final response; unsupported primary statuses return `TARGET_RESPONSE_UNSUPPORTED`.
- Engine adapter (`server/src/observatory.js`) feeds captured metadata into Observatory's own tests and grader, maps `scoreModifier` to `action` / `good` / `neutral`, adds group/severity metadata for the baseline checks, strips engine HTML to plain text, caps and redacts evidence, and never exposes cookie values, response bodies, arbitrary headers, raw engine messages, or internal addresses.
- Rate limits: default 5 scan requests per client per 10 minutes (counting authorized, syntactically valid requests even if the target fails), 1 active scan per client, and 4 concurrent scans globally (`503 SCANNER_BUSY` with `Retry-After`). Client identity is the socket peer by default; `SCOUT_TRUST_PROXY_HOPS` sets the exact number of trusted reverse proxies when deployed behind them.
- Logs: one JSON line per request to stderr with only method, path, status, duration, and error code. Request bodies, target URLs/hostnames, client IPs, headers, probe results, evidence, and engine messages are never logged. Hosting providers may still keep their own connection/access logs.

### API error codes

| HTTP | Code | Meaning |
| --- | --- | --- |
| 400 | `INVALID_REQUEST` | Bad content type, malformed/oversized JSON, missing/unknown fields |
| 400 | `INVALID_URL` | Not a checkable public http(s) URL |
| 400 | `AUTHORIZATION_REQUIRED` | `authorized` is not `true` |
| 403 | `ORIGIN_NOT_ALLOWED` | Browser origin not allowed |
| 422 | `TARGET_BLOCKED` | Non-public/blocked target or redirect, bad scheme/port, too many redirects |
| 422 | `TARGET_TLS_INVALID` | Untrusted HTTPS certificate; never retried unverified |
| 422 | `TARGET_RESPONSE_UNSUPPORTED` | Primary status outside the statuses Observatory can evaluate |
| 429 | `RATE_LIMITED` | Per-client rate or concurrency limit; includes `Retry-After` |
| 502 | `TARGET_UNREACHABLE` | DNS/connection failure with no usable primary response |
| 503 | `SCANNER_BUSY` | Global concurrency cap reached; includes `Retry-After` |
| 504 | `TARGET_TIMEOUT` | Root request timed out or whole-scan deadline expired |
| 500 | `INTERNAL_ERROR` | Unexpected server error; no internals exposed |

## Dependencies and licenses

- [`@mdn/mdn-http-observatory`](https://github.com/mdn/mdn-http-observatory) `1.7.2` (algorithm version 6) — **MPL-2.0**; used unmodified through its package imports for the 12 baseline checks and grade.
- `tough-cookie@5.0.0` — **BSD-3-Clause** (engine cookie jar).
- `htmlparser2@12.0.0` — **MIT** (page-content parsing).
- `tldts@7.6.10` — **MIT** (registrable mail-domain derivation; pulls `tldts-core@7.6.10`, MIT).

All are pinned exactly in `server/package.json` and `server/package-lock.json`. `server/README.md` documents the license notes.

## Evidence and privacy rules

- Evidence lists what was actually observed, such as missing/present security headers on the final response, redirect chains with query strings/fragments stripped, cookie flag problems by cookie name, DNS record qualifiers, certificate dates/key size, negotiated cipher, and fixed probe paths with finding types.
- Probe response bodies are inspected in memory and discarded; never returned or logged. Probe evidence lists only paths and finding type.
- Never returned: raw `Set-Cookie` values, session/cookie values, response bodies, env values or keys, SQL/Git config content, `security.txt` contact values, request headers, arbitrary response headers, resolved IPs, stack traces, or engine HTML/raw errors.
- Evidence is capped (at most 6 items, 280 characters each, deduplicated) and control characters are stripped; only HTTPS learn-more links are allowed.
- No scan is persisted; the backend stores nothing on disk and the browser stores only plan/usage/theme choices in `localStorage`.

## Hosting and configuration

- Frontend: static files on GitHub Pages.
- Backend: one HTTPS Node 24 instance on any host supporting a long-running process (Render, Fly.io, Railway, VPS, etc.). Environment variables set `PORT`, `SCOUT_ALLOWED_ORIGINS`, `SCOUT_TRUST_PROXY_HOPS`, and optional rate/concurrency/timeout/size overrides; defaults are in `server/.env.example`. No new configuration flags were added for the deep checks.
- To connect the live site, deploy the backend and set the content of `<meta name="scout-api-base">` in `index.html` to its public HTTPS origin. Until then the page says the live scanner isn't connected yet.
- **Deployment order:** commit/push backend and frontend together; in Render, manually deploy the updated backend and verify `/healthz`, CORS, and a real 25-check scan; then confirm the GitHub Pages frontend reflects it and verify the live page end-to-end. If the frontend publishes before the backend, the contract guard shows the "unexpected response" error rather than a broken or fake report. The existing `scout-api-base` URL does not change.
