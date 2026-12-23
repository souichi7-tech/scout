# Scout — Website Security Scanner Design

Tagline: *"Your website's scout — spots trouble before your users do."*

## Intent and why

Scout gives website owners and developers a quick, free passive check of their site's HTTP security basics. Many small teams shipping fast with AI treat security as an afterthought; Scout lowers the barrier to checking a baseline and explaining fixes in plain English.

Success: a visitor confirms they are allowed to scan a site, enters a public website URL, and within a few seconds sees 12 real passive checks on one page, with observed evidence, plain-English fixes, a timestamp, and a clear statement of what was not tested. If the site cannot be checked, they see why — never made-up findings.

Scout is a friendly coach, not a scary judge: findings explain what was seen and what to do next, and Scout never claims a website is "secure" or "clean".

## Goals

- **Real passive scan:** one backend endpoint accepts a public website URL and runs the 12 passive HTTP checks from `@mdn/mdn-http-observatory` (`1.7.2`, algorithm version 6) over one page.
- **Trustworthy output:** every result ties findings, credit, and neutral outcomes to observed headers/responses, plus scan time, normalized target, engine name/version/algorithm, grade/score, evidence, recommendation, and an MDN link.
- **Honest limits:** results always state that this is one page and 12 passive HTTP checks, and that no action items does not mean the site is secure.
- **Safe by construction:** authorization confirmation, public targets only, pinned DNS answers, redirect re-validation, fixed read-only requests, verified TLS, short timeouts, response caps, per-client rate limits, and a global concurrency cap.
- **No fake fallback:** an unconfigured, unreachable, or erroring backend shows an error; the page never simulates findings.
- **Private by default:** no accounts, stored scans, database, cookies, analytics, or third-party calls. Targets and results exist only in memory for the request.
- **Fit the site:** static HTML/CSS/JS (no build step), glass design system, Plus Jakarta Sans, blue + orange, inline SVG icons, light/dark themes, 44px targets, visible focus, and friendly copy.

## Pricing and plans

- **Free — $0:** 1 scan per month.
- **Pro Monthly — $19 / user / month:** unlimited scans.
- **Pro Yearly — $15 / user / month, billed yearly ($180/user/year, "Save 21%"):** same unlimited scans.
- **Enterprise:** custom pricing; contact link is `mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise`.

All plans include the same 12 passive checks and fix guidance. Pro upgrades and downgrades are **browser-only Demo controls** stored in `localStorage`: they change only the browser's scan allowance (no payment, no account, no server entitlement). The server's own rate limit and concurrency cap apply to every plan, including Pro (Demo). The Free allowance is spent only after a successful `ok: true` scan; validation, blocked, unreachable, or rate-limited scans do not consume it.

## What one scan checks

- One public website root: `http://host/` and `https://host/` (default ports; a supplied path, query, or fragment is ignored and the normalized root is shown).
- `GET /robots.txt` on the primary final URL, and one `OPTIONS` CORS preflight with a fixed Scout `Origin` and `Access-Control-Request-Method: GET`.
- All 12 MDN HTTP Observatory passive checks: security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, COOP/COEP/CORP), cookie flags (Secure, HttpOnly, SameSite), HTTPS/redirect behavior, CORS settings, and script integrity where Observatory evaluates them.

Requests are read-only (GET plus one OPTIONS). Scout does not submit forms, guess passwords, send attack payloads, run page JavaScript, crawl other pages or subdomains, or scan custom ports or APIs.

### What Scout does not do

- No XSS, broken authentication, SQL injection, or input-validation testing.
- No crawling, other pages, subdomains, APIs, custom ports, or logged-in areas.
- No TLS configuration grade, DNS hygiene, malware, or third-party OSINT.
- No accounts, payments, scan history, exports, scheduled scans, or server-side usage history.
- No claim that a site is secure: a baseline with no action items is not proof.

## Architecture

### Frontend (GitHub Pages)

Static `index.html`, `styles.css`, and `app.js` at `https://souichi7-tech.github.io/scout/`.

- The backend URL is read from `<meta name="scout-api-base" content="...">` in `index.html`. Empty or absent means the live scanner is not connected: the submit button is disabled and an inline message says so; nothing is requested and no result is invented.
- The scan form requires a URL and a checked authorization box ("I own this site or have permission to scan it."). There are no page-count or depth controls.
- On submit, the browser sends `POST <api-base>/api/scan` with `Content-Type: application/json` and only `{ "url": "<url>", "authorized": true }` (`credentials: "omit"`).
- While running, the submit button is disabled with `aria-busy`, and an indeterminate progress bar shows one honest message: "Checking <host>'s security headers…". No fake step-by-step progress.
- URL and authorization errors (client-side or from the server) appear in the focusable error summary and inline field messages. Network/server failures appear in a focusable, non-blaming error panel and reset the button.
- Results show:
  - A focused heading naming the target: "Passive check for <host>".
  - Metadata: scan time, normalized target, MDN HTTP Observatory version/algorithm, "Grade X, Y/100 (baseline score)", and a link explaining the grade.
  - **Action items** (`status: "action"`): expandable fix guides with summary, "What we saw" evidence, "What to do" recommendation, and an MDN learn-more link.
  - **Also checked** (`good` / `neutral`): compact expandable rows. Neutral rows are labeled "No action suggested by this baseline" (never "Passed"). A good result earns "Earned baseline credit".
  - **Limits, always visible:** "This checked 12 passive HTTP security settings on one page on <date>. It did not test for XSS, login problems, input validation, or other pages and subdomains." plus "No action items does not mean your site is secure."
  - If there are no action items, the action group heading reads "No action items in these 12 passive checks".
- Server data is written with `textContent` only; engine HTML is never injected. Unknown statuses are treated as neutral; raw outcomes are not shown.
- Accessibility: skip link, sticky-header scroll padding, focusable error summary and error status, `aria-expanded`/`aria-controls` on disclosures, `aria-invalid` on fields, 44px controls, visible focus rings, light/dark themes, and reduced-motion support.

### Backend (Node.js 24+, see `server/README.md`)

A small `node:http` service with no framework, database, or disk persistence:

- `POST /api/scan` — body limit 2 KiB, JSON only; validates fields and URL; requires `authorized: true`.
- `GET /healthz` — returns `{ "ok": true }`.
- CORS: exact configured origins only (default `https://souichi7-tech.github.io`), `POST` + `Content-Type` only, no credentials.
- Every response sends `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, JSON content type, and no cookies.
- Validation rejects non-HTTP(S) schemes, IP literals (including alternate numeric encodings), credentials, single-label hosts, non-default ports, and URLs over 2048 characters.
- Safety fetcher (`server/src/fetch.js`): resolves DNS itself, validates **all** A/AAAA answers as globally routable unicast, pins the chosen address while keeping the hostname for `Host`/TLS/SNI, and re-resolves/re-validates every redirect hop (max 5). Non-public ranges (loopback, private, link-local/cloud metadata, CGNAT, multicast, documentation, benchmark, reserved, IPv4-mapped IPv6) are blocked. HTTPS certificates are always verified; an untrusted certificate fails the scan with `TARGET_TLS_INVALID` and is never retried unverified.
- Fixed request headers only; 1 MiB uncompressed body cap for HTML, 5 s request timeout, 25 s whole-scan deadline, 2 KiB API body cap.
- Partial failures are honest: HTTP and HTTPS roots are fetched independently; a failed secondary scheme becomes evidence on affected checks. A failed `/robots.txt` is ignored; a failed CORS preflight becomes a neutral "could not check" outcome. Primary selection prefers HTTPS if it produced a final response; unsupported primary statuses return `TARGET_RESPONSE_UNSUPPORTED`.
- Engine adapter (`server/src/observatory.js`) feeds captured metadata into Observatory's own tests and grader, maps `scoreModifier` to `action` / `good` / `neutral`, strips engine HTML to plain text, caps and redacts evidence, and never exposes cookie values, response bodies, arbitrary headers, raw engine messages, or internal addresses.
- Rate limits: default 5 scan requests per client per 10 minutes (counting authorized, syntactically valid requests even if the target fails), 1 active scan per client, and 4 concurrent scans globally (`503 SCANNER_BUSY` with `Retry-After`). Client identity is the socket peer by default; `SCOUT_TRUST_PROXY_HOPS` sets the exact number of trusted reverse proxies when deployed behind them.
- Logs: one JSON line per request to stderr with only method, path, status, duration, and error code. Request bodies, target URLs/hostnames, client IPs, headers, evidence, and engine messages are never logged. Hosting providers may still keep their own connection/access logs.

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

## Evidence and privacy rules

- Evidence lists what was actually observed, such as missing/present security headers on the final response, redirect chains with query strings/fragments stripped, script origin/integrity counts, and cookie flag problems by cookie name.
- Never returned: raw `Set-Cookie` values, session/cookie values, response bodies, request headers, arbitrary response headers, resolved IPs, stack traces, or engine HTML/raw errors.
- No scan is persisted; the backend stores nothing on disk and the browser stores only plan/usage/theme choices in `localStorage`.

## Hosting and configuration

- Frontend: static files on GitHub Pages.
- Backend: one HTTPS Node 24 instance on any host supporting a long-running process (Render, Fly.io, Railway, VPS, etc.). Environment variables set `PORT`, `SCOUT_ALLOWED_ORIGINS`, `SCOUT_TRUST_PROXY_HOPS`, and optional rate/concurrency/timeout/size overrides; defaults are in `server/.env.example`.
- To connect the live site, deploy the backend and set the content of `<meta name="scout-api-base">` in `index.html` to its public HTTPS origin. Until then the page says the live scanner isn't connected yet.
