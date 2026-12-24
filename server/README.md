# Scout backend

Scout's read-only website security audit backend. It accepts one public website address, makes a small fixed set of read-only requests (HTTP/TLS, DNS, and a few fixed-path probes), and returns 25 checks with the evidence Scout observed. It is a small Node.js 24 service with no database, accounts, or disk persistence.

## What a scan does

- Checks `http://<host>/` and `https://<host>/` independently with `GET`.
- After a usable primary response, runs in parallel (bounded by the 5 s per-operation timeout and 25 s whole-scan deadline):
  - `GET /robots.txt` on the primary final URL and one CORS preflight (`OPTIONS`) with Scout's fixed `Origin` and `Access-Control-Request-Method: GET`.
  - **Headers & cookies (12):** MDN HTTP Observatory's header checks on the captured responses (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, COOP/COEP/CORP, cookies, CORS, redirection, SRI).
  - **HTTPS & TLS (2):** a verified certificate inspection (issuer, validity, days remaining, public key type/size) and negotiated TLS configuration (TLS 1.3 preference plus one verified TLS 1.2 handshake to observe the cipher suite). Only when the primary response is verified HTTPS.
  - **DNS & email (3):** SPF, DMARC, and CAA lookups on the registrable mail domain derived with the Public Suffix List (MX presence sets priority); CAA climbs parent labels. DNS failures are `not-checked`, not errors.
  - **Page content (3):** mixed content, form/action inspection (forms are never submitted), and enforced-CSP strength, parsed from the captured primary HTML (≤1 MiB).
  - **Exposure & hardening (5):** fixed GET probes to `/.git/HEAD`, `/.env`, `/.svn/wc.db`, `/backup.sql`, plus `/.git/config` only when `/.git/HEAD` matches a Git signature; directory-listing signature checks on the primary HTML and fixed probes `/uploads/` and `/backup/`; `/.well-known/security.txt` over verified HTTPS only (≤16 KiB); and `Permissions-Policy` / `Server` / `X-Powered-By` header checks.
- Returns 25 checks in a stable order with `group`, `title`, `status` (`action` | `good` | `neutral` | `not-checked`), `severity` (action checks only), `outcome`, `summary`, `recommendation`, `evidence`, optional HTTPS `learnMore`, plus `coverage` and `summary` counts. `grade`/`score` are the Observatory 12-check header baseline only.
- Fixed probes run through the same guarded fetcher with a 64 KiB body cap. Probe bodies are inspected in memory and discarded; strong content signatures only (never status alone); no path enumeration. Optional check failures fail closed to `not-checked` (or `neutral` for partial coverage); `TARGET_TIMEOUT` remains fatal.

It does **not** test for XSS, broken authentication, SQL injection, input validation, CSRF, brute force, other pages, subdomains, APIs, JavaScript-rendered content, TLS 1.0/1.1, DKIM/DNSSEC/MTA-STS, or enumerate files outside the fixed paths; it does not submit forms, execute page JavaScript, or accept custom headers/cookies. A read-only audit with no action items does not mean a site is secure. Results are not stored; targets, probe bodies, and evidence live only in memory for the request.

## Engine, dependencies, and licenses

The 12 baseline checks and grading come from [`@mdn/mdn-http-observatory`](https://github.com/mdn/mdn-http-observatory) version `1.7.2` (algorithm version 6), used unmodified through its package imports. MDN HTTP Observatory is licensed under **MPL-2.0**; its license text ships in `node_modules/@mdn/mdn-http-observatory/LICENSE`. Scout owns the guarded network fetcher, the 13 deep checks (TLS, DNS/email, content, exposure/hardening), and the evidence/result mapping around the engine. `tough-cookie@5.0.0` (BSD-3-Clause) is used for the engine's cookie jar. `htmlparser2@12.0.0` (MIT) parses the returned HTML for Scout's content checks, and `tldts@7.6.10` (MIT, pulls `tldts-core@7.6.10`) derives the registrable mail domain. All are pinned exactly in `package.json`/`package-lock.json`.

## Requirements and local run

- Node.js **24 or newer**
- No database or external service

```sh
cd server
npm ci
npm start          # listens on PORT (default 8787)
npm test           # node --test (unit + local integration, no live-internet dependency)
```

`POST /api/scan` expects `Content-Type: application/json` and a small body:

```json
{ "url": "https://example.com", "authorized": true }
```

Successful responses are `{ "ok": true, "result": { ... } }`, where `result` contains `target`, `scannedAt`, `durationMs`, `engine`, `coverage` (`kind: "read-only-audit"`, `checksRun: 25`, `groups`, `mailDomain`), `grade`, `score`, `summary` (`urgent`, `recommended`, `passed`, `informational`, `notChecked`, `total: 25`), `needsAttention`, and 25 `checks`. `grade`/`score` cover only the 12-check header baseline. Errors are `{ "ok": false, "error": { "code", "message" } }`; the API returns `400` for invalid request/URL/authorization, `403` for a disallowed browser `Origin`, `422` for blocked, TLS-invalid, or unsupported targets, `429` with `Retry-After` for per-client rate limits, `502`/`504` for unreachable/timeout targets, and `503` with `Retry-After` when the global concurrency cap is reached. `GET /healthz` returns `{ "ok": true }`. All responses use `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, JSON content type, and no cookies.

## Configuration

Copy `.env.example` as a reference; the server does not load `.env` files itself, so set these in your host's environment settings or shell. Invalid values fail startup. No new configuration flags are required for the 25-check audit.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8787` | HTTP listen port |
| `SCOUT_ALLOWED_ORIGINS` | `https://souichi7-tech.github.io` | Comma-separated exact browser origins allowed to call the API (for local development add e.g. `http://localhost:8000`) |
| `SCOUT_TRUST_PROXY_HOPS` | `0` | Number of trusted reverse proxies in front of the backend; see below |
| `SCOUT_RATE_LIMIT_MAX` | `5` | Scan requests allowed per client per window |
| `SCOUT_RATE_LIMIT_WINDOW_MS` | `600000` | Rate-limit window (10 minutes) |
| `SCOUT_MAX_CONCURRENT` | `4` | Scans allowed to run at once across all clients |
| `SCOUT_REQUEST_TIMEOUT_MS` | `5000` | Per-request timeout |
| `SCOUT_SCAN_TIMEOUT_MS` | `25000` | Whole-scan deadline (fatal if exceeded) |
| `SCOUT_MAX_REDIRECTS` | `5` | Redirect hop limit |
| `SCOUT_MAX_BODY_BYTES` | `1048576` | Uncompressed body read cap (1 MiB) |

The safety rules (public-target-only DNS validation, pinned connections, verified TLS, fixed methods/headers/paths, no redirects to non-public locations) are not configurable.

## Client address and proxy hops

By default rate limiting uses the socket peer address and ignores forwarding headers. Only set `SCOUT_TRUST_PROXY_HOPS` to the **exact** number of trusted reverse proxies in front of the service; Scout then takes the Nth `X-Forwarded-For` entry from the right and ignores the client-controlled left end. If the header is missing, shorter than configured, or contains a non-IP selected entry, Scout falls back to the socket peer address.

**Warning:** exposing the backend outside those proxies, or miscounting the hops, lets callers spoof or collapse rate-limit buckets. Rate-limit counters are also per process/instance; running multiple instances requires a shared limiter (not included).

## Deployment

Run one HTTPS Node 24 instance on any host that supports a long-running process (Render, Fly.io, Railway, a VPS, etc.). No disk or database is required. Terminate TLS at the host/proxy and set `SCOUT_TRUST_PROXY_HOPS` and `SCOUT_ALLOWED_ORIGINS` correctly. The API is unauthenticated: the `authorized: true` field is an attestation enforced by the UI checkbox and request validation, not proof of ownership, which is why checks are limited to a small fixed set of read-only requests and rate-limited. Plan limits/Pro (Demo) remain browser-only; the server rate limit applies to every caller.

### Render

A root `render.yaml` Blueprint deploys `server/` as a free Node web service named `scout-backend`, pinned to Node 24, allowing `https://souichi7-tech.github.io` with one trusted proxy hop. Apply the Blueprint from the Render Dashboard, then set the site's `scout-api-base` meta tag to the service URL. Because the service is Blueprint-managed, backend commits require a **Manual Deploy** in Render.

### Deployment order with the static site

1. Commit/push backend and frontend together.
2. In Render, manually deploy the backend update; verify `/healthz`, CORS, and a real 25-check scan.
3. Confirm the GitHub Pages frontend updated, then verify the live page end-to-end.

The frontend contract guard requires `coverage.kind === "read-only-audit"`, `coverage.checksRun === 25`, 25 checks, and `summary.total === 25`. If the frontend publishes before the backend, it shows the "unexpected response" error rather than a broken or fake report. The existing `scout-api-base` URL does not change.

### Connecting the static site

The frontend reads its backend URL from a meta tag in the root `index.html`:

```html
<meta name="scout-api-base" content="https://your-scout-backend.example">
```

With the tag empty or absent, the page shows that the live scanner is not connected and disables starting a scan; it never generates simulated findings. Add the frontend origin to `SCOUT_ALLOWED_ORIGINS` (the default allows `https://souichi7-tech.github.io`). CORS allows only configured exact origins, the `POST` method, and the `Content-Type` request header; no credentials are allowed.

## Logging and privacy

Application logs are one JSON line per request to stderr with only `method`, `path`, `status`, `durationMs`, and (on errors) `errorCode`. Scout never logs request bodies, target URLs/hostnames, client IP addresses, request headers, probe paths/results, DNS records, certificate details, evidence, or engine messages. Probe response bodies are inspected in memory and discarded; only paths/finding types enter evidence. Hosting providers may still retain their own standard connection/access logs (which can include source IPs); disable platform access logging where the host allows it. The only outbound HTTP/TLS connections during a scan are to the user-submitted public website; DNS queries use the host's resolver.

## Safety model (summary)

- Public-unicast targets only; loopback, private, link-local/cloud metadata, CGNAT, multicast, documentation, benchmark, reserved, and IPv4-mapped IPv6 ranges are blocked.
- IP literals and alternate numeric IP encodings are rejected at validation; every DNS answer and every redirect hop is re-resolved and re-validated before a socket opens, then pinned to a validated address.
- HTTP and HTTPS roots are fetched independently; HTTPS certificates are always verified, and an untrusted certificate fails the scan with `TARGET_TLS_INVALID` (no unverified retry). TLS inspection also pins validated addresses and verifies certificates.
- Fixed GET/OPTIONS requests and fixed probe paths only (no enumeration); 1 MiB uncompressed root body cap, 64 KiB probe body cap, 16 KiB `security.txt` cap, short per-request timeout, 25 s whole-scan deadline, redirect limit, per-client rate/concurrency limits, and global concurrency limit.
- Optional deep checks fail closed to `not-checked` (never a fabricated pass); the whole-scan deadline (`TARGET_TIMEOUT`) remains fatal.
- Never returned or logged: raw probe response bodies, env values/keys, SQL/Git config contents, `security.txt` contact values, cookie values, arbitrary headers, or resolved IPs.
