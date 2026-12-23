# Scout backend

Scout's passive HTTP security check backend. It accepts one public website address, makes a few read-only requests, and returns 12 checks from MDN HTTP Observatory with the evidence Scout observed. It is a small Node.js 24 service with no database, accounts, or disk persistence.

## What a scan does

- Checks `http://<host>/` and `https://<host>/` independently with `GET`.
- Reads `GET /robots.txt` on the primary final URL.
- Sends one CORS preflight (`OPTIONS`) with Scout's fixed `Origin` and `Access-Control-Request-Method: GET`.
- Runs Observatory's 12 passive checks on the captured responses and returns grade, score, evidence, recommendations, and MDN links.

It does **not** test for XSS, broken authentication, SQL injection, input validation, other pages, subdomains, or APIs; it does not submit forms, execute page JavaScript, crawl links, or accept custom headers/cookies. A good baseline result does not mean a site is secure. Results are not stored; targets and evidence live only in memory for the request.

## Engine and license

The checks and grading come from [`@mdn/mdn-http-observatory`](https://github.com/mdn/mdn-http-observatory) version `1.7.2` (algorithm version 6), used unmodified through its package imports. MDN HTTP Observatory is licensed under **MPL-2.0**; its license text ships in `node_modules/@mdn/mdn-http-observatory/LICENSE`. Scout owns the guarded network fetcher and the evidence/result mapping around the engine. `tough-cookie@5.0.0` (BSD-3-Clause) is used for the engine's cookie jar. Both are pinned exactly in `package.json`/`package-lock.json`.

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

Successful responses are `{ "ok": true, "result": { ... } }`. Errors are `{ "ok": false, "error": { "code", "message" } }`; the API returns `400` for invalid request/URL/authorization, `403` for a disallowed browser `Origin`, `422` for blocked, TLS-invalid, or unsupported targets, `429` with `Retry-After` for per-client rate limits, `502`/`504` for unreachable/timeout targets, and `503` with `Retry-After` when the global concurrency cap is reached. `GET /healthz` returns `{ "ok": true }`. All responses use `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, JSON content type, and no cookies.

## Configuration

Copy `.env.example` as a reference; the server does not load `.env` files itself, so set these in your host's environment settings or shell. Invalid values fail startup.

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

The safety rules (public-target-only DNS validation, pinned connections, verified TLS, fixed methods/headers, no redirects to non-public locations) are not configurable.

## Client address and proxy hops

By default rate limiting uses the socket peer address and ignores forwarding headers. Only set `SCOUT_TRUST_PROXY_HOPS` to the **exact** number of trusted reverse proxies in front of the service; Scout then takes the Nth `X-Forwarded-For` entry from the right and ignores the client-controlled left end. If the header is missing, shorter than configured, or contains a non-IP selected entry, Scout falls back to the socket peer address.

**Warning:** exposing the backend outside those proxies, or miscounting the hops, lets callers spoof or collapse rate-limit buckets. Rate-limit counters are also per process/instance; running multiple instances requires a shared limiter (not included).

## Deployment

Run one HTTPS Node 24 instance on any host that supports a long-running process (Render, Fly.io, Railway, a VPS, etc.). No disk or database is required. Terminate TLS at the host/proxy and set `SCOUT_TRUST_PROXY_HOPS` and `SCOUT_ALLOWED_ORIGINS` correctly. The API is unauthenticated: the `authorized: true` field is an attestation enforced by the UI checkbox and request validation, not proof of ownership, which is why checks are limited to a few read-only requests and rate-limited. Plan limits/Pro (Demo) remain browser-only; the server rate limit applies to every caller.

### Render

A root `render.yaml` Blueprint deploys `server/` as a free Node web service named `scout-backend`, pinned to Node 24, allowing `https://souichi7-tech.github.io` with one trusted proxy hop. Apply the Blueprint from the Render Dashboard, then set the site's `scout-api-base` meta tag to the service URL.

### Connecting the static site

The frontend reads its backend URL from a meta tag in the root `index.html`:

```html
<meta name="scout-api-base" content="https://your-scout-backend.example">
```

With the tag empty or absent, the page shows that the live scanner is not connected and disables starting a scan; it never generates simulated findings. Add the frontend origin to `SCOUT_ALLOWED_ORIGINS` (the default allows `https://souichi7-tech.github.io`). CORS allows only configured exact origins, the `POST` method, and the `Content-Type` request header; no credentials are allowed.

## Logging and privacy

Application logs are one JSON line per request to stderr with only `method`, `path`, `status`, `durationMs`, and (on errors) `errorCode`. Scout never logs request bodies, target URLs/hostnames, client IP addresses, request headers, evidence, or engine messages. Hosting providers may still retain their own standard connection/access logs (which can include source IPs); disable platform access logging where the host allows it. The only outbound connection during a scan is to the user-submitted public website.

## Safety model (summary)

- Public-unicast targets only; loopback, private, link-local/cloud metadata, CGNAT, multicast, documentation, benchmark, reserved, and IPv4-mapped IPv6 ranges are blocked.
- IP literals and alternate numeric IP encodings are rejected at validation; every DNS answer and every redirect hop is re-resolved and re-validated before a socket opens, then pinned to a validated address.
- HTTP and HTTPS roots are fetched independently; HTTPS certificates are always verified, and an untrusted certificate fails the scan with `TARGET_TLS_INVALID` (no unverified retry).
- Fixed GET/OPTIONS requests, 1 MiB uncompressed body cap, short per-request timeout, 25 s whole-scan deadline, redirect limit, per-client rate/concurrency limits, and global concurrency limit.
