# Scout Passive Backend — Implementation Plan

Date: 2026-12-23
Spec: `docs/superpowers/specs/2026-12-23-real-backend-design.md`

Execute in order; each task leaves `node --test` green.

## Task 1 — Server package and safe primitives

Files: `server/package.json`, `server/.gitignore`, `server/.env.example`, `server/src/config.js`, `server/src/ip-rules.js`, `server/src/url.js`, `server/test/ip-rules.test.mjs`, `server/test/url.test.mjs`.

- Create an ESM Node >=24 package with scripts `start`/`test`; depend on `@mdn/mdn-http-observatory@1.7.2` and `tough-cookie@5.0.0` (exact pins, committed lockfile).
- `config.js`: parse `PORT`, `SCOUT_ALLOWED_ORIGINS` (default `https://souichi7-tech.github.io`), `SCOUT_TRUST_PROXY_HOPS` (default 0), rate/concurrency/timeout/size settings; exact-origin normalization; invalid values fail startup.
- `ip-rules.js`: classify parsed public unicast IPv4/IPv6 only; fail closed on private, loopback, link-local/metadata, CGNAT, multicast, documentation, benchmark, reserved, mapped IPv4; reject IPv6 outside 2000::/3 and special subranges.
- `url.js`: normalize public roots to `scheme://host/`; reject IP literals/alternate numeric encodings, credentials, single labels, non-default ports, non-http(s), >2048; `validateRedirectUrl` applies same shape rules to resolved `Location`.
- Tests: every range/case, mapped IPv6, numeric host encodings, ports, credentials, path stripping, redirect forms.

## Task 2 — Guarded fetcher

Files: `server/src/fetch.js`, `server/test/fetch.test.mjs`, optional `server/test/fixtures/` certs.

- `createGuardedFetcher({ config, resolve, classifyAddress, connect })`; production defaults use DNS all-answers lookup, `isPublicAddress`, and Node `http`/`https` with pinned `lookup`, `agent: false`, verified TLS, fixed headers.
- Per-hop: resolve all addresses → reject any non-public → select/pin one → request; re-resolve each redirect hop; manual redirects max 5; reject disallowed redirect shape; classify cert errors as fatal `TARGET_TLS_INVALID`; per-request timeout and shared scan deadline; stop reading non-HTML/redirect bodies; stream-decompress gzip/deflate/br with 1 MiB uncompressed cap; only keep allowlisted response headers and HTML body.
- Return `{ scheme, final, usable, history, failure }`; fatal TLS/deadline errors propagate.
- Tests with local fixture server + injected resolver/connector: private DNS rejected before socket, pinned answer not changed by second resolution, redirect blocks, loops/hop limit, oversized/compressed bodies cut off, timeout, invalid cert fails `TARGET_TLS_INVALID` without retry, HTTP-only/HTTPS-only partial shape.

## Task 3 — Observatory adapter and scanner

Files: `server/src/observatory.js`, `server/src/scan.js`, `server/src/errors.js`, `server/test/observatory.test.mjs`, `server/test/scan.test.mjs`.

- `observatory.js`: build engine-compatible `Requests`/headers/`Session`/jar; call `@mdn/mdn-http-observatory/src/scanner/index.js` `analyzeScan`; map all 12 checks with status from `getScoreModifier`, plain-text summaries/recommendations, MDN learn-more, evidence; strip HTML; jar cookies from observed `Set-Cookie` only; never return raw cookies/bodies/headers; override incomplete CORS to neutral Scout "could not check".
- Evidence builder: observed header values (truncated/capped), redirect chains with query/fragment removed, cookie names/flags only, script counts from HTML, per-scheme failure notes. Output exact API result shape: target, scannedAt, durationMs, engine, coverage, grade, score, needsAttention, checks.
- `scan.js`: fetch HTTP/HTTPS roots independently; apply primary/partial-failure rules from spec (HTTPS usable primary else HTTP; HTTPS unsupported status fatal; TLS invalid fatal; timeout/blocked/unreachable mapping); fetch `/robots.txt` and one CORS `OPTIONS` on primary final URL with fixed Scout Origin; non-fatal failures; whole-scan deadline fatal; return result or safe `ScanError`.
- Tests: deterministic fixture through real engine asserts 12 checks, grade/score passthrough, modifier-based statuses, no raw cookie/HTML, CORS override; orchestrator partial failure/scheme/status/timeout mapping.

## Task 4 — HTTP API, limits, server

Files: `server/src/limiter.js`, `server/src/server.js`, `server/src/index.js`, `server/README.md`, `server/test/api.test.mjs`, `server/test/limiter.test.mjs`.

- `limiter.js`: per-client HMAC-hash map (process random key), default 5/10min and 1 active, global 4 active, Retry-After; injection clock; client address from socket or trusted XFF hop from the right with validation/fallback.
- `server.js`: node:http; exact `/api/scan` POST and `/healthz` GET; exact-origin CORS/preflight; JSON body ≤2 KiB; strict field validation/order; all error codes/statuses; `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, no cookies; safe error messages; structured one-line stderr log without target/IP/body/headers.
- `index.js` starts server; README covers architecture, engine/license (MPL-2.0 Observatory), local run, env, deployment, proxy-hop warning, hosting logs, and setting the frontend meta tag.
- Tests: success and every error code, CORS allow/deny/preflight, body cap/type, rate/concurrency/Retry-After, proxy-hop XFF cases, log redaction.

## Task 5 — Frontend live integration and copy

Files: `index.html`, `app.js`, `styles.css`, `docs/design.md`.

- `index.html`: live passive-check copy across head/hero/about/scan/results/CTA/footer; add API meta tag; remove demo-preview and XSS/auth/input promises, Max pages, Scan depth; add authorization checkbox and error container, scanner status message, result metadata/groups/limits containers; update pricing bullets/demo note; keep prices, Demo badges/buttons, mailto Enterprise, themes.
- `app.js`: remove simulator/demo scan logic from live path; read API base meta; disable with friendly message when absent; validate URL + authorization + quota; POST only `{url, authorized:true}`; indeterminate status with honest checking message; render real result metadata/grade link/action items/also-checked/evidence/limits; error mapping to field error summary or focusable non-blaming status; increment local Free usage only after `ok:true`; keep plan/quota helpers.
- `styles.css`: checkbox, focusable status message, indeterminate bar, result metadata/groups/evidence/limits/neutral/good states, responsive/accessible themes.
- `docs/design.md`: append shipped passive-backend section and limits.
- Update `tests/page.test.mjs` for new DOM/copy/CSS contract; update `tests/app.test.mjs` for live fetch flow, no fake fallback, auth/quota/error/focus/result rendering.

## Task 6 — Verify

- Run `npm test` in `server/` and `node --test` in repo root.
- Run a local fixture scan through the real server test harness (not public network dependency); optionally live local smoke against a public site if network permits.
- Run `graphify update .` if available and check `git status`/diff; do not commit/push without showing changes.
