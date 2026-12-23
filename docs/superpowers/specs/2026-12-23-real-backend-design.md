# Scout — Real passive security backend (design)

Date: 2026-12-23
Status: Draft for approval

## Intent and why

Scout currently shows **simulated** findings. The page says clearly that it is a demo and never contacts the site, so the results are not evidence about a real website.

This change gives Scout a real backend that runs a **passive HTTP security check** against one public website address and returns what it actually observed. It should make Scout's results worth trusting: every finding is backed by a real response, every pass is labeled for what it does and does not cover, and failures are shown as failures — never filled in with example findings.

The first release is deliberately narrow. It checks the site's main page and the response headers, cookie flags, redirect behavior, CORS response, and script tags that MDN HTTP Observatory knows how to assess. It does **not** test for XSS, broken authentication, SQL injection, or input-validation bugs. Scout's current copy promises those checks, so the copy must change in the same release.

Success: a visitor confirms they are allowed to scan a site, submits `https://example.com`, and within a few seconds sees 12 real checks with observed evidence, plain-English fixes, a timestamp, and a clear statement of what was not tested. If the site cannot be scanned, they see why, with no made-up result.

## Goals

- **Real passive scan:** one backend endpoint accepts a public website address, performs read-only HTTP(S) requests, and returns all 12 checks from `@mdn/mdn-http-observatory` (pinned to `1.7.2`, algorithm version 6).
- **Trustworthy output:** findings, passes, and neutral results are tied to observed headers/responses. Include scan time, normalized target, engine name/version/algorithm, checks run, the engine's score/grade, evidence, fix guidance, and an MDN learn-more link.
- **Honest limits:** state in the UI that this is one page and 12 passive checks, and that a good result is not proof a site is secure.
- **Safe by construction:** authorization confirmation, public-unicast targets only, pinned DNS answers, redirect re-checks, read-only methods, no user-supplied headers or cookies, short timeouts, response caps, rate limits, and a concurrency cap.
- **No fake fallback:** if the backend is not configured, unreachable, or returns an error, the UI shows that. It never falls back to the demo simulator in a live scan.
- **Private by default:** no accounts, scans stored, database, cookies, analytics, or third-party calls. Targets/results live only in memory for the request.
- **Fit the existing site:** keep the glass design system, Plus Jakarta Sans, blue/orange, inline SVG icons, light/dark themes, 44px targets, visible focus, friendly tone, and the existing plan/quota Demo behavior for Free and Pro.

## Non-goals

- Active vulnerability testing: no XSS payloads, SQL injection, auth bypass, brute force, form submission, or input fuzzing.
- Crawling multiple pages, following links, scanning subdomains, custom ports, APIs, files, or logged-in areas.
- Executing page JavaScript or parsing rendered DOM; script tags are read from the returned HTML only.
- Investigated beyond Observatory's 12 checks: no TLS configuration grade, DNS hygiene, malware, SEO, or third-party OSINT.
- Real accounts, payments, Pro entitlement enforcement, server-side usage history, teams, or Enterprise features. Existing Pro (Demo) remains browser-only; the server rate limit is separate and applies to everyone.
- Scan history, scheduled scans, exports, CI integrations, or a dashboard.
- Rehosting the static site away from GitHub Pages.

## Anti-goals (would mean failure)

- Showing simulated, sample, or guessed findings in a live result.
- Calling a site "secure", "clean", or "safe" because no checks lost points.
- An error, timeout, blocked address, or non-200 backend response producing a result or consuming a free scan.
- Any route from the backend to localhost, private networks, link-local/cloud metadata, multicast/reserved addresses, or a non-public redirect target — including through DNS rebinding, alternate IP encodings, URL credentials, or non-default ports.
- Logging or persisting scan targets, raw response headers, cookie values, or client IP addresses.
- Exposing session cookie values in API responses or the page.
- Promising XSS, authentication, or input-validation coverage, or leaving "Max pages"/"Scan depth" controls that do nothing.
- Breaking themes, focus handling, responsive layout, existing pricing controls, or the `node --test` workflow.

## Constraints

- The live site is static files on GitHub Pages. The backend is a separate HTTPS service; browsers call it cross-origin.
- Backend runtime: Node.js 24 or newer (required by the Observatory package). Pin package versions and commit the lockfile. License notice for MPL-2.0 engine code goes in the server README.
- Frontend stays build-free: plain HTML, CSS, and JS. No new frontend dependencies.
- No database, disk persistence, or mandatory third-party service. The first deployment is a single backend instance; in-memory limits are acceptable for that.
- The scanner API URL is configuration, not a secret. It is read from `<meta name="scout-api-base" content="...">` in `index.html`; empty means "live scanner not connected" and disables starting a scan.
- `docs/design.md`, `index.html`, tests, and this spec's implementation plan must match the shipped behavior.

## Approaches considered

| | Approach | Verdict |
|---|---|---|
| A | **Scout backend + Observatory checks and grader.** Scout performs guarded read-only fetches, adapts the captured responses to the shape the Observatory analyzer expects, and calls the engine's own 12 tests and scoring code. | **Chosen.** Keeps the proven check logic and grade, while Scout owns the security-critical network path and the evidence/privacy mapping. |
| B | **Run the Observatory CLI/package scan as-is after a preflight URL/DNS check.** | Rejected. The engine resolves DNS and follows redirects itself. A preflight check can be bypassed by rebinding or a redirect to a private address; isolating it safely needs separate egress-firewall infrastructure. |
| C | **Proxy the public MDN Observatory API.** | Rejected. It stores scans, caches them for up to 24 hours (GET), limits scans per host, and depends on a third party's availability. It is not Scout's own backend and gives less control over evidence and privacy. |
| D | **Self-host Web-Check with selected modules.** | Rejected. It is an OSINT/site-profile suite with many active or browser-based modules and third-party API keys; narrowing it to a trustworthy passive baseline is more work than wrapping Observatory's focused checks. |
| E | **Write Scout's own scanner/checks.** | Rejected earlier. Owning every check and false-positive decision is much larger than the first real release needs. |

Decided with the owner: Route A, wrapping a proven open-source passive scanner rather than building detectors or hosting active DAST.

## Selected design

### What one scan covers

- One public website root: scheme `http` or `https`, a DNS hostname, and the matching default port (`http` with 80, `https` with 443). A supplied path, query string, or fragment is ignored; the result always shows the normalized root URL that was actually checked (for example `https://example.com/`).
- Reject at validation: non-HTTP(S) schemes, IP literals, single-label hostnames, credentials in the URL, non-default or mismatched ports, and strings that do not parse as absolute URLs. Internationalized hostnames are normalized by the standard URL parser.
- Like Observatory, the scan checks **both** `http://host/` and `https://host/` so it can judge HTTPS upgrades, then reads `GET /robots.txt` on the primary session and sends one CORS preflight `OPTIONS` with a fixed Scout `Origin` and `Access-Control-Request-Method: GET`.
- Read-only requests only: GET, plus the single OPTIONS preflight. No POST, form submissions, custom request headers, user cookies, credentials, fuzzing payloads, page scripts, or link crawling. Redirects are followed manually up to 5 hops.
- HTTPS certificates are **always verified**. Scout never retries an unverified connection. An expired, self-signed, wrong-host, or otherwise untrusted certificate fails the whole scan with `TARGET_TLS_INVALID` (even if HTTP works), because none of the 12 checks is a TLS check and an unverified response must not earn a good baseline score. The error message tells the owner to fix the certificate and try again.

#### Partial failures

- HTTP and HTTPS roots are fetched independently. A root fetch is **usable** when its redirect chain ends on a final status the engine accepts (2xx, 3xx, 401, 403). A connection error, timeout, blocked redirect, or unsupported final status is recorded as that scheme's failure and does not abort the other scheme.
- An HTTPS certificate failure is always fatal, as above. Otherwise the primary response is HTTPS when HTTPS produced any final response, or HTTP when HTTPS did not produce one. If the primary final status is unsupported (for example 404 or 500), return `TARGET_RESPONSE_UNSUPPORTED` rather than falling back to the other scheme. If neither scheme produces a final response, return `TARGET_TIMEOUT` when any root timed out, otherwise `TARGET_UNREACHABLE`.
- If one root failed but the other produced a usable primary response, return a normal result. Evidence for affected checks states the failure ("HTTPS root did not respond within 5 seconds", "HTTP connection refused"), so an engine outcome such as "no HTTPS" is not presented as if the site had been fully checked. This lets Scout report an HTTP-only or HTTPS-only site honestly instead of turning every partial outage into no result.
- A failed or timed-out `/robots.txt` fetch is ignored. A failed or timed-out CORS `OPTIONS` is non-fatal; the CORS check gets a neutral outcome with evidence that the preflight did not complete, not a claim that no CORS headers exist.
- The 25-second whole-scan deadline is fatal: if it expires before the primary result and auxiliary requests settle, return `TARGET_TIMEOUT`. Auxiliary requests still get their own 5-second per-request timeout, so they normally finish or fail well before the deadline.
- HTML body reads are capped at 1 MiB uncompressed; non-HTML bodies are not stored. Compressed responses are capped after decompression too.

### Engine and result pipeline

1. Validate the request body and URL; require `authorized: true`.
2. Apply per-client rate limit and global concurrency limit.
3. Fetch with Scout's guarded client and collect response metadata: status, security-relevant headers, redirect history, script tag attributes, CORS response, and per-scheme failure reasons. Do not keep full response bodies after extracting what the analyzer needs. Only verified HTTPS responses are used.
4. Build a `Requests`-compatible object (Axios-style header access, response fields, redirect history, session URL, and a cookie jar populated only from observed `Set-Cookie` headers) and call Observatory's `analyzeScan`. The engine's 12 tests and grader stay authoritative, except that an incomplete CORS preflight is reported as Scout's neutral "could not check" outcome instead of the engine's "not implemented" pass. Per-scheme fetch failures are attached as evidence to the checks they affect.
5. Map every engine output to a Scout check: stable check id, title, `status`, raw `outcome`, plain-text summary, recommendation, evidence, and MDN link.
6. Strip HTML from engine descriptions/recommendations to plain text, attribute MDN links from the engine's topic map, cap evidence length/count, and return JSON.

Status comes from the engine's score modifier, not just its `pass` flag:

- `action`: the check lost points (`scoreModifier < 0`).
- `good`: the check earned credit (`scoreModifier > 0`).
- `neutral`: no points gained or lost. Observatory counts some of these as passed, so the UI must not label every non-`action` result as a security success.

`needsAttention` is true only when at least one check is `action`. The engine's overall grade and score are shown with the label that they come from Observatory's 12-check baseline, not from Scout.

### Evidence and privacy rules

Evidence is the reason a result can be trusted. Each check includes a short list of observed facts, for example:

- "No `Content-Security-Policy` header on the final HTTPS response."
- "`Strict-Transport-Security: max-age=31536000; includeSubDomains` on the HTTPS response."
- "HTTP redirected to HTTPS: 301 then 200 (2 hops)."
- "3 external script origins found; 2 script tags have no `integrity` attribute."
- "2 cookies set; both have `Secure` and `HttpOnly`; 1 is missing `SameSite`."

Evidence rules:

- Never return raw `Set-Cookie` values, cookie session values, response bodies, or request headers. Cookie evidence may name a cookie and list flag problems, never its value.
- Only include security-relevant response headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, COOP/COEP/CORP, and CORS `Access-Control-*` headers), truncated and capped. Permissions-Policy is not one of the 12 checks. Do not echo arbitrary headers.
- Redirect evidence shows scheme/host/path and status code; strip query strings and fragments from displayed URLs to avoid leaking tokens.
- Recommendations and summaries are plain text. The browser writes them with `textContent`; no engine HTML is injected.
- Learn-more links point to MDN pages via the engine's topic map, opening in a new tab with `rel="noopener noreferrer"`.

### API contract

`POST /api/scan` with `Content-Type: application/json`, body limited to 2 KiB:

```json
{ "url": "https://example.com", "authorized": true }
```

Reject malformed JSON, unknown types, missing/extra fields, URLs over 2048 characters, or `authorized !== true`. The API is public but unauthenticated; `authorized` is an attestation enforced by the UI checkbox and body validation, not proof of ownership. That is acceptable only because scanning is limited to a few read-only requests and is rate-limited.

Successful response, `200 OK`:

```json
{
  "ok": true,
  "result": {
    "target": "https://example.com/",
    "scannedAt": "2026-12-23T10:13:20.563Z",
    "durationMs": 4210,
    "engine": {
      "name": "MDN HTTP Observatory",
      "version": "1.7.2",
      "algorithmVersion": 6
    },
    "coverage": { "kind": "passive-http-baseline", "checksRun": 12 },
    "grade": "B",
    "score": 65,
    "needsAttention": true,
    "checks": [
      {
        "id": "content-security-policy",
        "title": "Content Security Policy",
        "status": "action",
        "outcome": "csp-not-implemented",
        "summary": "Content Security Policy (CSP) header not implemented.",
        "recommendation": "Implement one, see MDN's Content Security Policy documentation.",
        "evidence": ["No Content-Security-Policy header on the final HTTPS response."],
        "learnMore": "https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/CSP"
      }
    ]
  }
}
```

All 12 checks are always returned, in a stable order; `recommendation` may be an empty string for checks that need no action. `grade` and `score` are the engine's values, not recalculated by Scout.

Error response shape:

```json
{ "ok": false, "error": { "code": "TARGET_UNREACHABLE", "message": "We couldn't reach example.com. Check the address, or try again when the site is available." } }
```

| HTTP | Code | When |
|---|---|---|
| 400 | `INVALID_REQUEST` | Bad content type, malformed/oversized JSON, unknown/missing fields |
| 400 | `INVALID_URL` | Not an absolute http(s) URL, credentials, IP literal, single-label host, non-default port, too long |
| 400 | `AUTHORIZATION_REQUIRED` | `authorized` is not `true` |
| 403 | `ORIGIN_NOT_ALLOWED` | Browser `Origin` not in the configured allowlist |
| 422 | `TARGET_BLOCKED` | Initial or redirect target is non-public, uses a disallowed scheme/port, or too many redirects |
| 422 | `TARGET_TLS_INVALID` | HTTPS certificate is expired, self-signed, for the wrong host, or otherwise untrusted; Scout never retries unverified |
| 422 | `TARGET_RESPONSE_UNSUPPORTED` | Primary site response is outside the statuses the engine can evaluate (it accepts 2xx, 3xx, 401, 403) |
| 429 | `RATE_LIMITED` | Per-client request limit or per-client concurrency hit; include `Retry-After` |
| 502 | `TARGET_UNREACHABLE` | DNS or connection failure with no usable primary response; no result exists |
| 503 | `SCANNER_BUSY` | Global concurrency cap reached; include `Retry-After` |
| 504 | `TARGET_TIMEOUT` | No usable primary response because a root timed out, or the whole-scan deadline expired |
| 500 | `INTERNAL_ERROR` | Anything unexpected; no internals in the response |

All responses use `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Type: application/json; charset=utf-8`, and no cookies. Error messages are safe to display in the UI. No stack traces, resolved IPs, internal hostnames, or raw engine errors leave the server.

`GET /healthz` returns `{ "ok": true }` for hosting checks; it reveals no version or target data.

### Network safety (must not be configurable off)

- Only globally routable unicast addresses count as public. Fail closed for loopback, RFC 1918 private, link-local (including `169.254.169.254`), CGNAT, multicast, unspecified, broadcast, documentation/benchmark/reserved ranges, and IPv6 equivalents, after normalizing IPv4-mapped IPv6 forms.
- Block IP literals and alternate numeric encodings at URL validation. The standard URL parser resolves numeric host forms before classification, and a final hostname pattern check rejects all IP forms.
- For every request and every redirect hop: resolve the hostname, validate **all** returned IPv4/IPv6 addresses, choose one validated address, and pin the socket to it while keeping the original hostname for the `Host` header and TLS SNI/certificate verification. Do not let the HTTP client resolve the hostname again. A fresh hop re-resolves and re-validates.
- Reject redirects that use credentials, a scheme other than http/https, a non-default port, an IP literal, or a hostname with any non-public answer. The Location URL is resolved relative to the current URL before checking.
- Use Node's `http`/`https` directly with a per-scan agent; ignore proxy environment variables. Do not use `fetch` or an HTTP library's automatic redirect following.
- Fixed request headers only: `Host`, `User-Agent` identifying Scout with the project URL, `Accept`, and the CORS test's `Origin`/`Access-Control-Request-Method`. No compression negotiation beyond what is needed to parse HTML. Destroy sockets and per-scan agents when done.
- The test suite may inject a resolver/connector double through module boundaries. Production has no environment flag, query parameter, or header that allows private targets.

### Abuse, logging, and privacy

- Per client address: default 5 scan requests per 10 minutes (counting every syntactically valid, authorized scan request, even if the target later fails) and 1 scan running at a time. Rate limiting uses a per-process random key to hash the client address in memory; raw addresses are not stored in the limiter map. Counters disappear on restart.
- Client address: by default the socket peer address, ignoring forwarding headers. `SCOUT_TRUST_PROXY_HOPS` defaults to `0`. When the service is reachable only through exactly `N` trusted proxies, set it to `N` and take the `N`th `X-Forwarded-For` entry from the right (the rightmost entry is the client for `N=1`; for `N=2`, the next entry left is the client). Never read the leftmost entry or a provider-specific header. If the header is missing, shorter than `N`, or any selected entry is not a valid IP, fall back to the socket peer. Deployment docs must say that exposing the backend outside the proxies or miscounting hops lets callers spoof or collapse rate-limit buckets.
- Global: default at most 4 scans running at once; extra work gets `503 SCANNER_BUSY` with `Retry-After` instead of an unbounded queue.
- Rate-limit windows and limits are environment settings; the safety checks are not. A single instance is assumed. Scaling horizontally later requires a shared limiter; until then, limits are per instance.
- Application logs go to stderr as one structured line per request with method, path, status, duration, and error code only. Never log request bodies, target URLs, hostnames, IP addresses, headers, evidence, or engine messages. Hosting providers may still keep standard connection/access logs; deployment docs must say so rather than claim "no logs anywhere". Disable platform access logging where the chosen host allows it.
- No analytics, error-reporting SDK, or external lookup service is added. The only outbound connection during a scan is to the user-submitted public site. The browser makes no third-party calls while scanning besides the configured backend.

### Frontend and copy changes

- **API configuration:** read `apiBase` from the meta tag. Empty `apiBase` disables the live submit with a friendly inline "the live scanner isn't connected yet" message; no request is sent and no demo result is generated. There is no build step or runtime environment file.
- **Scan form:** remove Max pages and Scan depth. Add a required checkbox: "I own this site or have permission to scan it." Server errors that concern the URL/authorization appear in the existing focusable error summary; server/network failures appear in a focusable, non-blaming status message and reset the button. The submit button reads "Run security check"; in-flight it is disabled with `aria-busy` and an indeterminate progress bar with one honest message ("Checking example.com's security headers…"). Do not fake step-by-step progress.
- **Plans/quota:** keep `scout-plan` and `scout-scan-usage` behavior and Pro (Demo) controls. The local free scan is recorded only after a successful `ok: true` result; scan errors do not consume it. Server rate limits apply to every plan, including Pro (Demo); the pricing demo note says Pro (Demo) only changes the browser limit.
- **Live result layout:**
  - Result heading states the target and that this is a passive check, for example "Passive check for example.com".
  - A metadata line shows scan time and "MDN HTTP Observatory · Grade B, 65/100 (baseline score)" with a short link explaining what the grade is.
  - **Action items** (`status: action`): each is an expandable fix guide like today, showing summary, "What we saw" evidence, "What to do" recommendation, and an MDN link. No fabricated code examples.
  - **Also checked** (`good`/`neutral`): compact rows with summary and evidence, expandable for details. Neutral rows say "No action suggested by this baseline", not "Passed".
  - **Limits, always visible:** "This checked 12 passive HTTP security settings on one page on [date]. It did not test for XSS, login problems, input validation, or other pages and subdomains. No action items does not mean your site is secure."
  - If no action items: heading "No action items in these 12 passive checks", same limits block; never "Your site is secure" or an unqualified "clean".
  - Do not show raw engine output, unknown outcomes, or unredacted header values.
- **Page copy:** update title, meta description, hero, "About", scan section, results/CTA, pricing bullets, and footer to describe a real passive HTTP security check on one page. Remove all demo-preview claims and "All scan depths" bullets (replace with "All 12 passive checks"). Keep the separate pricing cards/prices, Pro "Demo" badges/buttons, Enterprise section and mailto link. "Try demo" becomes "Check a site" or equivalent.
- **What Scout sends:** add a short plain-English section stating that a scan reads the site's HTTP and HTTPS root, `/robots.txt`, and one CORS preflight; does not submit forms, guess passwords, or test for XSS; and does not save results. Link the limits alongside every result as above.
- Accessibility: checkbox error is announced and focusable, progress is status text (not a live-updating fake percentage), result heading receives focus as today, disclosures keep `aria-expanded`/`aria-controls`, links are keyboard reachable, and every control keeps a 44px target.

### Backend shape and deployment

```text
server/
  package.json, package-lock.json, .gitignore, .env.example, README.md
  src/config.js        environment parsing and safe defaults
  src/url.js           URL validation/normalization
  src/ip-rules.js      public-address classification (IPv4/IPv6, mapped forms)
  src/fetch.js         guarded HTTP(S) client: DNS validation/pinning, redirects, caps
  src/observatory.js   adapter to Observatory's analyzeScan + check metadata/mapping
  src/scan.js          orchestration, limits, evidence redaction
  src/server.js        node:http server, routing, CORS, JSON/body handling, errors
  test/*.test.mjs      unit + local integration tests (node --test)
```

- Runtime dependencies stay minimal: the pinned Observatory package, plus direct `axios`/`tough-cookie` dependencies if the adapter needs their classes (do not rely on transitive imports). No web framework, database driver, or logging library.
- Environment: `PORT`, `SCOUT_ALLOWED_ORIGINS` (comma-separated exact origins; default `https://souichi7-tech.github.io`), `SCOUT_TRUST_PROXY_HOPS` (default `0`; see client address rule), and optional rate-limit/concurrency/timeout overrides with the defaults above. Local development adds `http://localhost:<port>` explicitly.
- Deployment target: one HTTPS Node 24 instance on any host that supports a long-running process (Render, Fly.io, Railway, a VPS, or similar). No disk or database. The owner provides the public API origin and sets the meta tag; local development and tests do not need it. Provider choice is an open release call, not a coding blocker.
- GitHub Pages remains the frontend host. CORS allows only configured origins and the `POST` method with `Content-Type`; no credentials. Preflight requests get the same allowlist check.

## Testing and verification

- **Unit tests:** URL accept/normalize/reject cases; public-address classification for every blocked range and IPv4-mapped IPv6; alternate numeric IP encodings; hostnames/CNAME answers with any private address; redirect parsing and hop limit; evidence redaction (cookie values never appear); plain-text conversion; status mapping by score modifier; error-code mapping.
- **Network tests:** local fixture server plus injected resolver/connector for tests. Prove that a public-looking hostname resolving to loopback/private/link-local is rejected before a socket opens; a second resolver answer cannot redirect the pinned connection; redirects to private addresses, IP literals, bad ports, or other schemes are rejected; oversized/compressed bodies, slow responses, and redirect loops are cut off. Cover invalid-certificate HTTPS failing with `TARGET_TLS_INVALID` and making no unverified retry; HTTP-only and HTTPS-only sites returning honest partial-failure evidence; failed `/robots.txt` and CORS preflight being non-fatal; unsupported primary status returning `TARGET_RESPONSE_UNSUPPORTED`; and the whole-scan deadline returning `TARGET_TIMEOUT`.
- **Engine/adapter tests:** deterministic response fixtures fed through Observatory's analyzer and Scout's mapper; assert all 12 checks, grade/score passthrough, expected action/good/neutral statuses, and that no raw cookie value or engine HTML is exposed. No live-internet dependency in CI.
- **API tests:** success and every error code; CORS allowlist/preflight; content-type and 2 KiB body limit; `Cache-Control: no-store`; rate-limit and concurrency responses; client-address selection with `0/1/2` trusted proxy hops, spoofed left entries, malformed/short headers, and socket fallback; structured logs contain no target/IP/body.
- **Frontend tests:** request sends only `{url, authorized: true}`; disabled/unconfigured backend never simulates; successful result increments local free usage once, failed/rate-limited result does not; loading resets on error; focus/error summary behavior; removed depth/max-pages fields; page contract for live copy, limitations, pricing/demo fairness note, no XSS/auth/input-validation claims, and no "secure" claim.
- **Browser verification before release:** real scan of a site with missing headers and one with stronger headers; blocked/private URL error; server-down error; free quota use/reset only on success; keyboard and screen-reader focus order; light/dark; narrow viewport; console clean.
- **Acceptance:** on a public test site whose headers are known, Scout's checks and evidence match the observed responses and Observatory's analyzer, and all safety tests above pass. Without a configured reachable backend, the page shows an unavailable error and zero simulated findings.

## Files touched

- `server/` — new backend, tests, README, env example, and lockfile.
- `index.html` — live copy, API meta tag, form fields/authorization checkbox, result container additions, limits and privacy text; pricing bullet updates.
- `app.js` — live fetch flow, checkbox validation, indeterminate progress, result rendering by check status, error mapping, removal of simulation from the live path, updated exports/tests hooks.
- `styles.css` — checkbox, evidence lists, metadata, also-checked rows, limits block, indeterminate progress, error state using existing tokens.
- `tests/app.test.mjs`, `tests/page.test.mjs` — updated wiring/behavior and page contract tests.
- `docs/design.md` — current product record updated to describe the passive backend and its limits.
- `docs/superpowers/specs/` and `docs/superpowers/plans/` — this design and the implementation plan.
- Local ignores for `server/node_modules`, `server/.env`, and test artifacts.

## Calls made (builder can settle details)

- Scout's safe fetcher plus Observatory's analyzer is preferred over the engine's own retriever or CLI because the network guard must own DNS and redirects.
- Missing optional headers that earn zero points are `neutral`, not failures or successes; action items are driven by score modifiers.
- A single root-page passive baseline replaces the scan-depth/max-pages UI. Active checks and multi-page scanning are a later product decision.
- No live "demo fallback": when the backend is absent, the scanner is visibly unavailable. The old simulator is removed from the live page.
- The public observatory grade is shown as context with limits, not as a verdict on the whole site.
- Partial failures are reported, not hidden or invented: the other scheme can still produce a result with the failure in evidence; failed robots/CORS checks are non-fatal; an untrusted HTTPS certificate is always a `TARGET_TLS_INVALID` error and Scout never retries unverified.
- Client identity for rate limits is the socket address unless the operator explicitly declares trusted proxy hops; forwarding headers are parsed from the trusted end only, never the client-controlled left end.
- Final rate/timeout values above are defaults and may be tuned during implementation without changing behavior.

## Open calls for the owner

- **Backend hosting/provider and public URL** for the live GitHub Pages cutover. Coding, tests, and local use do not need it; the live page stays "scanner not connected" until the URL is set.
- Confirm that the first release should be this passive-only baseline and that removing the XSS/authentication/input-validation promises and depth/page controls is acceptable. If active testing is wanted now, it is a different, heavier design.
