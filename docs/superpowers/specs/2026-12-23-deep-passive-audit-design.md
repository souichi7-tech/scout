# Scout — Deep read-only security audit (design)

Date: 2026-12-23
Status: Approved (implemented 2026-12-23)

## Intent and why

Scout currently runs 12 passive HTTP checks from MDN HTTP Observatory on one page. That is real, but it misses things a site owner expects from a serious audit: HTTPS certificate and TLS health, DNS/email anti-spoofing records, mixed content and insecure forms, weak CSP rules, exposed sensitive files, directory listings, and basic hardening headers.

This change turns Scout into a **25-check read-only security audit** that returns prioritized, evidence-backed findings in plain English. It should feel thorough without attacking the site: every request is a fixed, safe GET, OPTIONS, DNS lookup, or TLS handshake. No payloads, form submissions, login attempts, or file/content brute forcing.

Success: a site owner enters a public site, waits a few seconds, and sees a clear summary — what needs urgent attention, what is recommended, what was checked, and what could not be checked — followed by a detailed report with evidence and next steps. Every item is tied to an observation. The report never calls the site "secure" and never hides what was not tested.

## Goals

- **25 checks across 5 groups:** headers & cookies (existing 12), HTTPS & TLS (2), DNS & email (3), page content (3), and exposure & hardening (5).
- **Prioritized findings:** each action item has a severity (`critical`, `high`, `medium`, `low`) and group. The report shows counts and sorts actions by severity.
- **Real threats, safely:** detect exposed `.git`/`.env`/`.svn`/SQL backups, directory listings, mixed content, insecure forms/password collection, weak CSP rules, expiring/weak certificates, legacy TLS 1.2 ciphers, missing SPF/DMARC/CAA, and missing hardening headers.
- **Honest output:** failures and non-applicable checks are labeled "not checked" or "informational", never guessed or turned into passes. The existing Observatory grade is kept but clearly labeled as the 12-check header baseline grade, not an overall security verdict.
- **Same safety bar:** public targets only, pinned DNS answers, verified TLS only, fixed read-only probes, redirect re-validation, short timeouts, body caps, rate limits, no stored scans, and no raw bodies/secrets in responses.
- **Fit the existing site:** keep the static build-free frontend, glass visuals, Plus Jakarta Sans, blue/orange palette, inline SVG icons, light/dark themes, AA contrast, 44px targets, visible focus, pricing, and Pro (Demo) behavior.

## Non-goals

- No active vulnerability testing: no XSS/SQLi payloads, CSRF, auth bypass, brute force, fuzzing, form submissions, or login attempts.
- No crawling other pages, subdomains, APIs, custom ports, JS-rendered DOM, or files outside the fixed probe list.
- No proof of domain ownership in this phase. Ownership verification is required before any active scanning phase.
- No new composite score, accounts, payments, stored history, scheduled scans, monitoring, or alerts.
- No third-party scanning APIs or API keys. The only outbound HTTP requests are to the submitted public site; DNS lookups use the host's resolver.
- No TLS 1.0/1.1 or weak-cipher support enumeration; no DKIM selector guessing, DNSSEC, or MTA-STS checks in this phase.
- No new page-builder or frontend dependencies.

## Anti-goals (would mean failure)

- Reporting an exposed file based only on a 200 status (SPA soft-404s must not trigger false alarms), or returning any file content, secret, cookie value, or raw body.
- Treating an unreachable/blocked/oversized probe as "passed".
- Probing arbitrary paths, adding query strings, or sending credentials/session data.
- Turning the Observatory grade into a claim about all 25 checks or calling a site secure.
- Letting new probes bypass the existing SSRF/TLS/redirect guards or exceed the request/size limits.
- Logging target data, evidence, DNS records, certificate details, or probe results.
- Leaving "12 passive checks", "What a scan sends", or "does not test" copy stale.

## Selected design

### Check catalog (25 checks)

Checks are returned in this stable order. Each has: `id`, `group`, `title`, `status` (`action` | `good` | `neutral` | `not-checked`), `severity` (only when `action`), `outcome` (stable machine reason), `summary`, `recommendation`, `evidence[]`, and optional `learnMore`.

#### Group 1 — Headers & cookies (12, existing engine)

The existing MDN HTTP Observatory checks and grade stay unchanged in logic: `content-security-policy`, `cookies`, `cross-origin-embedder-policy`, `cross-origin-opener-policy`, `cross-origin-resource-policy`, `cross-origin-resource-sharing`, `redirection`, `referrer-policy`, `strict-transport-security`, `subresource-integrity`, `x-content-type-options`, `x-frame-options`.

Action severity mapping (applies only when the engine marks the check `action`; unknown future ids default to `medium`):

- `high`: CSP, cookies, CORS, redirection.
- `medium`: HSTS, X-Frame-Options, X-Content-Type-Options.
- `low`: Referrer-Policy, Subresource Integrity, COOP, COEP, CORP.

#### Group 2 — HTTPS & TLS (2)

| Check | What is checked | Action rule / severity |
| --- | --- | --- |
| `tls-certificate` | Verified certificate for the target hostname: issuer, subject, validity window, days remaining, public key type/size. Runs only when the HTTPS root is usable (verification is still mandatory). | Expires in ≤7 days or RSA key <2048 bits: `high`; expires in ≤30 days: `medium`. Not checked when there is no verified HTTPS connection. |
| `tls-configuration` | Does a verified handshake negotiate TLS 1.3? Also performs one verified TLS 1.2 handshake to observe the negotiated cipher suite. | TLS 1.3 negotiated: `good`. TLS 1.2 only with an AEAD cipher: `neutral` ("TLS 1.2 works; TLS 1.3 not offered"). TLS 1.2 negotiated with a non-AEAD cipher (no GCM/CHACHA20/POLY1305/CCM): `medium`. Handshake failure/timeout: `not-checked`. Does not test TLS 1.0/1.1. |

#### Group 3 — DNS & email (3)

Email checks use the registrable ("mail") domain derived from the target hostname using the Public Suffix List (e.g. `www.example.co.uk` → `example.co.uk`). Evidence states the mail domain checked. A domain parser dependency (for example `tldts`, MIT) is added and pinned. If no registrable domain can be derived, the checks are `not-checked`.

| Check | What is checked | Action rule / severity |
| --- | --- | --- |
| `spf` | `v=spf1` TXT record on the mail domain; MX presence helps set priority. | Multiple SPF records or `+all`: `high`. No SPF when MX exists: `medium`; no SPF and no/unknown MX: `low`. `?all` or no `all` mechanism: `low`. `~all` or `-all`: `good`. DNS failure: `not-checked`. |
| `dmarc` | `v=DMARC1` TXT record at `_dmarc.<mailDomain>`. | Multiple/invalid records: `high`. Missing when MX exists: `medium`; missing with no/unknown MX: `low`. `p=none`: `low`. `p=quarantine`/`reject` with `pct=100` or omitted: `good`. Enforcement `pct<100`: `low`. DNS failure: `not-checked`. |
| `caa` | CAA records for the target hostname, climbing parent labels per DNS CAA lookup rules. | Record found: `good` (evidence lists tag names). No record found: `low`. DNS failure: `not-checked`. |

#### Group 4 — Page content (3)

Parsed from the primary final HTML response only (verified HTTPS preferred, HTTP if that is the only usable primary; HTML capped at 1 MiB). HTML parsing uses a real parser (`htmlparser2`, MIT, already present transitively through the engine, declared as a direct pinned dependency).

| Check | What is checked | Action rule / severity |
| --- | --- | --- |
| `mixed-content` | On an HTTPS final page, `http://` URLs in HTML attributes: script, stylesheet, iframe, object/embed (active) and images/media/icons (passive). | Any active mixed content: `high`; only passive: `medium`; none: `good`. Not checked when the primary is not verified HTTPS HTML. Inline CSS/JS-generated requests are not inspected. |
| `forms` | Forms and password inputs in the primary HTML: resolved form action scheme, method, presence of `type=password`. Forms are never submitted. | Password field on an HTTP page, any form action resolving to `http://`, or password field in a GET form: `high`. No such issue: `good`. Not checked when there is no primary HTML body. Evidence lists counts and sanitized form action URLs (no query/fragment). |
| `csp-strength` | Enforced `Content-Security-Policy` header(s) only. Effective `script-src` (falling back to `default-src`): missing restriction, `*`, `http:`; effective `'unsafe-inline'` (ignored when a nonce/hash/`strict-dynamic` is present in that policy); `'unsafe-eval'`. With multiple policies, a weakness is reported only if every policy permits it. | Missing script restriction, `*`, or `http:` source: `high`; effective `unsafe-inline` or `unsafe-eval`: `medium`; otherwise `good`. No enforced CSP, or Report-Only only: `not-checked` (the baseline CSP check already flags missing CSP). |

#### Group 5 — Exposure & hardening (5)

Probes run against the primary final origin over the verified primary scheme. All probe paths are a fixed list; nothing is enumerated or fuzzed. Probe bodies are capped at 64 KiB, inspected in memory, and discarded; content never reaches the API response or logs.

| Check | What is checked | Action rule / severity |
| --- | --- | --- |
| `exposed-files` | Fixed GET probes for `/.git/HEAD`, `/.env`, `/.svn/wc.db`, `/backup.sql`. If `/.git/HEAD` matches, one extra probe confirms `/.git/config`. | Strong signatures only, never status alone: Git ref/commit (and optional config section), env-file assignments with at least one secret-like key, SQLite header, SQL dump markers; HTML/soft-404 bodies are rejected. `.git` or `.env`: `critical`; `.svn` or `backup.sql`: `high`. No hit and all probes conclusive: `good`; partial failures: `neutral` ("not all probes could be checked"); none conclusive: `not-checked`. Evidence lists only paths and finding type, never content. |
| `directory-listing` | Autoindex signature (`Index of /...` title plus parent-directory/index markup) in the primary final HTML and fixed probes `/uploads/` and `/backup/`. | Primary entry page is a listing: `high`; only a fixed subdirectory: `medium`; no listing and probes conclusive: `good`; partial failures: `neutral`; none conclusive: `not-checked`. Evidence lists paths only. |
| `security-txt` | Fetch `/.well-known/security.txt` over the primary verified HTTPS origin. Accept a body ≤16 KiB. | Valid `Contact` + future `Expires`: `good`. Missing, unreadable/invalid fields, or expired: `low` action. Not HTTPS, timeout/blocked: `not-checked`. Contact values are not echoed. |
| `permissions-policy` | `Permissions-Policy` header on the primary final response. | Present and non-empty: `good`; missing: `low`. Header not echoed beyond a short confirmation. |
| `information-disclosure` | `Server` and `X-Powered-By` headers on the primary final response. | Header value containing a version-like digit: `low` action with sanitized header name/value. Header present without a version: `neutral`. Neither present: `good`. |

### Scan flow

1. Validate JSON and target URL, require `authorized: true`, apply the existing per-client rate/concurrency limits and global cap.
2. Fetch HTTP and HTTPS roots with the existing guarded fetcher. A verified HTTPS certificate remains mandatory for HTTPS; untrusted certificates still fail with `TARGET_TLS_INVALID` before any deep check.
3. Require a usable primary response as today. Then run in parallel, bounded by the existing 5 s per-operation timeout and 25 s scan deadline:
   - existing `/robots.txt` and CORS preflight;
   - TLS certificate/protocol inspection for the target hostname (verified, pinned to a validated public address);
   - DNS checks (SPF, DMARC, MX, CAA) on the mail domain;
   - fixed exposure and `security.txt` probes on the primary final origin;
   - local HTML/content checks on the already-captured primary HTML.
4. Optional checks fail closed to `not-checked` (or `neutral` for partial probe coverage); they never fabricate a pass and never fail the whole scan. The whole-scan deadline remains fatal; if it expires, no result is returned and no local Free scan is consumed.
5. Merge the 12 engine checks and 13 Scout checks into the stable 25-check result, compute summary counts, and return JSON.

No new configuration flags are required. Keep the existing rate limits (5 scans/10 min per client, 1 active/client, 4 concurrent globally), request timeout (5 s), scan timeout (25 s), redirect limit (5), root body cap (1 MiB), and probe body cap (64 KiB). Safety rules remain non-configurable.

### Safety and privacy rules for new checks

- Reuse the existing guarded fetch path for every probe: URL validation, DNS resolution and public-address validation, pinned socket, certificate verification, redirect re-validation, redirect limit, timeout, and body cap. Probes are GET only, no custom headers, cookies, query strings, or request bodies.
- TLS inspection reuses `isPublicAddress` and address pinning; it opens verified `tls` sockets only after the hostname's resolved addresses are validated. Every socket is destroyed on completion, timeout, or error.
- DNS queries only target record types for the already-validated target/mail domain through the configured resolver; failures are non-fatal and never print resolver internals.
- Evidence redaction:
  - Never include probe response bodies, env values/keys, SQL content, Git config content, cookie values, arbitrary headers, or raw HTML.
  - Sanitize form/mixed-content URLs by dropping credentials, query strings, and fragments; cap examples (≤5) and length.
  - DNS evidence includes records/qualifiers only as needed for the finding; headers used for evidence are limited to CSP, Permissions-Policy, Server, X-Powered-By plus existing kept headers, sanitized and truncated.
  - `security.txt` evidence states field presence/expiry only, not contact values.
- API logs stay as today: method, path, status, duration, and error code only. No target, DNS, TLS, probe path result, or evidence logging.
- Public disclosure on the page: the "What a scan sends" section lists the exact fixed paths (`/.git/HEAD`, `/.env`, `/.svn/wc.db`, `/backup.sql`, conditional `/.git/config`, `/uploads/`, `/backup/`, `/.well-known/security.txt`), the two TLS handshakes, and DNS record lookups. No file enumeration or attack payloads.

### API result contract

`POST /api/scan` request stays `{ "url": "...", "authorized": true }` with the same error codes and headers. Success response:

```json
{
  "ok": true,
  "result": {
    "target": "https://example.com/",
    "scannedAt": "2026-12-23T19:06:17.783Z",
    "durationMs": 5120,
    "engine": {
      "name": "MDN HTTP Observatory",
      "version": "1.7.2",
      "algorithmVersion": 6
    },
    "coverage": {
      "kind": "read-only-audit",
      "checksRun": 25,
      "groups": ["headers-cookies", "tls", "dns-email", "page-content", "exposure-hardening"],
      "mailDomain": "example.com"
    },
    "grade": "F",
    "score": 10,
    "summary": {
      "urgent": 5,
      "recommended": 6,
      "passed": 8,
      "informational": 3,
      "notChecked": 3,
      "total": 25
    },
    "needsAttention": true,
    "checks": [
      {
        "id": "exposed-files",
        "group": "exposure-hardening",
        "title": "Exposed sensitive files",
        "status": "action",
        "severity": "critical",
        "outcome": "git-metadata-exposed",
        "summary": "Git metadata files are publicly readable on this site.",
        "recommendation": "Block access to /.git/ at your web server or reverse proxy, then rotate any secrets that may have been committed.",
        "evidence": ["/.git/HEAD matched a Git metadata signature."],
        "learnMore": "https://owasp.org/www-project-web-security-testing-guide/"
      }
    ]
  }
}
```

Rules:

- `checks` has exactly 25 items in stable catalog order. `grade`/`score` are still the Observatory 12-check baseline only and are labeled that way everywhere.
- `summary.urgent` = action checks with `critical`/`high`; `summary.recommended` = action checks with `medium`/`low`; `passed` = `good`; `informational` = `neutral`; `notChecked` = `not-checked`; counts sum to `total`.
- `severity` is present only on `action` checks. `learnMore` is optional and must be an HTTPS documentation link (MDN, OWASP, or similarly maintained source); the UI label is generic ("Learn more (opens in a new tab)").
- `mailDomain` is the registrable domain used for SPF/DMARC/MX, or `null` if not derivable.
- Error codes, status codes, caching/CORS headers, and request validation are unchanged.

### Frontend and copy changes

- **Result heading:** "Read-only security audit for `<host>`" (not "Passive check").
- **Top-line summary:** before the groups, show summary counts from `result.summary`: "X urgent · Y recommended · Z passed · W informational · V not checked (25 checks)". Use text labels, not color alone.
- **Meta line:** scan time, target, "MDN HTTP Observatory 1.7.2 (algorithm 6) · Header baseline grade F, 10/100 (12 checks only) · What does the grade mean?". Do not imply the grade covers all 25 checks.
- **Action items:** one group sorted critical → high → medium → low, each item showing a severity pill ("Critical", "High", "Medium", "Low") and its group label. Keep the expandable fix guide: summary, "What we saw" evidence, "What to do" recommendation, optional learn-more link.
- **Also checked:** compact rows for `good`, `neutral`, and `not-checked` with labels "No action needed for this check", "Informational only", and "Not checked". Not-checked rows must not look like passes.
- **Zero action items:** heading "No action items in these 25 read-only checks"; never "secure", "safe", or "clean".
- **Limits block, always visible:** dynamic date and 25-check count plus: "This read-only audit checked 25 items on the main page and fixed public paths: header baseline, HTTPS certificate and negotiated TLS, DNS/email/CAA records, HTML mixed content/forms/CSP rules, fixed sensitive-file probes, directory listing, security.txt, Permissions-Policy, and Server/X-Powered-By headers. It did not test for XSS, SQL injection, broken login or access control, other pages, subdomains, APIs, JavaScript-rendered content, form submissions, TLS 1.0/1.1 support, DKIM/DNSSEC/MTA-STS, or full file enumeration. No action items does not mean your site is secure."
- **Page copy:** title/meta description/hero/about/scan/CTA/footer move from "12 passive checks" to "25 read-only checks"; "passive" is replaced by "read-only" or "non-invasive" where probes are involved. Keep the friendly coach tone. Pricing prices/structure stay; every "All 12 passive checks" bullet becomes "All 25 read-only checks"; Pro "Demo" buttons/badges and Enterprise mailto remain.
- **What a scan sends:** list DNS lookups for SPF/DMARC/CAA/MX on the mail domain, TLS handshakes, fixed paths, conditional `/.git/config`, and one CORS preflight; state that bodies/probe results aren't stored and forms are never submitted.
- **Loading state:** "Running a read-only audit for `<host>`…"; no fake progress steps.
- **Contract guard:** accept a result only when `coverage.kind === "read-only-audit"`, `coverage.checksRun === 25`, `checks.length === 25`, and `summary.total === 25`. An older backend or unexpected payload shows the existing "unexpected response" error; no partial fake report.
- **Accessibility:** severity has text; badges meet AA contrast in light/dark; disclosure controls stay keyboard-operable with `aria-expanded`/`aria-controls`; focus moves to the result heading as today; 44px targets retained.

### Backend shape and dependencies

```text
server/src/
  config.js        unchanged defaults (engine metadata, timeouts, limits)
  url.js           unchanged URL validation/normalization
  ip-rules.js      unchanged public-address classification
  fetch.js         extend probe fetch (binary/text small body, kept headers)
  observatory.js   existing 12 checks + severity mapping + group metadata
  tls.js           verified TLS cert/protocol inspection (new)
  dns-checks.js    SPF/DMARC/MX/CAA checks on mail domain (new)
  content-checks.js  HTML parsing for mixed content, forms, CSP strength,
                     directory listing, permissions/info headers (new)
  exposure.js      fixed-path exposure, security.txt, subdirectory probes (new)
  deep-audit.js    runs optional checks, maps status/severity, builds summary (new)
  scan.js          orchestration with shared deadline
  server.js        unchanged API/CORS/errors
```

- Add direct pinned dependencies: `htmlparser2` (MIT, already installed transitively) and a Public Suffix List parser such as `tldts` (MIT). Update `package-lock.json`, `server/package.json`, and the README license/dependency notes (including MPL-2.0 engine disclosure remains).
- No new services, database, disk storage, engine, or runtime configuration. Node 24 remains required.
- `fetch.js` probe support must go through the same guarded chain; expose a small-body probe returning status, kept headers, and a capped Buffer/text for signature checks only.

### Deployment order

Because the frontend auto-publishes from GitHub Pages while the Render service is Blueprint-managed and needs a Manual Deploy after backend commits:

1. Implement and test backend + frontend together locally.
2. Commit/push; in Render, manually deploy the backend update and verify `/healthz` and a real 25-check scan (CORS included).
3. Once the backend returns the 25-check contract, let the GitHub Pages frontend update publish; verify the live page end-to-end.

If the frontend deploys before the backend, the contract guard shows the "unexpected response" error rather than a broken or fake report. The existing `scout-api-base` URL does not change.

## Testing and verification

- **Unit tests:** each new check's action/good/neutral/not-checked branches; severity mapping; summary counts always sum to 25; mail-domain derivation (including multi-part suffixes) and fallback; CAA parent climb; CSP rules incl. nonce/hash + multiple policies; mixed-content active vs passive and URL sanitization; form GET/password/http rules; env/Git/SQLite/SQL signatures and SPA-soft-404 rejection; security.txt parsing/expiry; info-disclosure header sanitization; no raw body/secret content in evidence.
- **Network/fixture tests:** local fixture server for probes (404/HTML fallback vs true exposure signatures, oversized probe body cap, redirects, blocked/private redirect still rejected, timeout → not-checked); injected DNS resolver for all record cases and failures; TLS tests with local fixtures/mocks for expiry/key/cipher and handshake failure; verify probe requests never include user cookies or query strings and never fetch arbitrary paths.
- **API tests:** existing error/CORS/body/rate-limit tests remain; success response has 25 checks, summary, severity, groups, and no raw probe content.
- **Frontend tests:** contract guard (12-check old payload rejected; 25-check accepted); summary rendering; action sorting by severity; severity/status labels; limits text; copy says 25 read-only checks and no "secure" claims; quota still consumed only on valid success; loading/error/focus behavior.
- **Browser verification before release:** controlled local fixture site showing mix of critical/high/low/good/not-checked; real authorized public site scan via deployed Render backend and GitHub Pages; light/dark; narrow viewport; keyboard flow; console clean; no probe content in browser network response beyond evidence strings.
- **Acceptance:** deployed `/api/scan` returns 25 checks with correct summary and redaction, and the live page renders the report for a real site. No scan of a third-party site with exposure probes without permission.

## Files touched

- `server/src/fetch.js`, `observatory.js`, `scan.js` and new TLS/DNS/content/exposure/deep-audit modules; `server/src/config.js` only if a timeout constant needs sharing.
- `server/package.json`, `server/package-lock.json`, `server/README.md`, `server/.env.example` (only if new config/docs needed).
- New and updated backend tests under `server/test/`.
- `index.html`, `app.js`, `styles.css`, `tests/app.test.mjs`, `tests/page.test.mjs`.
- `docs/design.md`, this spec, and the implementation plan under `docs/superpowers/plans/`.

## Calls made

- Keep the MDN Observatory 12-check engine, grade, and score as the **header baseline**; do not invent a new combined score. Top-line clarity comes from severity counts, sorting, and specific evidence.
- Rename the product framing to **read-only audit** because fixed exposure probes are not passive observation, while staying honest that this is not active vulnerability testing.
- Deeper passive coverage is delivered first; verified active scanning (ownership proof + ZAP/Nuclei-style safe templates) remains the next phase and needs separate infrastructure.
- New optional checks fail to `not-checked`/`neutral`, never to a pass; the whole-scan deadline still returns no result if the scan is actually cut off.
- The fixed probe path list is small and disclosed; no wildcard paths, extension brute force, or dictionary attacks.
- DNS/email checks use the registrable mail domain via a pinned PSL parser to avoid false alarms on `www` and multi-part suffixes.

## Approval

Approve this design to proceed to the implementation plan and code. Open to changing the check list, severity thresholds, or dropping a low-priority check before implementation starts.
