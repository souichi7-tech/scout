# Scout Deep Read-Only Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. This session runs inline (native), one task at a time, with the plan checkboxes as the todo list and `.superpowers/sdd/<plan>/progress.md` as the ledger.

**Goal:** Expand Scout from 12 passive header checks to a 25-check read-only security audit with prioritized, evidence-backed findings and an honest 25-check frontend report.

**Architecture:** Keep the guarded fetcher and MDN Observatory adapter. Add focused backend modules for TLS, DNS/email, HTML content, and fixed exposure probes; orchestrate them in parallel with a shared deadline and merge 12 baseline checks + 13 Scout checks into one result with summary counts. Update the static frontend to validate and render the new contract.

**Tech Stack:** Node.js 24 ESM, `node:test`, existing `@mdn/mdn-http-observatory@1.7.2`, `tough-cookie@5.0.0`, direct `htmlparser2@12.0.0`, `tldts` (latest pinned), build-free HTML/CSS/JS frontend.

**Spec:** `docs/superpowers/specs/2026-12-23-deep-passive-audit-design.md`

## Global Constraints

- Node.js >=24; backend dependencies pinned exactly; no database, disk persistence, or third-party scanning service.
- Frontend stays static HTML/CSS/JS with no build step and no new frontend dependencies.
- Exactly 25 checks in stable order across 5 groups: headers-cookies (12), tls (2), dns-email (3), page-content (3), exposure-hardening (5).
- Status: `action` | `good` | `neutral` | `not-checked`; action severity: `critical` | `high` | `medium` | `low`; summary counts sum to 25.
- Keep Observatory grade/score labeled as the 12-check header baseline only; never claim a site is secure.
- Fixed probe list only: `/.git/HEAD`, conditional `/.git/config`, `/.env`, `/.svn/wc.db`, `/backup.sql`, `/uploads/`, `/backup/`, `/.well-known/security.txt`; GET only, no query strings, cookies, or bodies.
- Never return raw probe bodies, env/git/SQL contents, secrets, cookie values, or arbitrary headers. Sanitize URLs (no query/fragment/credentials).
- Keep existing SSRF protections, pinned DNS, verified TLS, redirect revalidation, timeouts, body caps, rate limits, CORS, headers, and error codes.
- Keep pricing, Pro Demo buttons/badges, Enterprise mailto, themes, fonts, colors, inline SVG icons, AA contrast, 44px targets, and visible focus.
- Do not commit or push until the user has been shown the changes and approved it. Run `graphify update .` after code changes and before the final summary. Exclude `.superpowers/` locally.

## Review Focus

1. SPA or soft-404 `200 text/html` responses to `/.env`, `/.git/HEAD`, `/backup.sql`, or directory probes must never be reported as exposed files.
2. A failed DNS lookup (timeout/SERVFAIL) must produce `not-checked`, not a missing-record action or a pass; `www` and multi-part suffixes must resolve to the correct mail domain.
3. Certificates expiring in 7/30 days, RSA <2048 bits, TLS 1.2 CBC-only negotiation, and TLS 1.3-only sites must map to the right status/severity without false failures.
4. CSP edge cases: multiple policies, nonces/hashes/strict-dynamic disabling `'unsafe-inline'`, and Report-Only-only headers must not cause false action items.
5. Probe timeouts/blocked redirects are non-fatal `not-checked`/`neutral` outcomes; a whole-scan deadline abort still returns no result; old 12-check backend responses are rejected by the new frontend contract guard.

---

### Task 1: Dependencies, probe fetch, and kept headers

**Files:**
- Modify: `server/package.json`, `server/package-lock.json`, `server/src/fetch.js`, `server/README.md`
- Test: `server/test/fetch.test.mjs`

**Interfaces:**
- Consumes: existing `createGuardedFetcher({ config, resolve, classifyAddress, send })`, `fetchChain`, `readDecodedBody`.
- Produces: `guarded.fetchProbe(url, { deadlineAt, maxBytes = 65536 })` returning the `fetchChain` shape with `final.body` as a capped `Buffer` for 2xx non-redirect GET responses; kept headers include `permissions-policy`, `server`, `x-powered-by`; `KEPT_HEADERS` unchanged otherwise.

- [ ] **Step 1:** Add failing tests in `server/test/fetch.test.mjs` for `fetchProbe` reading a non-HTML binary/text body up to the cap, not reading bodies on 404/redirect/403, and retaining only `permissions-policy`/`server`/`x-powered-by` among the new headers. Also verify `fetchProbe` still blocks redirects to a non-public address and respects the deadline.
- [ ] **Step 2:** Run `npm test` in `server/` and confirm the new probe tests fail.
- [ ] **Step 3:** Install direct pinned dependencies (`htmlparser2@12.0.0`, `tldts` latest exact), update lockfile, extend `KEPT_HEADERS`, generalize `readDecodedBody`/`requestHop`/`fetchChain` minimally for probe bodies, implement `fetchProbe`. Document new direct dependencies in README license section.
- [ ] **Step 4:** Run `npm test` in `server/`; all fetch tests pass. Do not commit yet (user approval gate).

### Task 2: HTML content checks

**Files:**
- Create: `server/src/content-checks.js`
- Test: `server/test/content-checks.test.mjs`

**Interfaces:**
- Consumes: primary final HTML string + final URL + final response headers.
- Produces: `evaluateContentChecks({ html, finalUrl, primaryScheme, headers, now = Date.now })` returning `[mixed-content, forms, csp-strength, directory-listing-root, permissions-policy, information-disclosure]` partial check objects `{ id, status, severity?, outcome, summary, recommendation, evidence[] }` (deep-audit adds group/title). Also export pure helpers `parseCsp(headerValues)`, `isDirectoryListing(html)`, `sanitizeDisplayUrl(value, base)` for tests.
- Exact rules: spec sections Group 4 and Group 5 (`directory-listing` root signal only in this module; permissions/info headers). `html === null` yields `not-checked` for mixed-content/forms/directory root; no enforced CSP yields `not-checked` for csp-strength; multiple CSP policies only flag weaknesses present in all policies.

- [ ] **Step 1:** Write failing tests covering active vs passive mixed content, relative/protocol-relative URLs ignored, URL query/fragment stripped; password form on HTTP, GET password, `http://` form action, clean form; CSP missing, Report-Only only, nonce/hash/strict-dynamic with unsafe-inline, unsafe-eval, wildcard/http, missing script/default-src, multiple policies; autoindex signature true/false; Permissions-Policy present/missing; Server/X-Powered-By with/without version digits; `html=null` not-checked cases.
- [ ] **Step 2:** Run `cd server; npm test` (or `node --test test/content-checks.test.mjs`) and confirm failure.
- [ ] **Step 3:** Implement `content-checks.js` using `htmlparser2` DOM parsing and the exact rules/sanitization from the spec. Cap evidence items (≤6) and text (≤280 chars).
- [ ] **Step 4:** Run focused test file and full `server` suite; pass.

### Task 3: DNS and email checks

**Files:**
- Create: `server/src/dns-checks.js`
- Test: `server/test/dns-checks.test.mjs`

**Interfaces:**
- Produces: `deriveMailDomain(hostname)` using `tldts.getDomain(hostname, { allowPrivateDomains: false })` with hostname fallback; `collectDnsChecks({ hostname, mailDomain, config, deadlineAt, resolveTxt, resolveMx, resolveCaa })` returning `{ mailDomain, checks: [spf, dmarc, caa] }` partial checks.
- Production default resolver: `dns.promises.Resolver` with timeout bounded by the per-request budget; injected resolver functions for tests. Absence errors (`ENODATA`, `ENOTFOUND`, `ENONAME`) are "no records"; other failures are "lookup failed" → `not-checked`.
- Exact rules: spec Group 3 (multiple SPF/+all high, missing SPF/DMARC severity based on MX, `~all`/`-all` good, `?all`/no all low, DMARC none/quarantine/reject/pct, CAA parent climb capped, evidence never prints secret-like values and caps lengths).

- [ ] **Step 1:** Write failing tests for mail domain derivation (`www.example.co.uk` → `example.co.uk`, `user.github.io` → `user.github.io` with private suffixes ignored, fallback); SPF good/missing(+MX/-MX)/multiple/`+all`/`?all`/no all/failure; DMARC good/reject/quarantine/none/missing(+MX/-MX)/multiple/pct<100/failure; CAA found at host/parent/none/failure; no raw DNS internals in evidence.
- [ ] **Step 2:** Run focused new test and confirm failure.
- [ ] **Step 3:** Implement `dns-checks.js` with bounded concurrent lookups and pure evaluators. Use `resolveTxt` chunk joining (`chunks.join("")`).
- [ ] **Step 4:** Run focused test + `server` suite; pass.

### Task 4: TLS inspection

**Files:**
- Create: `server/src/tls.js`
- Test: `server/test/tls.test.mjs`

**Interfaces:**
- Produces: `inspectTls({ hostname, config, deadlineAt, resolve = defaultResolve, classifyAddress = isPublicAddress, connectTls = defaultConnectTls, now = Date.now })` returning raw metadata:
  - `{ certificate: { ok: true, subject, issuer, validTo, daysRemaining, keyType, keyBits, protocol, cipher } | { ok: false, failure }, configuration: { ok: true, highestProtocol, highestCipher, tls12Cipher } | { ok: false, failure } }`
- Export pure `evaluateTlsChecks(metadata, now)` returning partial checks `[tls-certificate, tls-configuration]` with exact severity rules from spec Group 2.
- Connections: resolve and validate all addresses as public, pin one via `pinnedLookup`, verify TLS (`rejectUnauthorized: true`, SNI hostname), 5 s budget, destroy sockets. Highest handshake plus one TLS 1.2 handshake only when highest is >TLS1.2. Weak cipher check: TLS 1.2 cipher without `/GCM|CHACHA20|POLY1305|CCM/i` → medium action.

- [ ] **Step 1:** Write failing tests for expiry 8/29/6 days and RSA 1024/2048, EC key, trusted normal cert, absent cert/HTTPS; TLS 1.3 good, TLS 1.2 AEAD neutral, TLS 1.2 CBC medium action, handshake failure not-checked; verify `inspectTls` rejects non-public resolved addresses before calling `connectTls` and destroys/times out via mocked connector.
- [ ] **Step 2:** Run focused test; confirm failure.
- [ ] **Step 3:** Implement `tls.js` using `node:tls`/`node:crypto` X509 data and existing `pinnedLookup`/`isPublicAddress`; use injected connector for tests; sanitize subject/issuer and cap evidence.
- [ ] **Step 4:** Run focused test + `server` suite; pass.

### Task 5: Fixed exposure probes

**Files:**
- Create: `server/src/exposure.js`
- Test: `server/test/exposure.test.mjs`

**Interfaces:**
- Consumes: guarded fetcher with `fetchProbe`.
- Produces: `collectExposureChecks({ fetcher, primaryFinal, primaryScheme, html, deadlineAt, mailDomain? })` returning partial checks `[exposed-files, directory-listing (subdirs), security-txt]` merged later with content root directory check. Also pure `detectExposedSignature(path, { status, headers, body, finalUrl })` and `parseSecurityTxt(buffer, now)` exported for tests.
- Exact signatures only (spec Group 5): Git HEAD/config, env with ≥2 assignment lines + secret-like key and non-HTML, SQLite magic, SQL dump markers non-HTML; never status-only. HTML responses rejected for these file probes. `security.txt`: 2xx, ≤16 KiB, valid `Contact:` and future `Expires:`; contact values not echoed. Probe failure = inconclusive; `fetchProbe` `TARGET_TIMEOUT` from whole deadline propagates, per-request failure becomes failure result and non-fatal.
- Directory subprobes `/uploads/` and `/backup/`; root listing comes from Task 2. `exposed-files` status: action if hit (critical for git/env, high for svn/backup.sql); good if all probes conclusive; neutral if partial; not-checked if none conclusive. Same conclusive/partial logic for directory subprobes.

- [ ] **Step 1:** Write failing tests for each signature true/false: SPA HTML soft-404 rejected for `.env`/`.git/HEAD`/`backup.sql`; git HEAD triggers `.git/config` probe only then; env key detection; SQLite header; SQL dump; 404/403/401 conclusive; timeout/5xx partial neutral; all failed not-checked; critical/high severities; evidence contains no body/secret values; directory subprobe listing; security.txt valid/missing/expired/bad/missing Contact/non-HTTPS/not-checked; no query strings/cookies in requests.
- [ ] **Step 2:** Run focused test; confirm failure.
- [ ] **Step 3:** Implement `exposure.js` with fixed paths only, 64 KiB probe cap, 16 KiB security.txt cap, strong signatures, sanitized evidence.
- [ ] **Step 4:** Run focused test + `server` suite; pass.

### Task 6: Deep-audit orchestration and 25-check result

**Files:**
- Modify: `server/src/observatory.js`, `server/src/scan.js`
- Create: `server/src/deep-audit.js`, `server/src/check-catalog.js`
- Test: `server/test/deep-audit.test.mjs`, `server/test/scan.test.mjs`, `server/test/observatory.test.mjs`, `server/test/api.test.mjs`

**Interfaces:**
- `check-catalog.js`: `GROUPS` (`headers-cookies`, `tls`, `dns-email`, `page-content`, `exposure-hardening`), `CHECK_ORDER` (25 ids in spec order), new-check `title`, `learnMore`, baseline severity map.
- `observatory.js`: existing baseline checks gain `group: "headers-cookies"` and, for actions, `severity` from baseline map; keep grade/score/engine as-is. Export `createBaselineResult` (or extend `createScoutResult` compatibly for existing unit tests? Update tests to new merged API if function signature changes).
- `deep-audit.js`: `runDeepAudit({ hostname, primaryFinal, primaryScheme, headers/HTML, guarded, config, deadlineAt, now, dependencies? })` returns the 13 new check objects + `mailDomain`; dependencies injectable (`inspectTls`, DNS resolver, fetcher, probe funcs) for tests. `buildAuditResult({ baseline, deepChecks, mailDomain, checkedAt/now })` merges in `CHECK_ORDER`, adds `group`/titles, computes `coverage: { kind: "read-only-audit", checksRun: 25, groups, mailDomain }`, `summary`, `needsAttention`, preserves target/times/engine/grade/score.
- `scan.js`: after primary usable, run in parallel robots, CORS, deep audit; optional errors become `not-checked` checks except `TARGET_TIMEOUT` / whole deadline remains fatal. Call TLS only when verified HTTPS usable; skip probes if primary final origin is unsupported? All primary origins are http/https validated.

- [ ] **Step 1:** Write failing tests for catalog order/count (25 unique ids, 5 groups), baseline severity mapping, summary math, merge ordering, all-25 API result shape, `needsAttention`, deep audit not-checked on failures, and scan integration with injected fetcher showing robots/CORS still work and all 25 checks returned. Update existing observatory/scan assertions from 12 to 25 where they test the full result, keeping separate baseline tests if useful.
- [ ] **Step 2:** Run backend suite; confirm new expectations fail.
- [ ] **Step 3:** Implement catalog/deep-audit/merge and wire `scan.js`; adjust existing `observatory.js` evidence/result output minimally. Ensure evidence caps (≤6 items, ≤280 chars) across all checks; sanitize new evidence.
- [ ] **Step 4:** Run `npm test` in `server/` → all backend tests pass.

### Task 7: Frontend contract, rendering, and copy

**Files:**
- Modify: `app.js`, `index.html`, `styles.css`
- Test: `tests/app.test.mjs`, `tests/page.test.mjs`

**Interfaces:**
- `interpretScanResponse`: accept only 2xx `{ ok:true, result }` where `coverage.kind === "read-only-audit"`, `coverage.checksRun === 25`, `checks.length === 25`, `summary.total === 25`; reject old 12-check payloads as `UNEXPECTED_RESPONSE`.
- Export helper(s) for tests: `normalizeCheckStatus` adds `not-checked`, `severityLabel`, `sortActionChecks`, `formatSummary` or equivalent; keep existing export style (`module.exports` at bottom of app.js).
- Rendering: title "Read-only security audit for `<host>`"; summary line from `result.summary`; meta labels Observatory grade "Header baseline grade ... (12 checks only)"; actions sorted critical→high→medium→low with severity pill + group label; also-checked rows include statuses with honest labels; limits block updated to 25 checks; loading text "Running a read-only audit for `<host>`…"; zero-action heading "No action items in these 25 read-only checks".

- [ ] **Step 1:** Update/add failing tests: sample 25-check result accepted; old 12-check result rejected; summary counts sorted actions; severity/status labels; not-checked styling; quota increments only once on accepted result; page copy tests for 25 read-only checks, fixed probe disclosure, removal of stale "12 passive checks", "secure" disclaimers, pricing/demo preservation, required DOM IDs (add summary/severity if using dedicated elements); no raw HTML injection from fields.
- [ ] **Step 2:** Run root `node --test`; confirm new tests fail.
- [ ] **Step 3:** Update `app.js` parsing/rendering/helpers, `index.html` copy/form/about/what-a-scan-sends/pricing bullets/results markup, and `styles.css` severity/summary/compact styles. Keep light/dark AA contrast, 44px targets, focus behavior, no new dependencies.
- [ ] **Step 4:** Run root `node --test` → all tests pass.

### Task 8: Docs, local verification, and handoff

**Files:**
- Modify: `docs/design.md`, `docs/superpowers/specs/2026-12-23-deep-passive-audit-design.md` (status Approved), `server/README.md`, `tests`/docs as needed.

- [ ] **Step 1:** Update docs to describe 25-check read-only audit, new dependencies/licenses, fixed probe list, limits, and deployment order (backend Render manual deploy before frontend publish/verification).
- [ ] **Step 2:** Run `cd server; npm test`, `cd server; npm audit --omit=dev`, and root `node --test`; confirm all pass and 0 production vulnerabilities.
- [ ] **Step 3:** Run local fixture integration smoke: start backend with test/local allowed origin and exercise `/healthz`, CORS preflight, real/mock scan via node script; confirm 25 checks, summary sum, no body leaks. Optionally run a live local UI smoke against a safe public test site only if authorized (example.com) and stop servers afterward.
- [ ] **Step 4:** Run `graphify update .`; inspect `git diff --stat`, `git status`; remove scratch only (not user files). Do not commit or push yet.
- [ ] **Step 5:** Report changes, tests, remaining risks; ask user to approve commit/push. After approval: commit, push, manually deploy backend on Render, verify `/healthz` + real 25-check scan + CORS, verify live GitHub Pages scan, then report final status. If frontend publishes before backend, confirm contract guard shows unexpected-response error rather than a broken report.
