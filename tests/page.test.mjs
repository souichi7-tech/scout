import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const css = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
const appSource = readFileSync(new URL("../app.js", import.meta.url), "utf8");

test("index.html has the live scan DOM contract app.js expects", () => {
  for (const id of [
    "scan-form", "website-url", "url-error", "scan-authorized", "authorization-error",
    "error-summary", "error-summary-link", "scan-submit", "start-scan",
    "scanner-status", "scan-status", "scan-step", "scan-error", "scan-error-text",
    "results", "results-icon", "results-title", "results-meta", "results-summary",
    "results-actions-title", "results-actions", "results-also",
    "results-limits", "results-limits-text", "rescan",
    "cta-scan", "cta-title", "theme-toggle",
    "plan-status", "quota-notice", "pricing", "pricing-title",
    "upgrade-monthly", "upgrade-yearly", "pricing-status", "downgrade-btn",
    "enterprise", "enterprise-title", "contact-us",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `missing id=${id}`);
  }
  assert.ok(html.includes('class="results"'));
  assert.ok(html.includes("results__items"));
  assert.ok(html.includes("results__icon"));
  assert.ok(html.includes("results__title"));
  assert.ok(html.includes("results__limits"));
  assert.ok(html.includes('aria-live="polite"'));
  assert.ok(html.includes('role="alert"'));
  assert.ok(html.includes('tabindex="-1"'));
  assert.ok(html.includes('lang="en"'));
  assert.ok(html.includes("scout-theme"));
  assert.ok(html.includes('data-theme'));
  assert.ok(html.includes("app.js"));
  assert.ok(html.includes("styles.css"));
  assert.ok(html.includes("Plus+Jakarta+Sans"));
  assert.ok(!html.includes("⚠️"), "no emoji used as an icon in markup");
  const apiMeta = html.match(/<meta name="scout-api-base" content="([^"]*)">/);
  assert.ok(apiMeta, "API base meta tag is present");
  assert.equal(apiMeta[1], "https://scout-backend-2sd4.onrender.com",
    "API base points at the deployed HTTPS backend");
});

test("scan form: authorization checkbox, no page/depth controls, honest live copy", () => {
  assert.match(html, /id="scan-authorized"[^>]*type="checkbox"[^>]*required/);
  assert.ok(html.includes("I own this site or have permission to scan it."));
  assert.ok(html.includes("Run security check"));
  assert.ok(html.includes('id="scanner-status"'));
  assert.ok(html.includes("The live scanner isn't connected yet. Check back soon."));
  assert.ok(html.includes('id="scan-status"') && html.includes("scan-status__track"));
  assert.ok(html.includes('id="scan-error"') && html.includes('id="scan-error-text"'));
  for (const removed of ['id="max-pages"', 'id="scan-depth"', 'id="scan-progress"',
    "Max pages", "Scan depth", "All scan depths", "Try demo", "Demo preview", "demo preview"]) {
    assert.ok(!html.includes(removed), `stale demo control/copy left in page: ${removed}`);
  }
  assert.ok(!/does not connect to or scan your website/i.test(html));
});

test("live copy explains the 25-check read-only audit and makes no security promises", () => {
  assert.match(html, /read-only/i);
  assert.match(html, /25 read-only checks/);
  assert.match(html, /25 checks/);
  assert.doesNotMatch(html, /\bpassive\b/i);
  assert.match(html, /MDN HTTP Observatory/);
  assert.match(html, /Test for XSS, broken login\/auth problems, SQL injection, or input-validation bugs/i);
  assert.match(html, /Crawl other pages, subdomains, or APIs/i);
  assert.match(html, /Submit forms, guess passwords, send attack payloads, or run page scripts/i);
  assert.match(html, /reads your site's HTTP and HTTPS homepage/i);
  assert.match(html, /\/robots\.txt/);
  assert.match(html, /one CORS preflight/i);

  const sendsBlock = html.slice(html.indexOf('id="what-scout-sends"'), html.indexOf("</section>", html.indexOf('id="what-scout-sends"')));
  assert.match(sendsBlock, /SPF, DMARC, CAA, and MX records/i);
  assert.match(sendsBlock, /TLS handshakes/i);
  for (const fixedPath of [
    "/.git/HEAD", "/.env", "/.svn/wc.db", "/backup.sql", "/uploads/", "/backup/",
    "/.well-known/security.txt",
  ]) {
    assert.ok(sendsBlock.includes(fixedPath), `what-a-scan-sends discloses ${fixedPath}`);
  }
  assert.match(sendsBlock, /\.git\/config/);
  assert.match(sendsBlock, /only when .*\.git\/HEAD.* matches/i);
  assert.match(sendsBlock, /Response bodies and probe results are not stored/i);
  assert.match(sendsBlock, /forms are never submitted/i);

  assert.match(html, /No action items does not mean your site is secure\./);
  assert.ok(html.includes('id="results-limits-text"'));
  assert.ok(appSource.includes("This read-only audit checked 25 items on the main page and fixed public paths:"));
  assert.match(appSource, /It did not test for XSS, SQL injection, broken login or access control, other pages, subdomains, APIs, JavaScript-rendered content, form submissions, TLS 1\.0\/1\.1 support, DKIM\/DNSSEC\/MTA-STS, or full file enumeration\./);
  assert.ok(appSource.includes("Running a read-only audit for "));
  assert.ok(appSource.includes("Read-only security audit for "));
  assert.ok(appSource.includes("No action items in these 25 read-only checks"));
  assert.ok(!appSource.includes("12 passive"));
  assert.ok(!/\bpassive\b/i.test(appSource), "frontend code no longer calls checks passive");
  assert.ok(!/Does your website have XSS vulnerabilities/i.test(html),
    "old XSS promise removed from hero");
  assert.ok(!/check for (?:reflective )?XSS vulnerabilities/i.test(html));
  assert.ok(!/XSS vulnerabilities\?/i.test(html));
  assert.ok(!/simulate|example findings|demo preview/i.test(html));

  // Any mention of a site being secure must be an explicit disclaimer.
  const secureUses = [...html.matchAll(/.{0,40}your site is secure/gi)];
  assert.ok(secureUses.length >= 1, "limits disclaimer is present");
  for (const match of secureUses) {
    assert.match(match[0], /(?:not mean|Claim) your site is secure/i,
      `unqualified secure claim: ${match[0]}`);
  }
  assert.ok(!/looks (?:clean|secure)|site is clean|you're secure/i.test(html));
});

test("pricing: three cards, prices, Save 21%, Demo labels, and browser-only demo note", () => {
  for (const cls of ["pricing-grid", "price-card", "price-card--featured", "price-card__badge",
    "price-card__note", "pricing__status", "pricing__demo-note", "quota-notice", "plan-line",
    "enterprise-band", "checklist--inline"]) {
    assert.ok(html.includes(cls), `missing class ${cls}`);
  }
  assert.ok(html.includes('href="#pricing"'), "nav includes Pricing link");
  assert.ok(html.includes("$0") && html.includes("$19") && html.includes("$15"));
  assert.ok(html.includes("$180") && html.includes("Save 21%"));
  assert.ok(html.includes("1 scan per month"), "Free card limit");
  assert.ok(!html.includes("All scan depths"), "dead depth bullet removed");
  assert.equal((html.match(/All 25 read-only checks/g) || []).length >= 3, true);
  assert.equal(html.includes("All 12 passive checks"), false);
  assert.ok(html.includes(">Demo</span>") || html.includes("Demo</span>"));
  assert.equal((html.match(/>Upgrade to Pro \(Demo\)</g) || []).length, 2);
  assert.match(html, /Demo mode: Pro \(Demo\) upgrades unlock unlimited scans on this device only\. No payment is taken and no account is needed\. The live scanner's own rate limits apply to every plan\./);
  assert.ok(html.includes('id="downgrade-btn"') && html.includes("Switch back to Free"));
  assert.ok(/id="downgrade-btn"[^>]*hidden/.test(html), "downgrade hidden on Free");
});

test("quota notice and enterprise contact link keep their contract", () => {
  assert.ok(html.includes('id="contact-us" href="mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise"'));
  assert.ok(html.includes("Opens your email app with a message to"));
  assert.ok(html.includes("chamsosmahi64@gmail.com"));
  assert.ok(/id="quota-notice"[^>]*role="status"/.test(html));
  assert.ok(/id="quota-notice"[^>]*tabindex="-1"/.test(html) || /tabindex="-1"[^>]*id="quota-notice"/.test(html));
  assert.ok(html.includes("You've used your free scan this month"));
  assert.ok(html.includes("See Pro plans"));
  assert.ok(html.includes("The live scanner's own rate limits still apply."));
  assert.ok(/id="plan-status"[^>]*aria-live="polite"/.test(html) || /aria-live="polite"[^>]*id="plan-status"/.test(html));
});

test("styles.css defines themes, focus ring, checkbox, errors, indeterminate progress, and limits", () => {
  assert.ok(css.includes('[data-theme="dark"]'));
  assert.ok(css.includes("prefers-reduced-motion"));
  assert.ok(css.includes("color-scheme: dark"));
  assert.ok(css.includes("--cta-bg: #EA580C"), "trust-blue + orange CTA palette");
  assert.ok(css.includes("backdrop-filter"), "glassmorphism surfaces");
  assert.ok(css.includes("scroll-padding-top"), "focus targets clear the sticky header");
  assert.ok(css.includes(".error-summary"), "focusable error summary styles");
  assert.ok(css.includes(".scan-error"), "focusable scan error styles");
  assert.ok(css.includes(".scanner-status"), "unconfigured-backend status styles");
  assert.ok(css.includes('input[type="checkbox"]'), "authorization checkbox styles");
  assert.ok(css.includes(".results__evidence"), "evidence list styles");
  assert.ok(css.includes(".results__counts"), "top-line summary counts styles");
  assert.ok(css.includes(".results__severity"), "severity pill base styles");
  assert.ok(css.includes(".results__severity--critical"), "severity pill variants");
  assert.ok(css.includes(".results__group-label"), "action item group label styles");
  assert.ok(css.includes(".results__item--not-checked"), "not-checked rows have distinct styling");
  assert.ok(css.includes(".results__limits"), "always-visible limits styles");
  assert.ok(css.includes(".results__meta"), "result metadata styles");
  assert.ok(css.includes("@keyframes scanIndeterminate"), "indeterminate progress animation");
  assert.ok(css.includes("cursor: pointer"));
  assert.match(
    css,
    /\.form \.field input\[aria-invalid="true"\]:focus-visible\s*\{[^}]*border-color:\s*var\(--focus-ring\);[^}]*box-shadow:\s*0 0 0 4px var\(--focus-ring-soft\);[^}]*\}/,
  );
});

test("app.js is live-only: no simulator, safe DOM text, focus handling, and no emoji icons", () => {
  assert.ok(appSource.includes("errorSummary.focus"), "invalid submit focuses error summary");
  assert.ok(appSource.includes("scanError.focus"), "runtime scan error focuses the status panel");
  assert.ok(appSource.includes('credentials: "omit"'));
  assert.ok(appSource.includes("/api/scan"));
  assert.ok(appSource.includes("Not checked"));
  assert.ok(appSource.includes("No action needed for this check"));
  assert.ok(appSource.includes("Informational only"));
  assert.ok(appSource.includes("Learn more (opens in a new tab)"));
  assert.ok(appSource.includes("Header baseline grade "));
  for (const dead of ["simulateScanURL", "analyzeReflectiveXSS", "analyzeAuthIssues",
    "analyzeInputValidation", "SCAN_STEPS", "demo preview", "example findings",
    "Earned baseline credit", "No action suggested by this baseline", "Passive check for"]) {
    assert.ok(!appSource.includes(dead), `stale frontend copy/code left in app.js: ${dead}`);
  }
  for (const match of appSource.matchAll(/\.innerHTML\s*=\s*([^;\n]+)/g)) {
    assert.match(
      match[1].trim(),
      /^(?:icon|ICON_[A-Z_]+|actions\.length > 0 \? ICON_ACTIONS : ICON_IN_PLACE)$/,
      `server data must not be written via innerHTML: ${match[1].trim()}`
    );
  }
  assert.ok(appSource.includes("summaryP.textContent = summary"));
  assert.ok(appSource.includes("li.textContent = String(item)"));
  for (const emoji of ["🔤", "⚠️", "🔑", "💾", "💻", "📁", "🔐", "🔄", "ℹ️", "✅"]) {
    assert.ok(!appSource.includes(emoji), `emoji icon left in app.js: ${emoji}`);
  }
});
