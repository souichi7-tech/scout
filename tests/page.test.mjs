import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");

test("index.html has the DOM contract app.js expects", () => {
  for (const id of ["scan-form", "website-url", "url-error", "max-pages", "scan-depth",
    "scan-submit", "start-scan", "scan-status", "scan-progress", "scan-step",
    "results", "results-title", "rescan", "theme-toggle", "error-summary",
    "error-summary-link", "cta-scan", "cta-title",
    "plan-status", "quota-notice", "pricing", "pricing-title", "upgrade-monthly",
    "upgrade-yearly", "pricing-status", "downgrade-btn", "enterprise",
    "enterprise-title", "contact-us"]) {
    assert.ok(html.includes(`id="${id}"`), `missing id=${id}`);
  }
  assert.ok(html.includes('class="results"'));
  assert.ok(html.includes("results__items"));
  assert.ok(html.includes("results__icon"));
  assert.ok(html.includes("results__title"));
  assert.ok(html.includes("results__message"));
  assert.ok(html.includes('aria-live="polite"'));
  assert.ok(html.includes('role="alert"'));
  assert.ok(html.includes("tabindex=\"-1\""));
  assert.ok(html.includes('lang="en"'));
  assert.ok(html.includes("scout-theme"));
  assert.ok(html.includes('data-theme'));
  assert.ok(html.includes("app.js"));
  assert.ok(html.includes("styles.css"));
  assert.ok(html.includes("Plus+Jakarta+Sans"));
  assert.ok(!html.includes("⚠️"), "no emoji used as an icon in markup");
});

test("styles.css defines dark theme tokens and respects reduced motion", () => {
  const css = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
  assert.ok(css.includes('[data-theme="dark"]'));
  assert.ok(css.includes("prefers-reduced-motion"));
  assert.ok(css.includes("color-scheme: dark"));
});

test("ui-ux-pro-max design pass: glass surfaces, error summary, sticky-header focus offset, SVG icons", () => {
  const css = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
  const app = readFileSync(new URL("../app.js", import.meta.url), "utf8");
  assert.ok(css.includes("--cta-bg: #EA580C"), "trust-blue + orange CTA palette");
  assert.ok(css.includes("backdrop-filter"), "glassmorphism surfaces");
  assert.ok(css.includes("scroll-padding-top"), "focus targets clear the sticky header");
  assert.ok(css.includes(".error-summary"), "focusable error summary styles");
  assert.ok(css.includes("cursor: pointer"));
  assert.ok(app.includes("errorSummary.focus"), "invalid submit focuses error summary");
  assert.ok(app.includes("TYPE_ICONS"));
  for (const emoji of ["🔤", "⚠️", "🔑", "💾", "💻", "📁", "🔐", "🔄", "ℹ️", "✅"]) {
    assert.ok(!app.includes(emoji), `emoji icon left in app.js: ${emoji}`);
  }
});

test("pricing: three separate cards, save badge, Demo labels, and status/downgrade controls", () => {
  for (const cls of ["pricing-grid", "price-card", "price-card--featured", "price-card__badge", "price-card__note", "pricing__status", "pricing__demo-note", "quota-notice", "plan-line", "enterprise-band", "checklist--inline"]) {
    assert.ok(html.includes(cls), `missing class ${cls}`);
  }
  assert.ok(html.includes('href="#pricing"'), "nav includes Pricing link");
  assert.ok(html.includes("$0") && html.includes("$19") && html.includes("$15"));
  assert.ok(html.includes("$180") && html.includes("Save 21%"));
  assert.ok(html.includes("1 scan per month"), "Free card limit");
  assert.ok(html.includes("Upgrade to Pro (Demo)"));
  assert.ok(html.includes("Demo mode: upgrades unlock Pro on this device only."));
  assert.ok(html.includes('id="downgrade-btn"') && html.includes("Switch back to Free"));
  assert.ok(/id="downgrade-btn"[^>]*hidden/.test(html), "downgrade hidden on Free");
});

test("demo disclosure: page says the preview does not connect to or scan a visitor's site", () => {
  const app = readFileSync(new URL("../app.js", import.meta.url), "utf8");
  assert.match(html, /does not connect to or scan your website/i);
  assert.match(html, /no live site is contacted/i);
  assert.doesNotMatch(html, /connecting to your site/i);
  assert.doesNotMatch(app, /connecting to your site/i);
});

test("invalid URL field keeps its visible focus ring", () => {
  const css = readFileSync(new URL("../styles.css", import.meta.url), "utf8");
  assert.match(
    css,
    /\.form \.field input\[aria-invalid="true"\]:focus-visible\s*\{[^}]*border-color:\s*var\(--focus-ring\);[^}]*box-shadow:\s*0 0 0 4px var\(--focus-ring-soft\);[^}]*\}/,
  );
});

test("enterprise: separate section with a mailto Contact us link and quota notice copy", () => {
  assert.ok(html.includes('id="contact-us" href="mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise"'));
  assert.ok(html.includes("Opens your email app with a message to"));
  assert.ok(html.includes("chamsosmahi64@gmail.com"));
  assert.ok(/id="quota-notice"[^>]*role="status"/.test(html));
  assert.ok(/id="quota-notice"[^>]*tabindex="-1"/.test(html) || /tabindex="-1"[^>]*id="quota-notice"/.test(html));
  assert.ok(html.includes("You&#39;ve used your free scan this month") || html.includes("You've used your free scan this month"));
  assert.ok(html.includes("See Pro plans"));
  assert.ok(/id="plan-status"[^>]*aria-live="polite"/.test(html) || /aria-live="polite"[^>]*id="plan-status"/.test(html));
});