import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");

test("index.html has the DOM contract app.js expects", () => {
  for (const id of ["scan-form", "website-url", "url-error", "max-pages", "scan-depth",
    "scan-submit", "start-scan", "scan-status", "scan-progress", "scan-step",
    "results", "results-title", "rescan", "theme-toggle", "error-summary",
    "error-summary-link", "cta-scan", "cta-title"]) {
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