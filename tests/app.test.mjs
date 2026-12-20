import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const app = require("../app.js");
const {
  CONFIG,
  analyzeReflectiveXSS,
  analyzeAuthIssues,
  analyzeInputValidation,
  simulateScanURL,
  validateScanInput,
  getMonthKey,
  normalizePlan,
  getScanAllowance,
  recordScanUsage,
  getPlanView,
} = app;

test("CONFIG has scan patterns", () => {
  assert.ok(Array.isArray(CONFIG.patterns));
  assert.ok(CONFIG.patterns.length > 0);
  const names = CONFIG.patterns.map((p) => p.name);
  assert.ok(names.includes("q"));
  assert.ok(names.includes("s"));
});

test("CONFIG.escapeHTML escapes markup characters", () => {
  assert.equal(CONFIG.escapeHTML(`<b>L'Original & "frites"</b>`),
    "&lt;b&gt;L&#39;Original &amp; &quot;frites&quot;&lt;/b&gt;");
});

test("analyzeReflectiveXSS: clean input", () => {
  const result = analyzeReflectiveXSS("Hello World", "search form");
  assert.equal(result.clean, true);
  assert.deepEqual(result.findings, []);
});

test("analyzeReflectiveXSS: detects reflected HTML and payload", () => {
  const result = analyzeReflectiveXSS("<script>alert(1)</script>", "comment section");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "reflected-html"));
  assert.ok(result.findings.some((f) => f.type === "xss-payload"));
});

test("analyzeReflectiveXSS: event handler attribute", () => {
  const result = analyzeReflectiveXSS("<img src=x onerror=alert(1)>", "profile");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "xss-payload"));
});

test("analyzeReflectiveXSS: empty input is clean", () => {
  assert.equal(analyzeReflectiveXSS("", "any").clean, true);
});

test("analyzeAuthIssues: detects hardcoded secrets", () => {
  const result = analyzeAuthIssues(`password = "admin123"`, "login page");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "hardcoded-secret"));
});

test("analyzeAuthIssues: detects weak password policy", () => {
  const result = analyzeAuthIssues("minimum password length 6 characters", "signup");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "weak-password-policy"));
});

test("analyzeAuthIssues: clean for plain text", () => {
  assert.equal(analyzeAuthIssues("Welcome to our site", "homepage").clean, true);
});

test("analyzeInputValidation: detects SQL injection", () => {
  const result = analyzeInputValidation("SELECT * FROM users WHERE id = 1", "search");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "sql-injection"));
});

test("analyzeInputValidation: detects path traversal", () => {
  const result = analyzeInputValidation("../../etc/passwd", "file download");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "path-traversal"));
});

test("analyzeInputValidation: detects command injection", () => {
  const result = analyzeInputValidation("exec(userInput)", "upload");
  assert.equal(result.clean, false);
  assert.ok(result.findings.some((f) => f.type === "command-injection"));
});

test("analyzeInputValidation: clean for plain text", () => {
  assert.equal(analyzeInputValidation("Just a normal page", "home").clean, true);
});

test("simulateScanURL: returns results with expected shape", async () => {
  const results = await simulateScanURL("https://example.com/search?q=test", 3, "medium");
  assert.equal(results.url, "https://example.com/search?q=test");
  assert.equal(results.scanDepth, "medium");
  assert.ok(Array.isArray(results.findings));
  assert.equal(typeof results.overallClean, "boolean");
  assert.ok(results.findings.length > 0);
});

test("validateScanInput: accepts valid http/https URLs", () => {
  assert.deepEqual(validateScanInput("https://example.com"), { ok: true });
  assert.deepEqual(validateScanInput("http://example.com/search?q=test"), { ok: true });
});

test("validateScanInput: rejects empty, scheme-less, and malformed URLs", () => {
  assert.equal(validateScanInput("").ok, false);
  assert.equal(validateScanInput("   ").ok, false);
  assert.equal(validateScanInput("example.com").ok, false);
  assert.equal(validateScanInput("ftp://example.com").ok, false);
  assert.equal(validateScanInput("https://").ok, false);
  assert.ok(typeof validateScanInput("").message === "string");
});

test("simulateScanURL: deep scan finds more than quick scan", async () => {
  const quick = await simulateScanURL("https://example.com/search?q=test", 3, "quick");
  const deep = await simulateScanURL("https://example.com/search?q=test", 3, "deep");
  assert.ok(deep.findings.length > quick.findings.length);
});

const DEC = new Date(2026, 11, 20);
const USED_DEC = JSON.stringify({ month: "2026-12", count: 1 });

test("getMonthKey: zero-padded local year-month", () => {
  assert.equal(getMonthKey(new Date(2026, 0, 3)), "2026-01");
  assert.equal(getMonthKey(DEC), "2026-12");
});

test("normalizePlan: only exact 'pro' unlocks Pro", () => {
  assert.equal(normalizePlan("pro"), "pro");
  assert.equal(normalizePlan("PRO"), "free");
  assert.equal(normalizePlan(""), "free");
  assert.equal(normalizePlan(null), "free");
  assert.equal(normalizePlan(undefined), "free");
});

test("getScanAllowance: fresh Free gets 1 scan", () => {
  assert.deepEqual(getScanAllowance("free", null, DEC), {
    allowed: true, plan: "free", used: 0, limit: 1, remaining: 1, month: "2026-12",
  });
});

test("getScanAllowance: used Free scan is blocked", () => {
  const a = getScanAllowance("free", USED_DEC, DEC);
  assert.equal(a.allowed, false);
  assert.equal(a.used, 1);
  assert.equal(a.remaining, 0);
  assert.equal(a.limit, 1);
});

test("getScanAllowance: new month resets the Free allowance", () => {
  const lastMonth = JSON.stringify({ month: "2026-11", count: 4 });
  assert.deepEqual(getScanAllowance("free", lastMonth, DEC), {
    allowed: true, plan: "free", used: 0, limit: 1, remaining: 1, month: "2026-12",
  });
});

test("getScanAllowance: Pro ignores usage", () => {
  const a = getScanAllowance("pro", JSON.stringify({ month: "2026-12", count: 99 }), DEC);
  assert.equal(a.allowed, true);
  assert.equal(a.plan, "pro");
  assert.equal(a.limit, null);
  assert.equal(a.remaining, null);
  assert.equal(a.used, 99);
});

test("getScanAllowance: corrupt usage counts as zero, object usage accepted", () => {
  for (const bad of ["not json", "null", "[]", JSON.stringify({ month: "2026-12", count: "x" }),
    JSON.stringify({ month: "2026-12", count: -3 }), JSON.stringify({ month: "2026-12", count: 1.9 })]) {
    const a = getScanAllowance("free", bad, DEC);
    if (bad.includes("1.9")) {
      assert.equal(a.used, 1);
      assert.equal(a.allowed, false);
    } else {
      assert.equal(a.used, 0);
      assert.equal(a.allowed, true);
    }
  }
  assert.equal(getScanAllowance("free", { month: "2026-12", count: 1 }, DEC).allowed, false);
});

test("recordScanUsage: increments within the month and resets across months", () => {
  assert.deepEqual(recordScanUsage(null, DEC), { month: "2026-12", count: 1 });
  assert.deepEqual(recordScanUsage(USED_DEC, DEC), { month: "2026-12", count: 2 });
  assert.deepEqual(recordScanUsage(JSON.stringify({ month: "2026-11", count: 4 }), DEC),
    { month: "2026-12", count: 1 });
});

test("getPlanView: Free fresh state", () => {
  assert.deepEqual(getPlanView("free", null, DEC), {
    planLine: "Free plan · 1 free scan left this month",
    pricingStatus: "You're on the Free plan — 1 scan per month.",
    upgradeLabel: "Upgrade to Pro (Demo)",
    upgradeDisabled: false,
    downgradeHidden: true,
    quotaExhausted: false,
  });
});

test("getPlanView: Free used state", () => {
  const v = getPlanView("free", USED_DEC, DEC);
  assert.equal(v.planLine, "Free plan · No free scans left this month");
  assert.equal(v.quotaExhausted, true);
  assert.equal(v.upgradeDisabled, false);
  assert.equal(v.downgradeHidden, true);
});

test("getPlanView: Pro state", () => {
  assert.deepEqual(getPlanView("pro", USED_DEC, DEC), {
    planLine: "Pro (Demo) · Unlimited scans",
    pricingStatus: "You're on Pro (Demo) — unlimited scans unlocked on this device.",
    upgradeLabel: "Pro active (Demo)",
    upgradeDisabled: true,
    downgradeHidden: false,
    quotaExhausted: false,
  });
});