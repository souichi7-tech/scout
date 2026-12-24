import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import vm from "node:vm";

const require = createRequire(import.meta.url);
const app = require("../app.js");
const {
  normalizeApiBase,
  validateScanInput,
  validateAuthorization,
  buildScanRequest,
  getScanErrorMessage,
  getErrorField,
  interpretScanResponse,
  normalizeCheckStatus,
  statusLabel,
  severityLabel,
  groupLabel,
  sortActionChecks,
  formatSummary,
  formatScanTime,
  getMonthKey,
  normalizePlan,
  getScanAllowance,
  recordScanUsage,
  getPlanView,
} = app;

const appSource = readFileSync(new URL("../app.js", import.meta.url), "utf8");

/* ============================================================
   Pure helpers
   ============================================================ */

test("validateScanInput accepts valid http/https URLs", () => {
  assert.deepEqual(validateScanInput("https://example.com"), { ok: true });
  assert.deepEqual(validateScanInput("http://example.com/search?q=test"), { ok: true });
  assert.deepEqual(validateScanInput("  https://sub.example.com/  "), { ok: true });
});

test("validateScanInput rejects empty, scheme-less, malformed, and credentialed URLs", () => {
  for (const bad of ["", "   ", "example.com", "ftp://example.com", "https://", "not a url"]) {
    assert.equal(validateScanInput(bad).ok, false, `expected rejection for ${JSON.stringify(bad)}`);
    assert.equal(typeof validateScanInput(bad).message, "string");
  }
  assert.match(validateScanInput("").message, /enter a website URL/i);
  assert.match(validateScanInput("example.com").message, /starting with http:\/\/ or https:\/\//i);
  const creds = validateScanInput("https://user:pass@example.com");
  assert.equal(creds.ok, false);
  assert.match(creds.message, /without login details/i);
});

test("validateAuthorization requires checked === true", () => {
  assert.deepEqual(validateAuthorization(true), { ok: true });
  for (const value of [false, undefined, null, "true", 1]) {
    const result = validateAuthorization(value);
    assert.equal(result.ok, false);
    assert.match(result.message, /own this site or have permission/i);
  }
});

test("normalizeApiBase trims trailing slashes and rejects missing/invalid bases", () => {
  assert.equal(normalizeApiBase("https://api.scout.test/"), "https://api.scout.test");
  assert.equal(normalizeApiBase("  https://api.scout.test///  "), "https://api.scout.test");
  assert.equal(normalizeApiBase("https://example.test/base/"), "https://example.test/base");
  assert.equal(normalizeApiBase(""), "");
  assert.equal(normalizeApiBase("   "), "");
  assert.equal(normalizeApiBase(null), "");
  assert.equal(normalizeApiBase("ftp://api.scout.test"), "");
  assert.equal(normalizeApiBase("not a url"), "");
});

test("buildScanRequest sends only {url, authorized: true} with JSON content type", () => {
  const request = buildScanRequest("https://api.scout.test/", " https://example.com/ ");
  assert.equal(request.endpoint, "https://api.scout.test/api/scan");
  assert.equal(request.init.method, "POST");
  assert.deepEqual(request.init.headers, { "Content-Type": "application/json" });
  assert.equal(request.init.credentials, "omit");
  const body = JSON.parse(request.init.body);
  assert.deepEqual(body, { url: "https://example.com/", authorized: true });
  assert.deepEqual(Object.keys(body).sort(), ["authorized", "url"]);
});

test("error mapping produces friendly messages and field targets", () => {
  assert.match(getScanErrorMessage("TARGET_TLS_INVALID"), /certificate couldn't be verified/i);
  assert.match(getScanErrorMessage("TARGET_UNREACHABLE"), /couldn't reach that site/i);
  assert.match(getScanErrorMessage("INVALID_URL"), /public homepage URL/i);
  assert.match(getScanErrorMessage("AUTHORIZATION_REQUIRED"), /own this site or have permission/i);
  assert.match(getScanErrorMessage("RATE_LIMITED", "120"), /Too many checks from this network right now\. Try again in about 120 seconds\./);
  assert.match(getScanErrorMessage("SCANNER_BUSY", "45"), /Scout is busy right now\. Try again in about 45 seconds\./);
  assert.match(getScanErrorMessage("RATE_LIMITED", null), /Wait a little and try again\./);
  assert.match(getScanErrorMessage("SCANNER_BUSY", null), /Try again in a moment\./);
  assert.match(getScanErrorMessage("SOMETHING_ELSE"), /couldn't finish that check/i);
  assert.equal(getErrorField("INVALID_URL"), "website-url");
  assert.equal(getErrorField("AUTHORIZATION_REQUIRED"), "scan-authorized");
  assert.equal(getErrorField("TARGET_TIMEOUT"), null);
});

test("interpretScanResponse accepts only the 25-check read-only-audit contract; rejects old payloads", () => {
  const good = interpretScanResponse(200, { ok: true, result: sampleResult() }, null);
  assert.equal(good.ok, true);
  assert.equal(good.result.checks.length, 25);

  const oldSample = sampleResult();
  const oldTwelve = {
    ...oldSample,
    coverage: { kind: "passive-http-baseline", checksRun: 12 },
    summary: { ...oldSample.summary, total: 12 },
    checks: oldSample.checks.slice(0, 12),
  };
  const old = interpretScanResponse(200, { ok: true, result: oldTwelve }, null);
  assert.equal(old.ok, false);
  assert.equal(old.code, "UNEXPECTED_RESPONSE");
  assert.match(old.message, /unexpected response/i);

  const malformed = [
    sampleResult({ coverage: { kind: "passive-http-baseline", checksRun: 25 } }),
    sampleResult({ coverage: { kind: "read-only-audit", checksRun: 12 } }),
    sampleResult({ checks: sampleResult().checks.slice(0, 24) }),
    sampleResult({ summary: { ...sampleResult().summary, total: 12 } }),
    (() => {
      const r = sampleResult();
      delete r.coverage;
      return r;
    })(),
    (() => {
      const r = sampleResult();
      delete r.summary;
      return r;
    })(),
  ];
  for (const result of malformed) {
    const outcome = interpretScanResponse(200, { ok: true, result }, null);
    assert.equal(outcome.ok, false);
    assert.equal(outcome.code, "UNEXPECTED_RESPONSE");
  }

  const short = interpretScanResponse(200, { ok: true, result: { checks: [] } }, null);
  assert.equal(short.ok, false);
  assert.equal(short.code, "UNEXPECTED_RESPONSE");

  const notOk = interpretScanResponse(200, { ok: false }, null);
  assert.equal(notOk.ok, false);
  assert.equal(notOk.code, "UNEXPECTED_RESPONSE");

  const known = interpretScanResponse(502, { ok: false, error: { code: "TARGET_UNREACHABLE", message: "raw internal text" } }, null);
  assert.equal(known.ok, false);
  assert.equal(known.code, "TARGET_UNREACHABLE");
  assert.match(known.message, /couldn't reach that site/i);
  assert.equal(known.message.includes("raw internal text"), false);

  const unknown = interpretScanResponse(500, { ok: false, error: { code: "WEIRD_NEW_CODE", message: "boom" } }, null);
  assert.equal(unknown.ok, false);
  assert.equal(unknown.code, "UNEXPECTED_RESPONSE");
  assert.match(unknown.message, /unexpected response/i);
  assert.equal(unknown.message.includes("boom"), false);

  const limited = interpretScanResponse(429, { ok: false, error: { code: "RATE_LIMITED" } }, "60");
  assert.match(limited.message, /about 60 seconds/);
});

test("status, severity, group, summary, and action-sorting helpers match the read-only audit vocabulary", () => {
  assert.equal(normalizeCheckStatus("action"), "action");
  assert.equal(normalizeCheckStatus("good"), "good");
  assert.equal(normalizeCheckStatus("neutral"), "neutral");
  assert.equal(normalizeCheckStatus("not-checked"), "not-checked");
  assert.equal(normalizeCheckStatus("unknown-status"), "neutral");
  assert.equal(statusLabel("action"), "Action suggested");
  assert.equal(statusLabel("good"), "No action needed for this check");
  assert.equal(statusLabel("neutral"), "Informational only");
  assert.equal(statusLabel("not-checked"), "Not checked");
  assert.doesNotMatch(statusLabel("neutral"), /passed/i);
  assert.notEqual(statusLabel("not-checked"), statusLabel("good"));

  assert.equal(severityLabel("critical"), "Critical");
  assert.equal(severityLabel("high"), "High");
  assert.equal(severityLabel("medium"), "Medium");
  assert.equal(severityLabel("low"), "Low");
  assert.equal(severityLabel("unknown"), "");
  assert.equal(groupLabel("headers-cookies"), "Headers & cookies");
  assert.equal(groupLabel("tls"), "TLS");
  assert.equal(groupLabel("dns-email"), "DNS & email");
  assert.equal(groupLabel("page-content"), "Page content");
  assert.equal(groupLabel("exposure-hardening"), "Exposure & hardening");
  assert.equal(groupLabel("unknown-group"), "");

  assert.equal(
    formatSummary({ urgent: 2, recommended: 2, passed: 12, informational: 8, notChecked: 1, total: 25 }),
    "2 urgent · 2 recommended · 12 passed · 8 informational · 1 not checked (25 checks)",
  );

  const input = [
    { title: "Low item", severity: "low" },
    { title: "High item", severity: "high" },
    { title: "Critical item", severity: "critical" },
    { title: "Medium item", severity: "medium" },
    { title: "Another high", severity: "high" },
  ];
  const sorted = sortActionChecks(input);
  assert.notEqual(sorted, input, "sortActionChecks returns a new array");
  assert.deepEqual(input.map((check) => check.title), [
    "Low item", "High item", "Critical item", "Medium item", "Another high",
  ]);
  assert.deepEqual(sorted.map((check) => check.title), [
    "Critical item", "High item", "Another high", "Medium item", "Low item",
  ]);
});

test("formatScanTime renders a friendly date/time and handles garbage", () => {
  assert.match(formatScanTime("2026-12-23T10:13:20.563Z"), /2026/);
  assert.equal(formatScanTime("not-a-date"), "an unknown time");
});

test("plan/quota helpers: Free monthly allowance, reset, Pro unlimited, Demo labels", () => {
  const dec = new Date(2026, 11, 20);
  const usedDec = JSON.stringify({ month: "2026-12", count: 1 });

  assert.equal(getMonthKey(new Date(2026, 0, 3)), "2026-01");
  assert.equal(getMonthKey(dec), "2026-12");

  assert.equal(normalizePlan("pro"), "pro");
  for (const value of ["PRO", "", null, undefined, "free"]) assert.equal(normalizePlan(value), "free");

  assert.deepEqual(getScanAllowance("free", null, dec), {
    allowed: true, plan: "free", used: 0, limit: 1, remaining: 1, month: "2026-12",
  });
  const used = getScanAllowance("free", usedDec, dec);
  assert.equal(used.allowed, false);
  assert.equal(used.used, 1);
  assert.equal(used.remaining, 0);

  const lastMonth = JSON.stringify({ month: "2026-11", count: 4 });
  assert.deepEqual(getScanAllowance("free", lastMonth, dec), {
    allowed: true, plan: "free", used: 0, limit: 1, remaining: 1, month: "2026-12",
  });

  const pro = getScanAllowance("pro", JSON.stringify({ month: "2026-12", count: 99 }), dec);
  assert.equal(pro.allowed, true);
  assert.equal(pro.plan, "pro");
  assert.equal(pro.limit, null);
  assert.equal(pro.remaining, null);
  assert.equal(pro.used, 99);

  for (const bad of ["not json", "null", "[]", JSON.stringify({ month: "2026-12", count: "x" }),
    JSON.stringify({ month: "2026-12", count: -3 })]) {
    const allowance = getScanAllowance("free", bad, dec);
    assert.equal(allowance.used, 0);
    assert.equal(allowance.allowed, true);
  }
  assert.equal(getScanAllowance("free", { month: "2026-12", count: 1 }, dec).allowed, false);

  assert.deepEqual(recordScanUsage(null, dec), { month: "2026-12", count: 1 });
  assert.deepEqual(recordScanUsage(usedDec, dec), { month: "2026-12", count: 2 });
  assert.deepEqual(recordScanUsage(lastMonth, dec), { month: "2026-12", count: 1 });

  assert.deepEqual(getPlanView("free", null, dec), {
    planLine: "Free plan · 1 free scan left this month",
    pricingStatus: "You're on the Free plan — 1 scan per month.",
    upgradeLabel: "Upgrade to Pro (Demo)",
    upgradeDisabled: false,
    downgradeHidden: true,
    quotaExhausted: false,
  });
  const exhaustedView = getPlanView("free", usedDec, dec);
  assert.equal(exhaustedView.planLine, "Free plan · No free scans left this month");
  assert.equal(exhaustedView.quotaExhausted, true);
  assert.deepEqual(getPlanView("pro", usedDec, dec), {
    planLine: "Pro (Demo) · Unlimited scans",
    pricingStatus: "You're on Pro (Demo) — unlimited scans unlocked on this device.",
    upgradeLabel: "Pro active (Demo)",
    upgradeDisabled: true,
    downgradeHidden: false,
    quotaExhausted: false,
  });
});

/* ============================================================
   Fake DOM + live scan flows
   ============================================================ */

function makeElement(tag) {
  const listeners = {};
  const attrs = {};
  const classes = new Set();
  const children = [];
  let text = "";
  const el = {
    tagName: String(tag || "div").toUpperCase(),
    id: "",
    value: "",
    checked: false,
    hidden: false,
    disabled: false,
    focused: false,
    selected: false,
    scrolled: false,
    inert: false,
    className: "",
    innerHTML: "",
    href: "",
    target: "",
    rel: "",
    type: "",
    offsetWidth: 0,
    style: { setProperty() {} },
    children,
    classList: {
      add(...names) { names.forEach((name) => classes.add(name)); },
      remove(...names) { names.forEach((name) => classes.delete(name)); },
      toggle(name, force) {
        const on = force === undefined ? !classes.has(name) : Boolean(force);
        if (on) classes.add(name);
        else classes.delete(name);
        return on;
      },
      contains(name) { return classes.has(name); },
    },
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    dispatch(type, event = {}) {
      const ev = { preventDefault() {}, ...event };
      return (listeners[type] || []).map((fn) => fn(ev));
    },
    setAttribute(name, value) {
      attrs[name] = String(value);
      if (name === "href") el.href = String(value);
    },
    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null;
    },
    removeAttribute(name) { delete attrs[name]; },
    focus() { el.focused = true; },
    select() { el.selected = true; },
    scrollIntoView() { el.scrolled = true; },
    append(...nodes) { children.push(...nodes); },
    querySelector(selector) {
      return selector === ".btn__label" ? el.label || null : null;
    },
  };
  Object.defineProperty(el, "textContent", {
    get() { return text; },
    set(value) {
      children.length = 0;
      text = value === null || value === undefined ? "" : String(value);
    },
  });
  return el;
}

function textOf(node) {
  if (node === null || node === undefined) return "";
  if (typeof node === "string") return node;
  if (Array.isArray(node.children) && node.children.length > 0) {
    return node.children.map(textOf).join("");
  }
  return node.textContent === undefined ? "" : String(node.textContent);
}

function findAll(root, predicate, out = []) {
  if (!root || typeof root !== "object") return out;
  if (predicate(root)) out.push(root);
  if (Array.isArray(root.children)) {
    root.children.forEach((child) => findAll(child, predicate, out));
  }
  return out;
}

function findByClass(root, className) {
  return findAll(root, (node) => typeof node.className === "string"
    && node.className.split(/\s+/).includes(className));
}

function jsonResponse(status, payload, headers = {}) {
  const lower = {};
  Object.entries(headers).forEach(([key, value]) => { lower[key.toLowerCase()] = String(value); });
  return {
    status,
    headers: {
      get(name) {
        const key = String(name).toLowerCase();
        return Object.prototype.hasOwnProperty.call(lower, key) ? lower[key] : null;
      },
    },
    async json() { return payload; },
  };
}

function sampleChecks() {
  const checks = [
    {
      id: "content-security-policy",
      group: "headers-cookies",
      title: "Content Security Policy",
      status: "action",
      severity: "high",
      outcome: "csp-not-implemented",
      summary: "Content Security Policy (CSP) header not implemented.",
      recommendation: "Implement one, see MDN's Content Security Policy documentation.",
      evidence: ["No Content-Security-Policy header on the final HTTPS response."],
      learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/CSP",
    },
    {
      id: "strict-transport-security",
      group: "headers-cookies",
      title: "Strict Transport Security",
      status: "good",
      outcome: "hsts-implemented",
      summary: "Strict-Transport-Security header present.",
      recommendation: "",
      evidence: ["Strict-Transport-Security header present on the HTTPS response."],
      learnMore: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    },
    {
      id: "tls-certificate",
      group: "tls",
      title: "TLS certificate",
      status: "action",
      severity: "critical",
      outcome: "tls-certificate-expiring",
      summary: "The TLS certificate expires in 6 days.",
      recommendation: "Renew the certificate before it expires.",
      evidence: ["The certificate expires in 6 days."],
      learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
    },
    {
      id: "spf",
      group: "dns-email",
      title: "SPF record",
      status: "action",
      severity: "medium",
      outcome: "spf-missing",
      summary: "No SPF record tells receivers which servers may send mail for this domain.",
      recommendation: "Publish a v=spf1 TXT record ending with -all or ~all.",
      evidence: ["No SPF (v=spf1) TXT record was found on example.com."],
      learnMore: "https://www.rfc-editor.org/rfc/rfc7208",
    },
    {
      id: "security-txt",
      group: "exposure-hardening",
      title: "security.txt",
      status: "action",
      severity: "low",
      outcome: "security-txt-missing",
      summary: "No security.txt file was found.",
      recommendation: "Add a security.txt file if you want researchers to find your contact details.",
      evidence: ["No security.txt file was found at /.well-known/security.txt."],
      learnMore: "https://www.rfc-editor.org/rfc/rfc9116",
    },
    {
      id: "exposed-files",
      group: "exposure-hardening",
      title: "Exposed sensitive files",
      status: "good",
      outcome: "exposed-files-none",
      summary: "None of the fixed sensitive-file probes found an exposed file.",
      recommendation: "No action needed for this check.",
      evidence: ["Checked fixed sensitive-file paths; no exposure signatures matched."],
      learnMore: "https://owasp.org/www-project-web-security-testing-guide/",
    },
    {
      id: "mixed-content",
      group: "page-content",
      title: "Mixed content",
      status: "neutral",
      outcome: "mixed-content-none",
      summary: "No active mixed content was observed.",
      recommendation: "No action needed for this check.",
      evidence: ["No HTTP resources were referenced by the main page."],
      learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
    },
    {
      id: "directory-listing",
      group: "exposure-hardening",
      title: "Directory listing",
      status: "not-checked",
      outcome: "directory-subdirs-not-checked",
      summary: "Directory listing could not be checked.",
      recommendation: "Re-run the scan later or check these directories manually.",
      evidence: ["None of the fixed subdirectory probes completed conclusively."],
      learnMore: "https://cwe.mitre.org/data/definitions/548.html",
    },
  ];
  for (let i = 8; i < 25; i += 1) {
    checks.push({
      id: `checked-item-${i}`,
      group: i % 2 === 0 ? "page-content" : "headers-cookies",
      title: `Checked item ${i}`,
      status: i < 18 ? "good" : "neutral",
      outcome: `checked-item-${i}`,
      summary: `Checked item ${i} result.`,
      recommendation: "",
      evidence: [`Observed detail ${i}.`],
      learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security",
    });
  }
  return checks;
}

function makeSummary(checks) {
  const summary = {
    urgent: 0,
    recommended: 0,
    passed: 0,
    informational: 0,
    notChecked: 0,
    total: checks.length,
  };
  for (const check of checks) {
    if (check.status === "action") {
      if (check.severity === "critical" || check.severity === "high") summary.urgent += 1;
      else summary.recommended += 1;
    } else if (check.status === "good") summary.passed += 1;
    else if (check.status === "not-checked") summary.notChecked += 1;
    else summary.informational += 1;
  }
  return summary;
}

function sampleResult(overrides = {}) {
  const checks = Array.isArray(overrides.checks) ? overrides.checks : sampleChecks();
  const base = {
    target: "https://example.com/",
    scannedAt: "2026-12-23T10:13:20.563Z",
    durationMs: 4210,
    engine: { name: "MDN HTTP Observatory", version: "1.7.2", algorithmVersion: 6 },
    coverage: {
      kind: "read-only-audit",
      checksRun: 25,
      groups: ["headers-cookies", "tls", "dns-email", "page-content", "exposure-hardening"],
      mailDomain: "example.com",
    },
    grade: "B",
    score: 65,
    summary: makeSummary(checks),
    needsAttention: checks.some((check) => check.status === "action"),
    checks,
  };
  return { ...base, ...overrides };
}

function currentMonth() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`;
}

function bootApp({
  apiBase = "https://api.scout.test",
  includeApiMeta = true,
  plan,
  usage,
  writeBlocked = false,
  url = "https://example.com",
  authorized = true,
  fetchImpl = null,
} = {}) {
  const els = {};
  const store = {};
  if (plan) store["scout-plan"] = plan;
  if (usage) store["scout-scan-usage"] = usage;
  const timers = [];
  const requests = [];

  const doc = {
    documentElement: {
      getAttribute: (name) => (name === "data-theme" ? "light" : null),
      setAttribute: () => {},
    },
    getElementById(id) { return (els[id] ||= makeElement("div")); },
    createElement(tag) { return makeElement(tag); },
    createTextNode(text) { return { textContent: String(text) }; },
    querySelector(selector) {
      if (selector === 'meta[name="scout-api-base"]') {
        if (!includeApiMeta) return null;
        return { content: apiBase, getAttribute: (name) => (name === "content" ? apiBase : null) };
      }
      if (selector === 'meta[name="theme-color"]') return doc.getElementById("theme-meta");
      if (selector === ".results") return doc.getElementById("results");
      return null;
    },
    querySelectorAll() { return []; },
  };

  doc.getElementById("website-url").value = url;
  doc.getElementById("scan-authorized").checked = authorized;
  const label = makeElement("span");
  label.textContent = "Run security check";
  doc.getElementById("scan-submit").label = label;
  for (const hiddenId of [
    "error-summary", "quota-notice", "scanner-status", "scan-status",
    "scan-error", "downgrade-btn", "results",
  ]) {
    doc.getElementById(hiddenId).hidden = true;
  }

  const fetchFn = (endpoint, init) => {
    requests.push({ endpoint, init });
    if (fetchImpl) return fetchImpl(endpoint, init, requests.length);
    return Promise.resolve(jsonResponse(200, { ok: true, result: sampleResult() }));
  };

  const context = {
    document: doc,
    window: { matchMedia: () => ({ matches: false, addEventListener() {} }) },
    localStorage: {
      getItem: (key) => (Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null),
      setItem: (key, value) => {
        if (writeBlocked) throw new Error("storage write blocked");
        store[key] = String(value);
      },
    },
    fetch: fetchFn,
    setTimeout: (fn) => { timers.push(fn); return timers.length; },
    clearTimeout: () => {},
    URL,
    Intl,
    console,
    module: { exports: {} },
  };

  vm.runInNewContext(appSource, context, { filename: "app.js" });

  async function runTimers() {
    while (timers.length) {
      timers.splice(0).forEach((fn) => fn());
      await new Promise((resolve) => setImmediate(resolve));
    }
  }

  async function flush() {
    for (let i = 0; i < 6; i += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
  }

  async function submit() {
    const returned = els["scan-submit"].dispatch("click");
    const promises = returned.filter((value) => value && typeof value.then === "function");
    await Promise.all(promises.map((p) => p.catch(() => {})));
    await flush();
  }

  return { els, store, doc, requests, timers, runTimers, flush, submit };
}

test("unconfigured backend: submit disabled, honest message, never requests or simulates", async () => {
  for (const options of [{ apiBase: "" }, { includeApiMeta: false }]) {
    const b = bootApp(options);
    assert.equal(b.els["scan-submit"].disabled, true);
    assert.equal(b.els["scanner-status"].hidden, false);
    assert.match(b.els["scanner-status"].textContent, /live scanner isn't connected yet/i);
    await b.submit();
    assert.equal(b.requests.length, 0);
    assert.equal(b.store["scout-scan-usage"], undefined);
    assert.equal(b.els["results"].classList.contains("results--visible"), false);
    assert.equal(b.els["results-title"].textContent, "");
  }
});

test("live scan: sends only url+authorized, shows honest in-flight state, renders evidence, spends one Free scan", async () => {
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  const b = bootApp({ fetchImpl: () => pending });
  const { els, store, requests } = b;

  assert.equal(els["scanner-status"].hidden, true);
  assert.equal(els["scan-submit"].disabled, false);
  assert.equal(els["plan-status"].textContent, "Free plan · 1 free scan left this month");

  const returned = els["scan-submit"].dispatch("click");
  const scanPromise = returned[0];
  await b.flush();

  assert.equal(requests.length, 1);
  assert.equal(requests[0].endpoint, "https://api.scout.test/api/scan");
  assert.equal(requests[0].init.method, "POST");
  assert.deepEqual({ ...requests[0].init.headers }, { "Content-Type": "application/json" });
  assert.equal(requests[0].init.credentials, "omit");
  const sentBody = JSON.parse(requests[0].init.body);
  assert.deepEqual(sentBody, { url: "https://example.com", authorized: true });
  assert.deepEqual(Object.keys(sentBody).sort(), ["authorized", "url"]);

  // In-flight state: disabled button, busy, indeterminate status text, no usage spent yet
  assert.equal(els["scan-submit"].disabled, true);
  assert.equal(els["scan-submit"].getAttribute("aria-busy"), "true");
  assert.equal(els["scan-submit"].label.textContent, "Checking site…");
  assert.equal(els["scan-status"].hidden, false);
  assert.equal(els["scan-step"].textContent, "Running a read-only audit for example.com…");
  assert.equal(store["scout-scan-usage"], undefined);
  assert.equal(els["results"].classList.contains("results--visible"), false);

  // Duplicate clicks while in flight are ignored
  await b.submit();
  assert.equal(requests.length, 1);

  release(jsonResponse(200, { ok: true, result: sampleResult() }));
  await scanPromise;
  await b.flush();
  await b.runTimers();

  assert.equal(els["scan-submit"].disabled, false);
  assert.equal(els["scan-submit"].getAttribute("aria-busy"), null);
  assert.equal(els["scan-submit"].label.textContent, "Run security check");
  assert.equal(els["scan-status"].hidden, true);
  assert.equal(JSON.parse(store["scout-scan-usage"]).count, 1);
  assert.equal(els["plan-status"].textContent, "Free plan · No free scans left this month");

  assert.equal(els["results"].classList.contains("results--visible"), true);
  assert.equal(els["results"].classList.contains("results--issues"), true);
  assert.equal(els["results-title"].textContent, "Read-only security audit for example.com");
  assert.equal(els["results-title"].focused, true, "result heading receives focus");
  assert.equal(els["results-summary"].textContent,
    "2 urgent · 2 recommended · 12 passed · 8 informational · 1 not checked (25 checks)");

  const metaText = textOf(els["results-meta"]);
  assert.match(metaText, /Scanned .*2026/);
  assert.match(metaText, /https:\/\/example\.com\//);
  assert.match(metaText, /MDN HTTP Observatory 1\.7\.2 \(algorithm 6\)/);
  assert.match(metaText, /Header baseline grade B, 65\/100 \(12 checks only\)/);
  assert.doesNotMatch(metaText, /\bGrade B\b/);
  const metaLinks = findAll(els["results-meta"], (node) => node.tagName === "A");
  assert.equal(metaLinks.length, 1);
  assert.equal(metaLinks[0].href, "https://developer.mozilla.org/en-US/observatory");
  assert.equal(metaLinks[0].target, "_blank");
  assert.equal(metaLinks[0].rel, "noopener noreferrer");

  assert.equal(els["results-actions-title"].textContent, "Action items (4)");
  assert.equal(els["results-actions"].children.length, 4);
  assert.equal(els["results-also"].children.length, 21);
  assert.deepEqual(
    els["results-actions"].children.map(
      (item) => findByClass(item, "results__check-title")[0].textContent
    ),
    ["TLS certificate", "Content Security Policy", "SPF record", "security.txt"],
  );
  const expectedActionMeta = [
    ["Critical", "TLS"],
    ["High", "Headers & cookies"],
    ["Medium", "DNS & email"],
    ["Low", "Exposure & hardening"],
  ];
  els["results-actions"].children.forEach((item, index) => {
    assert.equal(textOf(findByClass(item, "results__label")[0]), "Action suggested");
    assert.equal(
      findByClass(item, "results__severity")[0].textContent,
      expectedActionMeta[index][0]
    );
    assert.equal(
      findByClass(item, "results__group-label")[0].textContent,
      expectedActionMeta[index][1]
    );
  });

  const actionItem = els["results-actions"].children[0];
  assert.equal(findByClass(actionItem, "results__check-title")[0].textContent, "TLS certificate");
  assert.equal(
    findByClass(actionItem, "results__summary")[0].textContent,
    "The TLS certificate expires in 6 days."
  );
  const guide = findByClass(actionItem, "results__guide")[0];
  const toggle = findByClass(actionItem, "results__fix")[0];
  assert.equal(toggle.textContent, "Fix guide");
  assert.equal(toggle.getAttribute("aria-expanded"), "false");
  assert.equal(toggle.getAttribute("aria-controls"), guide.id);
  assert.equal(guide.inert, true);
  assert.equal(guide.getAttribute("aria-hidden"), "true");
  assert.equal(guide.classList.contains("is-open"), false);
  assert.equal(
    textOf(findByClass(actionItem, "results__evidence")[0].children[0]),
    "The certificate expires in 6 days."
  );
  assert.equal(
    findByClass(actionItem, "results__recommendation")[0].textContent,
    "Renew the certificate before it expires."
  );
  const actionLinks = findAll(actionItem, (node) => node.tagName === "A");
  assert.equal(actionLinks.length, 1);
  assert.equal(
    actionLinks[0].href,
    "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"
  );
  assert.equal(actionLinks[0].target, "_blank");
  assert.equal(actionLinks[0].rel, "noopener noreferrer");
  assert.equal(actionLinks[0].textContent, "Learn more (opens in a new tab)");

  toggle.dispatch("click");
  assert.equal(toggle.getAttribute("aria-expanded"), "true");
  assert.equal(toggle.textContent, "Close guide");
  assert.equal(guide.inert, false);
  assert.equal(guide.getAttribute("aria-hidden"), "false");
  assert.equal(guide.classList.contains("is-open"), true);
  toggle.dispatch("click");
  assert.equal(toggle.getAttribute("aria-expanded"), "false");
  assert.equal(toggle.textContent, "Fix guide");
  assert.equal(guide.inert, true);

  const alsoItems = els["results-also"].children;
  assert.equal(textOf(findByClass(alsoItems[0], "results__label")[0]), "No action needed for this check");
  assert.equal(textOf(findByClass(alsoItems[1], "results__label")[0]), "No action needed for this check");
  assert.equal(textOf(findByClass(alsoItems[2], "results__label")[0]), "Informational only");
  assert.equal(textOf(findByClass(alsoItems[3], "results__label")[0]), "Not checked");
  assert.match(alsoItems[3].className, /results__item--not-checked/);
  assert.equal(findByClass(alsoItems[0], "results__fix")[0].textContent, "Details");
  const labelCounts = { good: 0, neutral: 0, "not-checked": 0 };
  for (const item of alsoItems) {
    const label = textOf(findByClass(item, "results__label")[0]);
    if (label === "No action needed for this check") labelCounts.good += 1;
    else if (label === "Informational only") labelCounts.neutral += 1;
    else if (label === "Not checked") labelCounts["not-checked"] += 1;
    else assert.fail(`unexpected also-checked label: ${label}`);
  }
  assert.deepEqual(labelCounts, { good: 12, neutral: 8, "not-checked": 1 });

  const limits = els["results-limits-text"].textContent;
  assert.match(limits, /Scanned .*2026/);
  assert.match(limits, /This read-only audit checked 25 items on the main page and fixed public paths/);
  assert.match(limits, /header baseline, HTTPS certificate and negotiated TLS, DNS\/email\/CAA records/);
  assert.match(limits, /fixed sensitive-file probes, directory listing, security\.txt, Permissions-Policy, and Server\/X-Powered-By headers/);
  assert.match(limits, /It did not test for XSS, SQL injection, broken login or access control, other pages, subdomains, APIs, JavaScript-rendered content, form submissions, TLS 1\.0\/1\.1 support, DKIM\/DNSSEC\/MTA-STS, or full file enumeration\./);
});

test("failed scans never spend the Free scan, reset loading, and show focused safe errors", async () => {
  const cases = [
    {
      fetchImpl: () => Promise.resolve(jsonResponse(502, {
        ok: false,
        error: { code: "TARGET_UNREACHABLE", message: "raw internal detail" },
      })),
      expected: /couldn't reach that site/i,
      leaked: "raw internal detail",
    },
    {
      fetchImpl: () => Promise.resolve(jsonResponse(429, {
        ok: false,
        error: { code: "RATE_LIMITED", message: "raw" },
      }, { "Retry-After": "120" })),
      expected: /Too many checks from this network right now\. Try again in about 120 seconds\./,
      leaked: "raw",
    },
    {
      fetchImpl: () => Promise.reject(new Error("network down")),
      expected: /couldn't reach the live scanner/i,
      leaked: "network down",
    },
    {
      fetchImpl: () => Promise.resolve(jsonResponse(200, {
        ok: true,
        result: { ...sampleResult(), checks: [] },
      })),
      expected: /unexpected response/i,
      leaked: "checks",
    },
    {
      fetchImpl: () => {
        const current = sampleResult();
        return Promise.resolve(jsonResponse(200, {
          ok: true,
          result: {
            ...current,
            coverage: { kind: "passive-http-baseline", checksRun: 12 },
            summary: { ...current.summary, total: 12 },
            checks: current.checks.slice(0, 12),
          },
        }));
      },
      expected: /unexpected response/i,
      leaked: "checks",
    },
  ];

  for (const item of cases) {
    const b = bootApp({ fetchImpl: item.fetchImpl });
    await b.submit();
    const { els, store } = b;
    assert.equal(b.requests.length, 1);
    assert.equal(store["scout-scan-usage"], undefined, "failed scan must not consume Free usage");
    assert.equal(els["plan-status"].textContent, "Free plan · 1 free scan left this month");
    assert.equal(els["scan-error"].hidden, false);
    assert.equal(els["scan-error"].focused, true);
    assert.match(els["scan-error-text"].textContent, item.expected);
    assert.equal(els["scan-error-text"].textContent.includes(item.leaked), false);
    assert.equal(els["scan-submit"].disabled, false);
    assert.equal(els["scan-submit"].getAttribute("aria-busy"), null);
    assert.equal(els["scan-submit"].label.textContent, "Run security check");
    assert.equal(els["scan-status"].hidden, true);
    assert.equal(els["results"].classList.contains("results--visible"), false);
  }
});

test("server INVALID_URL and AUTHORIZATION_REQUIRED errors land in the focusable error summary", async () => {
  const invalid = bootApp({
    fetchImpl: () => Promise.resolve(jsonResponse(400, {
      ok: false,
      error: { code: "INVALID_URL", message: "raw server message" },
    })),
  });
  await invalid.submit();
  assert.equal(invalid.store["scout-scan-usage"], undefined);
  assert.equal(invalid.els["error-summary"].hidden, false);
  assert.equal(invalid.els["error-summary"].focused, true);
  assert.equal(invalid.els["error-summary-link"].getAttribute("href"), "#website-url");
  assert.equal(invalid.els["website-url"].getAttribute("aria-invalid"), "true");
  assert.equal(invalid.els["website-url"].getAttribute("aria-invalid"), "true");
  assert.equal(invalid.els["url-error"].textContent, invalid.els["error-summary-link"].textContent);
  assert.match(invalid.els["url-error"].textContent, /public homepage URL/i);
  assert.equal(invalid.els["url-error"].textContent.includes("raw server message"), false);
  assert.equal(invalid.els["scan-error"].hidden, true);
  assert.equal(invalid.els["scan-submit"].disabled, false);

  const auth = bootApp({
    fetchImpl: () => Promise.resolve(jsonResponse(400, {
      ok: false,
      error: { code: "AUTHORIZATION_REQUIRED", message: "raw" },
    })),
  });
  await auth.submit();
  assert.equal(auth.els["error-summary"].hidden, false);
  assert.equal(auth.els["error-summary"].focused, true);
  assert.equal(auth.els["error-summary-link"].getAttribute("href"), "#scan-authorized");
  assert.equal(auth.els["scan-authorized"].getAttribute("aria-invalid"), "true");
  assert.match(auth.els["authorization-error"].textContent, /own this site or have permission/i);
  assert.equal(auth.els["scan-error"].hidden, true);

  // Summary link click moves focus to the referenced field
  invalid.els["website-url"].focused = false;
  invalid.els["error-summary-link"].dispatch("click");
  assert.equal(invalid.els["website-url"].focused, true);
  auth.els["scan-authorized"].focused = false;
  auth.els["error-summary-link"].dispatch("click");
  assert.equal(auth.els["scan-authorized"].focused, true);
});

test("client validation blocks bad URLs and unchecked authorization with no request", async () => {
  const bad = bootApp({ url: "example.com" });
  await bad.submit();
  assert.equal(bad.requests.length, 0);
  assert.equal(bad.store["scout-scan-usage"], undefined);
  assert.equal(bad.els["error-summary"].hidden, false);
  assert.equal(bad.els["error-summary"].focused, true);
  assert.equal(bad.els["error-summary-link"].getAttribute("href"), "#website-url");
  assert.equal(bad.els["website-url"].getAttribute("aria-invalid"), "true");
  assert.match(bad.els["url-error"].textContent, /starting with http:\/\/ or https:\/\//);
  assert.equal(bad.els["scan-authorized"].getAttribute("aria-invalid"), null);

  // Editing clears the inline error and hides the summary
  bad.els["website-url"].value = "https://example.com";
  bad.els["website-url"].dispatch("input");
  assert.equal(bad.els["error-summary"].hidden, true);
  assert.equal(bad.els["website-url"].getAttribute("aria-invalid"), null);
  assert.equal(bad.els["url-error"].textContent, "");

  const noAuth = bootApp({ authorized: false });
  await noAuth.submit();
  assert.equal(noAuth.requests.length, 0);
  assert.equal(noAuth.store["scout-scan-usage"], undefined);
  assert.equal(noAuth.els["error-summary"].hidden, false);
  assert.equal(noAuth.els["error-summary"].focused, true);
  assert.equal(noAuth.els["error-summary-link"].getAttribute("href"), "#scan-authorized");
  assert.equal(
    noAuth.els["error-summary-link"].textContent,
    "Confirm you own this site or have permission to scan it."
  );
  assert.equal(noAuth.els["scan-authorized"].getAttribute("aria-invalid"), "true");
  assert.equal(
    noAuth.els["authorization-error"].textContent,
    "Confirm you own this site or have permission to scan it."
  );

  // Checking the box clears the authorization error and summary
  noAuth.els["scan-authorized"].checked = true;
  noAuth.els["scan-authorized"].dispatch("change");
  assert.equal(noAuth.els["error-summary"].hidden, true);
  assert.equal(noAuth.els["scan-authorized"].getAttribute("aria-invalid"), null);
  assert.equal(noAuth.els["authorization-error"].textContent, "");

  const creds = bootApp({ url: "https://user:pass@example.com" });
  await creds.submit();
  assert.equal(creds.requests.length, 0);
  assert.match(creds.els["url-error"].textContent, /without login details/i);
});

test("exhausted Free quota blocks submit with a focused notice; Pro (Demo) unlocks locally only", async () => {
  const used = bootApp({
    usage: JSON.stringify({ month: currentMonth(), count: 1 }),
  });
  await used.submit();
  assert.equal(used.requests.length, 0);
  assert.equal(used.els["quota-notice"].hidden, false);
  assert.equal(used.els["quota-notice"].focused, true);
  assert.equal(used.els["plan-status"].textContent, "Free plan · No free scans left this month");
  assert.equal(JSON.parse(used.store["scout-scan-usage"]).count, 1);

  used.els["upgrade-monthly"].dispatch("click");
  assert.equal(used.store["scout-plan"], "pro");
  assert.equal(used.els["plan-status"].textContent, "Pro (Demo) · Unlimited scans");
  assert.equal(used.els["pricing-status"].textContent,
    "You're on Pro (Demo) — unlimited scans unlocked on this device.");
  assert.equal(used.els["upgrade-monthly"].disabled, true);
  assert.equal(used.els["upgrade-monthly"].textContent, "Pro active (Demo)");
  assert.equal(used.els["quota-notice"].hidden, true);
  assert.equal(used.els["downgrade-btn"].hidden, false);

  await used.submit();
  assert.equal(used.requests.length, 1);
  assert.equal(used.els["results"].classList.contains("results--visible"), true);
  assert.equal(JSON.parse(used.store["scout-scan-usage"]).count, 1,
    "Pro scans must not increment the Free usage counter");

  used.els["downgrade-btn"].dispatch("click");
  assert.equal(used.store["scout-plan"], "free");
  assert.equal(used.els["downgrade-btn"].hidden, true);
  assert.equal(used.els["plan-status"].textContent, "Free plan · No free scans left this month");
  assert.equal(used.els["upgrade-monthly"].disabled, false);
  await used.submit();
  assert.equal(used.requests.length, 1, "Free remains exhausted after downgrade");
  assert.equal(used.els["quota-notice"].hidden, false);
  assert.equal(used.els["quota-notice"].focused, true);
});

test("Pro plan never writes Free usage and stays usable when localStorage writes are blocked", async () => {
  const pro = bootApp({ plan: "pro" });
  await pro.submit();
  assert.equal(pro.requests.length, 1);
  assert.equal(pro.store["scout-scan-usage"], undefined);
  assert.equal(pro.els["results"].classList.contains("results--visible"), true);

  const blockedPlan = bootApp({ writeBlocked: true });
  blockedPlan.els["upgrade-monthly"].dispatch("click");
  assert.equal(blockedPlan.store["scout-plan"], undefined, "blocked write leaves storage unchanged");
  assert.equal(blockedPlan.els["plan-status"].textContent, "Pro (Demo) · Unlimited scans");
  assert.equal(blockedPlan.els["pricing-status"].textContent,
    "You're on Pro (Demo) — unlimited scans unlocked on this device.");

  const blockedUse = bootApp({ writeBlocked: true });
  await blockedUse.submit();
  assert.equal(blockedUse.store["scout-scan-usage"], undefined, "blocked write leaves storage empty");
  assert.equal(blockedUse.els["plan-status"].textContent, "Free plan · No free scans left this month");
  assert.equal(blockedUse.els["results"].classList.contains("results--visible"), true);
  await blockedUse.submit();
  assert.equal(blockedUse.requests.length, 1);
  assert.equal(blockedUse.els["quota-notice"].hidden, false);
  assert.equal(blockedUse.els["quota-notice"].focused, true);
});

test("zero action items: honest read-only heading, not-checked styling, plain-text evidence, safe links, limits", async () => {
  const checks = sampleChecks().map((check, index) => {
    if (index === 0) {
      return {
        ...check,
        status: "mystery-status",
        outcome: "raw-engine-outcome-SECRET",
        title: "Mystery check",
        summary: "<img src=x onerror=alert(1)> is shown as text",
        recommendation: "",
        evidence: ["Observed <script> text."],
        learnMore: "javascript:alert(1)",
      };
    }
    if (index === 1) {
      return { ...check, status: "good", recommendation: "" };
    }
    if (index === 2) {
      return { ...check, status: "not-checked", recommendation: "" };
    }
    return { ...check, status: "neutral", recommendation: "" };
  });
  const result = sampleResult({
    checks,
    grade: "A",
    score: 100,
    needsAttention: false,
    summary: { urgent: 0, recommended: 0, passed: 1, informational: 23, notChecked: 1, total: 25 },
  });
  const b = bootApp({
    plan: "pro",
    fetchImpl: () => Promise.resolve(jsonResponse(200, { ok: true, result })),
  });
  await b.submit();
  const { els, store } = b;

  assert.equal(store["scout-scan-usage"], undefined);
  assert.equal(els["results"].classList.contains("results--visible"), true);
  assert.equal(els["results"].classList.contains("results--clean"), true);
  assert.equal(els["results-title"].textContent, "Read-only security audit for example.com");
  assert.doesNotMatch(els["results-title"].textContent, /secure|clean|safe/i);
  assert.equal(els["results-summary"].textContent,
    "0 urgent · 0 recommended · 1 passed · 23 informational · 1 not checked (25 checks)");
  assert.equal(els["results-actions-title"].textContent,
    "No action items in these 25 read-only checks");
  assert.equal(els["results-actions"].children.length, 0);
  assert.equal(els["results-also"].children.length, 25);

  const allText = textOf(els["results"]);
  assert.equal(allText.includes("raw-engine-outcome-SECRET"), false);
  assert.equal(allText.includes("mystery-status"), false);
  assert.equal(allText.includes("Passed"), false);
  assert.match(els["results-limits-text"].textContent, /This read-only audit checked 25 items on the main page/);
  assert.match(els["results-limits-text"].textContent, /It did not test for XSS, SQL injection, broken login or access control/);

  const links = findAll(els["results-also"], (node) => node.tagName === "A");
  assert.equal(links.some((link) => String(link.href).startsWith("javascript:")), false);
  assert.equal(links.length, 24, "unsafe learnMore is omitted; safe links stay");

  const firstItem = els["results-also"].children[0];
  assert.equal(
    textOf(findByClass(firstItem, "results__label")[0]),
    "Informational only"
  );
  const summary = findByClass(firstItem, "results__summary")[0];
  assert.equal(summary.textContent, "<img src=x onerror=alert(1)> is shown as text");
  assert.equal(summary.innerHTML, "", "summary is written as text, not HTML");
  const evidence = findByClass(firstItem, "results__evidence")[0];
  assert.equal(textOf(evidence.children[0]), "Observed <script> text.");

  const goodItem = els["results-also"].children[1];
  assert.equal(textOf(findByClass(goodItem, "results__label")[0]), "No action needed for this check");
  const notCheckedItem = els["results-also"].children[2];
  assert.equal(textOf(findByClass(notCheckedItem, "results__label")[0]), "Not checked");
  assert.match(notCheckedItem.className, /results__item--not-checked/);
});
