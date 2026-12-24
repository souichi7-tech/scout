import assert from "node:assert/strict";
import test from "node:test";

import {
  evaluateContentChecks,
  isDirectoryListing,
  parseCsp,
  sanitizeDisplayUrl,
} from "../src/content-checks.js";

function byId(checks) {
  return Object.fromEntries(checks.map((check) => [check.id, check]));
}

function evaluate(overrides = {}) {
  return byId(
    evaluateContentChecks({
      html: "<html><body>hello</body></html>",
      finalUrl: "https://example.test/",
      primaryScheme: "https",
      headers: { "content-type": "text/html" },
      ...overrides,
    }),
  );
}

test("sanitizeDisplayUrl resolves URLs and removes credentials, query, and fragment", () => {
  assert.equal(
    sanitizeDisplayUrl("http://user:pass@cdn.test/a.js?token=secret#frag", "https://example.test/"),
    "http://cdn.test/a.js",
  );
  assert.equal(sanitizeDisplayUrl("/path?q=1#x", "https://example.test/base"), "https://example.test/path");
  assert.equal(sanitizeDisplayUrl("not a url", "not a base"), "");
});

test("isDirectoryListing requires a strong autoindex signature", () => {
  assert.equal(
    isDirectoryListing(
      '<html><head><title>Index of /</title></head><body><h1>Index of /</h1><ul><li><a href="../">Parent Directory</a></li></ul></body></html>',
    ),
    true,
  );
  assert.equal(
    isDirectoryListing(
      '<html><head><title>Index of /uploads/</title></head><body><a href="../">Parent Directory</a></body></html>',
    ),
    true,
  );
  assert.equal(
    isDirectoryListing(
      "<html><head><title>Scout</title></head><body><p>Index of / appears in docs, not a listing.</p></body></html>",
    ),
    false,
  );
  assert.equal(isDirectoryListing(null), false);
});

test("parseCsp parses enforced policy headers and first duplicate directive wins", () => {
  const policies = parseCsp([
    "default-src 'self'; script-src 'none'; script-src *",
    "script-src 'unsafe-inline', default-src https:",
  ]);
  assert.equal(policies.length, 3);
  assert.deepEqual(policies[0]["default-src"], ["'self'"]);
  assert.deepEqual(policies[0]["script-src"], ["'none'"]);
  assert.deepEqual(policies[1]["script-src"], ["'unsafe-inline'"]);
  assert.deepEqual(policies[2]["default-src"], ["https:"]);
  assert.deepEqual(parseCsp([]), []);
  assert.deepEqual(parseCsp(""), []);
});

test("missing HTML marks page-content checks not-checked while response headers still evaluate", () => {
  const checks = evaluate({ html: null, headers: { "permissions-policy": "camera=()" } });
  assert.equal(checks["mixed-content"].status, "not-checked");
  assert.equal(checks.forms.status, "not-checked");
  assert.equal(checks["csp-strength"].status, "not-checked");
  assert.equal(checks["permissions-policy"].status, "good");
  assert.equal(checks["information-disclosure"].status, "good");
  assert.equal(checks["directory-listing"].status, "not-checked");
  assert.equal(checks["directory-listing"].rootListing, null);
});

test("directory listing root signal becomes a high action item", () => {
  const listing = evaluate({
    html: '<html><head><title>Index of /</title></head><body><a href="../">Parent Directory</a></body></html>',
  })["directory-listing"];
  assert.equal(listing.status, "action");
  assert.equal(listing.severity, "high");
  assert.equal(listing.outcome, "directory-listing-root");
  assert.equal(listing.rootListing, true);

  const clean = evaluate({})["directory-listing"];
  assert.equal(clean.status, "good");
  assert.equal(clean.outcome, "directory-root-clean");
  assert.equal(clean.rootListing, false);
});

test("mixed content separates active and passive HTTP resources and redacts URLs", () => {
  const active = evaluate({
    html: '<script src="http://cdn.test/app.js?token=SECRET#frag"></script><link rel="stylesheet" href="http://cdn.test/site.css"><a href="http://links.test/page">not a resource</a>',
  })["mixed-content"];
  assert.equal(active.status, "action");
  assert.equal(active.severity, "high");
  assert.equal(active.outcome, "mixed-content-active");
  assert.ok(active.evidence.some((item) => item.includes("http://cdn.test/app.js")));
  assert.ok(active.evidence.every((item) => !item.includes("SECRET") && !item.includes("#frag")));
  assert.match(active.summary, /active content/i);

  const passive = evaluate({ html: '<img src="http://img.test/a.png?x=1">' })["mixed-content"];
  assert.equal(passive.status, "action");
  assert.equal(passive.severity, "medium");
  assert.equal(passive.outcome, "mixed-content-passive");
  assert.ok(passive.evidence.every((item) => !item.includes("x=1")));

  const srcset = evaluate({
    html: '<img srcset="https://img.test/a2.png 1x, http://img.test/a3.png 2x">',
  })["mixed-content"];
  assert.equal(srcset.status, "action");
  assert.equal(srcset.severity, "medium");

  const clean = evaluate({
    html: '<script src="//cdn.test/app.js"></script><img src="https://img.test/a.png"><form action="http://forms.test/x"></form>',
  })["mixed-content"];
  assert.equal(clean.status, "good");
  assert.equal(clean.outcome, "mixed-content-none");
  assert.equal(
    evaluate({ primaryScheme: "http", finalUrl: "http://example.test/" })["mixed-content"].status,
    "not-checked",
  );
});

test("forms flag insecure actions, GET passwords, and password fields on HTTP pages", () => {
  const clean = evaluate({
    html: '<form action="/login" method="post"><input type="password" name="pw"></form>',
  }).forms;
  assert.equal(clean.status, "good");
  assert.equal(clean.outcome, "forms-clean");

  const action = evaluate({
    html: '<form action="http://forms.test/submit?token=SECRET"><input type="password" value="HUNTER2"></form>',
  }).forms;
  assert.equal(action.status, "action");
  assert.equal(action.severity, "high");
  assert.equal(action.outcome, "forms-insecure-action");
  assert.ok(action.evidence.some((item) => item.includes("http://forms.test/submit")));
  assert.ok(action.evidence.every((item) => !item.includes("SECRET") && !item.includes("HUNTER2")));

  const getPassword = evaluate({
    html: '<form method="get"><input type="password" name="password"></form>',
  }).forms;
  assert.equal(getPassword.status, "action");
  assert.equal(getPassword.severity, "high");
  assert.equal(getPassword.outcome, "forms-password-get");

  const httpPassword = evaluate({
    html: '<form action="/login" method="post"><input type="password" name="password"></form>',
    primaryScheme: "http",
    finalUrl: "http://example.test/",
  }).forms;
  assert.equal(httpPassword.status, "action");
  assert.equal(httpPassword.severity, "high");
  assert.equal(httpPassword.outcome, "forms-password-over-http");

  const noForms = evaluate({ html: "<html><body>plain</body></html>" }).forms;
  assert.equal(noForms.status, "good");
});

test("CSP strength handles missing policies, report-only, nonce/hash exceptions, and multiple policies", () => {
  assert.equal(evaluate({ headers: {} })["csp-strength"].status, "not-checked");
  assert.equal(
    evaluate({ headers: { "content-security-policy-report-only": "default-src 'none'" } })["csp-strength"].status,
    "not-checked",
  );

  const good = evaluate({
    headers: {
      "content-security-policy": "default-src 'none'; script-src 'self' https://cdn.test; object-src 'none'",
    },
  })["csp-strength"];
  assert.equal(good.status, "good");
  assert.equal(good.outcome, "csp-strong");

  const unsafeInline = evaluate({
    headers: { "content-security-policy": "script-src 'self' 'unsafe-inline'" },
  })["csp-strength"];
  assert.equal(unsafeInline.status, "action");
  assert.equal(unsafeInline.severity, "medium");
  assert.equal(unsafeInline.outcome, "csp-unsafe-script-sources");
  assert.ok(unsafeInline.evidence.some((item) => item.includes("unsafe-inline")));

  for (const value of [
    "script-src 'unsafe-inline' 'nonce-abc123'",
    "script-src 'unsafe-inline' 'sha256-abc'",
    "script-src 'unsafe-inline' 'strict-dynamic' https:",
  ]) {
    const check = evaluate({ headers: { "content-security-policy": value } })["csp-strength"];
    assert.equal(check.status, "good", value);
  }

  const unsafeEval = evaluate({
    headers: { "content-security-policy": "script-src 'self' 'unsafe-eval'" },
  })["csp-strength"];
  assert.equal(unsafeEval.status, "action");
  assert.equal(unsafeEval.severity, "medium");

  for (const value of ["script-src *", "script-src http:", "script-src http://cdn.test"]) {
    const broad = evaluate({ headers: { "content-security-policy": value } })["csp-strength"];
    assert.equal(broad.status, "action", value);
    assert.equal(broad.severity, "high", value);
    assert.equal(broad.outcome, "csp-broad-script-sources", value);
  }

  const noScript = evaluate({
    headers: { "content-security-policy": "img-src 'self'; style-src 'self'" },
  })["csp-strength"];
  assert.equal(noScript.status, "action");
  assert.equal(noScript.severity, "high");
  assert.equal(noScript.outcome, "csp-no-script-restriction");

  const fallback = evaluate({
    headers: { "content-security-policy": "default-src 'self' 'unsafe-inline'" },
  })["csp-strength"];
  assert.equal(fallback.status, "action");
  assert.equal(fallback.severity, "medium");

  const mixedPolicies = evaluate({
    headers: { "content-security-policy": "script-src 'unsafe-inline', script-src 'self'" },
  })["csp-strength"];
  assert.equal(mixedPolicies.status, "good");

  const allWeak = evaluate({
    headers: { "content-security-policy": "script-src 'unsafe-inline', script-src 'unsafe-eval' 'unsafe-inline'" },
  })["csp-strength"];
  assert.equal(allWeak.status, "action");
  assert.equal(allWeak.severity, "medium");
});

test("permissions policy and information disclosure headers evaluate honestly", () => {
  const present = evaluate({ headers: { "permissions-policy": "camera=(), microphone=()" } });
  assert.equal(present["permissions-policy"].status, "good");
  assert.equal(present["permissions-policy"].outcome, "permissions-policy-present");

  const missing = evaluate({ headers: {} });
  assert.equal(missing["permissions-policy"].status, "action");
  assert.equal(missing["permissions-policy"].severity, "low");
  assert.equal(missing["permissions-policy"].outcome, "permissions-policy-missing");

  const version = evaluate({ headers: { server: "nginx/1.25.0", "x-powered-by": "Express" } });
  assert.equal(version["information-disclosure"].status, "action");
  assert.equal(version["information-disclosure"].severity, "low");
  assert.equal(version["information-disclosure"].outcome, "version-disclosure");
  assert.ok(version["information-disclosure"].evidence.some((item) => item.includes("nginx/1.25.0")));

  const bare = evaluate({ headers: { "x-powered-by": "Express" } });
  assert.equal(bare["information-disclosure"].status, "neutral");
  assert.equal(bare["information-disclosure"].outcome, "server-info-present");

  const none = evaluate({ headers: {} });
  assert.equal(none["information-disclosure"].status, "good");
  assert.equal(none["information-disclosure"].outcome, "no-version-disclosure");
});

test("content check evidence stays bounded and free of control characters", () => {
  const longUrl = `http://cdn.test/${"a".repeat(400)}?secret=1`;
  const checks = evaluate({
    html: `<script src="${longUrl}"></script>`.repeat(2),
    headers: { server: `bad\u0000value/1.0${"x".repeat(300)}` },
  });
  for (const check of Object.values(checks)) {
    assert.ok(Array.isArray(check.evidence));
    assert.ok(check.evidence.length >= 1 && check.evidence.length <= 6, check.id);
    for (const item of check.evidence) {
      assert.equal(typeof item, "string");
      assert.ok(item.length > 0 && item.length <= 280, `${check.id} item length ${item.length}`);
      assert.equal(/[\u0000-\u001f\u007f]/.test(item), false);
    }
  }
});
