import assert from "node:assert/strict";
import test from "node:test";

import { analyzeScan } from "@mdn/mdn-http-observatory/src/scanner/index.js";

import { DEFAULT_CONFIG } from "../src/config.js";
import {
  buildEngineRequests,
  CORS_UNCHECKED_OUTCOME,
  createBaselineResult,
  htmlToText,
} from "../src/observatory.js";

const CHECK_IDS = [
  "content-security-policy",
  "cookies",
  "cross-origin-embedder-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-sharing",
  "redirection",
  "referrer-policy",
  "strict-transport-security",
  "subresource-integrity",
  "x-content-type-options",
  "x-frame-options",
  "cross-origin-resource-policy",
];

const STRONG_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-resource-policy": "same-origin",
};

function rootResult(scheme, overrides = {}) {
  const host = "example.test";
  const url = `${scheme}://${host}/`;
  const status = overrides.status ?? 200;
  return {
    scheme,
    requestedUrl: url,
    final: {
      url,
      status,
      headers: { "content-type": "text/html; charset=utf-8", ...(overrides.headers || {}) },
      body: "<html><body>BODY-SECRET-MARKER</body></html>",
      bodyTruncated: false,
      ...(overrides.final || {}),
    },
    history: overrides.history || [{ url, status }],
    cookies: overrides.cookies || [],
    failure: overrides.failure ?? null,
    ...(overrides.final === null ? { final: null } : {}),
  };
}

function failedRoot(scheme, failure) {
  return {
    scheme,
    requestedUrl: `${scheme}://example.test/`,
    final: null,
    history: [],
    cookies: [],
    failure,
  };
}

function buildResult({ http, https, cors, robots = null, primaryScheme = "https", target = "https://example.test/" }) {
  return createBaselineResult({
    target,
    hostname: "example.test",
    scannedAt: "2026-12-23T10:13:20.563Z",
    durationMs: 1234,
    primaryScheme,
    http,
    https,
    cors,
    robots,
    config: DEFAULT_CONFIG,
  });
}

function checkById(result, id) {
  return result.checks.find((check) => check.id === id);
}

function assertEvidenceBounds(result) {
  for (const check of result.checks) {
    assert.ok(Array.isArray(check.evidence), `${check.id} evidence array`);
    assert.ok(check.evidence.length >= 1 && check.evidence.length <= 6, `${check.id} evidence count`);
    for (const item of check.evidence) {
      assert.equal(typeof item, "string");
      assert.ok(item.length > 0 && item.length <= 280, `${check.id} evidence length ${item.length}`);
      assert.equal(/[\u0000-\u001f\u007f]/.test(item), false, `${check.id} control chars`);
    }
  }
}

test("strong fixture runs all 12 Observatory checks and maps grade, score, and statuses", () => {
  const https = rootResult("https", {
    headers: STRONG_HEADERS,
    final: {
      url: "https://example.test/",
      status: 200,
      headers: STRONG_HEADERS,
      body: '<html><head><meta name="referrer" content="strict-origin"></head><body>BODY-SECRET-MARKER<script src="/app.js" integrity="sha384-abc"></script></body></html>',
      bodyTruncated: false,
    },
  });
  const http = rootResult("http", {
    final: {
      url: "https://example.test/",
      status: 200,
      headers: { "content-type": "text/html" },
      body: "<html></html>",
      bodyTruncated: false,
    },
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const cors = {
    completed: true,
    final: { url: "https://example.test/", status: 204, headers: { "access-control-allow-origin": "*" } },
    failure: null,
    cookies: [],
  };

  const result = buildResult({ http, https, cors });
  const engine = analyzeScan(
    buildEngineRequests({
      hostname: "example.test",
      primaryScheme: "https",
      http,
      https,
      cors,
      robots: null,
      config: DEFAULT_CONFIG,
    }).requests,
  );

  assert.equal(result.target, "https://example.test/");
  assert.equal(result.scannedAt, "2026-12-23T10:13:20.563Z");
  assert.equal(result.durationMs, 1234);
  assert.deepEqual(result.engine, { name: "MDN HTTP Observatory", version: "1.7.2", algorithmVersion: 6 });
  assert.deepEqual(result.coverage, { kind: "passive-http-baseline", checksRun: 12 });
  assert.equal(result.grade, engine.scan.grade);
  assert.equal(result.score, engine.scan.score);
  assert.equal(result.needsAttention, false);
  assert.deepEqual(result.checks.map((check) => check.id), CHECK_IDS);

  for (const check of result.checks) {
    assert.equal(typeof check.title, "string");
    assert.ok(check.title.length > 0);
    assert.equal(check.group, "headers-cookies", check.id);
    assert.ok(["action", "good", "neutral"].includes(check.status), check.id);
    assert.equal(typeof check.outcome, "string");
    assert.ok(check.outcome.length > 0, check.id);
    assert.equal(typeof check.summary, "string");
    assert.ok(check.summary.length > 0, check.id);
    assert.equal(typeof check.recommendation, "string");
    assert.match(check.learnMore, /^https:\/\/developer\.mozilla\.org\/en-US\//);
    if (check.status === "action") {
      assert.ok(["critical", "high", "medium", "low"].includes(check.severity), check.id);
    } else {
      assert.equal("severity" in check, false, check.id);
    }
  }
  assertEvidenceBounds(result);

  const expectedStatuses = {
    "content-security-policy": "good",
    cookies: "neutral",
    "cross-origin-embedder-policy": "good",
    "cross-origin-opener-policy": "good",
    "cross-origin-resource-sharing": "neutral",
    redirection: "neutral",
    "referrer-policy": "good",
    "strict-transport-security": "neutral",
    "subresource-integrity": "good",
    "x-content-type-options": "neutral",
    "x-frame-options": "good",
    "cross-origin-resource-policy": "good",
  };
  for (const [id, status] of Object.entries(expectedStatuses)) {
    assert.equal(checkById(result, id).status, status, id);
  }

  assert.match(checkById(result, "content-security-policy").evidence[0], /Content-Security-Policy: default-src 'none'; frame-ancestors 'none' on the final HTTPS response\./);
  assert.match(checkById(result, "strict-transport-security").evidence[0], /Strict-Transport-Security: max-age=31536000; includeSubDomains on the final HTTPS response\./);
  assert.ok(checkById(result, "redirection").evidence.includes("HTTP chain: http://example.test/ (301) -> https://example.test/ (200)."));
  assert.ok(checkById(result, "redirection").evidence.includes("HTTPS root answered with status 200 at https://example.test/ without redirecting."));
  assert.ok(checkById(result, "subresource-integrity").evidence.includes("Found 1 script tag in the returned HTML."));
  assert.ok(checkById(result, "subresource-integrity").evidence.includes("1 script tag loaded a URL; all had an integrity attribute."));
  assert.ok(checkById(result, "cross-origin-resource-sharing").evidence.includes("Access-Control-Allow-Origin: * on the preflight response (status 204)."));

  const serialized = JSON.stringify(result);
  assert.equal(/<\/?(p|code|a|strong|em)\b/i.test(serialized), false, "engine HTML must be stripped");
  assert.equal(serialized.includes("BODY-SECRET-MARKER"), false, "HTML body must not be returned");
});

test("status comes from score modifiers, not the engine pass flag", () => {
  const https = rootResult("https", {
    body: "<html><body>no scripts</body></html>",
    headers: {},
  });
  const http = rootResult("http", {
    final: {
      url: "https://example.test/",
      status: 200,
      headers: { "content-type": "text/html" },
      body: "<html></html>",
      bodyTruncated: false,
    },
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const cors = {
    completed: true,
    final: { url: "https://example.test/", status: 204, headers: {} },
    failure: null,
    cookies: [],
  };

  const result = buildResult({ http, https, cors });
  const engine = analyzeScan(
    buildEngineRequests({
      hostname: "example.test",
      primaryScheme: "https",
      http,
      https,
      cors,
      robots: null,
      config: DEFAULT_CONFIG,
    }).requests,
  );

  assert.equal(result.needsAttention, true);
  for (const [id, output] of Object.entries(engine.tests)) {
    const modifier = output.scoreModifier ?? 0;
    const expected = modifier < 0 ? "action" : modifier > 0 ? "good" : "neutral";
    assert.equal(checkById(result, id).status, expected, id);
  }
  assert.equal(checkById(result, "content-security-policy").status, "action");
  assert.equal(checkById(result, "content-security-policy").severity, "high");
  assert.equal(checkById(result, "content-security-policy").group, "headers-cookies");
  assert.equal(checkById(result, "x-frame-options").status, "action");
  assert.equal(checkById(result, "x-frame-options").severity, "medium");
  assert.equal(checkById(result, "x-content-type-options").status, "action");
  assert.equal(checkById(result, "x-content-type-options").severity, "medium");
  assert.equal(checkById(result, "strict-transport-security").status, "action");
  assert.equal(checkById(result, "strict-transport-security").severity, "medium");
  for (const id of [
    "referrer-policy",
    "cookies",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "subresource-integrity",
    "cross-origin-resource-sharing",
    "redirection",
  ]) {
    assert.equal("severity" in checkById(result, id), false, id);
  }
  assert.equal(checkById(result, "referrer-policy").status, "neutral");
  assert.equal(checkById(result, "cookies").status, "neutral");
  assert.equal(checkById(result, "cookies").outcome, "cookies-not-found");
  assert.equal(engine.tests.cookies.pass, true);
  assert.equal(checkById(result, "cross-origin-opener-policy").status, "neutral");
  assert.equal(checkById(result, "cross-origin-embedder-policy").status, "neutral");
  assert.equal(checkById(result, "cross-origin-resource-policy").status, "neutral");
  assert.equal(checkById(result, "subresource-integrity").status, "neutral");
  assert.equal(checkById(result, "cross-origin-resource-sharing").status, "neutral");
  assert.equal(checkById(result, "redirection").status, "neutral");
});

test("cookie evidence names cookies and flag problems without leaking values or raw headers", () => {
  const setCookies = [
    "sessionid=SUPERSECRETVALUE; Path=/; Secure; HttpOnly; SameSite=Lax",
    "login_session=TOPSECRETVALUE; Path=/; SameSite=Invalid",
    "prefs=ANOTHERVALUE; Path=/",
  ];
  const https = rootResult("https", {
    headers: { "content-type": "text/html", "set-cookie": setCookies },
    cookies: setCookies.map((cookie) => ({ cookie, url: "https://example.test/" })),
  });
  const http = rootResult("http", {
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const cors = { completed: true, final: { url: "https://example.test/", status: 204, headers: {} }, failure: null, cookies: [] };

  const result = buildResult({ http, https, cors });
  const cookies = checkById(result, "cookies");
  assert.equal(cookies.status, "action");
  assert.equal(cookies.severity, "high");
  assert.equal(cookies.group, "headers-cookies");
  const evidence = cookies.evidence.join(" ");
  assert.match(evidence, /Set-Cookie headers set 3 cookies: sessionid, login_session, prefs\./);
  assert.match(evidence, /2 of 3 cookies did not have the Secure flag\./);
  assert.match(evidence, /2 cookies did not set a SameSite attribute\./);
  assert.match(evidence, /A Set-Cookie header used an invalid SameSite value\./);
  assert.match(evidence, /Session cookie missing HttpOnly: login_session\./);
  assertEvidenceBounds(result);

  const serialized = JSON.stringify(result);
  for (const secret of ["SUPERSECRETVALUE", "TOPSECRETVALUE", "ANOTHERVALUE", "HttpOnly; SameSite=Lax", "Path=/"]) {
    assert.equal(serialized.includes(secret), false, secret);
  }
  assert.equal(serialized.includes("BODY-SECRET-MARKER"), false);
});

test("an incomplete CORS preflight is overridden to a neutral could-not-check result", () => {
  const https = rootResult("https", { headers: STRONG_HEADERS });
  const http = rootResult("http", {
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const failedCors = {
    completed: false,
    final: null,
    cookies: [],
    failure: { kind: "timeout", message: "did not respond within 5 seconds." },
  };

  const result = buildResult({ http, https, cors: failedCors });
  const cors = checkById(result, "cross-origin-resource-sharing");
  assert.equal(cors.status, "neutral");
  assert.equal(cors.outcome, CORS_UNCHECKED_OUTCOME);
  assert.match(cors.summary, /could not complete the CORS preflight/i);
  assert.equal(cors.recommendation, "");
  assert.deepEqual(cors.evidence, ["CORS preflight did not respond within 5 seconds."]);
  assert.equal(cors.learnMore, "https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/CORS");
  assertEvidenceBounds(result);

  const engine = analyzeScan(
    buildEngineRequests({
      hostname: "example.test",
      primaryScheme: "https",
      http,
      https,
      cors: failedCors,
      robots: null,
      config: DEFAULT_CONFIG,
    }).requests,
  );
  assert.equal(result.grade, engine.scan.grade);
  assert.equal(result.score, engine.scan.score);

  const missing = buildResult({ http, https, cors: null });
  assert.equal(checkById(missing, "cross-origin-resource-sharing").outcome, CORS_UNCHECKED_OUTCOME);
  assert.equal(checkById(missing, "cross-origin-resource-sharing").status, "neutral");
});

test("CORS universal access with credentials maps to an action with observed headers", () => {
  const https = rootResult("https", { headers: STRONG_HEADERS });
  const http = rootResult("http", {
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const cors = {
    completed: true,
    final: {
      url: "https://example.test/",
      status: 204,
      headers: {
        "access-control-allow-origin": DEFAULT_CONFIG.corsOrigin,
        "access-control-allow-credentials": "true",
        "access-control-allow-methods": "GET",
      },
    },
    failure: null,
    cookies: [],
  };

  const result = buildResult({ http, https, cors });
  const check = checkById(result, "cross-origin-resource-sharing");
  assert.equal(check.status, "action");
  assert.equal(check.severity, "high");
  assert.equal(check.outcome, "cross-origin-resource-sharing-implemented-with-universal-access");
  assert.ok(check.evidence.includes(`Access-Control-Allow-Origin: ${DEFAULT_CONFIG.corsOrigin} on the preflight response (status 204).`));
  assert.ok(check.evidence.includes("Access-Control-Allow-Credentials: true."));
  assert.equal(result.needsAttention, true);
  assertEvidenceBounds(result);
});

test("per-scheme failures are recorded as evidence instead of being hidden", () => {
  const httpOnly = rootResult("http", {
    headers: { "content-type": "text/html", "set-cookie": "sid=SESSIONSECRET; Path=/" },
    cookies: [{ cookie: "sid=SESSIONSECRET; Path=/", url: "http://example.test/" }],
    body: "<html><body>http page</body></html>",
  });
  const httpsFailed = failedRoot("https", { kind: "timeout", message: "did not respond within 5 seconds." });
  const cors = { completed: true, final: { url: "http://example.test/", status: 204, headers: {} }, failure: null, cookies: [] };

  const result = buildResult({ http: httpOnly, https: httpsFailed, cors, primaryScheme: "http", target: "http://example.test/" });
  const redirection = checkById(result, "redirection");
  assert.equal(redirection.outcome, "redirection-missing");
  assert.equal(redirection.status, "action");
  assert.ok(redirection.evidence.includes("HTTP root answered with status 200 at http://example.test/ without redirecting."));
  assert.ok(redirection.evidence.includes("HTTPS root did not respond within 5 seconds."));

  const hsts = checkById(result, "strict-transport-security");
  assert.equal(hsts.outcome, "hsts-not-implemented-no-https");
  assert.ok(hsts.evidence.includes("HTTPS root did not respond within 5 seconds."));
  assert.ok(hsts.evidence.some((item) => /HSTS can only be evaluated/.test(item)));

  const cookies = checkById(result, "cookies");
  assert.ok(cookies.evidence.some((item) => /HTTPS root did not respond within 5 seconds\. HSTS protection/.test(item)));
  assert.equal(cookies.evidence.join(" ").includes("SESSIONSECRET"), false);

  assert.ok(checkById(result, "content-security-policy").evidence.every((item) => item.includes("final HTTP response")));
  assertEvidenceBounds(result);

  const httpsOnly = rootResult("https", { headers: STRONG_HEADERS });
  const httpFailed = failedRoot("http", { kind: "unreachable", message: "connection failed." });
  const resultHttps = buildResult({
    http: httpFailed,
    https: httpsOnly,
    cors: { completed: true, final: { url: "https://example.test/", status: 204, headers: {} }, failure: null, cookies: [] },
  });
  const redirHttps = checkById(resultHttps, "redirection");
  assert.equal(redirHttps.outcome, "redirection-not-needed-no-http");
  assert.equal(redirHttps.status, "neutral");
  assert.ok(redirHttps.evidence.includes("HTTP root connection failed."));
  assert.ok(redirHttps.evidence.includes("HTTPS root answered with status 200 at https://example.test/ without redirecting."));
  assert.equal(checkById(resultHttps, "strict-transport-security").status, "neutral");
  assertEvidenceBounds(resultHttps);
});

test("a secondary scheme with an unsupported status is reported as a failure, not a response", () => {
  const https = rootResult("https", { headers: STRONG_HEADERS });
  const http = rootResult("http", {
    status: 404,
    history: [{ url: "http://example.test/", status: 404 }],
  });
  const cors = { completed: true, final: { url: "https://example.test/", status: 204, headers: {} }, failure: null, cookies: [] };

  const result = buildResult({ http, https, cors });
  const redirection = checkById(result, "redirection");
  assert.equal(redirection.outcome, "redirection-not-needed-no-http");
  assert.ok(redirection.evidence.includes("HTTP root responded with status 404, which is outside the passive baseline's accepted responses."));
  assert.ok(redirection.evidence.includes("HTTPS root answered with status 200 at https://example.test/ without redirecting."));
  assertEvidenceBounds(result);
});

test("redirect evidence strips query strings and fragments before display", () => {
  const https = rootResult("https", {
    headers: STRONG_HEADERS,
    history: [
      { url: "https://example.test/start?token=TOPSECRET#frag", status: 302 },
      { url: "https://www.example.test/landing?key=SECOND#other", status: 200 },
    ],
  });
  https.final = {
    url: "https://www.example.test/landing?key=SECOND#other",
    status: 200,
    headers: STRONG_HEADERS,
    body: "<html><body>landed</body></html>",
    bodyTruncated: false,
  };
  const http = rootResult("http", {
    history: [
      { url: "http://example.test/start?token=THIRD", status: 301 },
      { url: "https://www.example.test/landing?key=SECOND", status: 200 },
    ],
  });
  const cors = { completed: true, final: { url: "https://www.example.test/landing?key=SECOND", status: 204, headers: {} }, failure: null, cookies: [] };

  const result = buildResult({ http, https, cors, target: "https://example.test/" });
  const evidence = checkById(result, "redirection").evidence.join(" ");
  assert.match(evidence, /https:\/\/example\.test\/start \(302\) -> https:\/\/www\.example\.test\/landing \(200\)/);
  assert.match(evidence, /http:\/\/example\.test\/start \(301\) -> https:\/\/www\.example\.test\/landing \(200\)/);
  const serialized = JSON.stringify(result);
  for (const secret of ["TOPSECRET", "SECOND", "THIRD", "frag", "?token", "?key"]) {
    assert.equal(serialized.includes(secret), false, secret);
  }
});

test("HTML-derived headers (meta CSP and meta referrer) match the engine and stay plain text", () => {
  const body = '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'none\'"><meta name="referrer" content="no-referrer"></head><body>ok</body></html>';
  const https = rootResult("https", {
    headers: { "content-type": "text/html" },
    final: {
      url: "https://example.test/",
      status: 200,
      headers: { "content-type": "text/html" },
      body,
      bodyTruncated: false,
    },
  });
  const http = rootResult("http", {
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const cors = { completed: true, final: { url: "https://example.test/", status: 204, headers: {} }, failure: null, cookies: [] };

  const result = buildResult({ http, https, cors });
  const csp = checkById(result, "content-security-policy");
  assert.equal(csp.status, "good");
  assert.ok(csp.evidence.includes("A Content-Security-Policy meta tag is present in the HTML, not as a response header."));
  const referrer = checkById(result, "referrer-policy");
  assert.equal(referrer.status, "good");
  assert.ok(referrer.evidence.includes("Referrer-Policy is set in a meta tag: no-referrer."));
});

test("htmlToText strips tags, decodes entities, and converts non-strings safely", () => {
  assert.equal(
    htmlToText("<p>\n  Use <code>SameSite</code> &amp; check &#39;it&#39; &quot;now&quot;.\n</p>"),
    "Use SameSite & check 'it' \"now\".",
  );
  assert.equal(htmlToText("<p>Line<br>break</p><script>alert(1)</script>ok"), "Line break ok");
  assert.equal(htmlToText(null), "");
  assert.equal(htmlToText(42), "");
  assert.equal(htmlToText("<p>" + "word ".repeat(20) + "</p>").startsWith("word word"), true);
});

test("long header values and evidence lists are truncated and capped", () => {
  const longCsp = `default-src 'none'; report-uri https://example.test/${"a".repeat(400)}`;
  const https = rootResult("https", {
    headers: { ...STRONG_HEADERS, "content-security-policy": longCsp },
  });
  const http = rootResult("http", {
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://example.test/", status: 200 },
    ],
  });
  const cors = { completed: true, final: { url: "https://example.test/", status: 204, headers: {} }, failure: null, cookies: [] };
  const result = buildResult({ http, https, cors });
  for (const check of result.checks) {
    assert.ok(check.evidence.length <= 6);
    for (const item of check.evidence) assert.ok(item.length <= 280, item);
  }
  const cspEvidence = checkById(result, "content-security-policy").evidence[0];
  assert.ok(cspEvidence.length <= 280);
  assert.ok(cspEvidence.endsWith("..."));
});
