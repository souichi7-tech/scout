import assert from "node:assert/strict";
import test from "node:test";

import { CHECK_ORDER, GROUPS } from "../src/check-catalog.js";
import { DEFAULT_CONFIG } from "../src/config.js";
import { ScanError } from "../src/errors.js";
import { CORS_UNCHECKED_OUTCOME } from "../src/observatory.js";
import { runScan } from "../src/scan.js";

const DAY = 86_400_000;

function tlsMetadata() {
  return {
    certificate: {
      ok: true,
      subject: "CN=example.test",
      issuer: "CN=Example CA",
      validTo: new Date(Date.now() + 90 * DAY).toISOString(),
      keyType: "rsa",
      keyBits: 2048,
      protocol: "TLSv1.3",
      cipher: "TLS_AES_256_GCM_SHA384",
    },
    configuration: {
      ok: true,
      highestProtocol: "TLSv1.3",
      highestCipher: "TLS_AES_256_GCM_SHA384",
      tls12Cipher: "ECDHE-RSA-AES256-GCM-SHA384",
    },
  };
}

function offlineDeps(overrides = {}) {
  return {
    inspectTls: async () => tlsMetadata(),
    resolveTxt: async () => [],
    resolveMx: async () => [],
    resolveCaa: async () => [],
    ...overrides,
  };
}

function runScanOffline(url, options = {}) {
  const { deepAuditDependencies, ...rest } = options;
  return runScan(url, {
    ...rest,
    deepAuditDependencies: { ...offlineDeps(), ...(deepAuditDependencies || {}) },
  });
}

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

function okRoot(scheme, finalUrl, overrides = {}) {
  const url = finalUrl || `${scheme}://example.test/`;
  const status = overrides.status ?? 200;
  const defaultHistory = [{ url, status }];
  return {
    scheme,
    requestedUrl: `${scheme}://example.test/`,
    final: {
      url,
      status,
      headers: overrides.headers || { "content-type": "text/html; charset=utf-8" },
      body: overrides.body ?? "<html><body>BODY-SECRET-MARKER</body></html>",
      bodyTruncated: false,
    },
    history: overrides.history || defaultHistory,
    cookies: overrides.cookies || [],
    failure: null,
  };
}

function failRoot(scheme, kind, message) {
  return {
    scheme,
    requestedUrl: `${scheme}://example.test/`,
    final: null,
    history: [],
    cookies: [],
    failure: { kind, message },
  };
}

function makeFetcher({ http, https, robots, cors } = {}) {
  const calls = { http: [], https: [], robots: [], cors: [], probes: [] };
  const defaultRobots = (url) => ({
    scheme: url.protocol.slice(0, -1),
    requestedUrl: url.href,
    final: { url: url.href, status: 404, headers: {}, body: null, bodyTruncated: false },
    history: [{ url: url.href, status: 404 }],
    cookies: [],
    failure: null,
  });
  const defaultCors = (url) => ({
    completed: true,
    final: { url: url.href, status: 204, headers: { "access-control-allow-origin": "*" } },
    failure: null,
    cookies: [],
  });
  const defaultProbe = (url) => ({
    scheme: url.protocol.slice(0, -1),
    requestedUrl: url.href,
    final: { url: url.href, status: 404, headers: {}, body: null, bodyTruncated: false },
    history: [{ url: url.href, status: 404 }],
    cookies: [],
    failure: null,
  });
  async function invoke(kind, url, options, provider, fallback) {
    calls[kind].push({ url: url.href, deadlineAt: options.deadlineAt, maxBytes: options.maxBytes });
    const chosen = provider === undefined ? fallback(url, options) : provider;
    const value = typeof chosen === "function" ? chosen(url, options) : chosen;
    if (value instanceof Error) throw value;
    return value;
  }
  return {
    calls,
    fetchRoot(url, options) {
      if (url.protocol === "https:") return invoke("https", url, options, https, () => failRoot("https", "unreachable", "connection failed."));
      return invoke("http", url, options, http, () => failRoot("http", "unreachable", "connection failed."));
    },
    fetchRobots(url, options) {
      return invoke("robots", url, options, robots, defaultRobots);
    },
    fetchCors(url, options) {
      return invoke("cors", url, options, cors, defaultCors);
    },
    fetchProbe(url, options) {
      return invoke("probes", url, options, undefined, defaultProbe);
    },
  };
}

async function rejectsWith(promise, code) {
  await assert.rejects(promise, (error) => error?.name === "ScanError" && error.code === code);
}

test("scan normalizes the target, runs both schemes, then rejects robots and CORS on the primary final URL", async () => {
  const startedAt = Date.UTC(2026, 11, 23, 10, 0, 0);
  const endedAt = startedAt + 4321;
  const queue = [startedAt, endedAt];
  const now = () => (queue.length > 1 ? queue.shift() : queue[0]);
  const config = { ...DEFAULT_CONFIG, scanTimeoutMs: 25000 };

  const https = okRoot("https", "https://www.example.test/landing?token=TOP-SECRET", {
    headers: STRONG_HEADERS,
    history: [
      { url: "https://www.example.test/", status: 301 },
      { url: "https://www.example.test/landing?token=TOP-SECRET", status: 200 },
    ],
  });
  const http = okRoot("http", "https://www.example.test/landing?token=TOP-SECRET", {
    history: [
      { url: "http://example.test/", status: 301 },
      { url: "https://www.example.test/landing?token=TOP-SECRET", status: 200 },
    ],
  });
  const fetcher = makeFetcher({ http, https });

  const result = await runScanOffline("  https://Example.COM:443/some/path?x=1#frag  ", { config, fetcher, now });

  assert.equal(result.target, "https://example.com/");
  assert.equal(result.scannedAt, "2026-12-23T10:00:00.000Z");
  assert.equal(result.durationMs, 4321);
  assert.deepEqual(result.engine, { name: "MDN HTTP Observatory", version: "1.7.2", algorithmVersion: 6 });
  assert.deepEqual(result.coverage, {
    kind: "read-only-audit",
    checksRun: 25,
    groups: GROUPS,
    mailDomain: "example.com",
  });
  assert.equal(result.checks.length, 25);
  assert.deepEqual(result.checks.map((check) => check.id), CHECK_ORDER);
  assert.equal(result.summary.total, 25);
  assert.equal(
    result.summary.urgent +
      result.summary.recommended +
      result.summary.passed +
      result.summary.informational +
      result.summary.notChecked,
    25,
  );
  assert.equal(result.needsAttention, true);
  assert.equal(result.checks.find((check) => check.id === "strict-transport-security").status, "neutral");
  assert.equal(result.checks.find((check) => check.id === "permissions-policy").status, "action");
  assert.equal(JSON.stringify(result).includes("TOP-SECRET"), false);

  assert.deepEqual(fetcher.calls.http.map((call) => call.url), ["http://example.com/"]);
  assert.deepEqual(fetcher.calls.https.map((call) => call.url), ["https://example.com/"]);
  assert.equal(fetcher.calls.http[0].deadlineAt, startedAt + config.scanTimeoutMs);
  assert.equal(fetcher.calls.https[0].deadlineAt, startedAt + config.scanTimeoutMs);
  assert.deepEqual(fetcher.calls.robots.map((call) => call.url), ["https://www.example.test/robots.txt"]);
  assert.deepEqual(fetcher.calls.cors.map((call) => call.url), ["https://www.example.test/landing?token=TOP-SECRET"]);
  assert.equal(fetcher.calls.robots[0].deadlineAt, startedAt + config.scanTimeoutMs);
  assert.equal(fetcher.calls.cors[0].deadlineAt, startedAt + config.scanTimeoutMs);

  const probeUrls = fetcher.calls.probes.map((call) => new URL(call.url));
  assert.equal(probeUrls.every((url) => url.origin === "https://www.example.test"), true);
  assert.equal(probeUrls.every((url) => url.search === ""), true);
  const probePaths = probeUrls.map((url) => url.pathname);
  assert.deepEqual(
    [...probePaths].sort(),
    [
      "/.env",
      "/.git/HEAD",
      "/.svn/wc.db",
      "/.well-known/security.txt",
      "/backup.sql",
      "/backup/",
      "/uploads/",
    ].sort(),
  );
  assert.equal(fetcher.calls.probes.every((call) => call.deadlineAt === startedAt + config.scanTimeoutMs), true);
  assert.equal(
    fetcher.calls.probes.find((call) => call.url.endsWith("/.well-known/security.txt")).maxBytes,
    16 * 1024,
  );
});

test("invalid target URLs are rejected before any fetch", async () => {
  const fetcher = makeFetcher({
    http: okRoot("http"),
    https: okRoot("https"),
  });
  await rejectsWith(runScanOffline("ftp://example.com/", { fetcher }), "INVALID_URL");
  await rejectsWith(runScanOffline("http://127.0.0.1/", { fetcher }), "INVALID_URL");
  await rejectsWith(runScanOffline("http://localhost/", { fetcher }), "INVALID_URL");
  assert.deepEqual(fetcher.calls, { http: [], https: [], robots: [], cors: [], probes: [] });
});

test("HTTPS is primary whenever it produced any final response, even when it is unsupported", async () => {
  const http = okRoot("http", "http://example.test/");
  for (const status of [404, 500, 418]) {
    const https = okRoot("https", "https://example.test/", { status });
    const fetcher = makeFetcher({ http, https });
    await rejectsWith(runScanOffline("https://example.test/", { fetcher }), "TARGET_RESPONSE_UNSUPPORTED");
    assert.equal(fetcher.calls.robots.length, 0);
    assert.equal(fetcher.calls.cors.length, 0);
  }

  const https = okRoot("https", "https://example.test/", { status: 404 });
  const httpFailed = failRoot("http", "unreachable", "connection failed.");
  await rejectsWith(runScanOffline("https://example.test/", { fetcher: makeFetcher({ http: httpFailed, https }) }), "TARGET_RESPONSE_UNSUPPORTED");
});

test("HTTP final responses are used only when HTTPS produced no final response", async () => {
  const httpsFailed = failRoot("https", "unreachable", "connection failed.");
  const http = okRoot("http", "http://example.test/", {
    headers: { ...STRONG_HEADERS, "strict-transport-security": "max-age=31536000" },
  });
  const fetcher = makeFetcher({ http, https: httpsFailed });

  const result = await runScanOffline("https://example.test/", { fetcher });
  assert.equal(result.target, "https://example.test/");
  assert.equal(result.checks.length, 25);
  const csp = result.checks.find((check) => check.id === "content-security-policy");
  assert.ok(csp.evidence[0].includes("on the final HTTP response."));
  const redirection = result.checks.find((check) => check.id === "redirection");
  assert.ok(redirection.evidence.includes("HTTPS root connection failed."));
  const hsts = result.checks.find((check) => check.id === "strict-transport-security");
  assert.equal(hsts.status, "action");
  assert.ok(hsts.evidence.includes("HTTPS root connection failed."));
  const tlsCert = result.checks.find((check) => check.id === "tls-certificate");
  assert.equal(tlsCert.status, "not-checked");
  assert.ok(tlsCert.evidence.some((item) => /verified HTTPS/.test(item)));
  const securityTxt = result.checks.find((check) => check.id === "security-txt");
  assert.equal(securityTxt.status, "not-checked");
  assert.deepEqual(fetcher.calls.robots.map((call) => call.url), ["http://example.test/robots.txt"]);
  assert.deepEqual(fetcher.calls.cors.map((call) => call.url), ["http://example.test/"]);
  assert.equal(fetcher.calls.probes.every((call) => new URL(call.url).origin === "http://example.test"), true);
  assert.equal(
    fetcher.calls.probes.some((call) => call.url.endsWith("/.well-known/security.txt")),
    false,
  );
});

test("a failed secondary HTTP scheme does not abort an HTTPS primary result", async () => {
  const http = failRoot("http", "unreachable", "connection failed.");
  const https = okRoot("https", "https://example.test/", { headers: STRONG_HEADERS });
  const result = await runScanOffline("https://example.test/", { fetcher: makeFetcher({ http, https }) });
  const redirection = result.checks.find((check) => check.id === "redirection");
  assert.equal(redirection.outcome, "redirection-not-needed-no-http");
  assert.equal(redirection.status, "neutral");
  assert.ok(redirection.evidence.includes("HTTP root connection failed."));
  assert.equal(result.checks.find((check) => check.id === "strict-transport-security").status, "neutral");

  const httpUnsupported = okRoot("http", "http://example.test/", { status: 404 });
  const result2 = await runScanOffline("https://example.test/", {
    fetcher: makeFetcher({ http: httpUnsupported, https }),
  });
  const redirection2 = result2.checks.find((check) => check.id === "redirection");
  assert.ok(redirection2.evidence.some((item) => item.includes("HTTP root responded with status 404")));
  assert.equal(redirection2.outcome, "redirection-not-needed-no-http");
});

test("accepted non-2xx primary statuses (401, 403, 3xx) still produce a result", async () => {
  for (const status of [401, 403, 302]) {
    const https = okRoot("https", "https://example.test/", { status });
    const result = await runScanOffline("https://example.test/", {
      fetcher: makeFetcher({ https, http: failRoot("http", "unreachable", "connection failed.") }),
    });
    assert.equal(result.checks.length, 25, String(status));
    assert.equal(result.coverage.kind, "read-only-audit");
    assert.equal(typeof result.grade, "string");
  }
});

test("when neither scheme produces a final response, failures map to safe error codes", async () => {
  const cases = [
    {
      name: "private DNS / blocked",
      http: failRoot("http", "blocked", "resolves to a non-public address."),
      https: failRoot("https", "blocked", "resolves to a non-public address."),
      code: "TARGET_BLOCKED",
    },
    {
      name: "blocked wins when mixed with timeout",
      http: failRoot("http", "timeout", "did not respond within 5 seconds."),
      https: failRoot("https", "blocked", "redirected to a disallowed or non-public address."),
      code: "TARGET_BLOCKED",
    },
    {
      name: "any timeout",
      http: failRoot("http", "timeout", "did not respond within 5 seconds."),
      https: failRoot("https", "unreachable", "connection failed."),
      code: "TARGET_TIMEOUT",
    },
    {
      name: "unreachable",
      http: failRoot("http", "unreachable", "connection failed."),
      https: failRoot("https", "unreachable", "DNS lookup failed."),
      code: "TARGET_UNREACHABLE",
    },
    {
      name: "redirect loop blocked",
      http: failRoot("http", "blocked", "redirect chain exceeded 5 redirects."),
      https: failRoot("https", "unreachable", "connection failed."),
      code: "TARGET_BLOCKED",
    },
  ];
  for (const item of cases) {
    const fetcher = makeFetcher({ http: item.http, https: item.https });
    await rejectsWith(runScanOffline("https://example.test/", { fetcher }), item.code);
    assert.equal(fetcher.calls.robots.length, 0, item.name);
    assert.equal(fetcher.calls.cors.length, 0, item.name);
  }
});

test("TLS certificate failures and whole-scan deadline failures propagate fatally", async () => {
  const httpsTls = new ScanError("TARGET_TLS_INVALID");
  const fetcherTls = makeFetcher({
    https: () => Promise.reject(httpsTls),
    http: okRoot("http"),
  });
  await rejectsWith(runScanOffline("https://example.test/", { fetcher: fetcherTls }), "TARGET_TLS_INVALID");
  assert.equal(fetcherTls.calls.robots.length + fetcherTls.calls.cors.length, 0);

  const deadline = new ScanError("TARGET_TIMEOUT");
  const fetcherRootDeadline = makeFetcher({
    https: () => Promise.reject(deadline),
    http: okRoot("http"),
  });
  await rejectsWith(runScanOffline("https://example.test/", { fetcher: fetcherRootDeadline }), "TARGET_TIMEOUT");

  const ok = okRoot("https", "https://example.test/", { headers: STRONG_HEADERS });
  const unusedHttp = failRoot("http", "unreachable", "connection failed.");
  const fetcherRobotsDeadline = makeFetcher({
    http: unusedHttp,
    https: ok,
    robots: () => Promise.reject(new ScanError("TARGET_TIMEOUT")),
  });
  await rejectsWith(runScanOffline("https://example.test/", { fetcher: fetcherRobotsDeadline }), "TARGET_TIMEOUT");

  const fetcherCorsDeadline = makeFetcher({
    http: unusedHttp,
    https: ok,
    cors: () => Promise.reject(new ScanError("TARGET_TIMEOUT")),
  });
  await rejectsWith(runScanOffline("https://example.test/", { fetcher: fetcherCorsDeadline }), "TARGET_TIMEOUT");
});

test("non-deadline auxiliary failures are non-fatal and CORS incompleteness becomes a neutral check", async () => {
  const https = okRoot("https", "https://example.test/", { headers: STRONG_HEADERS });
  const http = failRoot("http", "unreachable", "connection failed.");

  const robotsBroken = makeFetcher({
    http,
    https,
    robots: () => Promise.reject(new Error("internal detail that must not leak")),
  });
  const result1 = await runScanOffline("https://example.test/", { fetcher: robotsBroken });
  assert.equal(result1.checks.length, 25);
  assert.equal(JSON.stringify(result1).includes("internal detail"), false);

  const corsIncomplete = makeFetcher({
    http,
    https,
    cors: {
      completed: false,
      final: null,
      cookies: [],
      failure: { kind: "timeout", message: "did not respond within 5 seconds." },
    },
  });
  const result2 = await runScanOffline("https://example.test/", { fetcher: corsIncomplete });
  const corsCheck2 = result2.checks.find((check) => check.id === "cross-origin-resource-sharing");
  assert.equal(corsCheck2.status, "neutral");
  assert.equal(corsCheck2.outcome, CORS_UNCHECKED_OUTCOME);
  assert.deepEqual(corsCheck2.evidence, ["CORS preflight did not respond within 5 seconds."]);

  const corsTls = makeFetcher({
    http,
    https,
    cors: () => Promise.reject(new ScanError("TARGET_TLS_INVALID")),
  });
  const result3 = await runScanOffline("https://example.test/", { fetcher: corsTls });
  const corsCheck3 = result3.checks.find((check) => check.id === "cross-origin-resource-sharing");
  assert.equal(corsCheck3.status, "neutral");
  assert.equal(corsCheck3.outcome, CORS_UNCHECKED_OUTCOME);
  assert.equal(corsCheck3.evidence[0], "CORS preflight failed because the HTTPS certificate could not be verified.");

  const corsGeneric = makeFetcher({
    http,
    https,
    cors: () => Promise.reject(new Error("internal cors crash")),
  });
  const result4 = await runScanOffline("https://example.test/", { fetcher: corsGeneric });
  const corsCheck4 = result4.checks.find((check) => check.id === "cross-origin-resource-sharing");
  assert.equal(corsCheck4.outcome, CORS_UNCHECKED_OUTCOME);
  assert.equal(corsCheck4.evidence[0], "CORS preflight connection failed.");
  assert.equal(JSON.stringify(result4).includes("internal cors crash"), false);
});

test("robots and CORS cookies observed on the primary session are included without exposing values", async () => {
  const https = okRoot("https", "https://example.test/", {
    headers: { ...STRONG_HEADERS, "set-cookie": "main=MAINSECRET; Path=/; Secure; HttpOnly; SameSite=Lax" },
    cookies: [{ cookie: "main=MAINSECRET; Path=/; Secure; HttpOnly; SameSite=Lax", url: "https://example.test/" }],
  });
  const http = failRoot("http", "unreachable", "connection failed.");
  const robots = {
    scheme: "https",
    requestedUrl: "https://example.test/robots.txt",
    final: { url: "https://example.test/robots.txt", status: 200, headers: {}, body: null, bodyTruncated: false },
    history: [{ url: "https://example.test/robots.txt", status: 200 }],
    cookies: [{ cookie: "robotcookie=ROBOTSECRET; Path=/", url: "https://example.test/robots.txt" }],
    failure: null,
  };
  const cors = {
    completed: true,
    final: { url: "https://example.test/", status: 204, headers: { "access-control-allow-origin": "*" } },
    failure: null,
    cookies: [{ cookie: "corscookie=CORS-SECRET; Path=/; Secure", url: "https://example.test/" }],
  };
  const result = await runScanOffline("https://example.test/", {
    fetcher: makeFetcher({ http, https, robots, cors }),
  });
  const cookies = result.checks.find((check) => check.id === "cookies");
  assert.ok(cookies.evidence[0].includes("main"));
  assert.ok(cookies.evidence[0].includes("robotcookie"));
  assert.ok(cookies.evidence[0].includes("corscookie"));
  const serialized = JSON.stringify(result);
  for (const secret of ["MAINSECRET", "ROBOTSECRET", "CORS-SECRET"]) {
    assert.equal(serialized.includes(secret), false, secret);
  }
});

test("deep audit uses the normalized target hostname for TLS/DNS and the primary final origin for probes", async () => {
  const startedAt = Date.now();
  const https = okRoot("https", "https://www.example.test/landing", { headers: STRONG_HEADERS });
  const http = failRoot("http", "unreachable", "connection failed.");
  const fetcher = makeFetcher({ http, https });
  const seen = {};
  const result = await runScanOffline("https://Example.COM/some/path?x=1", {
    fetcher,
    now: () => startedAt,
    deepAuditDependencies: {
      inspectTls: async (options) => {
        seen.inspectTls = options;
        return tlsMetadata();
      },
    },
  });

  assert.equal(seen.inspectTls.hostname, "example.com");
  assert.equal(seen.inspectTls.deadlineAt, startedAt + DEFAULT_CONFIG.scanTimeoutMs);
  assert.equal(seen.inspectTls.config, DEFAULT_CONFIG);
  assert.equal(result.coverage.mailDomain, "example.com");

  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
  assert.equal(byId["tls-certificate"].status, "good");
  assert.equal(byId.spf.status, "action");
  assert.equal(byId.spf.severity, "low");
  assert.equal(byId.spf.outcome, "spf-missing");
  assert.ok(byId.spf.evidence.some((item) => item.includes("example.com")));

  const probeUrls = fetcher.calls.probes.map((call) => new URL(call.url));
  assert.deepEqual([...new Set(probeUrls.map((url) => url.origin))], ["https://www.example.test"]);
  const probePaths = probeUrls.map((url) => url.pathname);
  for (const path of [
    "/.git/HEAD",
    "/.env",
    "/.svn/wc.db",
    "/backup.sql",
    "/uploads/",
    "/backup/",
    "/.well-known/security.txt",
  ]) {
    assert.ok(probePaths.includes(path), path);
  }
  assert.equal(fetcher.calls.probes.some((call) => call.url.includes("token=TOP-SECRET")), false);
  assert.equal(fetcher.calls.probes.some((call) => call.url.includes("?")), false);
});

test("deep audit task failures are non-fatal except the shared deadline", async () => {
  const https = okRoot("https", "https://example.test/", { headers: STRONG_HEADERS });
  const http = failRoot("http", "unreachable", "connection failed.");
  const result = await runScanOffline("https://example.test/", {
    fetcher: makeFetcher({ http, https }),
    deepAuditDependencies: {
      inspectTls: async () => {
        throw new Error("internal tls detail");
      },
      collectDnsChecks: async () => {
        throw new Error("internal dns detail");
      },
    },
  });
  assert.equal(result.checks.length, 25);
  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
  assert.equal(byId["tls-certificate"].status, "not-checked");
  assert.equal(byId["tls-configuration"].status, "not-checked");
  for (const id of ["spf", "dmarc", "caa"]) {
    assert.equal(byId[id].status, "not-checked", id);
  }
  assert.equal(byId["exposed-files"].status, "good");
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes("internal tls detail"), false);
  assert.equal(serialized.includes("internal dns detail"), false);
  assert.equal(result.summary.notChecked >= 5, true);
  assert.equal(result.summary.total, 25);

  await rejectsWith(
    runScanOffline("https://example.test/", {
      fetcher: makeFetcher({ http, https }),
      deepAuditDependencies: {
        collectExposureChecks: async () => {
          throw new ScanError("TARGET_TIMEOUT");
        },
      },
    }),
    "TARGET_TIMEOUT",
  );
});
