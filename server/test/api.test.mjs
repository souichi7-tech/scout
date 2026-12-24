import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";

import { CHECK_ORDER, GROUPS } from "../src/check-catalog.js";
import { DEFAULT_CONFIG } from "../src/config.js";
import { ERROR_DEFS, ScanError } from "../src/errors.js";
import { createGuardedFetcher } from "../src/fetch.js";
import { runScan } from "../src/scan.js";
import { createServer } from "../src/server.js";

const ALLOWED_ORIGIN = "https://allowed.test";

const SAMPLE_RESULT = {
  target: "https://example.com/",
  scannedAt: "2026-12-23T10:00:00.000Z",
  durationMs: 321,
  engine: { name: "MDN HTTP Observatory", version: "1.7.2", algorithmVersion: 6 },
  coverage: {
    kind: "read-only-audit",
    checksRun: 25,
    groups: GROUPS,
    mailDomain: "example.com",
  },
  grade: "B",
  score: 65,
  needsAttention: true,
  checks: [
    {
      id: "content-security-policy",
      title: "Content Security Policy",
      status: "action",
      outcome: "csp-not-implemented",
      summary: "Content Security Policy (CSP) header not implemented.",
      recommendation: "Implement one.",
      evidence: ["No Content-Security-Policy header on the final HTTPS response."],
      learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/CSP",
    },
  ],
};

function baseConfig(overrides = {}) {
  return { ...DEFAULT_CONFIG, allowedOrigins: [ALLOWED_ORIGIN], ...overrides };
}

function offlineDeepDependencies() {
  return {
    inspectTls: async () => ({
      certificate: { ok: false, failure: "timeout" },
      configuration: { ok: false, failure: "timeout" },
    }),
    resolveTxt: async () => [],
    resolveMx: async () => [],
    resolveCaa: async () => [],
  };
}

async function startApp({ config = {}, scan, log, limiter } = {}) {
  const logs = [];
  const server = createServer({
    config: baseConfig(config),
    scan,
    limiter,
    log: log ?? ((entry) => logs.push(entry)),
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base,
    logs,
    async close() {
      await new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections?.();
      });
    },
  };
}

function postScan(
  base,
  payload,
  { origin = ALLOWED_ORIGIN, contentType = "application/json", rawBody, headers: extraHeaders = {} } = {},
) {
  const headers = { ...extraHeaders };
  if (contentType !== null) headers["Content-Type"] = contentType;
  if (origin !== null) headers.Origin = origin;
  const body = rawBody !== undefined ? rawBody : JSON.stringify(payload);
  return fetch(`${base}/api/scan`, { method: "POST", headers, body });
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function waitFor(predicate, timeoutMs = 1500) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for condition");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function assertNoStoreHeaders(response) {
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("set-cookie"), null);
}

test("POST /api/scan returns the result with exact-origin CORS and no-store headers", async () => {
  const calls = [];
  const app = await startApp({
    scan: async (target) => {
      calls.push(target);
      return SAMPLE_RESULT;
    },
  });
  try {
    const response = await postScan(app.base, {
      url: "  https://Example.COM/private?token=LOGSECRET#frag  ",
      authorized: true,
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "application/json; charset=utf-8");
    assertNoStoreHeaders(response);
    assert.equal(response.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    assert.equal(response.headers.get("vary"), "Origin");
    assert.deepEqual(await response.json(), { ok: true, result: SAMPLE_RESULT });
    assert.deepEqual(calls, ["https://example.com/"]);

    const noOrigin = await postScan(
      app.base,
      { url: "https://example.com/", authorized: true },
      { origin: null },
    );
    assert.equal(noOrigin.status, 200);
    assert.equal(noOrigin.headers.get("access-control-allow-origin"), null);
    assert.equal((await noOrigin.json()).ok, true);

    await waitFor(() => app.logs.length >= 2);
    assert.equal(app.logs.length, 2);
    for (const entry of app.logs) {
      assert.deepEqual(Object.keys(entry).sort(), ["durationMs", "method", "path", "status"]);
      assert.equal(entry.method, "POST");
      assert.equal(entry.path, "/api/scan");
      assert.equal(entry.status, 200);
      assert.equal(typeof entry.durationMs, "number");
    }
    const serialized = JSON.stringify(app.logs);
    for (const secret of ["LOGSECRET", "example.com", ALLOWED_ORIGIN, "127.0.0.1", "private"]) {
      assert.equal(serialized.includes(secret), false, secret);
    }
  } finally {
    await app.close();
  }
});

test("OPTIONS preflight allows only configured origins, POST, and Content-Type", async () => {
  const calls = [];
  const app = await startApp({
    scan: async (target) => {
      calls.push(target);
      return SAMPLE_RESULT;
    },
  });
  try {
    const ok = await fetch(`${app.base}/api/scan`, {
      method: "OPTIONS",
      headers: {
        Origin: ALLOWED_ORIGIN,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
      },
    });
    assert.equal(ok.status, 204);
    assertNoStoreHeaders(ok);
    assert.equal(await ok.text(), "");
    assert.equal(ok.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    assert.equal(ok.headers.get("access-control-allow-methods"), "POST");
    assert.equal(ok.headers.get("access-control-allow-headers"), "Content-Type");
    assert.equal(ok.headers.get("access-control-allow-credentials"), null);

    const deniedOrigin = await fetch(`${app.base}/api/scan`, {
      method: "OPTIONS",
      headers: { Origin: "https://evil.test", "Access-Control-Request-Method": "POST" },
    });
    assert.equal(deniedOrigin.status, 403);
    assertNoStoreHeaders(deniedOrigin);
    assert.equal(deniedOrigin.headers.get("access-control-allow-origin"), null);
    assert.deepEqual((await deniedOrigin.json()).error.code, "ORIGIN_NOT_ALLOWED");

    const noOrigin = await fetch(`${app.base}/api/scan`, {
      method: "OPTIONS",
      headers: { "Access-Control-Request-Method": "POST" },
    });
    assert.equal(noOrigin.status, 403);
    assert.equal((await noOrigin.json()).error.code, "ORIGIN_NOT_ALLOWED");

    const badMethod = await fetch(`${app.base}/api/scan`, {
      method: "OPTIONS",
      headers: { Origin: ALLOWED_ORIGIN, "Access-Control-Request-Method": "DELETE" },
    });
    assert.equal(badMethod.status, 405);
    assert.equal(badMethod.headers.get("allow"), "POST");
    assertNoStoreHeaders(badMethod);
    assert.equal(badMethod.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    assert.equal((await badMethod.json()).error.code, "METHOD_NOT_ALLOWED");

    const badHeader = await fetch(`${app.base}/api/scan`, {
      method: "OPTIONS",
      headers: {
        Origin: ALLOWED_ORIGIN,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type, x-custom",
      },
    });
    assert.equal(badHeader.status, 403);
    assert.equal(badHeader.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    assert.equal((await badHeader.json()).error.code, "ORIGIN_NOT_ALLOWED");

    assert.equal(calls.length, 0);
    const afterPreflights = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(afterPreflights.status, 200);
    assert.equal(calls.length, 1);
  } finally {
    await app.close();
  }
});

test("disallowed browser Origin is rejected before scanning", async () => {
  const calls = [];
  const app = await startApp({
    scan: async (target) => {
      calls.push(target);
      return SAMPLE_RESULT;
    },
  });
  try {
    const response = await postScan(
      app.base,
      { url: "https://example.com/", authorized: true },
      { origin: "https://evil.test" },
    );
    assert.equal(response.status, 403);
    assertNoStoreHeaders(response);
    assert.equal(response.headers.get("content-type"), "application/json; charset=utf-8");
    assert.equal(response.headers.get("access-control-allow-origin"), null);
    assert.deepEqual(await response.json(), {
      ok: false,
      error: { code: "ORIGIN_NOT_ALLOWED", message: ERROR_DEFS.ORIGIN_NOT_ALLOWED.message },
    });
    assert.equal(calls.length, 0);
  } finally {
    await app.close();
  }
});

test("malformed, mistyped, missing, extra, and oversized JSON bodies return INVALID_REQUEST", async () => {
  const calls = [];
  const app = await startApp({
    scan: async (target) => {
      calls.push(target);
      return SAMPLE_RESULT;
    },
  });
  try {
    const cases = [
      ["wrong content-type", { payload: { url: "https://example.com/", authorized: true }, contentType: "text/plain" }],
      ["missing content-type", { payload: { url: "https://example.com/", authorized: true }, contentType: null }],
      ["malformed JSON", { rawBody: "{" }],
      ["empty body", { rawBody: "" }],
      // JSON body overhead + padding pushes this past the 2 KiB cap.
      [
        "oversized JSON",
        {
          rawBody: JSON.stringify({
            url: "https://example.com/",
            authorized: true,
            pad: "x".repeat(2100),
          }),
        },
      ],
      ["array body", { payload: [] }],
      ["null body", { payload: null }],
      ["missing authorized", { payload: { url: "https://example.com/" } }],
      ["missing url", { payload: { authorized: true } }],
      ["extra field", { payload: { url: "https://example.com/", authorized: true, depth: 2 } }],
      ["url wrong type", { payload: { url: 42, authorized: true } }],
      ["authorized wrong type", { payload: { url: "https://example.com/", authorized: "true" } }],
    ];
    for (const [name, options] of cases) {
      const response = await postScan(app.base, options.payload, options);
      assert.equal(response.status, 400, name);
      assertNoStoreHeaders(response);
      assert.equal(response.headers.get("content-type"), "application/json; charset=utf-8", name);
      const body = await response.json();
      assert.equal(body.ok, false, name);
      assert.deepEqual(body.error, {
        code: "INVALID_REQUEST",
        message: ERROR_DEFS.INVALID_REQUEST.message,
      }, name);
    }
    assert.equal(calls.length, 0);
  } finally {
    await app.close();
  }
});

test("invalid URLs, missing authorization, and validation failures never consume quota", async () => {
  const calls = [];
  const app = await startApp({
    config: { rateLimitMax: 1 },
    scan: async (target) => {
      calls.push(target);
      return SAMPLE_RESULT;
    },
  });
  try {
    const badUrls = [
      "ftp://example.com/",
      "not a url",
      "http://127.0.0.1/",
      "http://2130706433/",
      "http://0x7f000001/",
      "http://localhost/",
      "https://user:pass@example.com/",
      "https://example.com:8443/",
      "http://[::1]/",
    ];
    for (const url of badUrls) {
      const response = await postScan(app.base, { url, authorized: true });
      assert.equal(response.status, 400, url);
      assert.deepEqual((await response.json()).error.code, "INVALID_URL", url);
    }

    const unauthorized = await postScan(app.base, { url: "https://example.com/", authorized: false });
    assert.equal(unauthorized.status, 400);
    assertNoStoreHeaders(unauthorized);
    assert.deepEqual(await unauthorized.json(), {
      ok: false,
      error: { code: "AUTHORIZATION_REQUIRED", message: ERROR_DEFS.AUTHORIZATION_REQUIRED.message },
    });

    assert.equal(calls.length, 0);
    // Only successful validation reaches the rate limiter, so the first valid
    // request still fits in a one-request window.
    const valid = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(valid.status, 200);
    assert.deepEqual(calls, ["https://example.com/"]);
  } finally {
    await app.close();
  }
});

test("scan errors map to safe status codes and canonical messages", async () => {
  const codes = [
    "TARGET_BLOCKED",
    "TARGET_TLS_INVALID",
    "TARGET_RESPONSE_UNSUPPORTED",
    "TARGET_UNREACHABLE",
    "TARGET_TIMEOUT",
    "RATE_LIMITED",
    "SCANNER_BUSY",
  ];
  for (const code of codes) {
    const logs = [];
    const app = await startApp({
      scan: async () => {
        throw new ScanError(code, { message: "SECRET internal engine message" });
      },
      log: (entry) => logs.push(entry),
    });
    try {
      const response = await postScan(app.base, { url: "https://example.com/", authorized: true });
      assert.equal(response.status, ERROR_DEFS[code].status, code);
      assertNoStoreHeaders(response);
      assert.equal(response.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
      const text = await response.text();
      assert.deepEqual(JSON.parse(text), {
        ok: false,
        error: { code, message: ERROR_DEFS[code].message },
      });
      assert.equal(text.includes("SECRET"), false, code);
      await waitFor(() => logs.length === 1);
      assert.equal(logs[0].errorCode, code);
      assert.equal(logs[0].status, ERROR_DEFS[code].status);
      assert.equal(JSON.stringify(logs).includes("SECRET"), false);
    } finally {
      await app.close();
    }
  }

  const app = await startApp({
    config: { maxConcurrent: 1, rateLimitMax: 10 },
    scan: async () => {
      throw new Error("RAW SECRET stack trace");
    },
  });
  try {
    const response = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(response.status, 500);
    assertNoStoreHeaders(response);
    const text = await response.text();
    assert.deepEqual(JSON.parse(text), {
      ok: false,
      error: { code: "INTERNAL_ERROR", message: ERROR_DEFS.INTERNAL_ERROR.message },
    });
    assert.equal(text.includes("SECRET"), false);

    await waitFor(() => app.logs.length === 1);
    assert.equal(app.logs[0].errorCode, "INTERNAL_ERROR");
    assert.equal(JSON.stringify(app.logs).includes("SECRET"), false);

    // A failed scan releases its concurrency lease, so the next request runs.
    const next = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(next.status, 500);
  } finally {
    await app.close();
  }
});

test("per-client rate limit returns 429 with Retry-After and counts failed scans", async () => {
  const calls = [];
  const app = await startApp({
    config: { rateLimitMax: 1 },
    scan: async (target) => {
      calls.push(target);
      return SAMPLE_RESULT;
    },
  });
  try {
    const first = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(first.status, 200);

    const limited = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(limited.status, 429);
    assertNoStoreHeaders(limited);
    assert.equal(limited.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    const retryAfter = limited.headers.get("retry-after");
    assert.match(retryAfter, /^\d+$/);
    assert.ok(Number(retryAfter) >= 1);
    assert.deepEqual(await limited.json(), {
      ok: false,
      error: { code: "RATE_LIMITED", message: ERROR_DEFS.RATE_LIMITED.message },
    });
    assert.equal(calls.length, 1);
    await waitFor(() => app.logs.length === 2);
    assert.equal(app.logs[1].status, 429);
    assert.equal(app.logs[1].errorCode, "RATE_LIMITED");
  } finally {
    await app.close();
  }

  const failing = await startApp({
    config: { rateLimitMax: 1 },
    scan: async () => {
      throw new ScanError("TARGET_UNREACHABLE");
    },
  });
  try {
    const first = await postScan(failing.base, { url: "https://example.com/", authorized: true });
    assert.equal(first.status, 502);
    const limited = await postScan(failing.base, { url: "https://example.com/", authorized: true });
    assert.equal(limited.status, 429);
    assert.equal((await limited.json()).error.code, "RATE_LIMITED");
  } finally {
    await failing.close();
  }
});

test("one active scan per client is enforced with 429 while it is running", async () => {
  const pending = deferred();
  let calls = 0;
  const app = await startApp({
    config: { rateLimitMax: 5, maxConcurrent: 4 },
    scan: async () => {
      calls += 1;
      return pending.promise;
    },
  });
  try {
    const first = postScan(app.base, { url: "https://example.com/", authorized: true });
    await waitFor(() => calls === 1);

    const concurrent = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(concurrent.status, 429);
    assert.equal(concurrent.headers.get("retry-after"), "1");
    assert.equal((await concurrent.json()).error.code, "RATE_LIMITED");
    assert.equal(calls, 1);

    pending.resolve(SAMPLE_RESULT);
    const firstResponse = await first;
    assert.equal(firstResponse.status, 200);
    assert.equal((await firstResponse.json()).ok, true);

    const after = await postScan(app.base, { url: "https://example.com/", authorized: true });
    assert.equal(after.status, 200);
  } finally {
    await app.close();
  }
});

test("global concurrency cap returns 503 SCANNER_BUSY for other clients", async () => {
  const pending = deferred();
  let calls = 0;
  const app = await startApp({
    config: { maxConcurrent: 1, rateLimitMax: 5, trustProxyHops: 1 },
    scan: async () => {
      calls += 1;
      return pending.promise;
    },
  });
  try {
    const first = postScan(
      app.base,
      { url: "https://example.com/", authorized: true },
      { headers: { "X-Forwarded-For": "203.0.113.1" } },
    );
    await waitFor(() => calls === 1);

    const busy = await postScan(
      app.base,
      { url: "https://example.com/", authorized: true },
      { headers: { "X-Forwarded-For": "203.0.113.2" } },
    );
    assert.equal(busy.status, 503);
    assertNoStoreHeaders(busy);
    assert.equal(busy.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    assert.equal(busy.headers.get("retry-after"), "1");
    assert.deepEqual(await busy.json(), {
      ok: false,
      error: { code: "SCANNER_BUSY", message: ERROR_DEFS.SCANNER_BUSY.message },
    });
    assert.equal(calls, 1);

    pending.resolve(SAMPLE_RESULT);
    const firstResponse = await first;
    assert.equal(firstResponse.status, 200);

    const third = await postScan(
      app.base,
      { url: "https://example.com/", authorized: true },
      { headers: { "X-Forwarded-For": "203.0.113.3" } },
    );
    assert.equal(third.status, 200);
  } finally {
    await app.close();
  }
});

test("client address selection uses the configured trusted proxy hop and falls back safely", async () => {
  const app = await startApp({
    config: { rateLimitMax: 1, trustProxyHops: 1 },
    scan: async () => SAMPLE_RESULT,
  });
  try {
    const valid = { url: "https://example.com/", authorized: true };
    const first = await postScan(app.base, valid, {
      headers: { "X-Forwarded-For": "203.0.113.1" },
    });
    assert.equal(first.status, 200);

    // Spoofed left entries are ignored when selecting the rightmost hop.
    const spoofed = await postScan(app.base, valid, {
      headers: { "X-Forwarded-For": "198.51.100.99, 203.0.113.1" },
    });
    assert.equal(spoofed.status, 429);

    const other = await postScan(app.base, valid, {
      headers: { "X-Forwarded-For": "203.0.113.2" },
    });
    assert.equal(other.status, 200);

    // Malformed forwarding headers fall back to the socket peer and keep
    // sharing that peer's bucket.
    const malformed = await postScan(app.base, valid, {
      headers: { "X-Forwarded-For": "not-an-ip" },
    });
    assert.equal(malformed.status, 200);
    const malformedAgain = await postScan(app.base, valid, {
      headers: { "X-Forwarded-For": "not-an-ip" },
    });
    assert.equal(malformedAgain.status, 429);
    const noHeader = await postScan(app.base, valid);
    assert.equal(noHeader.status, 429);
  } finally {
    await app.close();
  }

  const untrusted = await startApp({
    config: { rateLimitMax: 1, trustProxyHops: 0 },
    scan: async () => SAMPLE_RESULT,
  });
  try {
    const valid = { url: "https://example.com/", authorized: true };
    const first = await postScan(untrusted.base, valid, {
      headers: { "X-Forwarded-For": "203.0.113.1" },
    });
    assert.equal(first.status, 200);
    const second = await postScan(untrusted.base, valid, {
      headers: { "X-Forwarded-For": "203.0.113.2" },
    });
    assert.equal(second.status, 429);
  } finally {
    await untrusted.close();
  }
});

test("routing handles /healthz, unknown paths, wrong methods, and JSON charset parameters", async () => {
  const app = await startApp({
    scan: async () => SAMPLE_RESULT,
  });
  try {
    const health = await fetch(`${app.base}/healthz`);
    assert.equal(health.status, 200);
    assertNoStoreHeaders(health);
    assert.equal(health.headers.get("content-type"), "application/json; charset=utf-8");
    assert.deepEqual(await health.json(), { ok: true });

    const healthPost = await fetch(`${app.base}/healthz`, { method: "POST" });
    assert.equal(healthPost.status, 405);
    assert.equal(healthPost.headers.get("allow"), "GET");
    assert.equal((await healthPost.json()).error.code, "METHOD_NOT_ALLOWED");

    const scanGet = await fetch(`${app.base}/api/scan`);
    assert.equal(scanGet.status, 405);
    assert.equal(scanGet.headers.get("allow"), "POST");
    assert.equal((await scanGet.json()).error.code, "METHOD_NOT_ALLOWED");

    const scanPut = await fetch(`${app.base}/api/scan`, { method: "PUT" });
    assert.equal(scanPut.status, 405);

    const missing = await fetch(`${app.base}/nope?secret=QUERYSECRET`);
    assert.equal(missing.status, 404);
    assertNoStoreHeaders(missing);
    assert.equal(missing.headers.get("content-type"), "application/json; charset=utf-8");
    assert.deepEqual(await missing.json(), {
      ok: false,
      error: { code: "NOT_FOUND", message: ERROR_DEFS.NOT_FOUND.message },
    });

    const optionsMissing = await fetch(`${app.base}/nope`, { method: "OPTIONS" });
    assert.equal(optionsMissing.status, 404);

    const withCharset = await postScan(
      app.base,
      { url: "https://example.com/", authorized: true },
      { contentType: "application/json; charset=utf-8" },
    );
    assert.equal(withCharset.status, 200);
    assert.equal((await withCharset.json()).ok, true);

    await waitFor(() => app.logs.length === 7);
    assert.equal(app.logs.some((entry) => JSON.stringify(entry).includes("QUERYSECRET")), false);
    assert.equal(app.logs.find((entry) => entry.status === 404).path, "/nope");
  } finally {
    await app.close();
  }
});

test("local fixture scan runs end-to-end through the API with the real engine", async () => {
  const received = [];
  const fixture = http.createServer((req, res) => {
    received.push({ method: req.method, url: req.url, headers: req.headers });
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET",
      });
      res.end();
      return;
    }
    if (req.url === "/robots.txt") {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
      return;
    }
    if (req.url === "/") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Set-Cookie": "session=COOKIESECRET; Path=/; Secure; HttpOnly; SameSite=Lax",
      });
      res.end(
        '<html><head><meta name="referrer" content="no-referrer"></head><body>BODY-SECRET-MARKER<script src="/app.js" integrity="sha384-abc"></script></body></html>',
      );
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end();
  });
  fixture.on("clientError", () => {});
  await new Promise((resolve, reject) => {
    fixture.once("error", reject);
    fixture.listen(0, "127.0.0.1", resolve);
  });
  const fixturePort = fixture.address().port;

  const config = {
    ...DEFAULT_CONFIG,
    allowedOrigins: [ALLOWED_ORIGIN],
    requestTimeoutMs: 1000,
    scanTimeoutMs: 5000,
  };
  const fetcher = createGuardedFetcher({
    config,
    resolve: async () => [{ address: "203.0.113.10", family: 4 }],
    classifyAddress: () => true,
    send: ({ url, method, headers, address, family, signal }) =>
      new Promise((resolve, reject) => {
        received.push({
          method,
          url: url.href,
          pinned: { address, family },
          headers: { Host: headers.Host, Origin: headers.Origin, "Access-Control-Request-Method": headers["Access-Control-Request-Method"] },
        });
        if (url.protocol === "https:") {
          reject(Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }));
          return;
        }
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port: fixturePort,
            path: `${url.pathname}${url.search}`,
            method,
            headers,
            agent: false,
            signal,
          },
          (res) => resolve({ statusCode: res.statusCode, headers: res.headers, stream: res }),
        );
        req.on("error", reject);
        req.end();
      }),
  });

  const app = await startApp({
    config,
    scan: (target) =>
      runScan(target, { config, fetcher, deepAuditDependencies: offlineDeepDependencies() }),
  });
  try {
    const response = await postScan(app.base, {
      url: "http://fixture.test/",
      authorized: true,
    });
    assert.equal(response.status, 200);
    assertNoStoreHeaders(response);
    assert.equal(response.headers.get("access-control-allow-origin"), ALLOWED_ORIGIN);
    const body = await response.json();
    assert.equal(body.ok, true);
    const { result } = body;
    assert.equal(result.target, "http://fixture.test/");
    assert.equal(result.engine.name, "MDN HTTP Observatory");
    assert.equal(result.engine.version, "1.7.2");
    assert.equal(result.engine.algorithmVersion, 6);
    assert.deepEqual(result.coverage, {
      kind: "read-only-audit",
      checksRun: 25,
      groups: GROUPS,
      mailDomain: "fixture.test",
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
    assert.equal(typeof result.grade, "string");
    assert.equal(typeof result.score, "number");
    assert.equal(result.needsAttention, true);

    const csp = result.checks.find((check) => check.id === "content-security-policy");
    assert.ok(csp.evidence[0].includes("Content-Security-Policy: default-src 'none'; frame-ancestors 'none' on the final HTTP response."));
    const redirection = result.checks.find((check) => check.id === "redirection");
    assert.ok(redirection.evidence.includes("HTTPS root connection failed."));
    const cors = result.checks.find((check) => check.id === "cross-origin-resource-sharing");
    assert.ok(cors.evidence.some((item) => item.includes("Access-Control-Allow-Origin: * on the preflight response (status 204).")));
    const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
    assert.equal(byId["exposed-files"].status, "good");
    assert.equal(byId["directory-listing"].status, "good");
    assert.equal(byId["security-txt"].status, "not-checked");
    assert.equal(byId["permissions-policy"].status, "action");
    assert.equal(byId["permissions-policy"].severity, "low");
    assert.equal(byId["tls-certificate"].status, "not-checked");
    assert.equal(byId.spf.status, "action");
    assert.equal(byId.spf.severity, "low");
    assert.equal(byId.caa.status, "action");
    assert.equal(byId.caa.severity, "low");

    const serialized = JSON.stringify(result);
    for (const secret of ["COOKIESECRET", "BODY-SECRET-MARKER"]) {
      assert.equal(serialized.includes(secret), false, secret);
    }
    assert.equal(serialized.includes("session"), true);

    const rootHit = received.find((entry) => entry.url === "http://fixture.test/" && entry.method === "GET");
    assert.ok(rootHit);
    assert.equal(rootHit.pinned.address, "203.0.113.10");
    assert.equal(rootHit.headers.Host, "fixture.test");
    const preflight = received.find((entry) => entry.method === "OPTIONS");
    assert.ok(preflight);
    assert.equal(preflight.headers.Origin, config.corsOrigin);
    assert.equal(preflight.headers["Access-Control-Request-Method"], "GET");
    const robots = received.find((entry) => entry.url === "http://fixture.test/robots.txt");
    assert.ok(robots);
    for (const probePath of [
      "/.git/HEAD",
      "/.env",
      "/.svn/wc.db",
      "/backup.sql",
      "/uploads/",
      "/backup/",
    ]) {
      const probeHit = received.find((entry) => entry.url === `http://fixture.test${probePath}`);
      assert.ok(probeHit, probePath);
      assert.equal(probeHit.method, "GET");
      assert.equal(probeHit.pinned.address, "203.0.113.10");
    }
    assert.equal(
      received.some((entry) => entry.url === "http://fixture.test/.well-known/security.txt"),
      false,
    );
  } finally {
    await app.close();
    fixture.closeAllConnections?.();
    await new Promise((resolve) => fixture.close(resolve));
  }
});
