import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { DEFAULT_CONFIG } from "../src/config.js";
import {
  createGuardedFetcher,
  defaultSend,
  isAcceptedStatus,
  isTlsCertError,
  pinnedLookup,
} from "../src/fetch.js";
import { isPublicAddress } from "../src/ip-rules.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_ANSWER = [{ address: "93.184.216.34", family: 4 }];

function config(overrides = {}) {
  return { ...DEFAULT_CONFIG, requestTimeoutMs: 500, scanTimeoutMs: 5000, ...overrides };
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return server.address().port;
}

async function withServer(handler, fn, { tls = false } = {}) {
  const options = {};
  if (tls) {
    options.key = fs.readFileSync(path.join(here, "fixtures", "tls", "key.pem"));
    options.cert = fs.readFileSync(path.join(here, "fixtures", "tls", "cert.pem"));
  }
  const server = tls ? https.createServer(options, handler) : http.createServer(handler);
  server.on("clientError", () => {});
  const port = await listen(server);
  try {
    return await fn(port, server);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
}

// Test connector: keeps the local server on 127.0.0.1 while proving which pinned
// address the fetcher selected and sending the exact request headers it built.
function localConnector(port, { protocol = "http:", seen = [] } = {}) {
  const transport = protocol === "https:" ? https : http;
  return ({ url, method, headers, address, family, signal }) =>
    new Promise((resolve, reject) => {
      seen.push({ url: url.href, method, headers, address, family });
      const req = transport.request(
        {
          hostname: "127.0.0.1",
          port,
          path: `${url.pathname}${url.search}`,
          method,
          headers,
          agent: false,
          servername: protocol === "https:" ? url.hostname : undefined,
          rejectUnauthorized: true,
          signal,
        },
        (res) => resolve({ statusCode: res.statusCode, headers: res.headers, stream: res }),
      );
      req.on("error", reject);
      req.end();
    });
}

function fetcher({ port, config: cfg = config(), resolve, seen, protocol = "http:", classifyAddress = isPublicAddress } = {}) {
  return createGuardedFetcher({
    config: cfg,
    resolve: resolve ?? (async () => PUBLIC_ANSWER),
    classifyAddress,
    send: localConnector(port, { protocol, seen }),
  });
}

test("pinnedLookup ignores hostname and supports callback and all modes", () => {
  const lookup = pinnedLookup("93.184.216.34", 4);
  const single = new Promise((resolve, reject) => lookup("example.test", {}, (err, address, family) => (err ? reject(err) : resolve({ address, family }))));
  return single.then((value) => {
    assert.deepEqual(value, { address: "93.184.216.34", family: 4 });
    const all = new Promise((resolve, reject) => lookup("example.test", { all: true }, (err, addresses) => (err ? reject(err) : resolve(addresses))));
    return all;
  }).then((addresses) => {
    assert.deepEqual(addresses, [{ address: "93.184.216.34", family: 4 }]);
  });
});

test("defaultSend connects through the pinned address while preserving Host", async () => {
  let received;
  await withServer(
    (req, res) => {
      received = { method: req.method, url: req.url, host: req.headers.host, ua: req.headers["user-agent"] };
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("pinned-ok");
    },
    async (port) => {
      const response = await defaultSend({
        url: new URL(`http://example.test:${port}/hello?x=1`),
        method: "GET",
        headers: { Host: "example.test", "User-Agent": "Scout-test", Connection: "close" },
        address: "127.0.0.1",
        family: 4,
        signal: new AbortController().signal,
      });
      const body = await new Promise((resolve, reject) => {
        const chunks = [];
        response.stream.on("data", (chunk) => chunks.push(chunk));
        response.stream.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        response.stream.on("error", reject);
      });
      response.stream.destroy();
      assert.equal(response.statusCode, 200);
      assert.equal(body, "pinned-ok");
      assert.deepEqual(received, { method: "GET", url: "/hello?x=1", host: "example.test", ua: "Scout-test" });
    },
  );
});

test("fetchRoot follows response metadata, allowlisted headers, fixed request headers, and cookie capture", async () => {
  let received;
  const seen = [];
  await withServer(
    (req, res) => {
      received = { method: req.method, url: req.url, headers: req.headers };
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'",
        "X-Frame-Options": "DENY",
        "X-Secret": "should-not-leak",
        "Set-Cookie": [
          "sessionid=supersecret; Path=/; Secure; HttpOnly; SameSite=Lax",
          "prefs=abc; Path=/",
        ],
      });
      res.end("<html><body>hello</body></html>");
    },
    async (port) => {
      const result = await fetcher({ port, seen }).fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.scheme, "http");
      assert.equal(result.requestedUrl, "http://example.test/");
      assert.equal(result.failure, null);
      assert.equal(result.final.url, "http://example.test/");
      assert.equal(result.final.status, 200);
      assert.equal(result.final.body, "<html><body>hello</body></html>");
      assert.equal(result.final.bodyTruncated, false);
      assert.deepEqual(result.history, [{ url: "http://example.test/", status: 200 }]);
      assert.equal(result.final.headers["content-security-policy"], "default-src 'none'");
      assert.equal(result.final.headers["x-frame-options"], "DENY");
      assert.equal(result.final.headers["x-secret"], undefined);
      assert.deepEqual(result.cookies.map((entry) => entry.url), [
        "http://example.test/",
        "http://example.test/",
      ]);
      assert.match(result.cookies[0].cookie, /^sessionid=supersecret/);
      assert.equal(seen.length, 1);
      assert.equal(seen[0].address, "93.184.216.34");
      assert.equal(seen[0].family, 4);
      assert.equal(seen[0].method, "GET");
      assert.equal(received.url, "/");
      assert.equal(received.headers.host, "example.test");
      assert.equal(received.headers["user-agent"], DEFAULT_CONFIG.userAgent);
      assert.equal(received.headers.accept, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
      assert.match(received.headers["accept-encoding"], /gzip/);
      assert.equal(received.headers.cookie, undefined);
      assert.equal(received.headers.authorization, undefined);
    },
  );
});

test("a single non-public DNS answer blocks the hop before any socket is opened", async () => {
  let hits = 0;
  let sendCalls = 0;
  await withServer(
    (_req, res) => {
      hits += 1;
      res.end("never");
    },
    async (port) => {
      const guarded = createGuardedFetcher({
        config: config(),
        resolve: async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "127.0.0.1", family: 4 },
        ],
        classifyAddress: isPublicAddress,
        send: async () => {
          sendCalls += 1;
          throw new Error("must not connect");
        },
      });
      const result = await guarded.fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.final, null);
      assert.equal(result.failure.kind, "blocked");
      assert.equal(result.history.length, 0);
      assert.equal(sendCalls, 0);
      assert.equal(hits, 0);
    },
  );
});

test("DNS resolution timeout is a scheme failure, not a fatal scan timeout", async () => {
  let sendCalls = 0;
  const guarded = createGuardedFetcher({
    config: config({ requestTimeoutMs: 40 }),
    resolve: () => new Promise(() => {}),
    classifyAddress: isPublicAddress,
    send: async () => {
      sendCalls += 1;
    },
  });
  const result = await guarded.fetchRoot(new URL("https://example.test/"), {
    deadlineAt: Date.now() + 4000,
  });
  assert.equal(result.final, null);
  assert.equal(result.failure.kind, "timeout");
  assert.match(result.failure.message, /got timeout|did not respond/i);
  assert.equal(sendCalls, 0);
});

test("whole-scan deadline during DNS resolution propagates TARGET_TIMEOUT", async () => {
  const guarded = createGuardedFetcher({
    config: config({ requestTimeoutMs: 1000 }),
    resolve: () => new Promise(() => {}),
    classifyAddress: isPublicAddress,
    send: async () => {},
  });
  await assert.rejects(
    guarded.fetchRoot(new URL("https://example.test/"), { deadlineAt: Date.now() + 30 }),
    (error) => error?.name === "ScanError" && error.code === "TARGET_TIMEOUT",
  );
});

test("request timeout waiting for headers is a scheme failure; deadline expiry is fatal", async () => {
  await withServer(
    () => {
      // Never respond.
    },
    async (port) => {
      const guarded = fetcher({ port, config: config({ requestTimeoutMs: 50, scanTimeoutMs: 4000 }) });
      const result = await guarded.fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.final, null);
      assert.equal(result.failure.kind, "timeout");
      assert.match(result.failure.message, /did not respond within/);

      const fatal = fetcher({ port, config: config({ requestTimeoutMs: 1000, scanTimeoutMs: 30 }) });
      await assert.rejects(
        fatal.fetchRoot(new URL("http://example.test/"), { deadlineAt: Date.now() + 30 }),
        (error) => error?.name === "ScanError" && error.code === "TARGET_TIMEOUT",
      );
    },
  );
});

test("redirects are followed manually with fresh resolution per hop", async () => {
  const resolverCalls = [];
  const seen = [];
  await withServer(
    (req, res) => {
      if (req.url === "/") {
        res.writeHead(302, { Location: "/step?token=keep" });
        res.end();
      } else if (req.url === "/step?token=keep") {
        res.writeHead(301, { Location: "https://example.test/final" });
        res.end();
      } else {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end("<p>final</p>");
      }
    },
    async (port) => {
      const guarded = createGuardedFetcher({
        config: config(),
        resolve: async (hostname) => {
          resolverCalls.push(hostname);
          return PUBLIC_ANSWER;
        },
        classifyAddress: isPublicAddress,
        send: localConnector(port, { seen }),
      });
      const result = await guarded.fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.failure, null);
      assert.equal(result.final.url, "https://example.test/final");
      assert.equal(result.final.status, 200);
      assert.equal(result.final.body, "<p>final</p>");
      assert.deepEqual(result.history, [
        { url: "http://example.test/", status: 302 },
        { url: "http://example.test/step?token=keep", status: 301 },
        { url: "https://example.test/final", status: 200 },
      ]);
      assert.deepEqual(resolverCalls, ["example.test", "example.test", "example.test"]);
      assert.deepEqual(seen.map((entry) => entry.url), [
        "http://example.test/",
        "http://example.test/step?token=keep",
        "https://example.test/final",
      ]);
    },
  );
});

test("unsafe redirect shapes fail blocked without another request", async () => {
  for (const location of [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://example.test:8080/",
    "ftp://example.test/file",
    "http://user:pass@example.test/",
    "//2130706433/",
  ]) {
    let sendCalls = 0;
    let resolveCalls = 0;
    await withServer(
      (_req, res) => {
        res.writeHead(302, { Location: location });
        res.end();
      },
      async (port) => {
        const local = localConnector(port);
        const guarded = createGuardedFetcher({
          config: config(),
          resolve: async () => {
            resolveCalls += 1;
            return PUBLIC_ANSWER;
          },
          classifyAddress: isPublicAddress,
          send: (args) => {
            sendCalls += 1;
            return local(args);
          },
        });
        const result = await guarded.fetchRoot(new URL("http://example.test/"), {
          deadlineAt: Date.now() + 4000,
        });
        assert.equal(result.final, null, location);
        assert.equal(result.failure.kind, "blocked", location);
        assert.equal(result.history.length, 1, location);
        assert.equal(sendCalls, 1, location);
        assert.equal(resolveCalls, 1, location);
      },
    );
  }
});

test("a redirect hop that resolves to a private address is blocked before connecting", async () => {
  const seen = [];
  const resolverCalls = [];
  await withServer(
    (_req, res) => {
      res.writeHead(302, { Location: "http://private.example/" });
      res.end();
    },
    async (port) => {
      const guarded = createGuardedFetcher({
        config: config(),
        resolve: async (hostname) => {
          resolverCalls.push(hostname);
          return hostname === "private.example" ? [{ address: "10.0.0.5", family: 4 }] : PUBLIC_ANSWER;
        },
        classifyAddress: isPublicAddress,
        send: localConnector(port, { seen }),
      });
      const result = await guarded.fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.final, null);
      assert.equal(result.failure.kind, "blocked");
      assert.deepEqual(resolverCalls, ["example.test", "private.example"]);
      assert.equal(seen.length, 1);
    },
  );
});

test("redirect chains stop at the configured hop limit", async () => {
  let requests = 0;
  await withServer(
    (req, res) => {
      requests += 1;
      const match = /^\/r(\d+)$/.exec(req.url);
      const next = match ? Number(match[1]) + 1 : 1;
      res.writeHead(302, { Location: `/r${next}` });
      res.end();
    },
    async (port) => {
      const guarded = fetcher({ port, config: config({ maxRedirects: 2 }) });
      const result = await guarded.fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.final, null);
      assert.equal(result.failure.kind, "blocked");
      assert.match(result.failure.message, /exceeded 2 redirects/);
      assert.equal(requests, 3);
      assert.equal(result.history.length, 3);
    },
  );
});

test("body bytes, including compressed bodies, are capped after decompression", async () => {
  const big = "a".repeat(5000);
  const cases = [
    { name: "plain", encoding: null, payload: big },
    { name: "gzip", encoding: "gzip", payload: zlib.gzipSync(Buffer.from(big)) },
    { name: "br", encoding: "br", payload: zlib.brotliCompressSync(Buffer.from(big)) },
  ];
  for (const item of cases) {
    await withServer(
      (_req, res) => {
        res.on("error", () => {});
        res.writeHead(200, {
          "Content-Type": "text/html",
          ...(item.encoding ? { "Content-Encoding": item.encoding } : {}),
        });
        res.end(item.payload);
      },
      async (port) => {
        const guarded = fetcher({ port, config: config({ maxBodyBytes: 100 }) });
        const result = await guarded.fetchRoot(new URL("http://example.test/"), {
          deadlineAt: Date.now() + 4000,
        });
        assert.equal(result.failure, null, item.name);
        assert.equal(result.final.body, "a".repeat(100), item.name);
        assert.equal(result.final.bodyTruncated, true, item.name);
      },
    );
  }
});

test("non-HTML and redirect bodies are not kept", async () => {
  await withServer(
    (req, res) => {
      if (req.url === "/") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ secret: "body-must-not-be-kept" }));
      }
    },
    async (port) => {
      const guarded = fetcher({ port });
      const result = await guarded.fetchRoot(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(result.final.status, 200);
      assert.equal(result.final.body, null);
      assert.equal(JSON.stringify(result).includes("body-must-not-be-kept"), false);
    },
  );
});

test("fetchRobots and fetchCors send fixed read-only requests and report failures non-fatally", async () => {
  const seenRequests = [];
  await withServer(
    (req, res) => {
      seenRequests.push({ method: req.method, url: req.url, headers: req.headers });
      if (req.url === "/robots.txt") {
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("not here");
      } else if (req.method === "OPTIONS") {
        res.writeHead(204, { "Access-Control-Allow-Origin": "https://souichi7-tech.github.io" });
        res.end();
      } else {
        res.writeHead(405);
        res.end();
      }
    },
    async (port) => {
      const guarded = fetcher({ port });
      const robots = await guarded.fetchRobots(new URL("http://example.test/robots.txt"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(robots.failure, null);
      assert.equal(robots.final.status, 404);
      assert.equal(robots.final.body, null);
      assert.equal(robots.final.url, "http://example.test/robots.txt");

      const cors = await guarded.fetchCors(new URL("http://example.test/"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(cors.completed, true);
      assert.equal(cors.failure, null);
      assert.equal(cors.final.status, 204);
      assert.equal(cors.final.headers["access-control-allow-origin"], "https://souichi7-tech.github.io");

      const robotsReq = seenRequests.find((entry) => entry.url === "/robots.txt");
      assert.equal(robotsReq.method, "GET");
      assert.equal(robotsReq.headers.accept, "text/plain,*/*;q=0.8");
      assert.equal(robotsReq.headers["accept-encoding"], undefined);
      const corsReq = seenRequests.find((entry) => entry.method === "OPTIONS");
      assert.equal(corsReq.url, "/");
      assert.equal(corsReq.headers.origin, DEFAULT_CONFIG.corsOrigin);
      assert.equal(corsReq.headers["access-control-request-method"], "GET");
      assert.equal(corsReq.headers["accept-encoding"], undefined);
    },
  );

  const failing = createGuardedFetcher({
    config: config({ requestTimeoutMs: 30 }),
    resolve: () => new Promise(() => {}),
    classifyAddress: isPublicAddress,
    send: async () => {},
  });
  const failedCors = await failing.fetchCors(new URL("https://example.test/"), {
    deadlineAt: Date.now() + 4000,
  });
  assert.equal(failedCors.completed, false);
  assert.equal(failedCors.final, null);
  assert.equal(failedCors.failure.kind, "timeout");
  const failedRobots = await failing.fetchRobots(new URL("https://example.test/robots.txt"), {
    deadlineAt: Date.now() + 4000,
  });
  assert.equal(failedRobots.final, null);
  assert.equal(failedRobots.failure.kind, "timeout");
});

test("an untrusted HTTPS certificate fails the whole fetch as TARGET_TLS_INVALID with no retry", async () => {
  let handlerCalls = 0;
  let sendCalls = 0;
  let connections = 0;
  await withServer(
    (_req, res) => {
      handlerCalls += 1;
      res.end("should never be reached");
    },
    async (port, server) => {
      server.on("connection", () => {
        connections += 1;
      });
      const guarded = createGuardedFetcher({
        config: config({ requestTimeoutMs: 1000 }),
        resolve: async () => PUBLIC_ANSWER,
        classifyAddress: isPublicAddress,
        send: (args) => {
          sendCalls += 1;
          return localConnector(port, { protocol: "https:" })(args);
        },
      });
      await assert.rejects(
        guarded.fetchRoot(new URL("https://example.test/"), { deadlineAt: Date.now() + 4000 }),
        (error) => error?.name === "ScanError" && error.code === "TARGET_TLS_INVALID",
      );
      assert.equal(sendCalls, 1);
      assert.equal(handlerCalls, 0);
      assert.equal(connections, 1);
    },
    { tls: true },
  );
});

test("fetchProbe reads a capped binary body and keeps only allowlisted headers", async () => {
  const binary = Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff]);
  let received;
  await withServer(
    (req, res) => {
      received = { method: req.method, url: req.url, headers: req.headers };
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Permissions-Policy": "camera=()",
        Server: "nginx/1.25.0",
        "X-Powered-By": "Express",
        "X-Secret": "should-not-leak",
      });
      res.end(binary);
    },
    async (port) => {
      const guarded = fetcher({ port });
      const url = new URL("http://example.test/binary");
      const full = await guarded.fetchProbe(url, { deadlineAt: Date.now() + 4000 });
      assert.equal(full.failure, null);
      assert.equal(full.final.status, 200);
      assert.ok(Buffer.isBuffer(full.final.body));
      assert.deepEqual(full.final.body, binary);
      assert.equal(full.final.bodyTruncated, false);
      assert.equal(full.final.headers["permissions-policy"], "camera=()");
      assert.equal(full.final.headers.server, "nginx/1.25.0");
      assert.equal(full.final.headers["x-powered-by"], "Express");
      assert.equal(full.final.headers["x-secret"], undefined);
      assert.equal(received.method, "GET");
      assert.equal(received.url, "/binary");
      assert.equal(received.headers.accept, "*/*");
      assert.equal(received.headers.cookie, undefined);
      assert.equal(received.headers.authorization, undefined);

      const capped = await guarded.fetchProbe(url, { deadlineAt: Date.now() + 4000, maxBytes: 4 });
      assert.ok(Buffer.isBuffer(capped.final.body));
      assert.deepEqual(capped.final.body, binary.subarray(0, 4));
      assert.equal(capped.final.bodyTruncated, true);
    },
  );
});

test("fetchProbe skips error bodies, follows safe redirects, and blocks private redirects", async () => {
  let secretHits = 0;
  await withServer(
    (req, res) => {
      if (req.url === "/forbidden") {
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("hidden-body");
        return;
      }
      if (req.url === "/redirect") {
        res.writeHead(302, { Location: "/final" });
        res.end("redirect-body");
        return;
      }
      if (req.url === "/private") {
        res.writeHead(302, { Location: "http://127.0.0.1/secret" });
        res.end();
        return;
      }
      if (req.url === "/secret") {
        secretHits += 1;
        res.end("should never be fetched");
        return;
      }
      if (req.url === "/final") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("final-body");
        return;
      }
      res.writeHead(404);
      res.end("missing");
    },
    async (port) => {
      const guarded = fetcher({ port });
      const forbidden = await guarded.fetchProbe(new URL("http://example.test/forbidden"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(forbidden.final.status, 403);
      assert.equal(forbidden.final.body, null);

      const redirected = await guarded.fetchProbe(new URL("http://example.test/redirect"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(redirected.final.status, 200);
      assert.equal(redirected.final.url, "http://example.test/final");
      assert.deepEqual(redirected.final.body.toString("utf8"), "final-body");
      assert.deepEqual(redirected.history.map((hop) => hop.status), [302, 200]);

      const blocked = await guarded.fetchProbe(new URL("http://example.test/private"), {
        deadlineAt: Date.now() + 4000,
      });
      assert.equal(blocked.final, null);
      assert.equal(blocked.failure.kind, "blocked");
      assert.equal(secretHits, 0);
    },
  );
});

test("fetchProbe propagates a whole-scan deadline as TARGET_TIMEOUT", async () => {
  const guarded = fetcher({ port: 1 });
  await assert.rejects(
    guarded.fetchProbe(new URL("http://example.test/late"), { deadlineAt: Date.now() - 1 }),
    (error) => error?.name === "ScanError" && error.code === "TARGET_TIMEOUT",
  );
});

test("TLS certificate errors are recognised through wrapped causes and helper predicates", () => {
  assert.equal(isTlsCertError({ code: "DEPTH_ZERO_SELF_SIGNED_CERT" }), true);
  assert.equal(isTlsCertError({ code: "SELF_SIGNED_CERT_IN_CHAIN" }), true);
  assert.equal(isTlsCertError({ code: "ERR_TLS_CERT_ALTNAME_INVALID" }), true);
  assert.equal(isTlsCertError(new Error("wrapper", { cause: { code: "CERT_HAS_EXPIRED" } })), true);
  assert.equal(isTlsCertError({ code: "ECONNREFUSED" }), false);
  assert.equal(isTlsCertError(new Error("plain")), false);
  assert.equal(isTlsCertError(null), false);

  assert.equal(isAcceptedStatus(200), true);
  assert.equal(isAcceptedStatus(204), true);
  assert.equal(isAcceptedStatus(301), true);
  assert.equal(isAcceptedStatus(401), true);
  assert.equal(isAcceptedStatus(403), true);
  assert.equal(isAcceptedStatus(404), false);
  assert.equal(isAcceptedStatus(500), false);
  assert.equal(isAcceptedStatus(199), false);
  assert.equal(isAcceptedStatus(302.5), false);
});
