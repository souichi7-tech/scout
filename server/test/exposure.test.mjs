import assert from "node:assert/strict";
import test from "node:test";

import { collectExposureChecks, detectExposedSignature, parseSecurityTxt } from "../src/exposure.js";
import { ScanError } from "../src/errors.js";

const NOW = 1_800_000_000_000;
const DAY = 86_400_000;

function response(url, { status = 200, headers = {}, body = "", truncated = false } = {}) {
  return {
    final: {
      url: typeof url === "string" ? url : url.href,
      status,
      headers,
      body: Buffer.isBuffer(body) ? body : Buffer.from(String(body)),
      bodyTruncated: truncated,
    },
    history: [],
    failure: null,
  };
}

function failure(kind) {
  return { final: null, failure: { kind, message: "hidden internals" }, history: [] };
}

const ok = (body, { headers = {}, truncated = false } = {}) => (url) =>
  response(url, { status: 200, headers, body, truncated });

function makeFetcher(routes = {}) {
  const calls = [];
  return {
    calls,
    async fetchProbe(url, options = {}) {
      calls.push({ url, options });
      const route = Object.prototype.hasOwnProperty.call(routes, url.pathname)
        ? routes[url.pathname]
        : 404;
      const value = typeof route === "function" ? route(url, options) : route;
      if (value instanceof Error) throw value;
      if (typeof value === "number") return response(url, { status: value });
      return value;
    },
  };
}

async function collect(fetcher, overrides = {}) {
  const list = await collectExposureChecks({
    fetcher,
    primaryFinal: { url: "https://example.test/start?x=1", status: 200, headers: {} },
    primaryScheme: "https",
    html: "<html><body>home</body></html>",
    deadlineAt: 123456,
    now: () => NOW,
    ...overrides,
  });
  return {
    list,
    byId: Object.fromEntries(list.map((check) => [check.id, check])),
  };
}

function assertCheckShape(check) {
  assert.equal(typeof check.id, "string");
  assert.ok(["action", "good", "neutral", "not-checked"].includes(check.status), check.id);
  assert.equal(typeof check.outcome, "string");
  assert.equal(typeof check.summary, "string");
  assert.equal(typeof check.recommendation, "string");
  assert.ok(Array.isArray(check.evidence));
  assert.ok(check.evidence.length >= 1 && check.evidence.length <= 6, check.id);
  for (const item of check.evidence) {
    assert.equal(typeof item, "string");
    assert.ok(item.length > 0 && item.length <= 280, `${check.id}: ${item.length}`);
    assert.equal(/[\u0000-\u001f\u007f]/.test(item), false);
  }
}

test("detectExposedSignature recognises only strong non-HTML signatures on 2xx responses", () => {
  const htmlHeaders = { "content-type": "text/html; charset=utf-8" };
  const head = "ref: refs/heads/main\n";
  assert.equal(detectExposedSignature("/.git/HEAD", { status: 200, headers: {}, body: head }), "git-metadata");
  assert.equal(
    detectExposedSignature("/.git/HEAD", { status: 200, headers: {}, body: `${"a".repeat(40)}\n` }),
    "git-metadata",
  );
  assert.equal(
    detectExposedSignature("/.git/HEAD", { status: 404, headers: {}, body: head }),
    null,
  );
  assert.equal(
    detectExposedSignature("/.git/HEAD", {
      status: 200,
      headers: htmlHeaders,
      body: `<!doctype html><html><body>${head}</body></html>`,
    }),
    null,
  );
  assert.equal(
    detectExposedSignature("/.git/HEAD", { status: 200, headers: { "content-type": "text/plain" }, body: "hello world" }),
    null,
  );
  assert.equal(
    detectExposedSignature("/.git/config", {
      status: 200,
      headers: {},
      body: '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://example.test/x.git\n',
    }),
    "git-config",
  );
  assert.equal(
    detectExposedSignature("/.git/config", { status: 200, headers: {}, body: '[core]\n\tbare = false\n' }),
    "git-config",
  );

  const envBody = "NODE_ENV=production\nDB_PASSWORD=hunter2\nAPI_TOKEN=abc123\n";
  assert.equal(detectExposedSignature("/.env", { status: 200, headers: {}, body: envBody }), "env-file");
  assert.equal(
    detectExposedSignature("/.env", { status: 200, headers: {}, body: "DB_PASSWORD=hunter2\n" }),
    null,
  );
  assert.equal(
    detectExposedSignature("/.env", { status: 200, headers: {}, body: "NODE_ENV=production\nPORT=3000\n" }),
    null,
  );
  assert.equal(
    detectExposedSignature("/.env", {
      status: 200,
      headers: {},
      body: "export DB_PASSWORD=hunter2\nAPI_URL=https://example.test\n",
    }),
    "env-file",
  );
  assert.equal(
    detectExposedSignature("/.env", {
      status: 200,
      headers: htmlHeaders,
      body: "DB_PASSWORD=hunter2\nAPI_TOKEN=abc\n",
    }),
    null,
  );

  const sqlite = Buffer.concat([Buffer.from("SQLite format 3\0"), Buffer.from("payload")]);
  assert.equal(
    detectExposedSignature("/.svn/wc.db", { status: 200, headers: {}, body: sqlite }),
    "svn-database",
  );
  assert.equal(
    detectExposedSignature("/.svn/wc.db", { status: 200, headers: {}, body: "not sqlite" }),
    null,
  );

  const dump = "-- MySQL dump 10.13\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n";
  assert.equal(detectExposedSignature("/backup.sql", { status: 200, headers: {}, body: dump }), "sql-dump");
  assert.equal(
    detectExposedSignature("/backup.sql", {
      status: 200,
      headers: {},
      body: "CREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n",
    }),
    "sql-dump",
  );
  assert.equal(
    detectExposedSignature("/backup.sql", { status: 200, headers: {}, body: "CREATE TABLE users (id INT);" }),
    null,
  );
  assert.equal(
    detectExposedSignature("/backup.sql", {
      status: 200,
      headers: htmlHeaders,
      body: `<!doctype html><html><pre>${dump}</pre></html>`,
    }),
    null,
  );
  assert.equal(
    detectExposedSignature("/random", { status: 200, headers: {}, body: dump }),
    null,
  );
});

test("parseSecurityTxt validates Contact and future Expires without exposing contact values", () => {
  const future = new Date(NOW + 30 * DAY).toISOString();
  const past = new Date(NOW - DAY).toISOString();
  const valid = parseSecurityTxt(
    Buffer.from(`\uFEFF# comment\r\nContact: mailto:security@example.test\r\nContact: https://example.test/report\r\nExpires: ${future}\r\n`),
    NOW,
  );
  assert.equal(valid.status, "valid");
  assert.equal(valid.contactCount, 2);
  assert.equal(valid.expiresAt, future);
  assert.equal(JSON.stringify(valid).includes("security@example.test"), false);
  assert.equal(JSON.stringify(valid).includes("https://example.test/report"), false);

  const expired = parseSecurityTxt(`Contact: mailto:security@example.test\nExpires: ${past}\n`, NOW);
  assert.equal(expired.status, "expired");
  assert.equal(expired.reason, "expired");

  assert.equal(parseSecurityTxt(`Expires: ${future}\n`, NOW).reason, "missing-contact");
  assert.equal(parseSecurityTxt("Contact: not-a-uri\nExpires: 2027-01-01T00:00:00.000Z\n", NOW).reason, "invalid-contact");
  assert.equal(parseSecurityTxt("Contact: mailto:security@example.test\n", NOW).reason, "missing-expires");
  assert.equal(
    parseSecurityTxt("Contact: mailto:security@example.test\nExpires: next week\n", NOW).reason,
    "invalid-expires",
  );
  assert.equal(parseSecurityTxt(null, NOW).status, "invalid");
});

test("fixed file probes run in order, stay query-free, and report no exposure on clean 404/SPA responses", async () => {
  const cleanFetcher = makeFetcher();
  const clean = await collect(cleanFetcher);
  assert.deepEqual(
    clean.list.map((check) => check.id),
    ["exposed-files", "directory-listing", "security-txt"],
  );
  for (const check of clean.list) assertCheckShape(check);
  assert.equal(clean.byId["exposed-files"].status, "good");
  assert.equal(clean.byId["exposed-files"].outcome, "exposed-files-none");
  const paths = cleanFetcher.calls.map((call) => call.url.pathname);
  assert.deepEqual(
    paths.filter((path) => ["/.git/HEAD", "/.env", "/.svn/wc.db", "/backup.sql", "/.git/config"].includes(path)),
    ["/.git/HEAD", "/.env", "/.svn/wc.db", "/backup.sql"],
  );
  for (const call of cleanFetcher.calls) {
    assert.equal(call.url.origin, "https://example.test");
    assert.equal(call.url.search, "");
    assert.equal(call.url.username, "");
    assert.equal(call.url.password, "");
    assert.equal(call.options.deadlineAt, 123456);
  }
  assert.equal(
    cleanFetcher.calls.find((call) => call.url.pathname === "/.well-known/security.txt").options.maxBytes,
    16 * 1024,
  );
  assert.equal(
    cleanFetcher.calls.filter((call) => call.url.pathname === "/.git/config").length,
    0,
  );

  const spaFetcher = makeFetcher({
    "/.git/HEAD": ok("<!doctype html><html><title>SPA</title></html>", {
      headers: { "content-type": "text/html" },
    }),
    "/.env": ok("<!doctype html><html>home</html>", { headers: { "content-type": "text/html" } }),
    "/.svn/wc.db": ok("<!doctype html><html>home</html>", { headers: { "content-type": "text/html" } }),
    "/backup.sql": ok("<!doctype html><html>home</html>", { headers: { "content-type": "text/html" } }),
  });
  const spa = await collect(spaFetcher);
  assert.equal(spa.byId["exposed-files"].status, "good");
  assert.equal(spa.byId["exposed-files"].outcome, "exposed-files-none");
});

test("exposed Git metadata is critical, confirms config, and never echoes file content", async () => {
  const fetcher = makeFetcher({
    "/.git/HEAD": ok("ref: refs/heads/main\n"),
    "/.git/config": ok(
      '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://user:SECRET-CONFIG@example.test/repo.git\n',
    ),
  });
  const { list, byId } = await collect(fetcher);
  const check = byId["exposed-files"];
  assertCheckShape(check);
  assert.equal(check.status, "action");
  assert.equal(check.severity, "critical");
  assert.equal(check.outcome, "git-metadata-exposed");
  assert.ok(check.evidence.some((item) => item.includes("/.git/HEAD")));
  assert.ok(check.evidence.some((item) => item.includes("/.git/config")));
  assert.ok(fetcher.calls.some((call) => call.url.pathname === "/.git/config"));
  const serialized = JSON.stringify(list);
  assert.equal(serialized.includes("SECRET-CONFIG"), false);
  assert.equal(serialized.includes("repositoryformatversion"), false);
  assert.equal(serialized.includes("refs/heads"), false);

  const failedConfig = await collect(
    makeFetcher({
      "/.git/HEAD": ok(`${"b".repeat(40)}\n`),
      "/.git/config": failure("timeout"),
    }),
  );
  assert.equal(failedConfig.byId["exposed-files"].status, "action");
  assert.equal(failedConfig.byId["exposed-files"].severity, "critical");
  assert.equal(
    failedConfig.byId["exposed-files"].evidence.some((item) => item.includes("/.git/config")),
    false,
  );
});

test("exposed env, SVN database, and SQL backup files get the right severity and redaction", async () => {
  const envBody = "APP_NAME=scout\nDB_PASSWORD=SUPER-SECRET-VALUE\nSTRIPE_KEY=sk_live_123456789\n";
  const envFetcher = makeFetcher({
    "/.env": ok(envBody, { headers: { "content-type": "text/plain" } }),
  });
  const env = await collect(envFetcher);
  const envCheck = env.byId["exposed-files"];
  assertCheckShape(envCheck);
  assert.equal(envCheck.status, "action");
  assert.equal(envCheck.severity, "critical");
  assert.equal(envCheck.outcome, "env-file-exposed");
  const envSerialized = JSON.stringify(env.list);
  assert.equal(envSerialized.includes("SUPER-SECRET-VALUE"), false);
  assert.equal(envSerialized.includes("sk_live_123456789"), false);
  assert.equal(envSerialized.includes("DB_PASSWORD"), false);
  assert.equal(envSerialized.includes("APP_NAME"), false);
  assert.equal(
    envFetcher.calls.some((call) => call.url.pathname === "/.git/config"),
    false,
  );

  const svn = await collect(
    makeFetcher({
      "/.svn/wc.db": ok(Buffer.concat([Buffer.from("SQLite format 3\0"), Buffer.from("rows")]), {
        headers: { "content-type": "application/octet-stream" },
      }),
    }),
  );
  const svnCheck = svn.byId["exposed-files"];
  assertCheckShape(svnCheck);
  assert.equal(svnCheck.status, "action");
  assert.equal(svnCheck.severity, "high");
  assert.equal(svnCheck.outcome, "svn-database-exposed");
  assert.equal(JSON.stringify(svn.list).includes("rows"), false);

  const dumpBody = "-- MySQL dump 10.13\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n";
  const sql = await collect(
    makeFetcher({ "/backup.sql": ok(dumpBody, { headers: { "content-type": "text/plain" } }) }),
  );
  const sqlCheck = sql.byId["exposed-files"];
  assertCheckShape(sqlCheck);
  assert.equal(sqlCheck.status, "action");
  assert.equal(sqlCheck.severity, "high");
  assert.equal(sqlCheck.outcome, "sql-dump-exposed");
  const sqlSerialized = JSON.stringify(sql.list);
  assert.equal(sqlSerialized.includes("CREATE TABLE"), false);
  assert.equal(sqlSerialized.includes("INSERT INTO"), false);
});

test("exposed files treat 401/403/404 as conclusive absence and partial or total failures as neutral/not-checked", async () => {
  const conclusive = await collect(
    makeFetcher({
      "/.git/HEAD": 401,
      "/.env": 403,
      "/.svn/wc.db": 404,
      "/backup.sql": ok("<!doctype html><html>fallback</html>"),
    }),
  );
  assert.equal(conclusive.byId["exposed-files"].status, "good");
  assert.equal(conclusive.byId["exposed-files"].outcome, "exposed-files-none");

  const partial = await collect(
    makeFetcher({
      "/.env": (url) => response(url, { status: 503 }),
    }),
  );
  const partialCheck = partial.byId["exposed-files"];
  assertCheckShape(partialCheck);
  assert.equal(partialCheck.status, "neutral");
  assert.equal(partialCheck.outcome, "exposed-files-partial");
  assert.ok(partialCheck.evidence.some((item) => item.includes("/.env")));

  const allFailed = await collect(
    makeFetcher({
      "/.git/HEAD": failure("timeout"),
      "/.env": failure("blocked"),
      "/.svn/wc.db": (url) => response(url, { status: 500 }),
      "/backup.sql": failure("unreachable"),
    }),
  );
  const failedCheck = allFailed.byId["exposed-files"];
  assertCheckShape(failedCheck);
  assert.equal(failedCheck.status, "not-checked");
  assert.equal(failedCheck.outcome, "exposed-files-not-checked");
  assert.ok(failedCheck.evidence.every((item) => !item.includes("hidden internals")));
});

test("collectExposureChecks propagates a whole-scan TARGET_TIMEOUT", async () => {
  const throwingFetcher = {
    async fetchProbe() {
      throw new ScanError("TARGET_TIMEOUT");
    },
  };
  await assert.rejects(
    collect(throwingFetcher),
    (error) => error?.code === "TARGET_TIMEOUT",
  );
});

test("directory listing probes detect subdirectory autoindex only with the strong signature", async () => {
  const listing =
    '<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><a href="../">Parent Directory</a><a href="LEAKED-FILENAME.txt">LEAKED-FILENAME.txt</a></body></html>';
  const hit = await collect(
    makeFetcher({
      "/uploads/": ok(listing, { headers: { "content-type": "text/html" } }),
    }),
  );
  const hitCheck = hit.byId["directory-listing"];
  assertCheckShape(hitCheck);
  assert.equal(hitCheck.status, "action");
  assert.equal(hitCheck.severity, "medium");
  assert.equal(hitCheck.outcome, "directory-listing-subdirectory");
  assert.ok(hitCheck.evidence.some((item) => item.includes("/uploads/")));
  assert.equal(JSON.stringify(hit.list).includes("LEAKED-FILENAME"), false);
  assert.deepEqual(
    hitCheck.evidence.filter((item) => item.includes("/backup/")),
    [],
  );

  const clean = await collect(
    makeFetcher({
      "/uploads/": ok("<html><body>home</body></html>", { headers: { "content-type": "text/html" } }),
      "/backup/": 404,
    }),
  );
  assert.equal(clean.byId["directory-listing"].status, "good");
  assert.equal(clean.byId["directory-listing"].outcome, "directory-subdirs-clean");

  const partial = await collect(
    makeFetcher({
      "/uploads/": (url) => response(url, { status: 500 }),
      "/backup/": 404,
    }),
  );
  const partialCheck = partial.byId["directory-listing"];
  assertCheckShape(partialCheck);
  assert.equal(partialCheck.status, "neutral");
  assert.equal(partialCheck.outcome, "directory-subdirs-partial");

  const none = await collect(
    makeFetcher({
      "/uploads/": failure("timeout"),
      "/backup/": failure("blocked"),
    }),
  );
  const noneCheck = none.byId["directory-listing"];
  assertCheckShape(noneCheck);
  assert.equal(noneCheck.status, "not-checked");
  assert.equal(noneCheck.outcome, "directory-subdirs-not-checked");
});

test("security.txt is evaluated over HTTPS with bounded bodies, low actions for problems, and redacted contacts", async () => {
  const future = new Date(NOW + 30 * DAY).toISOString();
  const past = new Date(NOW - DAY).toISOString();
  const validBody = `Contact: mailto:security@example.test\nExpires: ${future}\n`;

  const valid = await collect(
    makeFetcher({ "/.well-known/security.txt": ok(validBody, { headers: { "content-type": "text/plain" } }) }),
  );
  const validCheck = valid.byId["security-txt"];
  assertCheckShape(validCheck);
  assert.equal(validCheck.status, "good");
  assert.equal(validCheck.outcome, "security-txt-valid");
  assert.equal(JSON.stringify(valid.list).includes("security@example.test"), false);

  for (const status of [404, 410]) {
    const missing = await collect(makeFetcher({ "/.well-known/security.txt": status }));
    const check = missing.byId["security-txt"];
    assertCheckShape(check);
    assert.equal(check.status, "action", String(status));
    assert.equal(check.severity, "low", String(status));
    assert.equal(check.outcome, "security-txt-missing", String(status));
  }

  const unreadable = await collect(makeFetcher({ "/.well-known/security.txt": 403 }));
  assert.equal(unreadable.byId["security-txt"].status, "action");
  assert.equal(unreadable.byId["security-txt"].severity, "low");
  assert.equal(unreadable.byId["security-txt"].outcome, "security-txt-unreadable");

  const expired = await collect(
    makeFetcher({
      "/.well-known/security.txt": ok(`Contact: mailto:security@example.test\nExpires: ${past}\n`),
    }),
  );
  assert.equal(expired.byId["security-txt"].status, "action");
  assert.equal(expired.byId["security-txt"].severity, "low");
  assert.equal(expired.byId["security-txt"].outcome, "security-txt-expired");
  assert.equal(JSON.stringify(expired.list).includes("security@example.test"), false);

  const invalid = await collect(
    makeFetcher({
      "/.well-known/security.txt": ok("Contact: mailto:security@example.test\n"),
    }),
  );
  assert.equal(invalid.byId["security-txt"].status, "action");
  assert.equal(invalid.byId["security-txt"].severity, "low");
  assert.equal(invalid.byId["security-txt"].outcome, "security-txt-invalid");

  const oversized = await collect(
    makeFetcher({
      "/.well-known/security.txt": ok(validBody, { truncated: true }),
    }),
  );
  assert.equal(oversized.byId["security-txt"].status, "action");
  assert.equal(oversized.byId["security-txt"].severity, "low");
  assert.equal(oversized.byId["security-txt"].outcome, "security-txt-invalid");

  const tooLong = await collect(
    makeFetcher({
      "/.well-known/security.txt": ok(`${validBody}${"#".repeat(17 * 1024)}`),
    }),
  );
  assert.equal(tooLong.byId["security-txt"].status, "action");
  assert.equal(tooLong.byId["security-txt"].outcome, "security-txt-invalid");
});

test("security.txt is not fetched on HTTP and is not-checked on failed or server-error probes", async () => {
  const httpFetcher = makeFetcher();
  const http = await collect(httpFetcher, {
    primaryScheme: "http",
    primaryFinal: { url: "http://example.test/start", status: 200, headers: {} },
  });
  assert.equal(http.byId["security-txt"].status, "not-checked");
  assert.equal(http.byId["security-txt"].outcome, "security-txt-not-checked");
  assert.ok(httpFetcher.calls.every((call) => call.url.protocol === "http:"));
  assert.equal(
    httpFetcher.calls.some((call) => call.url.pathname === "/.well-known/security.txt"),
    false,
  );

  for (const route of [
    failure("timeout"),
    failure("blocked"),
    (url) => response(url, { status: 503 }),
    (url) => ({
      final: { url: url.href, status: 200, headers: {}, body: null, bodyTruncated: false },
      history: [],
      failure: null,
    }),
  ]) {
    const result = await collect(makeFetcher({ "/.well-known/security.txt": route }));
    const check = result.byId["security-txt"];
    assertCheckShape(check);
    assert.equal(check.status, "not-checked");
    assert.equal(check.outcome, "security-txt-not-checked");
  }
});
