import assert from "node:assert/strict";
import test from "node:test";

import { DEFAULT_CONFIG } from "../src/config.js";
import { collectDnsChecks, deriveMailDomain } from "../src/dns-checks.js";

function dnsError(code) {
  const error = new Error(`fake dns error ${code}`);
  error.code = code;
  return error;
}

function fakeResolver({ txt = {}, mx = {}, caa = {} } = {}) {
  const calls = [];
  const answer = async (type, name, table) => {
    calls.push(`${type} ${name}`);
    const entry = Object.prototype.hasOwnProperty.call(table, name) ? table[name] : dnsError("ENODATA");
    if (entry instanceof Error) throw entry;
    return entry;
  };
  return {
    calls,
    resolveTxt: (name) => answer("TXT", name, txt),
    resolveMx: (name) => answer("MX", name, mx),
    resolveCaa: (name) => answer("CAA", name, caa),
  };
}

async function collect(fake, overrides = {}) {
  const hostname = overrides.hostname ?? "example.test";
  const mailDomain = overrides.mailDomain === undefined ? deriveMailDomain(hostname) : overrides.mailDomain;
  const result = await collectDnsChecks({
    hostname,
    mailDomain,
    config: DEFAULT_CONFIG,
    deadlineAt: Date.now() + 2000,
    resolveTxt: fake.resolveTxt,
    resolveMx: fake.resolveMx,
    resolveCaa: fake.resolveCaa,
    ...overrides,
  });
  return {
    ...result,
    byId: Object.fromEntries(result.checks.map((check) => [check.id, check])),
    calls: fake.calls,
  };
}

const MX = { "example.test": [{ exchange: "mail.example.test", priority: 10 }] };

test("deriveMailDomain handles multi-part suffixes, private suffixes, and fallbacks", () => {
  assert.equal(deriveMailDomain("www.example.co.uk"), "example.co.uk");
  assert.equal(deriveMailDomain("user.github.io"), "user.github.io");
  assert.equal(deriveMailDomain("shop.example.com"), "example.com");
  assert.equal(deriveMailDomain("foo.unknown-tld-xyz"), "foo.unknown-tld-xyz");
  assert.equal(deriveMailDomain("EXAMPLE.COM."), "example.com");
  assert.equal(deriveMailDomain("localhost"), null);
  assert.equal(deriveMailDomain(""), null);
  assert.equal(deriveMailDomain(null), null);
});

test("SPF flags multiple records and +all as high, and accepts ~all or -all", async () => {
  const multiple = await collect(
    fakeResolver({
      txt: { "example.test": [["v=spf1 ", "~all"], ["v=spf1 -all"]] },
      mx: MX,
    }),
  );
  assert.equal(multiple.byId.spf.status, "action");
  assert.equal(multiple.byId.spf.severity, "high");
  assert.equal(multiple.byId.spf.outcome, "spf-multiple");

  for (const record of ["v=spf1 +all", "v=spf1 ip4:192.0.2.0/24 all"]) {
    const allowAll = await collect(fakeResolver({ txt: { "example.test": [[record]] }, mx: MX }));
    assert.equal(allowAll.byId.spf.status, "action", record);
    assert.equal(allowAll.byId.spf.severity, "high", record);
    assert.equal(allowAll.byId.spf.outcome, "spf-allow-all", record);
  }

  const softfail = await collect(
    fakeResolver({ txt: { "example.test": [["v=spf1 ", "include:_spf.example.test ", "~all"]] }, mx: MX }),
  );
  assert.equal(softfail.byId.spf.status, "good");
  assert.equal(softfail.byId.spf.outcome, "spf-softfail");

  const hardfail = await collect(fakeResolver({ txt: { "example.test": [["v=spf1 -all"]] }, mx: MX }));
  assert.equal(hardfail.byId.spf.status, "good");
  assert.equal(hardfail.byId.spf.outcome, "spf-hardfail");
});

test("SPF missing records use MX presence for severity and neutral/absent all mechanisms are low", async () => {
  const missingMx = await collect(fakeResolver({ mx: MX }));
  assert.equal(missingMx.byId.spf.status, "action");
  assert.equal(missingMx.byId.spf.severity, "medium");
  assert.equal(missingMx.byId.spf.outcome, "spf-missing");

  const missingNoMx = await collect(fakeResolver());
  assert.equal(missingNoMx.byId.spf.status, "action");
  assert.equal(missingNoMx.byId.spf.severity, "low");

  const mxFailed = await collect(
    fakeResolver({ mx: { "example.test": dnsError("ETIMEOUT") } }),
  );
  assert.equal(mxFailed.byId.spf.status, "action");
  assert.equal(mxFailed.byId.spf.severity, "low");

  const neutralAll = await collect(fakeResolver({ txt: { "example.test": [["v=spf1 ?all"]] } }));
  assert.equal(neutralAll.byId.spf.status, "action");
  assert.equal(neutralAll.byId.spf.severity, "low");

  const noAll = await collect(fakeResolver({ txt: { "example.test": [["v=spf1 ip4:192.0.2.1"]] } }));
  assert.equal(noAll.byId.spf.status, "action");
  assert.equal(noAll.byId.spf.severity, "low");
  assert.equal(noAll.byId.spf.outcome, "spf-no-all-mechanism");
});

test("SPF and DMARC DNS failures are not-checked without leaking resolver internals", async () => {
  const failure = dnsError("ESERVFAIL");
  failure.message = "secret resolver internals queryTxt ETIMEOUT";
  const fake = fakeResolver({
    txt: { "example.test": failure, "_dmarc.example.test": failure },
    mx: { "example.test": failure },
  });
  const result = await collect(fake);
  for (const id of ["spf", "dmarc"]) {
    const check = result.byId[id];
    assert.equal(check.status, "not-checked", id);
    assert.equal(check.evidence.length >= 1 && check.evidence.length <= 6, true, id);
    for (const item of check.evidence) {
      assert.ok(item.length <= 280, item);
      assert.equal(/ESERVFAIL|secret resolver internals|queryTxt|ETIMEOUT/.test(item), false, item);
    }
  }
});

test("DMARC evaluates enforced, none, partial pct, invalid, and multiple records", async () => {
  const reject = await collect(
    fakeResolver({ txt: { "_dmarc.example.test": [["v=DMARC1; p=reject; rua=mailto:d@example.test"]] } }),
  );
  assert.equal(reject.byId.dmarc.status, "good");
  assert.equal(reject.byId.dmarc.outcome, "dmarc-enforced");

  const quarantine = await collect(
    fakeResolver({ txt: { "_dmarc.example.test": [["v=DMARC1; p=quarantine; pct=100"]] } }),
  );
  assert.equal(quarantine.byId.dmarc.status, "good");

  const none = await collect(fakeResolver({ txt: { "_dmarc.example.test": [["v=DMARC1; p=none"]] } }));
  assert.equal(none.byId.dmarc.status, "action");
  assert.equal(none.byId.dmarc.severity, "low");
  assert.equal(none.byId.dmarc.outcome, "dmarc-policy-none");

  const partial = await collect(
    fakeResolver({ txt: { "_dmarc.example.test": [["v=DMARC1; p=reject; pct=25"]] } }),
  );
  assert.equal(partial.byId.dmarc.status, "action");
  assert.equal(partial.byId.dmarc.severity, "low");
  assert.equal(partial.byId.dmarc.outcome, "dmarc-partial-enforcement");

  for (const record of [
    "v=DMARC1; rua=mailto:d@example.test",
    "v=DMARC1; p=maybe",
    "v=DMARC1; p=reject; pct=150",
    "v=DMARC1; p=reject; pct=abc",
  ]) {
    const invalid = await collect(
      fakeResolver({ txt: { "_dmarc.example.test": [[record]] } }),
    );
    assert.equal(invalid.byId.dmarc.status, "action", record);
    assert.equal(invalid.byId.dmarc.severity, "high", record);
    assert.equal(invalid.byId.dmarc.outcome, "dmarc-invalid", record);
  }

  const multiple = await collect(
    fakeResolver({
      txt: {
        "_dmarc.example.test": [
          ["v=DMARC1; p=reject"],
          ["v=DMARC1; p=none"],
        ],
      },
    }),
  );
  assert.equal(multiple.byId.dmarc.status, "action");
  assert.equal(multiple.byId.dmarc.severity, "high");
  assert.equal(multiple.byId.dmarc.outcome, "dmarc-multiple");

  const notDmarc = await collect(
    fakeResolver({ txt: { "_dmarc.example.test": [["google-site-verification=abc"]] }, mx: MX }),
  );
  assert.equal(notDmarc.byId.dmarc.status, "action");
  assert.equal(notDmarc.byId.dmarc.severity, "medium");
  assert.equal(notDmarc.byId.dmarc.outcome, "dmarc-missing");
});

test("DMARC missing uses MX presence and unknown MX as low severity", async () => {
  const withMx = await collect(fakeResolver({ mx: MX }));
  assert.equal(withMx.byId.dmarc.status, "action");
  assert.equal(withMx.byId.dmarc.severity, "medium");

  const noMx = await collect(fakeResolver());
  assert.equal(noMx.byId.dmarc.status, "action");
  assert.equal(noMx.byId.dmarc.severity, "low");

  const failedMx = await collect(fakeResolver({ mx: { "example.test": dnsError("ETIMEOUT") } }));
  assert.equal(failedMx.byId.dmarc.status, "action");
  assert.equal(failedMx.byId.dmarc.severity, "low");
});

test("CAA climbs parent labels up to the mail domain and lists tag names", async () => {
  const atHost = await collect(
    fakeResolver({
      caa: {
        "www.example.test": [
          { critical: 0, issue: "letsencrypt.org" },
          { critical: 0, issuewild: ";" },
        ],
      },
    }),
    { hostname: "www.example.test", mailDomain: "example.test" },
  );
  assert.equal(atHost.byId.caa.status, "good");
  assert.equal(atHost.byId.caa.outcome, "caa-present");
  assert.ok(atHost.byId.caa.evidence.some((item) => item.includes("issue")));
  assert.ok(atHost.byId.caa.evidence.some((item) => item.includes("issuewild")));
  assert.equal(atHost.byId.caa.evidence.some((item) => item.includes("letsencrypt.org")), false);
  assert.deepEqual(
    atHost.calls.filter((call) => call.startsWith("CAA ")),
    ["CAA www.example.test"],
  );

  const atParent = await collect(
    fakeResolver({
      caa: { "example.test": ['0 iodef "mailto:security@example.test"'] },
    }),
    { hostname: "www.example.test", mailDomain: "example.test" },
  );
  assert.equal(atParent.byId.caa.status, "good");
  assert.ok(atParent.byId.caa.evidence.some((item) => item.includes("iodef")));
  assert.deepEqual(
    atParent.calls.filter((call) => call.startsWith("CAA ")),
    ["CAA www.example.test", "CAA example.test"],
  );
  assert.equal(atParent.byId.caa.evidence.some((item) => item.includes("mailto:")), false);
});

test("CAA missing is low and lookup failure is not-checked without resolver internals", async () => {
  const missing = await collect(fakeResolver(), {
    hostname: "www.example.test",
    mailDomain: "example.test",
  });
  assert.equal(missing.byId.caa.status, "action");
  assert.equal(missing.byId.caa.severity, "low");
  assert.equal(missing.byId.caa.outcome, "caa-missing");

  const failed = await collect(
    fakeResolver({
      caa: { "www.example.test": dnsError("EREFUSED") },
    }),
    { hostname: "www.example.test", mailDomain: "example.test" },
  );
  assert.equal(failed.byId.caa.status, "not-checked");
  assert.ok(failed.byId.caa.evidence.every((item) => !item.includes("EREFUSED")));
});

test("a null mail domain skips DNS lookups and marks all email/CAA checks not-checked", async () => {
  const fake = fakeResolver();
  const result = await collect(fake, { hostname: "localhost", mailDomain: null });
  assert.equal(result.mailDomain, null);
  assert.deepEqual(fake.calls, []);
  for (const id of ["spf", "dmarc", "caa"]) {
    assert.equal(result.byId[id].status, "not-checked", id);
  }
});

test("DNS lookups are bounded by the scan deadline and evidence stays bounded", async () => {
  const fake = {
    resolveTxt: () => new Promise(() => {}),
    resolveMx: () => new Promise(() => {}),
    resolveCaa: () => new Promise(() => {}),
  };
  const started = Date.now();
  const result = await collect(fake, { deadlineAt: Date.now() + 30 });
  assert.ok(Date.now() - started < 1000);
  for (const check of result.checks) {
    assert.equal(check.status, "not-checked", check.id);
    assert.ok(check.evidence.length >= 1 && check.evidence.length <= 6, check.id);
    for (const item of check.evidence) {
      assert.ok(item.length > 0 && item.length <= 280, item);
      assert.equal(/[\u0000-\u001f\u007f]/.test(item), false);
    }
  }
});

test("SPF record evidence stays bounded and sanitized", async () => {
  const longRecord = `v=spf1 \u0000include:${"a".repeat(400)}.example.test ~all`;
  const result = await collect(
    fakeResolver({ txt: { "example.test": [[longRecord]] }, mx: MX }),
  );
  const spf = result.byId.spf;
  assert.equal(spf.status, "good");
  const safeRecord = spf.evidence.find((item) => item.startsWith("SPF record found"));
  assert.ok(safeRecord, "expected SPF record in evidence");
  assert.ok(safeRecord.length <= 280);
  assert.ok(safeRecord.includes("…"), "expected long record to be clipped");
  for (const item of spf.evidence) {
    assert.ok(item.length > 0 && item.length <= 280, item);
    assert.equal(/[\u0000-\u001f\u007f]/.test(item), false);
  }
});
