import assert from "node:assert/strict";
import test from "node:test";

import {
  BASELINE_SEVERITY,
  CHECK_CATALOG,
  CHECK_ORDER,
  GROUPS,
  baselineSeverity,
} from "../src/check-catalog.js";
import { DEFAULT_CONFIG } from "../src/config.js";
import { buildAuditResult, fallbackDeepAudit, runDeepAudit } from "../src/deep-audit.js";
import { ScanError } from "../src/errors.js";

const DAY = 86_400_000;
const NOW = 1_800_000_000_000;
const DEEP_IDS = [
  "tls-certificate",
  "tls-configuration",
  "spf",
  "dmarc",
  "caa",
  "mixed-content",
  "forms",
  "csp-strength",
  "exposed-files",
  "directory-listing",
  "security-txt",
  "permissions-policy",
  "information-disclosure",
];
const BASELINE_IDS = [
  "content-security-policy",
  "cookies",
  "cross-origin-embedder-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-policy",
  "cross-origin-resource-sharing",
  "redirection",
  "referrer-policy",
  "strict-transport-security",
  "subresource-integrity",
  "x-content-type-options",
  "x-frame-options",
];

function assertBoundedEvidence(check) {
  assert.ok(Array.isArray(check.evidence), `${check.id} evidence array`);
  assert.ok(check.evidence.length >= 1 && check.evidence.length <= 6, `${check.id} evidence count`);
  for (const item of check.evidence) {
    assert.equal(typeof item, "string");
    assert.ok(item.length > 0 && item.length <= 280, `${check.id}: ${item.length}`);
    assert.equal(/[\u0000-\u001f\u007f]/.test(item), false, `${check.id} control chars`);
  }
}

function assertDeepShape(result) {
  assert.equal(typeof result.mailDomain === "string" || result.mailDomain === null, true);
  assert.equal(result.checks.length, 13);
  assert.deepEqual(result.checks.map((check) => check.id), DEEP_IDS);
  for (const check of result.checks) {
    assert.ok(["action", "good", "neutral", "not-checked"].includes(check.status), check.id);
    assert.equal(typeof check.outcome, "string");
    assert.ok(check.outcome.length > 0, check.id);
    assert.equal(typeof check.summary, "string");
    assert.ok(check.summary.length > 0, check.id);
    assert.equal(typeof check.recommendation, "string");
    assertBoundedEvidence(check);
    assert.equal("rootListing" in check, false, `${check.id} rootListing must not leak`);
    if (check.status === "action") {
      assert.ok(["critical", "high", "medium", "low"].includes(check.severity), check.id);
    } else {
      assert.equal("severity" in check, false, `${check.id} non-action severity`);
    }
  }
}

test("check catalog exposes 25 unique checks in five ordered groups with HTTPS learn-more links", () => {
  assert.deepEqual(GROUPS, [
    "headers-cookies",
    "tls",
    "dns-email",
    "page-content",
    "exposure-hardening",
  ]);
  assert.equal(CHECK_ORDER.length, 25);
  assert.equal(new Set(CHECK_ORDER).size, 25);
  assert.deepEqual(CHECK_ORDER, [...BASELINE_IDS, ...DEEP_IDS]);
  assert.deepEqual(Object.keys(CHECK_CATALOG).sort(), [...CHECK_ORDER].sort());

  const groupCounts = {};
  for (const id of CHECK_ORDER) {
    const entry = CHECK_CATALOG[id];
    assert.ok(GROUPS.includes(entry.group), id);
    groupCounts[entry.group] = (groupCounts[entry.group] || 0) + 1;
  }
  assert.deepEqual(groupCounts, {
    "headers-cookies": 12,
    tls: 2,
    "dns-email": 3,
    "page-content": 3,
    "exposure-hardening": 5,
  });

  for (const id of BASELINE_IDS) {
    assert.equal(CHECK_CATALOG[id].group, "headers-cookies", id);
    assert.equal(typeof BASELINE_SEVERITY[id], "string", id);
  }
  assert.equal(CHECK_CATALOG["content-security-policy"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG.cookies.group, "headers-cookies");
  assert.equal(CHECK_CATALOG["cross-origin-resource-sharing"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG.redirection.group, "headers-cookies");
  assert.equal(CHECK_CATALOG["strict-transport-security"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["x-frame-options"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["x-content-type-options"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["referrer-policy"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["subresource-integrity"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["cross-origin-opener-policy"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["cross-origin-embedder-policy"].group, "headers-cookies");
  assert.equal(CHECK_CATALOG["cross-origin-resource-policy"].group, "headers-cookies");

  for (const id of DEEP_IDS) {
    const entry = CHECK_CATALOG[id];
    assert.equal(typeof entry.title, "string", id);
    assert.ok(entry.title.length > 0, id);
    assert.match(entry.learnMore, /^https:\/\//, id);
  }
  assert.equal(CHECK_CATALOG["tls-certificate"].group, "tls");
  assert.equal(CHECK_CATALOG["tls-configuration"].group, "tls");
  assert.equal(CHECK_CATALOG.spf.group, "dns-email");
  assert.equal(CHECK_CATALOG.dmarc.group, "dns-email");
  assert.equal(CHECK_CATALOG.caa.group, "dns-email");
  assert.equal(CHECK_CATALOG["mixed-content"].group, "page-content");
  assert.equal(CHECK_CATALOG.forms.group, "page-content");
  assert.equal(CHECK_CATALOG["csp-strength"].group, "page-content");
  for (const id of [
    "exposed-files",
    "directory-listing",
    "security-txt",
    "permissions-policy",
    "information-disclosure",
  ]) {
    assert.equal(CHECK_CATALOG[id].group, "exposure-hardening", id);
  }
  assert.equal(CHECK_CATALOG["exposed-files"].title, "Exposed sensitive files");
});

test("baseline severity mapping matches the design and defaults unknown ids to medium", () => {
  assert.equal(BASELINE_SEVERITY["content-security-policy"], "high");
  assert.equal(BASELINE_SEVERITY.cookies, "high");
  assert.equal(BASELINE_SEVERITY["cross-origin-resource-sharing"], "high");
  assert.equal(BASELINE_SEVERITY.redirection, "high");
  assert.equal(BASELINE_SEVERITY["strict-transport-security"], "medium");
  assert.equal(BASELINE_SEVERITY["x-frame-options"], "medium");
  assert.equal(BASELINE_SEVERITY["x-content-type-options"], "medium");
  for (const id of [
    "referrer-policy",
    "subresource-integrity",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
  ]) {
    assert.equal(BASELINE_SEVERITY[id], "low", id);
  }
  assert.equal(Object.keys(BASELINE_SEVERITY).length, 12);
  assert.equal(baselineSeverity("some-future-check"), "medium");
  assert.equal(baselineSeverity("cookies"), "high");
});

function baselineCheck(id, overrides = {}) {
  return {
    id,
    group: "headers-cookies",
    title: `Baseline ${id}`,
    status: "good",
    outcome: `${id}-ok`,
    summary: `Baseline summary for ${id}.`,
    recommendation: "No action needed for this check.",
    evidence: [`Baseline evidence for ${id}.`],
    learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security",
    ...overrides,
  };
}

function makeBaseline(overrides = {}, { omit = [] } = {}) {
  const checks = [];
  for (const id of BASELINE_IDS) {
    if (omit.includes(id)) continue;
    checks.push(baselineCheck(id, overrides[id] || {}));
  }
  return {
    target: "https://Example.test/",
    scannedAt: "2026-12-23T10:00:00.000Z",
    durationMs: 4321,
    engine: { name: "MDN HTTP Observatory", version: "1.7.2", algorithmVersion: 6 },
    grade: "B",
    score: 65,
    needsAttention: false,
    checks,
  };
}

function deepGoodChecks() {
  const good = (id, outcome, summary, evidence) => ({
    id,
    status: "good",
    outcome,
    summary,
    recommendation: "No action needed for this check.",
    evidence,
  });
  return [
    good("tls-certificate", "tls-certificate-valid", "The TLS certificate is valid.", ["Certificate valid."]),
    good("tls-configuration", "tls13-supported", "The site negotiates TLS 1.3.", ["Negotiated TLSv1.3."]),
    good("spf", "spf-hardfail", "The SPF record uses -all.", ["SPF -all."]),
    good("dmarc", "dmarc-enforced", "DMARC enforces reject.", ["DMARC reject."]),
    good("caa", "caa-present", "CAA records are present.", ["CAA tags: issue."]),
    good("mixed-content", "mixed-content-none", "No mixed content.", ["No HTTP resources."]),
    good("forms", "forms-clean", "Forms look safe.", ["Checked forms."]),
    good("csp-strength", "csp-strong", "CSP restricts scripts.", ["CSP checked."]),
    good("exposed-files", "exposed-files-none", "No exposed files.", ["Checked fixed paths."]),
    good("directory-listing", "directory-listing-none", "No directory listing.", ["Checked main page and subdirectories."]),
    good("security-txt", "security-txt-valid", "security.txt is valid.", ["security.txt lists 1 Contact field."]),
    good("permissions-policy", "permissions-policy-present", "Permissions-Policy is present.", ["Permissions-Policy header present."]),
    good("information-disclosure", "no-version-disclosure", "No version headers.", ["No Server or X-Powered-By headers."]),
  ];
}

function makeDeep(overrides = {}, { omit = [] } = {}) {
  return deepGoodChecks()
    .filter((check) => !omit.includes(check.id))
    .map((check) => ({ ...check, ...(overrides[check.id] || {}) }));
}

test("buildAuditResult merges baseline and deep checks in catalog order with coverage and summary math", () => {
  const baseline = makeBaseline({
    "content-security-policy": { status: "action", outcome: "csp-not-implemented", recommendation: "Implement CSP." },
    cookies: { status: "neutral", outcome: "cookies-not-found" },
  });
  const deepChecks = makeDeep({
    "tls-certificate": {
      status: "action",
      severity: "critical",
      outcome: "tls-certificate-expiring",
      summary: "The TLS certificate expires soon.",
      recommendation: "Renew the certificate.",
    },
    "tls-configuration": {
      status: "action",
      severity: "medium",
      outcome: "tls12-non-aead-cipher",
      summary: "TLS 1.2 uses a non-AEAD cipher.",
      recommendation: "Enable TLS 1.3 and AEAD ciphers.",
    },
    spf: { status: "action", severity: "critical", outcome: "spf-multiple", summary: "Multiple SPF records.", recommendation: "Publish one SPF record." },
    dmarc: { status: "action", severity: "medium", outcome: "dmarc-missing", summary: "No DMARC record.", recommendation: "Publish DMARC." },
    caa: { status: "action", severity: "low", outcome: "caa-missing", summary: "No CAA record.", recommendation: "Publish CAA." },
    "mixed-content": { status: "neutral", outcome: "mixed-content-none", summary: "No mixed content observed." },
    forms: { status: "neutral", outcome: "forms-clean", summary: "No insecure forms observed." },
    "csp-strength": { status: "not-checked", outcome: "csp-not-enforced", summary: "No enforced CSP." },
    "exposed-files": { status: "not-checked", outcome: "exposed-files-not-checked", summary: "Probes did not complete." },
    "security-txt": { status: "action", severity: "low", outcome: "security-txt-missing", summary: "No security.txt.", recommendation: "Add security.txt." },
    "directory-listing": {
      status: "action",
      severity: "high",
      outcome: "directory-listing-root",
      summary: "The main page is a directory listing.",
      recommendation: "Disable autoindex.",
    },
  });

  const result = buildAuditResult({
    baseline,
    deepChecks,
    mailDomain: "example.test",
    now: NOW,
  });

  assert.equal(result.target, "https://Example.test/");
  assert.equal(result.scannedAt, "2026-12-23T10:00:00.000Z");
  assert.equal(result.durationMs, 4321);
  assert.deepEqual(result.engine, { name: "MDN HTTP Observatory", version: "1.7.2", algorithmVersion: 6 });
  assert.equal(result.grade, "B");
  assert.equal(result.score, 65);
  assert.deepEqual(result.coverage, {
    kind: "read-only-audit",
    checksRun: 25,
    groups: ["headers-cookies", "tls", "dns-email", "page-content", "exposure-hardening"],
    mailDomain: "example.test",
  });
  assert.equal(result.checks.length, 25);
  assert.deepEqual(result.checks.map((check) => check.id), CHECK_ORDER);
  for (const check of result.checks) {
    const entry = CHECK_CATALOG[check.id];
    assert.equal(check.group, entry.group, check.id);
    assert.equal(typeof check.title, "string");
    assert.ok(check.title.length > 0, check.id);
    assert.match(check.learnMore, /^https:\/\//, check.id);
    assertBoundedEvidence(check);
    if (check.status === "action") {
      assert.ok(["critical", "high", "medium", "low"].includes(check.severity), check.id);
    } else {
      assert.equal("severity" in check, false, check.id);
    }
  }

  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
  // Baseline title is preserved; action severity falls back to the baseline map.
  assert.equal(byId["content-security-policy"].title, "Baseline content-security-policy");
  assert.equal(byId["content-security-policy"].severity, "high");
  assert.equal(byId["content-security-policy"].group, "headers-cookies");
  // Deep checks receive catalog titles.
  assert.equal(byId["tls-certificate"].title, CHECK_CATALOG["tls-certificate"].title);
  assert.equal(byId["exposed-files"].title, "Exposed sensitive files");
  assert.equal(byId["security-txt"].group, "exposure-hardening");
  assert.equal(byId["directory-listing"].severity, "high");

  // 12 baseline: 1 action (CSP high), 1 neutral (cookies), 10 good.
  // Deep: 3 urgent actions (tls-cert critical, spf critical, directory-listing high),
  // 4 recommended actions (tls-config medium, dmarc medium, caa low, security-txt low),
  // 2 informational (mixed-content, forms), 2 not-checked, 2 good.
  assert.deepEqual(result.summary, {
    urgent: 4,
    recommended: 4,
    passed: 12,
    informational: 3,
    notChecked: 2,
    total: 25,
  });
  const sum =
    result.summary.urgent +
    result.summary.recommended +
    result.summary.passed +
    result.summary.informational +
    result.summary.notChecked;
  assert.equal(sum, result.summary.total);
  assert.equal(result.needsAttention, true);
});

test("buildAuditResult handles an all-good audit and returns needsAttention false", () => {
  const result = buildAuditResult({
    baseline: makeBaseline(),
    deepChecks: deepGoodChecks(),
    mailDomain: "example.test",
  });
  assert.deepEqual(result.summary, {
    urgent: 0,
    recommended: 0,
    passed: 25,
    informational: 0,
    notChecked: 0,
    total: 25,
  });
  assert.equal(result.needsAttention, false);
  assert.equal(result.checks.every((check) => check.status === "good"), true);
});

test("buildAuditResult fails closed for missing checks and bounds/sanitizes evidence and links", () => {
  const longEvidence = `${"x".repeat(400)}\u0000\u0001tail`;
  const baseline = makeBaseline(
    {
      cookies: { evidence: ["same", "same", "", longEvidence, "b", "c", "d", "e", "f"] },
      "x-frame-options": { status: "action", severity: "medium", outcome: "xfo-missing" },
    },
    { omit: ["referrer-policy"] },
  );
  const deepChecks = makeDeep(
    {
      "exposed-files": {
        status: "action",
        severity: "critical",
        outcome: "git-metadata-exposed",
        title: "Should be ignored?",
        evidence: ["ok", longEvidence, "ok", "two", "three", "four", "five", "six", "seven"],
        learnMore: "http://insecure.test/unsafe",
      },
      "information-disclosure": { evidence: [] },
      "tls-certificate": { evidence: ["", "   "] },
    },
    { omit: ["spf"] },
  );

  const result = buildAuditResult({ baseline, deepChecks, mailDomain: null });
  assert.equal(result.checks.length, 25);
  assert.deepEqual(result.checks.map((check) => check.id), CHECK_ORDER);
  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));

  for (const missingId of ["referrer-policy", "spf"]) {
    const check = byId[missingId];
    assert.equal(check.status, "not-checked", missingId);
    assert.equal(check.outcome, `${missingId}-not-checked`, missingId);
    assert.equal("severity" in check, false, missingId);
    assertBoundedEvidence(check);
  }
  assert.equal(result.summary.notChecked, 2);
  assert.equal(result.summary.total, 25);
  assert.equal(result.coverage.mailDomain, null);

  const exposed = byId["exposed-files"];
  assert.equal(exposed.title, "Exposed sensitive files");
  assert.match(exposed.learnMore, /^https:\/\//);
  assert.equal(exposed.evidence.includes("ok"), true);
  assert.equal(exposed.evidence.length <= 6, true);
  const longItem = exposed.evidence.find((item) => item.startsWith("x"));
  assert.ok(longItem.length <= 280);
  assert.equal(/[\u0000-\u001f\u007f]/.test(exposed.evidence.join(" ")), false);

  const info = byId["information-disclosure"];
  assertBoundedEvidence(info);
  assert.equal(byId["tls-certificate"].evidence.length, 1);
  assertBoundedEvidence(byId["tls-certificate"]);

  // Every check always has at least one bounded evidence item.
  for (const check of result.checks) assertBoundedEvidence(check);

  // Missing deep check ids are synthesized as not-checked, never as passes.
  assert.equal(byId.spf.status, "not-checked");
  assert.equal(byId["x-frame-options"].severity, "medium");
});

function tlsMetadata(overrides = {}) {
  return {
    certificate: {
      ok: true,
      subject: "CN=example.test",
      issuer: "CN=Example CA",
      validTo: new Date(NOW + 90 * DAY).toISOString(),
      keyType: "rsa",
      keyBits: 2048,
      protocol: "TLSv1.3",
      cipher: "TLS_AES_256_GCM_SHA384",
      ...(overrides.certificate || {}),
    },
    configuration: {
      ok: true,
      highestProtocol: "TLSv1.3",
      highestCipher: "TLS_AES_256_GCM_SHA384",
      tls12Cipher: "ECDHE-RSA-AES256-GCM-SHA384",
      ...(overrides.configuration || {}),
    },
  };
}

function contentChecks({ root = "clean" } = {}) {
  const good = (id) => ({
    id,
    status: "good",
    outcome: `${id}-ok`,
    summary: `No issue found in ${id}.`,
    recommendation: "No action needed for this check.",
    evidence: [`Checked ${id}.`],
  });
  const listing =
    root === "listing"
      ? {
          id: "directory-listing",
          status: "action",
          severity: "high",
          outcome: "directory-listing-root",
          summary: "The main page shows a directory listing.",
          recommendation: "Disable directory listing (autoindex) for public directories, or add an index page.",
          evidence: ["The main page returned an autoindex-style directory listing."],
          rootListing: true,
        }
      : root === "unknown"
        ? {
            id: "directory-listing",
            status: "not-checked",
            outcome: "directory-root-not-checked",
            summary: "The main HTML page was not available to inspect for a directory listing.",
            recommendation: "No action taken for this check.",
            evidence: ["The main HTML page was not available to inspect."],
            rootListing: null,
          }
        : {
            id: "directory-listing",
            status: "good",
            outcome: "directory-root-clean",
            summary: "The main page is not a directory listing.",
            recommendation: "No action needed for this check.",
            evidence: ["The main page did not contain an autoindex-style directory listing."],
            rootListing: false,
          };
  return [
    good("mixed-content"),
    good("forms"),
    good("csp-strength"),
    listing,
    good("permissions-policy"),
    good("information-disclosure"),
  ];
}

function exposureChecks({ subdirs = "clean", securityTxt = "good" } = {}) {
  const good = (id, outcome, summary, evidence) => ({
    id,
    status: "good",
    outcome,
    summary,
    recommendation: "No action needed for this check.",
    evidence,
  });
  const sub =
    subdirs === "hit"
      ? {
          id: "directory-listing",
          status: "action",
          severity: "medium",
          outcome: "directory-listing-subdirectory",
          summary: "A fixed subdirectory returned a directory listing.",
          recommendation:
            "Disable directory listing (autoindex) for public directories, or add an index page.",
          evidence: ["/uploads/ returned an autoindex-style directory listing."],
        }
      : subdirs === "partial"
        ? {
            id: "directory-listing",
            status: "neutral",
            outcome: "directory-subdirs-partial",
            summary: "Some fixed subdirectory probes could not be completed.",
            recommendation: "Re-run the scan later or check the listed directories manually.",
            evidence: [
              "1 of 2 subdirectory probes were inconclusive.",
              "Inconclusive probe: /uploads/.",
            ],
          }
        : subdirs === "failed"
          ? {
              id: "directory-listing",
              status: "not-checked",
              outcome: "directory-subdirs-not-checked",
              summary: "None of the fixed subdirectory probes completed conclusively.",
              recommendation: "Re-run the scan later or check these directories manually.",
              evidence: ["None of the fixed subdirectory probes completed conclusively."],
            }
          : good(
              "directory-listing",
              "directory-subdirs-clean",
              "Fixed subdirectory probes did not return a directory listing.",
              ["Checked /uploads/ and /backup/; neither returned a directory listing."],
            );
  const security =
    securityTxt === "not-checked"
      ? {
          id: "security-txt",
          status: "not-checked",
          outcome: "security-txt-not-checked",
          summary: "security.txt is only checked on verified HTTPS origins.",
          recommendation: "No action taken for this check.",
          evidence: ["The primary page was not served over verified HTTPS."],
        }
      : good(
          "security-txt",
          "security-txt-valid",
          "A security.txt file with a Contact field and a future Expires date was found.",
          ["security.txt lists 1 Contact field(s) and expires on 2027-01-22T00:00:00.000Z."],
        );
  return [
    good(
      "exposed-files",
      "exposed-files-none",
      "None of the fixed sensitive-file probes found an exposed file.",
      ["Checked /.git/HEAD, /.env, /.svn/wc.db, and /backup.sql; no exposure signatures matched."],
    ),
    sub,
    security,
  ];
}

function dnsChecks() {
  const good = (id, outcome, summary, evidence) => ({
    id,
    status: "good",
    outcome,
    summary,
    recommendation: "No action needed for this check.",
    evidence,
  });
  return [
    good("spf", "spf-hardfail", "SPF hard fails unlisted senders.", ["SPF -all."]),
    good("dmarc", "dmarc-enforced", "DMARC enforces reject.", ["DMARC policy is p=reject."]),
    good("caa", "caa-present", "CAA records exist.", ["CAA record(s) found at example.test."]),
  ];
}

function primaryFinal(overrides = {}) {
  return {
    url: "https://example.test/",
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
    body: "<html><body>home</body></html>",
    bodyTruncated: false,
    ...overrides,
  };
}

function mockDependencies(overrides = {}) {
  const calls = {
    inspectTls: [],
    dns: [],
    exposure: [],
    content: [],
    mail: 0,
  };
  const deps = {
    calls,
    deriveMailDomain(hostname) {
      calls.mail += 1;
      return overrides.mailDomain !== undefined ? overrides.mailDomain : hostname;
    },
    evaluateContentChecks(args) {
      calls.content.push(args);
      if (overrides.evaluateContentChecks) return overrides.evaluateContentChecks(args);
      return contentChecks({ root: overrides.root || "clean" });
    },
    async inspectTls(args) {
      calls.inspectTls.push(args);
      if (overrides.inspectTls) return overrides.inspectTls(args);
      return tlsMetadata();
    },
    async collectDnsChecks(args) {
      calls.dns.push(args);
      if (overrides.collectDnsChecks) return overrides.collectDnsChecks(args);
      return { mailDomain: args.mailDomain, checks: dnsChecks() };
    },
    async collectExposureChecks(args) {
      calls.exposure.push(args);
      if (overrides.collectExposureChecks) return overrides.collectExposureChecks(args);
      return exposureChecks({ subdirs: overrides.subdirs || "clean" });
    },
  };
  return deps;
}

function deepAuditArgs(overrides = {}) {
  const guarded = overrides.guarded || { fetchProbe: async () => {} };
  return {
    hostname: "example.test",
    primaryFinal: overrides.primaryFinal || primaryFinal(),
    primaryScheme: overrides.primaryScheme || "https",
    guarded,
    config: DEFAULT_CONFIG,
    deadlineAt: NOW + 5000,
    now: () => NOW,
    dependencies: overrides.dependencies,
    guardedOut: guarded,
  };
}

test("runDeepAudit evaluates all 13 checks for an HTTPS primary and passes captured page data", async () => {
  const deps = mockDependencies();
  const final = primaryFinal();
  const args = deepAuditArgs({ dependencies: deps, primaryFinal: final });
  const guarded = args.guardedOut;
  const result = await runDeepAudit(args);

  assertDeepShape(result);
  assert.equal(result.mailDomain, "example.test");
  assert.equal(deps.calls.mail, 1);
  assert.equal(result.checks.every((check) => check.status === "good"), true);

  assert.equal(deps.calls.inspectTls.length, 1);
  assert.equal(deps.calls.inspectTls[0].hostname, "example.test");
  assert.equal(deps.calls.inspectTls[0].config, DEFAULT_CONFIG);
  assert.equal(deps.calls.inspectTls[0].deadlineAt, NOW + 5000);

  assert.equal(deps.calls.dns.length, 1);
  assert.equal(deps.calls.dns[0].hostname, "example.test");
  assert.equal(deps.calls.dns[0].mailDomain, "example.test");
  assert.equal(deps.calls.dns[0].config, DEFAULT_CONFIG);
  assert.equal(deps.calls.dns[0].deadlineAt, NOW + 5000);

  assert.equal(deps.calls.exposure.length, 1);
  assert.equal(deps.calls.exposure[0].fetcher, guarded);
  assert.equal(deps.calls.exposure[0].primaryFinal, final);
  assert.equal(deps.calls.exposure[0].primaryScheme, "https");
  assert.equal(deps.calls.exposure[0].deadlineAt, NOW + 5000);
  assert.equal(deps.calls.exposure[0].now(), NOW);

  assert.equal(deps.calls.content.length, 1);
  assert.equal(deps.calls.content[0].html, final.body);
  assert.equal(deps.calls.content[0].finalUrl, final.url);
  assert.equal(deps.calls.content[0].primaryScheme, "https");
  assert.equal(deps.calls.content[0].headers, final.headers);

  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
  assert.equal(byId["tls-certificate"].status, "good");
  assert.ok(byId["tls-certificate"].evidence.some((item) => item.includes("CN=example.test")));
  assert.equal(byId["tls-configuration"].status, "good");
});

test("runDeepAudit skips TLS inspection and marks TLS checks not-checked for an HTTP primary", async () => {
  let tlsCalls = 0;
  const deps = mockDependencies({
    inspectTls: async () => {
      tlsCalls += 1;
      return tlsMetadata();
    },
  });
  const final = primaryFinal({ url: "http://example.test/", headers: { "content-type": "text/html" } });
  const result = await runDeepAudit(
    deepAuditArgs({ dependencies: deps, primaryScheme: "http", primaryFinal: final }),
  );
  assertDeepShape(result);
  assert.equal(tlsCalls, 0);
  assert.equal(deps.calls.exposure[0].primaryScheme, "http");
  const byId = Object.fromEntries(result.checks.map((check) => [check.id, check]));
  for (const id of ["tls-certificate", "tls-configuration"]) {
    assert.equal(byId[id].status, "not-checked", id);
    assert.equal(byId[id].outcome, `${id}-not-checked`, id);
    assert.ok(byId[id].evidence.some((item) => /verified HTTPS/.test(item)), id);
  }
  assert.equal(byId.spf.status, "good");
});

test("runDeepAudit fails closed when individual checks throw, without leaking internal messages", async () => {
  // TLS throws
  const tlsDeps = mockDependencies({
    inspectTls: async () => {
      throw new Error("secret tls resolver 10.9.8.7");
    },
  });
  const tlsResult = await runDeepAudit(deepAuditArgs({ dependencies: tlsDeps }));
  assertDeepShape(tlsResult);
  assert.equal(JSON.stringify(tlsResult).includes("secret tls resolver"), false);
  assert.equal(JSON.stringify(tlsResult).includes("10.9.8.7"), false);
  let byId = Object.fromEntries(tlsResult.checks.map((check) => [check.id, check]));
  assert.equal(byId["tls-certificate"].status, "not-checked");
  assert.equal(byId["tls-configuration"].status, "not-checked");
  assert.equal(byId.spf.status, "good");

  // DNS throws
  const dnsDeps = mockDependencies({
    collectDnsChecks: async () => {
      throw new Error("secret dns internals");
    },
  });
  const dnsResult = await runDeepAudit(deepAuditArgs({ dependencies: dnsDeps }));
  assertDeepShape(dnsResult);
  assert.equal(dnsResult.mailDomain, "example.test");
  assert.equal(JSON.stringify(dnsResult).includes("secret dns internals"), false);
  byId = Object.fromEntries(dnsResult.checks.map((check) => [check.id, check]));
  for (const id of ["spf", "dmarc", "caa"]) {
    assert.equal(byId[id].status, "not-checked", id);
    assert.equal(byId[id].outcome, `${id}-not-checked`, id);
  }
  assert.equal(byId["tls-certificate"].status, "good");

  // Content checks throw
  const contentDeps = mockDependencies({
    evaluateContentChecks: () => {
      throw new Error("secret content parser");
    },
  });
  const contentResult = await runDeepAudit(deepAuditArgs({ dependencies: contentDeps }));
  assertDeepShape(contentResult);
  assert.equal(JSON.stringify(contentResult).includes("secret content parser"), false);
  byId = Object.fromEntries(contentResult.checks.map((check) => [check.id, check]));
  for (const id of [
    "mixed-content",
    "forms",
    "csp-strength",
    "permissions-policy",
    "information-disclosure",
  ]) {
    assert.equal(byId[id].status, "not-checked", id);
    assert.equal(byId[id].outcome, `${id}-not-checked`, id);
  }
  assert.equal(byId["exposed-files"].status, "good");
  assert.equal(byId["directory-listing"].status, "good");
  assert.equal(byId["directory-listing"].outcome, "directory-subdirs-clean");

  // Exposure probes throw with a clean root
  const exposureDeps = mockDependencies({
    collectExposureChecks: async () => {
      throw new Error("secret probe error");
    },
  });
  const exposureResult = await runDeepAudit(deepAuditArgs({ dependencies: exposureDeps }));
  assertDeepShape(exposureResult);
  assert.equal(JSON.stringify(exposureResult).includes("secret probe error"), false);
  byId = Object.fromEntries(exposureResult.checks.map((check) => [check.id, check]));
  assert.equal(byId["exposed-files"].status, "not-checked");
  assert.equal(byId["security-txt"].status, "not-checked");
  assert.equal(byId["directory-listing"].status, "not-checked");
  assert.equal(byId["directory-listing"].outcome, "directory-subdirs-not-checked");

  // Exposure failure still keeps the high root-listing finding.
  const rootListingDeps = mockDependencies({
    root: "listing",
    collectExposureChecks: async () => {
      throw new Error("secret probe error");
    },
  });
  const rootListingResult = await runDeepAudit(deepAuditArgs({ dependencies: rootListingDeps }));
  assertDeepShape(rootListingResult);
  byId = Object.fromEntries(rootListingResult.checks.map((check) => [check.id, check]));
  assert.equal(byId["directory-listing"].status, "action");
  assert.equal(byId["directory-listing"].severity, "high");
  assert.equal(byId["directory-listing"].outcome, "directory-listing-root");
  assert.equal(byId["exposed-files"].status, "not-checked");
});

test("runDeepAudit handles TLS failure metadata, missing mail domains, and fetchers without probes", async () => {
  const failedTlsDeps = mockDependencies({
    inspectTls: async () => ({
      certificate: { ok: false, failure: "timeout" },
      configuration: { ok: false, failure: "timeout" },
    }),
  });
  const failedTls = await runDeepAudit(deepAuditArgs({ dependencies: failedTlsDeps }));
  assertDeepShape(failedTls);
  let byId = Object.fromEntries(failedTls.checks.map((check) => [check.id, check]));
  assert.equal(byId["tls-certificate"].status, "not-checked");
  assert.equal(byId["tls-configuration"].status, "not-checked");
  assert.ok(byId["tls-certificate"].evidence.some((item) => /timed out/i.test(item)));

  // Real dns-checks behavior with an underivable mail domain: all three DNS checks fail closed.
  const noMailDeps = mockDependencies({ mailDomain: null });
  delete noMailDeps.collectDnsChecks;
  const noMail = await runDeepAudit(deepAuditArgs({ dependencies: noMailDeps }));
  assertDeepShape(noMail);
  assert.equal(noMail.mailDomain, null);
  byId = Object.fromEntries(noMail.checks.map((check) => [check.id, check]));
  for (const id of ["spf", "dmarc", "caa"]) {
    assert.equal(byId[id].status, "not-checked", id);
    assert.match(byId[id].summary, /registrable mail domain/i, id);
  }

  // A fetcher without fetchProbe never calls the exposure collector; probes become not-checked.
  const noProbeDeps = mockDependencies();
  const noProbe = await runDeepAudit(
    deepAuditArgs({ dependencies: noProbeDeps, guarded: {} }),
  );
  assertDeepShape(noProbe);
  assert.equal(noProbeDeps.calls.exposure.length, 0);
  byId = Object.fromEntries(noProbe.checks.map((check) => [check.id, check]));
  assert.equal(byId["exposed-files"].status, "not-checked");
  assert.equal(byId["security-txt"].status, "not-checked");
  assert.equal(byId["directory-listing"].status, "not-checked");
});

test("directory-listing merges the main-page signal with fixed subdirectory probes", async () => {
  async function directoryFor({ root, subdirs }) {
    const deps = mockDependencies({ root, subdirs });
    const result = await runDeepAudit(deepAuditArgs({ dependencies: deps }));
    assertDeepShape(result);
    return result.checks.find((check) => check.id === "directory-listing");
  }

  const rootListingClean = await directoryFor({ root: "listing", subdirs: "clean" });
  assert.equal(rootListingClean.status, "action");
  assert.equal(rootListingClean.severity, "high");
  assert.equal(rootListingClean.outcome, "directory-listing-root");
  assert.ok(rootListingClean.evidence.some((item) => item.includes("main page")));

  const rootListingHit = await directoryFor({ root: "listing", subdirs: "hit" });
  assert.equal(rootListingHit.status, "action");
  assert.equal(rootListingHit.severity, "high");
  assert.ok(rootListingHit.evidence.some((item) => item.includes("/uploads/")));

  const subdirHit = await directoryFor({ root: "clean", subdirs: "hit" });
  assert.equal(subdirHit.status, "action");
  assert.equal(subdirHit.severity, "medium");
  assert.equal(subdirHit.outcome, "directory-listing-subdirectory");
  assert.ok(subdirHit.evidence.some((item) => item.includes("/uploads/")));
  assert.ok(subdirHit.evidence.some((item) => item.includes("main page")));

  const clean = await directoryFor({ root: "clean", subdirs: "clean" });
  assert.equal(clean.status, "good");
  assert.equal(clean.outcome, "directory-listing-none");
  assert.ok(clean.evidence.some((item) => item.includes("/uploads/")));
  assert.ok(clean.evidence.some((item) => item.includes("main page")));
  assert.match(clean.summary, /main page/i);

  const partial = await directoryFor({ root: "clean", subdirs: "partial" });
  assert.equal(partial.status, "neutral");
  assert.equal(partial.outcome, "directory-subdirs-partial");
  assert.ok(partial.evidence.some((item) => item.includes("/uploads/")));

  const failed = await directoryFor({ root: "clean", subdirs: "failed" });
  assert.equal(failed.status, "not-checked");
  assert.equal(failed.outcome, "directory-subdirs-not-checked");
  assert.ok(failed.evidence.some((item) => item.includes("main page")));

  const unknownHit = await directoryFor({ root: "unknown", subdirs: "hit" });
  assert.equal(unknownHit.status, "action");
  assert.equal(unknownHit.severity, "medium");
  assert.ok(unknownHit.evidence.some((item) => item.includes("/uploads/")));
  assert.ok(unknownHit.evidence.some((item) => /not available/.test(item)));

  const unknownClean = await directoryFor({ root: "unknown", subdirs: "clean" });
  assert.equal(unknownClean.status, "good");
  assert.equal(unknownClean.outcome, "directory-subdirs-clean");
  assert.ok(unknownClean.evidence.some((item) => /not available/.test(item)));

  const unknownFailed = await directoryFor({ root: "unknown", subdirs: "failed" });
  assert.equal(unknownFailed.status, "not-checked");
  assert.equal(unknownFailed.outcome, "directory-subdirs-not-checked");
});

test("runDeepAudit propagates the shared TARGET_TIMEOUT deadline error", async () => {
  const exposureTimeout = mockDependencies({
    collectExposureChecks: async () => {
      throw new ScanError("TARGET_TIMEOUT");
    },
  });
  await assert.rejects(
    runDeepAudit(deepAuditArgs({ dependencies: exposureTimeout })),
    (error) => error instanceof ScanError && error.code === "TARGET_TIMEOUT",
  );

  const tlsTimeout = mockDependencies({
    inspectTls: async () => {
      throw new ScanError("TARGET_TIMEOUT");
    },
  });
  await assert.rejects(
    runDeepAudit(deepAuditArgs({ dependencies: tlsTimeout })),
    (error) => error instanceof ScanError && error.code === "TARGET_TIMEOUT",
  );
});

test("fallbackDeepAudit returns 13 bounded not-checked checks for unexpected orchestration failures", () => {
  const fallback = fallbackDeepAudit();
  assertDeepShape(fallback);
  assert.equal(fallback.mailDomain, null);
  assert.equal(fallback.checks.every((check) => check.status === "not-checked"), true);
  for (const check of fallback.checks) {
    assert.equal(check.outcome, check.id === "directory-listing" ? "directory-subdirs-not-checked" : `${check.id}-not-checked`);
  }
  const result = buildAuditResult({
    baseline: makeBaseline(),
    deepChecks: fallback.checks,
    mailDomain: fallback.mailDomain,
  });
  assert.equal(result.checks.length, 25);
  assert.equal(result.summary.notChecked, 13);
  assert.equal(result.summary.passed, 12);
  assert.equal(result.summary.total, 25);
  assert.equal(result.needsAttention, false);
  for (const check of result.checks) assertBoundedEvidence(check);
});
