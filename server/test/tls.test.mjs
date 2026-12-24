import assert from "node:assert/strict";
import test from "node:test";

import { DEFAULT_CONFIG } from "../src/config.js";
import { isPublicAddress } from "../src/ip-rules.js";
import { evaluateTlsChecks, inspectTls } from "../src/tls.js";

const DAY = 86_400_000;
const NOW = 1_800_000_000_000;
const PUBLIC_ANSWERS = [{ address: "93.184.216.34", family: 4 }];

function certMetadata(overrides = {}) {
  return {
    ok: true,
    subject: "CN=example.test",
    issuer: "CN=Example CA",
    validTo: new Date(NOW + 90 * DAY).toISOString(),
    keyType: "rsa",
    keyBits: 2048,
    ...overrides,
  };
}

function tlsMetadata(certificate = certMetadata(), configuration = {}) {
  return {
    certificate,
    configuration: {
      ok: true,
      highestProtocol: "TLSv1.3",
      highestCipher: "TLS_AES_256_GCM_SHA384",
      tls12Cipher: "ECDHE-RSA-AES256-GCM-SHA384",
      ...configuration,
    },
  };
}

function checksById(metadata, now = NOW) {
  return Object.fromEntries(
    evaluateTlsChecks(metadata, now).map((check) => [check.id, check]),
  );
}

function assertBoundedEvidence(check) {
  assert.ok(Array.isArray(check.evidence));
  assert.ok(check.evidence.length >= 1 && check.evidence.length <= 6, check.id);
  for (const item of check.evidence) {
    assert.equal(typeof item, "string");
    assert.ok(item.length > 0 && item.length <= 280, `${check.id}: ${item.length}`);
    assert.equal(/[\u0000-\u001f\u007f]/.test(item), false);
  }
}

test("certificate evaluation covers expiry thresholds, expired certs, RSA size, and EC keys", () => {
  const good = checksById(tlsMetadata())["tls-certificate"];
  assert.equal(good.status, "good");
  assert.equal(good.outcome, "tls-certificate-valid");
  assert.ok(good.evidence.some((item) => item.includes("CN=example.test")));
  assert.ok(good.evidence.some((item) => item.includes("CN=Example CA")));
  assert.ok(good.evidence.some((item) => item.includes("2048")));

  const eightDays = checksById(tlsMetadata(certMetadata({ validTo: new Date(NOW + 8 * DAY).toISOString() })));
  assert.equal(eightDays["tls-certificate"].status, "action");
  assert.equal(eightDays["tls-certificate"].severity, "medium");
  assert.equal(eightDays["tls-certificate"].outcome, "tls-certificate-expiring");

  const thirtyOneDays = checksById(tlsMetadata(certMetadata({ validTo: new Date(NOW + 31 * DAY).toISOString() })));
  assert.equal(thirtyOneDays["tls-certificate"].status, "good");

  const twentyNine = checksById(tlsMetadata(certMetadata({ validTo: new Date(NOW + 29 * DAY).toISOString() })));
  assert.equal(twentyNine["tls-certificate"].status, "action");
  assert.equal(twentyNine["tls-certificate"].severity, "medium");
  assert.equal(twentyNine["tls-certificate"].outcome, "tls-certificate-expiring");

  const sixDays = checksById(tlsMetadata(certMetadata({ validTo: new Date(NOW + 6 * DAY).toISOString() })));
  assert.equal(sixDays["tls-certificate"].status, "action");
  assert.equal(sixDays["tls-certificate"].severity, "high");
  assert.equal(sixDays["tls-certificate"].outcome, "tls-certificate-expiring");

  const expired = checksById(tlsMetadata(certMetadata({ validTo: new Date(NOW - DAY).toISOString() })));
  assert.equal(expired["tls-certificate"].status, "action");
  assert.equal(expired["tls-certificate"].severity, "high");

  const weakRsa = checksById(tlsMetadata(certMetadata({ keyBits: 1024 })));
  assert.equal(weakRsa["tls-certificate"].status, "action");
  assert.equal(weakRsa["tls-certificate"].severity, "high");
  assert.equal(weakRsa["tls-certificate"].outcome, "tls-key-weak");

  const rsa2048 = checksById(tlsMetadata(certMetadata({ keyBits: 2048 })));
  assert.equal(rsa2048["tls-certificate"].status, "good");

  const ec = checksById(tlsMetadata(certMetadata({ keyType: "ec", keyBits: 256 })));
  assert.equal(ec["tls-certificate"].status, "good");
  assert.ok(ec["tls-certificate"].evidence.some((item) => item.includes("256")));
});

test("certificate evaluation fails closed when metadata is unavailable", () => {
  for (const failure of ["timeout", "blocked", "tls-failed", "no-certificate"]) {
    const checks = checksById({
      certificate: { ok: false, failure },
      configuration: { ok: false, failure },
    });
    assert.equal(checks["tls-certificate"].status, "not-checked", failure);
    assert.equal(checks["tls-configuration"].status, "not-checked", failure);
    assertBoundedEvidence(checks["tls-certificate"]);
    assertBoundedEvidence(checks["tls-configuration"]);
  }
  const unknown = checksById({});
  assert.equal(unknown["tls-certificate"].status, "not-checked");
  assert.equal(unknown["tls-configuration"].status, "not-checked");
});

test("TLS configuration maps TLS 1.3, TLS 1.2 AEAD, TLS 1.2 non-AEAD, and failures", () => {
  const tls13 = checksById(tlsMetadata())["tls-configuration"];
  assert.equal(tls13.status, "good");
  assert.equal(tls13.outcome, "tls13-supported");
  assert.ok(tls13.evidence.some((item) => item.includes("TLSv1.3")));

  const tls12Aead = checksById(
    tlsMetadata(certMetadata(), {
      highestProtocol: "TLSv1.2",
      highestCipher: "ECDHE-RSA-AES256-GCM-SHA384",
      tls12Cipher: "ECDHE-RSA-AES256-GCM-SHA384",
    }),
  )["tls-configuration"];
  assert.equal(tls12Aead.status, "neutral");
  assert.equal(tls12Aead.outcome, "tls12-aead-only");
  assert.match(tls12Aead.summary, /TLS 1\.3/);

  const chacha = checksById(
    tlsMetadata(certMetadata(), {
      highestProtocol: "TLSv1.2",
      highestCipher: "ECDHE-ECDSA-CHACHA20-POLY1305-SHA256",
      tls12Cipher: "ECDHE-ECDSA-CHACHA20-POLY1305-SHA256",
    }),
  )["tls-configuration"];
  assert.equal(chacha.status, "neutral");

  for (const cipher of ["ECDHE-RSA-AES256-SHA384", "AES128-SHA", "ECDHE-RSA-AES256-CCM-SHA256"]) {
    const check = checksById(
      tlsMetadata(certMetadata(), {
        highestProtocol: "TLSv1.2",
        highestCipher: cipher,
        tls12Cipher: cipher,
      }),
    )["tls-configuration"];
    if (cipher.includes("CCM")) {
      assert.equal(check.status, "neutral", cipher);
    } else {
      assert.equal(check.status, "action", cipher);
      assert.equal(check.severity, "medium", cipher);
      assert.equal(check.outcome, "tls12-non-aead-cipher", cipher);
    }
  }

  const failed = checksById({
    certificate: { ok: false, failure: "timeout" },
    configuration: { ok: false, failure: "timeout" },
  })["tls-configuration"];
  assert.equal(failed.status, "not-checked");
  assert.equal(failed.outcome, "tls-configuration-not-checked");
});

test("evaluateTlsChecks keeps evidence bounded and sanitizes certificate fields", () => {
  const checks = checksById(
    tlsMetadata(
      certMetadata({
        subject: `CN=${"s".repeat(300)}\u0000evil`,
        issuer: `CN=${"i".repeat(300)}\u0000bad`,
      }),
    ),
  );
  for (const check of Object.values(checks)) assertBoundedEvidence(check);
});

test("inspectTls blocks non-public DNS answers before connecting", async () => {
  let calls = 0;
  const meta = await inspectTls({
    hostname: "example.test",
    config: { ...DEFAULT_CONFIG, requestTimeoutMs: 200 },
    deadlineAt: Date.now() + 2000,
    resolve: async () => [{ address: "127.0.0.1", family: 4 }],
    classifyAddress: isPublicAddress,
    connectTls: async () => {
      calls += 1;
      throw new Error("should not connect");
    },
  });
  assert.equal(calls, 0);
  assert.equal(meta.certificate.ok, false);
  assert.equal(meta.certificate.failure, "blocked");
  assert.equal(meta.configuration.ok, false);
  assert.equal(meta.configuration.failure, "blocked");

  const mixed = await inspectTls({
    hostname: "example.test",
    config: DEFAULT_CONFIG,
    deadlineAt: Date.now() + 2000,
    resolve: async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "10.0.0.1", family: 4 },
    ],
    classifyAddress: isPublicAddress,
    connectTls: async () => {
      calls += 1;
      return null;
    },
  });
  assert.equal(calls, 0);
  assert.equal(mixed.certificate.failure, "blocked");
});

test("inspectTls pins a validated address, verifies TLS, and runs a TLS 1.2 cipher probe", async () => {
  const calls = [];
  const connectTls = async (options) => {
    calls.push(options);
    if (options.maxVersion === "TLSv1.2") {
      return {
        protocol: "TLSv1.2",
        cipher: { name: "ECDHE-RSA-AES256-GCM-SHA384", version: "TLSv1.2" },
        certificate: {
          subject: "CN=example.test",
          issuer: "CN=Example CA",
          validTo: new Date(NOW + 90 * DAY).toISOString(),
          keyType: "rsa",
          keyBits: 2048,
        },
      };
    }
    return {
      protocol: "TLSv1.3",
      cipher: { name: "TLS_AES_256_GCM_SHA384", version: "TLSv1.3" },
      certificate: {
        subject: "CN=example.test",
        issuer: "CN=Example CA",
        validTo: new Date(NOW + 90 * DAY).toISOString(),
        keyType: "rsa",
        keyBits: 2048,
      },
    };
  };
  const meta = await inspectTls({
    hostname: "example.test",
    config: { ...DEFAULT_CONFIG, requestTimeoutMs: 500 },
    deadlineAt: Date.now() + 2000,
    resolve: async () => PUBLIC_ANSWERS,
    classifyAddress: isPublicAddress,
    connectTls,
    now: () => NOW,
  });
  assert.equal(calls.length, 2);
  for (const call of calls) {
    assert.equal(call.address, "93.184.216.34");
    assert.equal(call.family, 4);
    assert.equal(call.hostname, "example.test");
    assert.equal(call.minVersion, "TLSv1.2");
    assert.ok(call.signal instanceof AbortSignal);
  }
  assert.equal(calls[0].maxVersion, undefined);
  assert.equal(calls[1].maxVersion, "TLSv1.2");
  assert.equal(meta.certificate.ok, true);
  assert.equal(meta.certificate.subject, "CN=example.test");
  assert.equal(meta.certificate.issuer, "CN=Example CA");
  assert.equal(meta.certificate.daysRemaining, 90);
  assert.equal(meta.certificate.keyType, "rsa");
  assert.equal(meta.certificate.keyBits, 2048);
  assert.equal(meta.certificate.protocol, "TLSv1.3");
  assert.equal(meta.certificate.cipher, "TLS_AES_256_GCM_SHA384");
  assert.equal(meta.configuration.ok, true);
  assert.equal(meta.configuration.highestProtocol, "TLSv1.3");
  assert.equal(meta.configuration.highestCipher, "TLS_AES_256_GCM_SHA384");
  assert.equal(meta.configuration.tls12Cipher, "ECDHE-RSA-AES256-GCM-SHA384");

  const checks = checksById(meta, NOW);
  assert.equal(checks["tls-certificate"].status, "good");
  assert.equal(checks["tls-configuration"].status, "good");
});

test("inspectTls negotiates TLS 1.2 only once and maps weak ciphers to medium", async () => {
  const calls = [];
  const meta = await inspectTls({
    hostname: "example.test",
    config: { ...DEFAULT_CONFIG, requestTimeoutMs: 500 },
    deadlineAt: Date.now() + 2000,
    resolve: async () => PUBLIC_ANSWERS,
    classifyAddress: isPublicAddress,
    connectTls: async (options) => {
      calls.push(options);
      return {
        protocol: "TLSv1.2",
        cipher: { name: "ECDHE-RSA-AES256-SHA384", version: "TLSv1.2" },
        certificate: {
          subject: "CN=example.test",
          issuer: "CN=Example CA",
          validTo: new Date(NOW + 90 * DAY).toISOString(),
          keyType: "rsa",
          keyBits: 2048,
        },
      };
    },
    now: () => NOW,
  });
  assert.equal(calls.length, 1);
  assert.equal(meta.configuration.ok, true);
  assert.equal(meta.configuration.highestProtocol, "TLSv1.2");
  assert.equal(meta.configuration.tls12Cipher, "ECDHE-RSA-AES256-SHA384");
  const checks = checksById(meta, NOW);
  assert.equal(checks["tls-configuration"].status, "action");
  assert.equal(checks["tls-configuration"].severity, "medium");
});

test("inspectTls times out mocked connectors, aborts them, and avoids leaking error messages", async () => {
  let observedSignal = null;
  const started = Date.now();
  const timedOut = await inspectTls({
    hostname: "example.test",
    config: { ...DEFAULT_CONFIG, requestTimeoutMs: 40 },
    deadlineAt: Date.now() + 5000,
    resolve: async () => PUBLIC_ANSWERS,
    classifyAddress: isPublicAddress,
    connectTls: ({ signal }) => {
      observedSignal = signal;
      return new Promise(() => {});
    },
  });
  assert.ok(Date.now() - started < 1000);
  assert.equal(timedOut.certificate.ok, false);
  assert.equal(timedOut.certificate.failure, "timeout");
  assert.equal(timedOut.configuration.failure, "timeout");
  assert.equal(observedSignal.aborted, true);
  assertBoundedEvidence(checksById(timedOut)["tls-certificate"]);

  const failed = await inspectTls({
    hostname: "example.test",
    config: { ...DEFAULT_CONFIG, requestTimeoutMs: 200 },
    deadlineAt: Date.now() + 2000,
    resolve: async () => PUBLIC_ANSWERS,
    classifyAddress: isPublicAddress,
    connectTls: async () => {
      const error = new Error("secret internal resolver address 10.1.2.3");
      error.code = "ECONNREFUSED";
      throw error;
    },
  });
  assert.equal(failed.certificate.ok, false);
  assert.equal(failed.certificate.failure, "tls-failed");
  const checks = checksById(failed);
  for (const check of Object.values(checks)) {
    assertBoundedEvidence(check);
    assert.ok(check.evidence.every((item) => !item.includes("secret") && !item.includes("10.1.2.3")));
  }

  const unresolved = await inspectTls({
    hostname: "example.test",
    config: { ...DEFAULT_CONFIG, requestTimeoutMs: 200 },
    deadlineAt: Date.now() + 2000,
    resolve: async () => {
      throw new Error("getaddrinfo ENOTFOUND example.test");
    },
    classifyAddress: isPublicAddress,
    connectTls: async () => {
      throw new Error("should not connect");
    },
  });
  assert.equal(unresolved.certificate.ok, false);
  assert.equal(unresolved.certificate.failure, "unreachable");
});

test("inspectTls fails fast when the scan deadline has already passed", async () => {
  let called = false;
  const meta = await inspectTls({
    hostname: "example.test",
    config: DEFAULT_CONFIG,
    deadlineAt: Date.now() - 1,
    resolve: async () => PUBLIC_ANSWERS,
    classifyAddress: isPublicAddress,
    connectTls: async () => {
      called = true;
      return null;
    },
  });
  assert.equal(called, false);
  assert.equal(meta.certificate.ok, false);
  assert.equal(meta.configuration.ok, false);
});
