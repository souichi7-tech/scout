import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";

import { pinnedLookup } from "./fetch.js";
import { isPublicAddress } from "./ip-rules.js";

const DAY_MS = 86_400_000;
const MAX_EVIDENCE = 6;
const MAX_EVIDENCE_LENGTH = 280;

function cleanField(value, max = 120) {
  const text = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

function clipEvidence(value) {
  const text = cleanField(value, MAX_EVIDENCE_LENGTH);
  return text;
}

function finalizeEvidence(items) {
  const cleaned = [];
  for (const item of items) {
    const text = clipEvidence(item);
    if (text) cleaned.push(text);
    if (cleaned.length >= MAX_EVIDENCE) break;
  }
  return cleaned;
}

function normalizeDate(value) {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value === "number" && Number.isFinite(value)) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  if (typeof value === "string" && value.trim()) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  return null;
}

function cipherName(cipher) {
  if (typeof cipher === "string") return cleanField(cipher, 120);
  if (cipher && typeof cipher === "object") {
    return cleanField(cipher.standardName || cipher.name || "", 120);
  }
  return "";
}

function failureEvidence(failure) {
  if (failure === "timeout") return "The TLS handshake timed out.";
  if (failure === "blocked") {
    return "The hostname resolved to a non-public address, so no TLS connection was made.";
  }
  if (failure === "no-certificate") return "No certificate was presented during the TLS handshake.";
  if (failure === "unreachable") return "The hostname could not be resolved for a TLS connection.";
  return "A verified TLS connection could not be established.";
}

function notCheckedTls(id, outcome, summary, evidence) {
  return {
    id,
    status: "not-checked",
    outcome,
    summary,
    recommendation: "No action taken for this check.",
    evidence: finalizeEvidence(Array.isArray(evidence) ? evidence : [evidence]),
  };
}

function evaluateCertificate(certificate, nowMs) {
  if (!certificate || certificate.ok !== true) {
    return notCheckedTls(
      "tls-certificate",
      "tls-certificate-not-checked",
      "The TLS certificate could not be inspected.",
      failureEvidence(certificate?.failure),
    );
  }
  const validTo = normalizeDate(certificate.validTo);
  if (!validTo) {
    return notCheckedTls(
      "tls-certificate",
      "tls-certificate-not-checked",
      "The TLS certificate expiry could not be read.",
      "The certificate expiry date could not be read from the TLS handshake.",
    );
  }
  const daysRemaining = Math.floor((validTo.getTime() - nowMs) / DAY_MS);
  const subject = cleanField(certificate.subject, 120);
  const issuer = cleanField(certificate.issuer, 120);
  const keyType = cleanField(certificate.keyType, 30) || "unknown";
  const keyBits =
    typeof certificate.keyBits === "number" && Number.isFinite(certificate.keyBits)
      ? certificate.keyBits
      : null;
  const evidence = [];
  if (subject) evidence.push(`Subject: ${subject}`);
  if (issuer) evidence.push(`Issuer: ${issuer}`);
  evidence.push(
    `Valid until ${validTo.toISOString()} (${daysRemaining} day${daysRemaining === 1 ? "" : "s"} remaining).`,
  );
  evidence.push(`Public key: ${keyType}${keyBits !== null ? ` ${keyBits}-bit` : ""}.`);
  const weakRsa = /^rsa/i.test(keyType) && keyBits !== null && keyBits < 2048;
  const dayLabel = Math.abs(daysRemaining) === 1 ? "day" : "days";

  if (daysRemaining <= 7) {
    evidence.push("Certificate expiry is within 7 days.");
    return {
      id: "tls-certificate",
      status: "action",
      severity: "high",
      outcome: "tls-certificate-expiring",
      summary:
        daysRemaining < 0
          ? "The TLS certificate has expired."
          : `The TLS certificate expires in ${daysRemaining} ${dayLabel}.`,
      recommendation: "Renew or replace the certificate before it expires.",
      evidence: finalizeEvidence(evidence),
    };
  }
  if (weakRsa) {
    evidence.push("RSA keys should be at least 2048 bits.");
    return {
      id: "tls-certificate",
      status: "action",
      severity: "high",
      outcome: "tls-key-weak",
      summary: `The TLS certificate uses a ${keyBits}-bit RSA key, which is below 2048 bits.`,
      recommendation: "Replace the certificate with an RSA key of at least 2048 bits or an ECDSA key.",
      evidence: finalizeEvidence(evidence),
    };
  }
  if (daysRemaining <= 30) {
    evidence.push("Certificate expiry is within 30 days.");
    return {
      id: "tls-certificate",
      status: "action",
      severity: "medium",
      outcome: "tls-certificate-expiring",
      summary: `The TLS certificate expires in ${daysRemaining} ${dayLabel}.`,
      recommendation: "Renew or replace the certificate before it expires.",
      evidence: finalizeEvidence(evidence),
    };
  }
  return {
    id: "tls-certificate",
    status: "good",
    outcome: "tls-certificate-valid",
    summary: `The TLS certificate is valid for ${daysRemaining} more days.`,
    recommendation: "No action needed for this check.",
    evidence: finalizeEvidence(evidence),
  };
}

function evaluateConfiguration(configuration) {
  if (!configuration || configuration.ok !== true) {
    return notCheckedTls(
      "tls-configuration",
      "tls-configuration-not-checked",
      "The TLS protocol and cipher suite could not be inspected.",
      failureEvidence(configuration?.failure),
    );
  }
  const protocol = cleanField(configuration.highestProtocol, 40);
  const highestCipher = cleanField(configuration.highestCipher, 120);
  const tls12Cipher = cleanField(configuration.tls12Cipher, 120);
  if (/TLSv1\.3/i.test(protocol)) {
    const evidence = [
      `Negotiated ${protocol}${highestCipher ? ` with ${highestCipher}` : ""}.`,
    ];
    if (tls12Cipher) evidence.push(`A TLS 1.2 handshake also succeeded with ${tls12Cipher}.`);
    else evidence.push("TLS 1.2 was not offered; this is acceptable when TLS 1.3 works.");
    return {
      id: "tls-configuration",
      status: "good",
      outcome: "tls13-supported",
      summary: "The site negotiates TLS 1.3.",
      recommendation: "No action needed for this check.",
      evidence: finalizeEvidence(evidence),
    };
  }
  if (/TLSv1\.2/i.test(protocol)) {
    const cipher = tls12Cipher || highestCipher;
    if (!cipher) {
      return notCheckedTls(
        "tls-configuration",
        "tls-configuration-not-checked",
        "The negotiated TLS 1.2 cipher suite could not be determined.",
        "The negotiated cipher suite could not be determined.",
      );
    }
    const isAead = /GCM|CHACHA20|POLY1305|CCM/i.test(cipher);
    if (isAead) {
      return {
        id: "tls-configuration",
        status: "neutral",
        outcome: "tls12-aead-only",
        summary: "TLS 1.2 works with an AEAD cipher; TLS 1.3 was not offered.",
        recommendation: "Enable TLS 1.3 where supported for stronger, simpler encryption.",
        evidence: finalizeEvidence([
          `Negotiated ${protocol} with ${cipher}.`,
          "The cipher suite uses an AEAD mode (GCM, ChaCha20-Poly1305, or CCM).",
          "TLS 1.3 was not negotiated.",
        ]),
      };
    }
    return {
      id: "tls-configuration",
      status: "action",
      severity: "medium",
      outcome: "tls12-non-aead-cipher",
      summary: "TLS 1.2 negotiates a non-AEAD cipher suite.",
      recommendation:
        "Enable TLS 1.3 and prefer AEAD cipher suites such as AES-GCM or ChaCha20-Poly1305.",
      evidence: finalizeEvidence([
        `Negotiated ${protocol} with ${cipher}.`,
        "This cipher does not use an AEAD mode such as GCM or ChaCha20-Poly1305.",
        "TLS 1.3 was not offered.",
      ]),
    };
  }
  return notCheckedTls(
    "tls-configuration",
    "tls-configuration-not-checked",
    "The negotiated TLS protocol was not recognized.",
    "The negotiated TLS protocol was not recognized.",
  );
}

export function evaluateTlsChecks(metadata, now = Date.now) {
  const nowMs =
    typeof now === "function" ? Number(now()) : Number.isFinite(now) ? Number(now) : Date.now();
  return [
    evaluateCertificate(metadata?.certificate, nowMs),
    evaluateConfiguration(metadata?.configuration),
  ];
}

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(Object.assign(new Error("TLS operation timed out"), { code: "ETIMEDOUT" }));
    }, Math.max(1, ms));
    Promise.resolve(promise).then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

async function defaultResolve(hostname) {
  return dns.lookup(hostname, { all: true, verbatim: true });
}

function defaultConnectTls({ hostname, address, family, timeoutMs, minVersion, maxVersion, signal }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let socket = null;
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      try {
        socket?.destroy();
      } catch {
        // Best-effort socket cleanup.
      }
    };
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      callback(value);
    };
    const fail = (error) => finish(reject, error);
    const onAbort = () => fail(Object.assign(new Error("TLS handshake aborted"), { code: "ABORT_ERR" }));
    const timer = setTimeout(
      () => fail(Object.assign(new Error("TLS handshake timed out"), { code: "ETIMEDOUT" })),
      Math.max(1, timeoutMs),
    );
    if (signal?.aborted) {
      onAbort();
      return;
    }
    try {
      socket = tls.connect({
        host: hostname,
        port: 443,
        servername: hostname,
        lookup: pinnedLookup(address, family),
        rejectUnauthorized: true,
        minVersion,
        maxVersion,
        agent: false,
      });
    } catch (error) {
      fail(error);
      return;
    }
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => {
      try {
        const x509 = socket.getPeerX509Certificate?.();
        if (!x509) {
          fail(Object.assign(new Error("No peer certificate"), { code: "NO_CERT" }));
          return;
        }
        const publicKey = x509.publicKey;
        const details = publicKey?.asymmetricKeyDetails || {};
        let keyBits = typeof details.modulusLength === "number" ? details.modulusLength : null;
        if (keyBits === null && typeof details.namedCurve === "string") {
          const curveBits = {
            prime256v1: 256,
            "P-256": 256,
            secp384r1: 384,
            "P-384": 384,
            secp521r1: 521,
            "P-521": 521,
          }[details.namedCurve];
          if (curveBits) keyBits = curveBits;
        }
        const cipher = socket.getCipher();
        finish(resolve, {
          protocol: socket.getProtocol(),
          cipher: {
            name: cipher?.standardName || cipher?.name || "",
            version: cipher?.version || "",
          },
          certificate: {
            subject: x509.subject,
            issuer: x509.issuer,
            validTo: x509.validToDate ? x509.validToDate.toISOString() : x509.validTo,
            keyType: publicKey?.asymmetricKeyType || "",
            keyBits,
          },
        });
      } catch (error) {
        fail(error);
      }
    });
    socket.once("error", fail);
    socket.setTimeout(Math.max(1, timeoutMs), () =>
      fail(Object.assign(new Error("TLS handshake timed out"), { code: "ETIMEDOUT" })),
    );
  });
}

function classifyConnectError(error) {
  if (
    error?.code === "ETIMEDOUT" ||
    error?.code === "ABORT_ERR" ||
    error?.name === "TLSHandshakeTimeout"
  ) {
    return "timeout";
  }
  return "tls-failed";
}

async function runHandshake(
  connectTls,
  { hostname, pinned, deadlineAt, minVersion, maxVersion },
) {
  const remaining = deadlineAt - Date.now();
  if (!Number.isFinite(remaining) || remaining <= 0) return { ok: false, failure: "timeout" };
  const budget = Math.max(1, remaining);
  const controller = new AbortController();
  let timer;
  const timeoutPromise = new Promise((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve({ ok: false, failure: "timeout" });
    }, budget);
  });
  const connectPromise = Promise.resolve()
    .then(() =>
      connectTls({
        hostname,
        address: pinned.address,
        family: pinned.family,
        timeoutMs: budget,
        minVersion,
        maxVersion,
        signal: controller.signal,
      }),
    )
    .then(
      (value) => ({ ok: true, value }),
      (error) => ({ ok: false, failure: classifyConnectError(error) }),
    );
  const result = await Promise.race([connectPromise, timeoutPromise]);
  clearTimeout(timer);
  if (!result.ok) return result;
  if (
    !result.value ||
    typeof result.value !== "object" ||
    typeof result.value.protocol !== "string" ||
    !result.value.protocol.trim()
  ) {
    return { ok: false, failure: "tls-failed" };
  }
  return result;
}

function buildCertificateMetadata(certificate, protocol, cipher, nowMs) {
  if (!certificate || typeof certificate !== "object") {
    return { ok: false, failure: "no-certificate" };
  }
  const validTo = normalizeDate(certificate.validTo);
  if (!validTo) return { ok: false, failure: "no-certificate" };
  const keyBits =
    typeof certificate.keyBits === "number" && Number.isFinite(certificate.keyBits)
      ? certificate.keyBits
      : null;
  return {
    ok: true,
    subject: cleanField(certificate.subject, 200),
    issuer: cleanField(certificate.issuer, 200),
    validTo: validTo.toISOString(),
    daysRemaining: Math.floor((validTo.getTime() - nowMs) / DAY_MS),
    keyType: cleanField(certificate.keyType, 30).toLowerCase(),
    keyBits,
    protocol,
    cipher,
  };
}

export async function inspectTls({
  hostname,
  config,
  deadlineAt,
  resolve = defaultResolve,
  classifyAddress = isPublicAddress,
  connectTls = defaultConnectTls,
  now = Date.now,
}) {
  const failureMeta = (failure) => ({
    certificate: { ok: false, failure },
    configuration: { ok: false, failure },
  });
  const timeoutMs =
    Number.isFinite(config?.requestTimeoutMs) && config.requestTimeoutMs > 0
      ? config.requestTimeoutMs
      : 5000;
  const started = Date.now();
  const scanDeadline = Number.isFinite(deadlineAt) ? deadlineAt : started + timeoutMs;
  if (scanDeadline <= started) return failureMeta("timeout");
  if (!hostname || typeof hostname !== "string") return failureMeta("unreachable");
  const opDeadline = Math.min(scanDeadline, started + timeoutMs);
  const resolveBudget = opDeadline - Date.now();
  let answers;
  try {
    answers = await withTimeout(
      Promise.resolve().then(() => resolve(hostname)),
      Math.max(1, resolveBudget),
    );
  } catch (error) {
    return failureMeta(error?.code === "ETIMEDOUT" ? "timeout" : "unreachable");
  }
  if (!Array.isArray(answers)) answers = answers ? [answers] : [];
  if (answers.length === 0) return failureMeta("unreachable");
  const validated = [];
  for (const entry of answers) {
    const address = typeof entry === "string" ? entry : entry?.address;
    const family = typeof address === "string" ? net.isIP(address) : 0;
    if ((family !== 4 && family !== 6) || !classifyAddress(address)) {
      return failureMeta("blocked");
    }
    validated.push({ address, family });
  }
  const pinned = validated[0];
  const first = await runHandshake(connectTls, {
    hostname,
    pinned,
    deadlineAt: opDeadline,
    minVersion: "TLSv1.2",
    maxVersion: undefined,
  });
  if (!first.ok) return failureMeta(first.failure);
  const protocol = cleanField(first.value.protocol, 40);
  const cipher = cipherName(first.value.cipher);
  const nowMs = typeof now === "function" ? Number(now()) : Number.isFinite(now) ? Number(now) : Date.now();
  const certificate = buildCertificateMetadata(first.value.certificate, protocol, cipher, nowMs);
  let configuration;
  if (/TLSv1\.3/i.test(protocol)) {
    let tls12Cipher = null;
    const second = await runHandshake(connectTls, {
      hostname,
      pinned,
      deadlineAt: opDeadline,
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.2",
    });
    if (second.ok) {
      const secondCipher = cipherName(second.value.cipher);
      if (secondCipher) tls12Cipher = secondCipher;
    }
    configuration = {
      ok: true,
      highestProtocol: protocol,
      highestCipher: cipher,
      tls12Cipher,
    };
  } else if (/TLSv1\.2/i.test(protocol)) {
    configuration = {
      ok: true,
      highestProtocol: protocol,
      highestCipher: cipher,
      tls12Cipher: cipher || null,
    };
  } else {
    configuration = { ok: false, failure: "tls-failed" };
  }
  return { certificate, configuration };
}
