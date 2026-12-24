import dns from "node:dns";
import { getDomain } from "tldts";

const ABSENCE_CODES = new Set(["ENODATA", "ENOTFOUND", "ENONAME"]);
const MAX_EVIDENCE = 6;
const MAX_EVIDENCE_LENGTH = 280;

function cleanText(value) {
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function clip(value, max = MAX_EVIDENCE_LENGTH) {
  const text = cleanText(value);
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

function finalizeEvidence(items) {
  const cleaned = [];
  for (const item of items) {
    const text = clip(item);
    if (text) cleaned.push(text);
    if (cleaned.length >= MAX_EVIDENCE) break;
  }
  return cleaned;
}

function notChecked(id, outcome, summary, recommendation, evidence) {
  return {
    id,
    status: "not-checked",
    outcome,
    summary,
    recommendation,
    evidence: finalizeEvidence(Array.isArray(evidence) ? evidence : [evidence]),
  };
}

function actionCheck(id, severity, outcome, summary, recommendation, evidence) {
  return {
    id,
    status: "action",
    severity,
    outcome,
    summary,
    recommendation,
    evidence: finalizeEvidence(Array.isArray(evidence) ? evidence : [evidence]),
  };
}

export function deriveMailDomain(hostname) {
  if (typeof hostname !== "string") return null;
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253) return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (!labels.every((part) => label.test(part))) return null;
  const domain = getDomain(host, { allowPrivateDomains: true });
  return domain || host;
}

function defaultResolver(config, deadlineAt) {
  const configured = Number.isFinite(config.requestTimeoutMs) ? config.requestTimeoutMs : 5000;
  const remaining = Number.isFinite(deadlineAt) ? deadlineAt - Date.now() : configured;
  const timeout = Math.max(100, Math.min(configured, remaining, 5000));
  const resolver = new dns.promises.Resolver({ timeout, tries: 1 });
  return {
    resolveTxt: (name) => resolver.resolveTxt(name),
    resolveMx: (name) => resolver.resolveMx(name),
    resolveCaa: (name) => resolver.resolveCaa(name),
  };
}

function isAbsenceError(error) {
  return Boolean(error && typeof error.code === "string" && ABSENCE_CODES.has(error.code));
}

function withDeadline(factory, deadlineAt) {
  const promise = Promise.resolve().then(factory);
  if (!Number.isFinite(deadlineAt)) return promise;
  const remaining = deadlineAt - Date.now();
  if (remaining <= 0) return Promise.reject(new Error("DNS deadline reached"));
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("DNS deadline reached")), remaining);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

async function lookup(fn, deadlineAt) {
  try {
    const records = await withDeadline(fn, deadlineAt);
    return { ok: true, records: Array.isArray(records) ? records : [] };
  } catch (error) {
    if (isAbsenceError(error)) return { ok: true, records: [] };
    return { ok: false, records: [] };
  }
}

function normalizeTxt(records) {
  if (!Array.isArray(records)) return [];
  const out = [];
  for (const record of records) {
    if (Array.isArray(record)) out.push(record.map(String).join(""));
    else if (typeof record === "string") out.push(record);
  }
  return out.map((record) => record.trim()).filter(Boolean);
}

function evaluateSpf(txtLookup, mxState, mailDomain) {
  if (!txtLookup.ok) {
    return notChecked(
      "spf",
      "spf-not-checked",
      "The SPF record lookup did not complete.",
      "Re-run the scan later or check DNS for this domain.",
      "The SPF DNS lookup did not complete.",
    );
  }
  const records = normalizeTxt(txtLookup.records).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
  if (records.length > 1) {
    return actionCheck(
      "spf",
      "high",
      "spf-multiple",
      "Multiple SPF records were found, which receivers may ignore or fail.",
      "Publish exactly one v=spf1 TXT record for the mail domain.",
      [`${records.length} SPF TXT records were found on ${mailDomain}; only one is allowed.`],
    );
  }
  if (records.length === 0) {
    const severity = mxState === "present" ? "medium" : "low";
    const evidence = [`No SPF (v=spf1) TXT record was found on ${mailDomain}.`];
    if (mxState === "present") evidence.push("MX records exist, so this domain likely sends or receives mail.");
    else if (mxState === "absent") evidence.push("No MX records were found for this domain.");
    else evidence.push("MX records could not be confirmed.");
    return actionCheck(
      "spf",
      severity,
      "spf-missing",
      "No SPF record tells receivers which servers may send mail for this domain.",
      "Publish a v=spf1 TXT record listing only authorized senders and ending with -all or ~all.",
      evidence,
    );
  }
  const record = records[0];
  const tokens = record.split(/\s+/).slice(1);
  const allToken = tokens.find((token) => /^[+\-~?]?all$/i.test(token));
  const safeRecord = `SPF record found on ${mailDomain}: ${clip(record, 200)}`;
  if (!allToken) {
    return actionCheck(
      "spf",
      "low",
      "spf-no-all-mechanism",
      "The SPF record does not end with an all mechanism.",
      "End the SPF record with -all (strict) or ~all (soft) to define a default for unlisted senders.",
      [safeRecord, "No all mechanism was found in the SPF record."],
    );
  }
  const qualifier = allToken.startsWith("+") || allToken.length === 3 ? "+" : allToken[0];
  if (qualifier === "+") {
    return actionCheck(
      "spf",
      "high",
      "spf-allow-all",
      "The SPF record uses +all, which lets any server send mail for the domain.",
      "Change +all to -all or ~all and list only authorized senders.",
      [safeRecord, "The all mechanism allows every sender (+all)."],
    );
  }
  if (qualifier === "?") {
    return actionCheck(
      "spf",
      "low",
      "spf-neutral-all",
      "The SPF record ends with ?all, treating unlisted senders as neutral.",
      "Change ?all to -all or ~all so unlisted senders are rejected or marked as soft failures.",
      [safeRecord, "The all mechanism gives a neutral result (?all)."],
    );
  }
  return {
    id: "spf",
    status: "good",
    outcome: qualifier === "-" ? "spf-hardfail" : "spf-softfail",
    summary:
      qualifier === "-"
        ? "The SPF record ends with -all (hard fail) for unlisted senders."
        : "The SPF record ends with ~all (soft fail) for unlisted senders.",
    recommendation: "No action needed for this check.",
    evidence: finalizeEvidence([safeRecord, `Default result for unlisted senders: ${qualifier}all.`]),
  };
}

function parseDmarcTags(record) {
  const tags = {};
  let valid = true;
  for (const part of record.split(";")) {
    const segment = part.trim();
    if (!segment) continue;
    const index = segment.indexOf("=");
    if (index <= 0) {
      valid = false;
      continue;
    }
    const key = segment.slice(0, index).trim().toLowerCase();
    const value = segment.slice(index + 1).trim();
    if (!key || !value || Object.prototype.hasOwnProperty.call(tags, key)) {
      valid = false;
      continue;
    }
    tags[key] = value;
  }
  return { tags, valid };
}

function evaluateDmarc(txtLookup, mxState, mailDomain) {
  if (!txtLookup.ok) {
    return notChecked(
      "dmarc",
      "dmarc-not-checked",
      "The DMARC record lookup did not complete.",
      "Re-run the scan later or check DNS for this domain.",
      "The DMARC DNS lookup did not complete.",
    );
  }
  const records = normalizeTxt(txtLookup.records).filter((record) =>
    /^v=DMARC1(?:\s*;|$)/i.test(record),
  );
  if (records.length > 1) {
    return actionCheck(
      "dmarc",
      "high",
      "dmarc-multiple",
      "Multiple DMARC records were found, which receivers may ignore or fail.",
      "Publish exactly one v=DMARC1 TXT record at _dmarc for the mail domain.",
      [`${records.length} DMARC TXT records were found at _dmarc.${mailDomain}; only one is allowed.`],
    );
  }
  if (records.length === 0) {
    const severity = mxState === "present" ? "medium" : "low";
    const evidence = [`No DMARC (v=DMARC1) TXT record was found at _dmarc.${mailDomain}.`];
    if (mxState === "present") evidence.push("MX records exist, so this domain likely sends or receives mail.");
    else if (mxState === "absent") evidence.push("No MX records were found for this domain.");
    else evidence.push("MX records could not be confirmed.");
    return actionCheck(
      "dmarc",
      severity,
      "dmarc-missing",
      "No DMARC policy tells receivers how to handle mail that fails authentication.",
      "Publish a DMARC record at _dmarc that starts with p=none for monitoring, then move to quarantine or reject.",
      evidence,
    );
  }
  const record = records[0];
  const { tags, valid } = parseDmarcTags(record);
  const policy = String(tags.p || "").toLowerCase();
  if (!valid || !["none", "quarantine", "reject"].includes(policy)) {
    return actionCheck(
      "dmarc",
      "high",
      "dmarc-invalid",
      "The DMARC record is malformed or has a missing/invalid policy tag.",
      "Fix the DMARC record so it has one v=DMARC1 tag and a valid p=none, p=quarantine, or p=reject policy.",
      ["The DMARC record is malformed or does not contain a valid p= policy tag."],
    );
  }
  let pct = 100;
  if (Object.prototype.hasOwnProperty.call(tags, "pct")) {
    if (!/^\d{1,3}$/.test(tags.pct)) {
      return actionCheck(
        "dmarc",
        "high",
        "dmarc-invalid",
        "The DMARC record has an invalid pct value.",
        "Set pct= to a whole number from 0 to 100, or omit it for 100%.",
        ["The DMARC record contains an invalid pct= value."],
      );
    }
    pct = Number(tags.pct);
    if (pct > 100) {
      return actionCheck(
        "dmarc",
        "high",
        "dmarc-invalid",
        "The DMARC record has an out-of-range pct value.",
        "Set pct= to a whole number from 0 to 100, or omit it for 100%.",
        ["The DMARC record contains a pct= value outside 0-100."],
      );
    }
  }
  if (policy === "none") {
    return actionCheck(
      "dmarc",
      "low",
      "dmarc-policy-none",
      "The DMARC policy is p=none, so failing mail is only monitored, not blocked.",
      "Move the DMARC policy to p=quarantine or p=reject once monitoring shows legitimate mail passes.",
      [`DMARC policy is p=none (pct=${pct}); failing mail is not blocked.`],
    );
  }
  if (pct < 100) {
    return actionCheck(
      "dmarc",
      "low",
      "dmarc-partial-enforcement",
      "The DMARC policy is only applied to part of the domain's mail.",
      "Raise pct= to 100 so the quarantine or reject policy applies to all failing mail.",
      [`DMARC policy is p=${policy} with pct=${pct}, so some failing mail is not fully enforced.`],
    );
  }
  return {
    id: "dmarc",
    status: "good",
    outcome: "dmarc-enforced",
    summary: `The DMARC policy enforces p=${policy} across all mail.`,
    recommendation: "No action needed for this check.",
    evidence: finalizeEvidence([`DMARC policy is p=${policy} with pct=${pct}.`]),
  };
}

function caaCandidateNames(hostname, mailDomain) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const labels = host.split(".").filter(Boolean);
  if (labels.length === 0) return [];
  const boundaryLabels = String(mailDomain || "")
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".")
    .filter(Boolean);
  const maxSteps =
    boundaryLabels.length > 0 && boundaryLabels.length <= labels.length
      ? labels.length - boundaryLabels.length
      : Math.max(0, Math.min(labels.length - 2, 5));
  const steps = Math.min(maxSteps, 5);
  const candidates = [];
  for (let index = 0; index <= steps; index += 1) {
    candidates.push(labels.slice(index).join("."));
  }
  return candidates;
}

function caaTagNames(records) {
  const tags = new Set();
  for (const record of records) {
    if (typeof record === "string") {
      const tokens = record.trim().split(/\s+/);
      if (tokens.length >= 2 && /^\d+$/.test(tokens[0])) tags.add(tokens[1].toLowerCase());
      else if (tokens.length >= 1 && /^[a-z]+$/i.test(tokens[0])) tags.add(tokens[0].toLowerCase());
    } else if (record && typeof record === "object") {
      for (const [key, value] of Object.entries(record)) {
        const lower = key.toLowerCase();
        if (lower === "critical" || lower === "ttl" || lower === "name" || lower === "type") continue;
        if (value !== undefined && value !== null && String(value).length > 0) tags.add(lower);
      }
    }
  }
  return [...tags].sort();
}

async function evaluateCaa({ hostname, mailDomain, resolveCaa, deadlineAt }) {
  const candidates = caaCandidateNames(hostname, mailDomain);
  if (candidates.length === 0) {
    return notChecked(
      "caa",
      "caa-not-checked",
      "No hostname was available for the CAA lookup.",
      "No action taken for this check.",
      "No hostname was available for the CAA lookup.",
    );
  }
  for (const name of candidates) {
    const result = await lookup(() => resolveCaa(name), deadlineAt);
    if (!result.ok) {
      return notChecked(
        "caa",
        "caa-not-checked",
        "The CAA record lookup did not complete.",
        "Re-run the scan later or check DNS for this domain.",
        "The CAA DNS lookup did not complete.",
      );
    }
    if (result.records.length > 0) {
      const tags = caaTagNames(result.records);
      return {
        id: "caa",
        status: "good",
        outcome: "caa-present",
        summary: "CAA records restrict which certificate authorities may issue certificates for this site.",
        recommendation: "No action needed for this check.",
        evidence: finalizeEvidence([
          `CAA record(s) found at ${name}.`,
          tags.length > 0
            ? `Tags present: ${tags.join(", ")}.`
            : "CAA record(s) present with unrecognized tags.",
        ]),
      };
    }
  }
  return actionCheck(
    "caa",
    "low",
    "caa-missing",
    "No CAA record restricts which certificate authorities may issue certificates for this site.",
    "Publish a CAA record listing only the certificate authorities you use.",
    [`No CAA record was found for ${hostname} or its parent domain(s).`],
  );
}

export async function collectDnsChecks({
  hostname,
  mailDomain,
  config,
  deadlineAt,
  resolveTxt,
  resolveMx,
  resolveCaa,
}) {
  if (!mailDomain) {
    const skip = (id) =>
      notChecked(
        id,
        `${id}-not-checked`,
        "No registrable mail domain could be derived from the target hostname.",
        "No action taken for this check.",
        "No registrable mail domain could be derived from the target hostname.",
      );
    return { mailDomain: null, checks: [skip("spf"), skip("dmarc"), skip("caa")] };
  }
  const fallback =
    resolveTxt && resolveMx && resolveCaa ? null : defaultResolver(config || {}, deadlineAt);
  const txtFn = resolveTxt || fallback.resolveTxt;
  const mxFn = resolveMx || fallback.resolveMx;
  const caaFn = resolveCaa || fallback.resolveCaa;
  const [spfLookup, mxLookup, dmarcLookup, caaCheck] = await Promise.all([
    lookup(() => txtFn(mailDomain), deadlineAt),
    lookup(() => mxFn(mailDomain), deadlineAt),
    lookup(() => txtFn(`_dmarc.${mailDomain}`), deadlineAt),
    evaluateCaa({ hostname, mailDomain, resolveCaa: caaFn, deadlineAt }),
  ]);
  const mxState = !mxLookup.ok
    ? "unknown"
    : mxLookup.records.length > 0
      ? "present"
      : "absent";
  return {
    mailDomain,
    checks: [
      evaluateSpf(spfLookup, mxState, mailDomain),
      evaluateDmarc(dmarcLookup, mxState, mailDomain),
      caaCheck,
    ],
  };
}
