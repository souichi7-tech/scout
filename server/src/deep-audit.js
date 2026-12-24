import { CHECK_CATALOG, CHECK_ORDER, GROUPS, baselineSeverity } from "./check-catalog.js";
import { evaluateContentChecks as defaultEvaluateContentChecks } from "./content-checks.js";
import {
  collectDnsChecks as defaultCollectDnsChecks,
  deriveMailDomain as defaultDeriveMailDomain,
} from "./dns-checks.js";
import { ScanError } from "./errors.js";
import { collectExposureChecks as defaultCollectExposureChecks } from "./exposure.js";
import { evaluateTlsChecks, inspectTls as defaultInspectTls } from "./tls.js";

const MAX_EVIDENCE = 6;
const MAX_EVIDENCE_LENGTH = 280;
const VALID_STATUSES = new Set(["action", "good", "neutral", "not-checked"]);
const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const DEEP_CHECK_IDS = CHECK_ORDER.slice(12);
const FALLBACK_OUTCOMES = Object.freeze({
  "directory-listing": "directory-subdirs-not-checked",
});

function cleanText(value, max = 600) {
  const text = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

function boundEvidence(items) {
  const out = [];
  for (const item of Array.isArray(items) ? items : [items]) {
    const text = cleanText(item, MAX_EVIDENCE_LENGTH);
    if (text && !out.includes(text)) out.push(text);
    if (out.length >= MAX_EVIDENCE) break;
  }
  return out.length > 0 ? out : ["No extra detail was recorded for this check."];
}

function safeHttpsUrl(value) {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

function isDeadlineError(error) {
  return error instanceof ScanError && error.code === "TARGET_TIMEOUT";
}

function normalizeSeverity(value, id) {
  if (VALID_SEVERITIES.has(value)) return value;
  return baselineSeverity(id);
}

function notChecked(id, { outcome, summary, recommendation = "No action taken for this check.", evidence } = {}) {
  return {
    id,
    status: "not-checked",
    outcome: outcome || FALLBACK_OUTCOMES[id] || `${id}-not-checked`,
    summary: summary || "This check could not be completed.",
    recommendation,
    evidence: boundEvidence(evidence ?? ["This check could not be completed."]),
  };
}

function finalizeCheck(id, check) {
  if (!check || typeof check !== "object") {
    return {
      id,
      status: "not-checked",
      outcome: FALLBACK_OUTCOMES[id] || `${id}-not-checked`,
      summary: "This check could not be completed.",
      recommendation: "No action taken for this check.",
      evidence: ["This check could not be completed."],
    };
  }
  const status = VALID_STATUSES.has(check.status) ? check.status : "not-checked";
  const severity = status === "action" ? normalizeSeverity(check.severity, id) : null;
  return {
    id,
    status,
    ...(severity ? { severity } : {}),
    outcome: cleanText(check.outcome, 120) || FALLBACK_OUTCOMES[id] || `${id}-not-checked`,
    summary: cleanText(check.summary, 600) || "This check could not be completed.",
    recommendation: typeof check.recommendation === "string" ? cleanText(check.recommendation, 600) : "",
    evidence: boundEvidence(check.evidence),
  };
}

function fallbackContentChecks() {
  return [
    notChecked("mixed-content", {
      summary: "Mixed content could not be checked.",
      evidence: ["The main page could not be inspected for mixed content."],
    }),
    notChecked("forms", {
      summary: "Forms could not be checked.",
      evidence: ["The main page could not be inspected for forms."],
    }),
    notChecked("csp-strength", {
      summary: "CSP strength could not be checked.",
      evidence: ["The enforced CSP could not be inspected."],
    }),
    {
      ...notChecked("directory-listing", {
        outcome: "directory-root-not-checked",
        summary: "The main HTML page was not available to inspect for a directory listing.",
        evidence: ["The main HTML page was not available to inspect."],
      }),
      rootListing: null,
    },
    notChecked("permissions-policy", {
      summary: "Permissions-Policy could not be checked.",
      evidence: ["The response headers could not be inspected for Permissions-Policy."],
    }),
    notChecked("information-disclosure", {
      summary: "Server version disclosure could not be checked.",
      evidence: ["The response headers could not be inspected for Server or X-Powered-By."],
    }),
  ];
}

function fallbackDnsChecks() {
  return ["spf", "dmarc", "caa"].map((id) =>
    notChecked(id, {
      outcome: `${id}-not-checked`,
      summary: "The DNS checks could not be completed.",
      evidence: ["The DNS lookups did not complete."],
    }),
  );
}

function fallbackExposureChecks(primaryScheme) {
  const https = primaryScheme === "https";
  return [
    notChecked("exposed-files", {
      outcome: "exposed-files-not-checked",
      summary: "The fixed sensitive-file probes could not be completed.",
      evidence: ["The fixed sensitive-file probes did not run."],
    }),
    notChecked("directory-listing", {
      outcome: "directory-subdirs-not-checked",
      summary: "The fixed subdirectory probes could not be completed.",
      evidence: ["The fixed subdirectory probes did not run."],
    }),
    notChecked("security-txt", {
      outcome: "security-txt-not-checked",
      summary: https
        ? "The security.txt probe could not be completed."
        : "security.txt is only checked on verified HTTPS origins.",
      evidence: [
        https
          ? "The security.txt probe did not run."
          : "The primary page was not served over verified HTTPS.",
      ],
    }),
  ];
}

function noHttpsTlsChecks() {
  const evidence = ["The primary response was not served over verified HTTPS."];
  return [
    notChecked("tls-certificate", {
      outcome: "tls-certificate-not-checked",
      summary: "No verified HTTPS connection was available, so the certificate was not inspected.",
      evidence,
    }),
    notChecked("tls-configuration", {
      outcome: "tls-configuration-not-checked",
      summary: "No verified HTTPS connection was available, so TLS configuration was not inspected.",
      evidence,
    }),
  ];
}

async function collectTls({ hostname, primaryScheme, config, deadlineAt, now, inspectTls }) {
  if (primaryScheme !== "https") return noHttpsTlsChecks();
  try {
    const metadata = await inspectTls({ hostname, config, deadlineAt, now });
    return evaluateTlsChecks(metadata, now);
  } catch (error) {
    if (isDeadlineError(error)) throw error;
    return evaluateTlsChecks({}, typeof now === "function" ? 0 : now);
  }
}

async function collectDns({
  hostname,
  mailDomain,
  config,
  deadlineAt,
  collectDnsChecks,
  resolveTxt,
  resolveMx,
  resolveCaa,
}) {
  try {
    const args = { hostname, mailDomain, config, deadlineAt };
    if (resolveTxt) args.resolveTxt = resolveTxt;
    if (resolveMx) args.resolveMx = resolveMx;
    if (resolveCaa) args.resolveCaa = resolveCaa;
    const result = await collectDnsChecks(args);
    return {
      mailDomain:
        typeof result?.mailDomain === "string" && result.mailDomain
          ? result.mailDomain
          : (mailDomain ?? null),
      checks: Array.isArray(result?.checks) ? result.checks : [],
    };
  } catch (error) {
    if (isDeadlineError(error)) throw error;
    return { mailDomain: mailDomain ?? null, checks: fallbackDnsChecks() };
  }
}

async function collectExposure({
  fetcher,
  primaryFinal,
  primaryScheme,
  deadlineAt,
  now,
  collectExposureChecks,
}) {
  if (!fetcher || typeof fetcher.fetchProbe !== "function") {
    return fallbackExposureChecks(primaryScheme);
  }
  try {
    const checks = await collectExposureChecks({
      fetcher,
      primaryFinal,
      primaryScheme,
      deadlineAt,
      now,
    });
    return Array.isArray(checks) ? checks : fallbackExposureChecks(primaryScheme);
  } catch (error) {
    if (isDeadlineError(error)) throw error;
    return fallbackExposureChecks(primaryScheme);
  }
}

function collectContent({ html, finalUrl, primaryScheme, headers, evaluateContentChecks }) {
  try {
    const checks = evaluateContentChecks({ html, finalUrl, primaryScheme, headers });
    if (Array.isArray(checks)) {
      return checks.filter((check) => check && typeof check === "object");
    }
  } catch {
    // Fall through to the fail-closed placeholder checks.
  }
  return fallbackContentChecks();
}

function mergeDirectoryListing(rootCheck, subdirCheck) {
  const root = rootCheck && typeof rootCheck === "object" ? rootCheck : null;
  const sub = subdirCheck && typeof subdirCheck === "object" ? subdirCheck : null;
  const rootListing =
    root?.rootListing === true ? true : root?.rootListing === false ? false : null;
  const rootEvidence = Array.isArray(root?.evidence) ? root.evidence : [];
  const subEvidence = Array.isArray(sub?.evidence) ? sub.evidence : [];
  const subStatus = VALID_STATUSES.has(sub?.status) ? sub.status : "not-checked";
  const rootCleanNote = "The main page did not contain an autoindex-style directory listing.";
  const rootUnknownNote = "The main page HTML was not available to inspect for a directory listing.";

  if (rootListing === true) {
    const evidence = [...rootEvidence];
    if (subStatus === "action") evidence.push(...subEvidence);
    else evidence.push("Fixed subdirectory probes did not find a directory listing.");
    return {
      id: "directory-listing",
      status: "action",
      severity: "high",
      outcome: "directory-listing-root",
      summary: root.summary || "The main page shows a directory listing.",
      recommendation:
        root.recommendation ||
        "Disable directory listing (autoindex) for public directories, or add an index page.",
      evidence: boundEvidence(evidence),
    };
  }

  if (subStatus === "action") {
    return {
      id: "directory-listing",
      status: "action",
      severity: "medium",
      outcome: sub.outcome || "directory-listing-subdirectory",
      summary: sub.summary || "A fixed subdirectory returned a directory listing.",
      recommendation:
        sub.recommendation ||
        "Disable directory listing (autoindex) for public directories, or add an index page.",
      evidence: boundEvidence([
        ...subEvidence,
        rootListing === false ? rootCleanNote : rootUnknownNote,
      ]),
    };
  }

  const rootNote = rootListing === false ? rootCleanNote : rootUnknownNote;

  if (subStatus === "good") {
    return {
      id: "directory-listing",
      status: "good",
      outcome: rootListing === false ? "directory-listing-none" : "directory-subdirs-clean",
      summary:
        rootListing === false
          ? "Neither the main page nor the fixed subdirectories returned a directory listing."
          : "Fixed subdirectory probes did not return a directory listing.",
      recommendation: "No action needed for this check.",
      evidence: boundEvidence([
        ...rootEvidence,
        ...subEvidence,
        ...(rootListing === false ? [] : [rootUnknownNote]),
      ]),
    };
  }

  if (subStatus === "neutral") {
    return {
      id: "directory-listing",
      status: "neutral",
      outcome: sub.outcome || "directory-subdirs-partial",
      summary: sub.summary || "Some fixed subdirectory probes could not be completed.",
      recommendation:
        sub.recommendation || "Re-run the scan later or check the listed directories manually.",
      evidence: boundEvidence([...rootEvidence, ...subEvidence]),
    };
  }

  return {
    id: "directory-listing",
    status: "not-checked",
    outcome: sub.outcome || "directory-subdirs-not-checked",
    summary:
      rootListing === false
        ? "The main page was not a directory listing, but the fixed subdirectory probes were inconclusive."
        : "Neither the main page nor the fixed subdirectory probes could be checked for a directory listing.",
    recommendation: "Re-run the scan later or check these directories manually.",
    evidence: boundEvidence([rootNote, ...subEvidence]),
  };
}

function defaultDependencies() {
  return {
    deriveMailDomain: defaultDeriveMailDomain,
    evaluateContentChecks: defaultEvaluateContentChecks,
    inspectTls: defaultInspectTls,
    collectDnsChecks: defaultCollectDnsChecks,
    collectExposureChecks: defaultCollectExposureChecks,
  };
}

export async function runDeepAudit({
  hostname,
  primaryFinal,
  primaryScheme,
  guarded,
  config,
  deadlineAt,
  now = Date.now,
  dependencies = {},
}) {
  const deps = defaultDependencies();
  for (const [key, value] of Object.entries(dependencies || {})) {
    if (typeof value === "function") deps[key] = value;
  }

  let derivedMailDomain = null;
  try {
    const value = deps.deriveMailDomain(hostname);
    derivedMailDomain = typeof value === "string" && value ? value : null;
  } catch (error) {
    if (isDeadlineError(error)) throw error;
    derivedMailDomain = null;
  }

  const finalUrl =
    typeof primaryFinal?.url === "string" && primaryFinal.url
      ? primaryFinal.url
      : `${primaryScheme}://${hostname}/`;
  const headers = primaryFinal?.headers || {};
  const html = typeof primaryFinal?.body === "string" ? primaryFinal.body : null;

  const contentChecks = collectContent({
    html,
    finalUrl,
    primaryScheme,
    headers,
    evaluateContentChecks: deps.evaluateContentChecks,
  });

  const [tlsSettled, dnsSettled, exposureSettled] = await Promise.allSettled([
    collectTls({ hostname, primaryScheme, config, deadlineAt, now, inspectTls: deps.inspectTls }),
    collectDns({
      hostname,
      mailDomain: derivedMailDomain,
      config,
      deadlineAt,
      collectDnsChecks: deps.collectDnsChecks,
      resolveTxt: deps.resolveTxt,
      resolveMx: deps.resolveMx,
      resolveCaa: deps.resolveCaa,
    }),
    collectExposure({
      fetcher: guarded,
      primaryFinal,
      primaryScheme,
      deadlineAt,
      now,
      collectExposureChecks: deps.collectExposureChecks,
    }),
  ]);

  for (const settled of [tlsSettled, dnsSettled, exposureSettled]) {
    if (settled.status === "rejected" && isDeadlineError(settled.reason)) {
      throw settled.reason;
    }
  }

  const tlsChecks =
    tlsSettled.status === "fulfilled" && Array.isArray(tlsSettled.value)
      ? tlsSettled.value
      : evaluateTlsChecks({}, 0);
  const dns =
    dnsSettled.status === "fulfilled" && dnsSettled.value
      ? dnsSettled.value
      : { mailDomain: derivedMailDomain, checks: fallbackDnsChecks() };
  const exposureChecks =
    exposureSettled.status === "fulfilled" && Array.isArray(exposureSettled.value)
      ? exposureSettled.value
      : fallbackExposureChecks(primaryScheme);

  const contentById = new Map();
  for (const check of contentChecks) {
    if (check && typeof check.id === "string") contentById.set(check.id, check);
  }
  const tlsById = new Map();
  for (const check of tlsChecks) {
    if (check && typeof check.id === "string") tlsById.set(check.id, check);
  }
  const dnsById = new Map();
  for (const check of Array.isArray(dns.checks) ? dns.checks : []) {
    if (check && typeof check.id === "string") dnsById.set(check.id, check);
  }
  const exposureById = new Map();
  for (const check of exposureChecks) {
    if (check && typeof check.id === "string") exposureById.set(check.id, check);
  }

  const merged = new Map();
  for (const source of [contentById, tlsById, dnsById, exposureById]) {
    for (const [id, check] of source) merged.set(id, check);
  }
  merged.delete("directory-listing");
  merged.set(
    "directory-listing",
    mergeDirectoryListing(
      contentById.get("directory-listing"),
      exposureById.get("directory-listing"),
    ),
  );

  const fallbackById = new Map();
  for (const check of [
    ...fallbackContentChecks(),
    ...evaluateTlsChecks({}, 0),
    ...fallbackDnsChecks(),
    ...fallbackExposureChecks(primaryScheme),
  ]) {
    if (check && !fallbackById.has(check.id)) fallbackById.set(check.id, check);
  }

  const checks = DEEP_CHECK_IDS.map((id) =>
    finalizeCheck(id, merged.get(id) || fallbackById.get(id) || null),
  );
  const mailDomain =
    typeof dns.mailDomain === "string" && dns.mailDomain ? dns.mailDomain : derivedMailDomain;

  return { mailDomain: mailDomain ?? null, checks };
}

export function fallbackDeepAudit() {
  return {
    mailDomain: null,
    checks: DEEP_CHECK_IDS.map((id) => finalizeCheck(id, null)),
  };
}

export function buildAuditResult({ baseline, deepChecks = [], mailDomain = null } = {}) {
  const baselineById = new Map();
  for (const check of Array.isArray(baseline?.checks) ? baseline.checks : []) {
    if (check && typeof check.id === "string") baselineById.set(check.id, check);
  }
  const deepById = new Map();
  for (const check of Array.isArray(deepChecks) ? deepChecks : []) {
    if (check && typeof check.id === "string") deepById.set(check.id, check);
  }

  const checks = CHECK_ORDER.map((id) => {
    const entry = CHECK_CATALOG[id];
    const isBaseline = baselineById.has(id);
    const source = isBaseline ? baselineById.get(id) : deepById.get(id) || null;
    const status = VALID_STATUSES.has(source?.status) ? source.status : "not-checked";
    const baselineTitle = isBaseline ? cleanText(source?.title, 80) : "";
    const title = baselineTitle || entry?.title || id;
    const outcome = cleanText(source?.outcome, 120) || FALLBACK_OUTCOMES[id] || `${id}-not-checked`;
    const summary = cleanText(source?.summary, 600) || "This check could not be completed.";
    const recommendation =
      typeof source?.recommendation === "string" ? cleanText(source.recommendation, 600) : "";
    const learnMore = safeHttpsUrl(source?.learnMore) || safeHttpsUrl(entry?.learnMore);
    return {
      id,
      group: entry?.group || "headers-cookies",
      title,
      status,
      ...(status === "action" ? { severity: normalizeSeverity(source?.severity, id) } : {}),
      outcome,
      summary,
      recommendation,
      evidence: boundEvidence(source?.evidence),
      ...(learnMore ? { learnMore } : {}),
    };
  });

  const summary = {
    urgent: 0,
    recommended: 0,
    passed: 0,
    informational: 0,
    notChecked: 0,
    total: checks.length,
  };
  for (const check of checks) {
    if (check.status === "action") {
      if (check.severity === "critical" || check.severity === "high") summary.urgent += 1;
      else summary.recommended += 1;
    } else if (check.status === "good") {
      summary.passed += 1;
    } else if (check.status === "neutral") {
      summary.informational += 1;
    } else {
      summary.notChecked += 1;
    }
  }

  return {
    target: baseline?.target,
    scannedAt: baseline?.scannedAt,
    durationMs: baseline?.durationMs,
    engine: baseline?.engine,
    coverage: {
      kind: "read-only-audit",
      checksRun: checks.length,
      groups: [...GROUPS],
      mailDomain: mailDomain ?? null,
    },
    grade: baseline?.grade,
    score: baseline?.score,
    summary,
    needsAttention: checks.some((check) => check.status === "action"),
    checks,
  };
}
