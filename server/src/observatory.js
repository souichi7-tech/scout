import { CookieJar } from "tough-cookie";
import { getRecommendation, getTopicLink } from "@mdn/mdn-http-observatory/src/grader/grader.js";
import { parseHttpEquivHeaders } from "@mdn/mdn-http-observatory/src/retriever/utils.js";
import { analyzeScan } from "@mdn/mdn-http-observatory/src/scanner/index.js";
import { HTML_TYPES } from "@mdn/mdn-http-observatory/src/types.js";
import { collectElements, getAttribute } from "@mdn/mdn-http-observatory/src/utils/html-parser.js";

import { baselineSeverity } from "./check-catalog.js";
import { isAcceptedStatus } from "./fetch.js";
import { publicUrlForDisplay } from "./url.js";

export const CORS_UNCHECKED_OUTCOME = "scout-cors-preflight-not-checked";
const MDN_BASE = "https://developer.mozilla.org";
const MAX_EVIDENCE_ITEMS = 6;
const MAX_EVIDENCE_LENGTH = 280;
const MAX_HEADER_LENGTH = 160;

const NAMED_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, body) => {
    const lower = body.toLowerCase();
    if (lower.startsWith("#x") || lower.startsWith("#")) {
      const codePoint = lower.startsWith("#x")
        ? Number.parseInt(lower.slice(2), 16)
        : Number.parseInt(lower.slice(1), 10);
      if (Number.isInteger(codePoint) && codePoint > 0 && codePoint <= 0x10ffff) {
        try {
          return String.fromCodePoint(codePoint);
        } catch {
          return match;
        }
      }
      return match;
    }
    return Object.hasOwn(NAMED_ENTITIES, lower) ? NAMED_ENTITIES[lower] : match;
  });
}

export function htmlToText(value) {
  if (typeof value !== "string") return "";
  const withoutTags = value
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<br\s*\/?>/gi, " ")
    .replace(/<\/(p|div|li|ul|ol|h[1-6]|tr|td|th|blockquote)>/gi, " ")
    .replace(/<[^>]*>/g, "");
  return decodeEntities(withoutTags).replace(/\s+/g, " ").trim();
}

function cleanText(value, max = MAX_EVIDENCE_LENGTH) {
  if (typeof value !== "string") return "";
  const text = value.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return text.length > max ? `${text.slice(0, Math.max(0, max - 3))}...` : text;
}

function rawHeaderValues(headers, name) {
  const wanted = name.toLowerCase();
  const values = [];
  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) values.push(...value.map(String));
    else if (value !== undefined && value !== null) values.push(String(value));
  }
  return values;
}

function rawFirstHeader(headers, name) {
  return rawHeaderValues(headers, name)[0] ?? null;
}

function isUsable(result) {
  return Boolean(result && result.final && isAcceptedStatus(result.final.status));
}

// Minimal AxiosHeaders-compatible bag: own enumerable keys map to value arrays,
// and `.get()` (non-enumerable) is what the Observatory CSP test calls.
class ScoutHeaders {
  constructor(entries) {
    for (const [name, values] of Object.entries(entries)) {
      this[name.toLowerCase()] = values;
    }
  }

  get(name) {
    const values = this[String(name).toLowerCase()];
    if (!values) return undefined;
    return values.length === 1 ? values[0] : values.join(", ");
  }
}

function headersBag(rawHeaders) {
  const entries = {};
  for (const [name, value] of Object.entries(rawHeaders || {})) {
    const values = (Array.isArray(value) ? value : [value])
      .filter((item) => item !== undefined && item !== null)
      .map(String);
    if (values.length > 0) entries[name.toLowerCase()] = values;
  }
  return new ScoutHeaders(entries);
}

function engineResponse(finalEntry, { requestHeaders = {}, verified = true } = {}) {
  return {
    headers: headersBag(finalEntry.headers),
    status: finalEntry.status,
    statusText: "",
    verified,
    data: "",
    config: { headers: headersBag({}) },
    request: { headers: headersBag(requestHeaders) },
  };
}

function redirectEntries(history) {
  const entries = [];
  for (const entry of history || []) {
    try {
      entries.push({ url: new URL(entry.url), status: entry.status });
    } catch {
      // Fetch history entries are validated URLs; ignore anything malformed.
    }
  }
  return entries;
}

export function buildEngineRequests({ hostname, primaryScheme, http, https, cors, robots, config }) {
  const primary = primaryScheme === "https" ? https : http;
  if (!primary || !primary.final) {
    throw new Error("Cannot build Observatory requests without a primary response");
  }
  const primaryFinal = primary.final;
  const primaryResponse = engineResponse(primaryFinal);
  const mime = (rawFirstHeader(primaryFinal.headers, "content-type") || "")
    .split(";", 1)[0]
    .trim()
    .toLowerCase();
  if (primaryFinal.body && HTML_TYPES.has(mime)) {
    primaryResponse.httpEquiv = parseHttpEquivHeaders(
      primaryFinal.body,
      `${primaryScheme}://${hostname}/`,
    );
  } else {
    primaryResponse.httpEquiv = new Map();
  }

  const requests = {
    site: { hostname, port: null, path: "/" },
    httpPort: 80,
    httpsPort: 443,
    resources: { path: primaryFinal.body ?? "" },
    responses: {
      auto: primaryResponse,
      cors:
        cors && cors.completed && cors.final
          ? engineResponse(cors.final, {
              requestHeaders: {
                Origin: config.corsOrigin,
                "Access-Control-Request-Method": "GET",
              },
            })
          : null,
      http: isUsable(http) ? engineResponse(http.final) : null,
      https: isUsable(https) ? engineResponse(https.final) : null,
      httpRedirects: isUsable(http) ? redirectEntries(http.history) : [],
      httpsRedirects: isUsable(https) ? redirectEntries(https.history) : [],
    },
    session: null,
  };

  const jar = new CookieJar();
  const addCookies = (list) => {
    for (const entry of list || []) {
      try {
        jar.setCookieSync(entry.cookie, entry.url);
      } catch {
        // Ignore cookies the jar rejects; never surface their values.
      }
    }
  };
  // Observatory's session jar belongs to the primary scheme session only, and
  // also receives cookies from its /robots.txt and CORS follow-up requests.
  addCookies(primary.cookies);
  addCookies(cors?.cookies);
  addCookies(robots?.cookies);
  requests.session = { url: new URL(`${primaryScheme}://${hostname}/`), jar };

  return { requests, jar, primaryFinal };
}

function schemeFailure(result, scheme) {
  const label = scheme.toUpperCase();
  if (result?.failure?.message) return `${label} root ${result.failure.message}`;
  if (result?.final && !isAcceptedStatus(result.final.status)) {
    return `${label} root responded with status ${result.final.status}, which is outside the passive baseline's accepted responses.`;
  }
  return null;
}

function corsFailureNote(cors) {
  if (cors?.failure?.message) return `CORS preflight ${cors.failure.message}`;
  return "CORS preflight did not complete.";
}

function chainEvidence(label, result) {
  const hops = result.history || [];
  if (hops.length <= 1) {
    return `${label} root answered with status ${result.final.status} at ${publicUrlForDisplay(result.final.url)} without redirecting.`;
  }
  const steps = hops.map((hop) => `${publicUrlForDisplay(hop.url)} (${hop.status})`).join(" -> ");
  return `${label} chain: ${steps}.`;
}

function cspEvidence({ primaryFinal, primaryLabel, httpEquiv }) {
  const items = [];
  const csp = rawHeaderValues(primaryFinal.headers, "content-security-policy");
  const reportOnly = rawHeaderValues(primaryFinal.headers, "content-security-policy-report-only");
  const metaCsp = httpEquiv?.get?.("content-security-policy") ?? [];
  if (csp.length > 0) {
    items.push(`Content-Security-Policy: ${csp.join(", ")} on the final ${primaryLabel} response.`);
    if (metaCsp.length > 0) items.push("A Content-Security-Policy meta tag is also present in the HTML.");
  } else if (metaCsp.length > 0) {
    items.push("A Content-Security-Policy meta tag is present in the HTML, not as a response header.");
  } else {
    items.push(`No Content-Security-Policy header on the final ${primaryLabel} response.`);
  }
  if (reportOnly.length > 0) {
    items.push("Content-Security-Policy-Report-Only is present, which reports violations without enforcing the policy.");
  }
  return items;
}

function singleHeaderEvidence({ header, label, primaryFinal, primaryLabel, httpEquiv, metaName }) {
  const values = rawHeaderValues(primaryFinal.headers, header);
  if (values.length > 0) {
    return [`${label}: ${values.join(", ")} on the final ${primaryLabel} response.`];
  }
  if (httpEquiv && metaName) {
    const metaValues = httpEquiv.get?.(metaName) ?? [];
    if (metaValues.length > 0) return [`${label} is set in a meta tag: ${metaValues.join(", ")}.`];
  }
  return [`No ${label} header on the final ${primaryLabel} response.`];
}

function hstsEvidence({ https, outcome }) {
  if (!isUsable(https)) {
    const items = [schemeFailure(https, "https") ?? "No usable HTTPS response was available, so HSTS could not be checked."];
    if (outcome === "hsts-not-implemented-no-https" || outcome === "hsts-invalid-cert") {
      items.push("HSTS can only be evaluated from a verified HTTPS response.");
    }
    return items;
  }
  const values = rawHeaderValues(https.final.headers, "strict-transport-security");
  const items = [];
  if (values.length > 0) {
    items.push(`Strict-Transport-Security: ${values.join(", ")} on the final HTTPS response.`);
  } else {
    items.push("No Strict-Transport-Security header on the final HTTPS response.");
  }
  if (outcome === "hsts-preloaded") items.push("The hostname is on the HSTS preload list.");
  return items;
}

function redirectionEvidence({ http, https }) {
  const items = [];
  items.push(isUsable(http) ? chainEvidence("HTTP", http) : (schemeFailure(http, "http") ?? "HTTP root was not checked."));
  items.push(isUsable(https) ? chainEvidence("HTTPS", https) : (schemeFailure(https, "https") ?? "HTTPS root was not checked."));
  return items;
}

function sriEvidence({ primaryFinal, primaryLabel }) {
  const mime = (rawFirstHeader(primaryFinal.headers, "content-type") || "")
    .split(";", 1)[0]
    .trim()
    .toLowerCase();
  if (mime && !HTML_TYPES.has(mime)) {
    return [`The final ${primaryLabel} response is not HTML, so there were no script tags to check for integrity.`];
  }
  if (!primaryFinal.body) {
    return [`No HTML body was available from the final ${primaryLabel} response to inspect script tags.`];
  }
  let scripts;
  try {
    scripts = collectElements(primaryFinal.body, "script");
  } catch {
    return ["The returned HTML could not be parsed for script tags."];
  }
  if (scripts.length === 0) return ["No script tags were found in the returned HTML."];

  let withSrc = 0;
  let missingIntegrity = 0;
  const externalOrigins = new Set();
  let baseOrigin = null;
  try {
    baseOrigin = new URL(primaryFinal.url).origin;
  } catch {
    baseOrigin = null;
  }
  for (const script of scripts) {
    const src = getAttribute(script, "src");
    if (!src) continue;
    withSrc += 1;
    if (!getAttribute(script, "integrity")) missingIntegrity += 1;
    try {
      const resolved = new URL(src, primaryFinal.url);
      if (baseOrigin && resolved.origin !== baseOrigin) externalOrigins.add(resolved.origin);
    } catch {
      // Relative or malformed script URLs do not add an external origin.
    }
  }
  const items = [`Found ${scripts.length} script tag${scripts.length === 1 ? "" : "s"} in the returned HTML.`];
  if (withSrc === 0) {
    items.push("All script tags were inline, so subresource integrity on external scripts did not apply.");
  } else {
    const integrityText =
      missingIntegrity === 0
        ? "all had an integrity attribute"
        : `${missingIntegrity} of them had no integrity attribute`;
    items.push(`${withSrc} script tag${withSrc === 1 ? "" : "s"} loaded a URL; ${integrityText}.`);
    if (externalOrigins.size > 0) {
      items.push(`Scripts referenced ${externalOrigins.size} external origin${externalOrigins.size === 1 ? "" : "s"}.`);
    }
  }
  return items;
}

function hasInvalidSameSite(rawSetCookies) {
  return rawSetCookies.some((cookieString) =>
    cookieString.split(";").some((part) => {
      const pieces = part.trim().split("=");
      if ((pieces[0] || "").trim().toLowerCase() !== "samesite") return false;
      const value = pieces.slice(1).join("=").trim().toLowerCase();
      return !["lax", "strict", "none"].includes(value);
    }),
  );
}

function cookiesEvidence({ jar, outcome, https, primaryFinal }) {
  const cookies = jar?.serializeSync()?.cookies ?? [];
  const items = [];
  if (cookies.length === 0) {
    items.push("No cookies were set during the checked requests.");
  } else {
    const names = cookies
      .map((cookie) => cleanText(String(cookie.key ?? ""), 40))
      .filter(Boolean)
      .slice(0, 8);
    items.push(`Set-Cookie headers set ${cookies.length} cookie${cookies.length === 1 ? "" : "s"}${names.length ? `: ${names.join(", ")}` : ""}.`);
    const insecure = cookies.filter((cookie) => !cookie.secure).length;
    if (insecure === 0) {
      items.push(`All ${cookies.length} cookie${cookies.length === 1 ? "" : "s"} had the Secure flag.`);
    } else {
      items.push(`${insecure} of ${cookies.length} cookie${cookies.length === 1 ? "" : "s"} did not have the Secure flag.`);
    }
    if (
      outcome === "cookies-samesite-flag-invalid" ||
      hasInvalidSameSite(rawHeaderValues(primaryFinal.headers, "set-cookie"))
    ) {
      items.push("A Set-Cookie header used an invalid SameSite value.");
    }
    const missingSameSite = cookies.filter((cookie) => !cookie.sameSite).length;
    if (missingSameSite > 0) {
      items.push(`${missingSameSite} cookie${missingSameSite === 1 ? "" : "s"} did not set a SameSite attribute.`);
    }
    const sessionCookies = cookies.filter((cookie) => /login|sess/i.test(String(cookie.key ?? "")));
    if (sessionCookies.length > 0) {
      const missingHttpOnly = sessionCookies
        .filter((cookie) => !cookie.httpOnly)
        .map((cookie) => cleanText(String(cookie.key ?? ""), 40))
        .filter(Boolean);
      if (missingHttpOnly.length > 0) {
        items.push(`Session cookie${missingHttpOnly.length === 1 ? "" : "s"} missing HttpOnly: ${missingHttpOnly.slice(0, 4).join(", ")}.`);
      } else {
        items.push(`All ${sessionCookies.length} session cookie${sessionCookies.length === 1 ? "" : "s"} had the HttpOnly flag.`);
      }
    }
  }
  if (!isUsable(https)) {
    const failure = schemeFailure(https, "https");
    if (failure) items.push(`${failure} HSTS protection for cookies could not be evaluated.`);
  }
  return items;
}

function corsEvidence(cors) {
  if (!cors || !cors.completed || !cors.final) return [corsFailureNote(cors)];
  const items = [];
  const status = cors.final.status;
  const allowOrigin = rawFirstHeader(cors.final.headers, "access-control-allow-origin");
  if (allowOrigin) {
    items.push(`Access-Control-Allow-Origin: ${allowOrigin} on the preflight response (status ${status}).`);
  } else {
    items.push(`No Access-Control-Allow-Origin header on the preflight response (status ${status}).`);
  }
  const allowCredentials = rawFirstHeader(cors.final.headers, "access-control-allow-credentials");
  if (allowCredentials) items.push(`Access-Control-Allow-Credentials: ${allowCredentials}.`);
  const allowMethods = rawFirstHeader(cors.final.headers, "access-control-allow-methods");
  if (allowMethods) items.push(`Access-Control-Allow-Methods: ${allowMethods}.`);
  return items;
}

function evidenceForCheck(id, context) {
  switch (id) {
    case "content-security-policy":
      return cspEvidence(context);
    case "cookies":
      return cookiesEvidence(context);
    case "cross-origin-embedder-policy":
      return singleHeaderEvidence({
        header: "cross-origin-embedder-policy",
        label: "Cross-Origin-Embedder-Policy",
        ...context,
      });
    case "cross-origin-opener-policy":
      return singleHeaderEvidence({
        header: "cross-origin-opener-policy",
        label: "Cross-Origin-Opener-Policy",
        ...context,
      });
    case "cross-origin-resource-policy":
      return singleHeaderEvidence({
        header: "cross-origin-resource-policy",
        label: "Cross-Origin-Resource-Policy",
        metaName: "cross-origin-resource-policy",
        ...context,
      });
    case "cross-origin-resource-sharing":
      return corsEvidence(context.cors);
    case "redirection":
      return redirectionEvidence(context);
    case "referrer-policy":
      return singleHeaderEvidence({
        header: "referrer-policy",
        label: "Referrer-Policy",
        metaName: "referrer-policy",
        ...context,
      });
    case "strict-transport-security":
      return hstsEvidence(context);
    case "subresource-integrity":
      return sriEvidence(context);
    case "x-content-type-options":
      return singleHeaderEvidence({
        header: "x-content-type-options",
        label: "X-Content-Type-Options",
        ...context,
      });
    case "x-frame-options": {
      const values = rawHeaderValues(context.primaryFinal.headers, "x-frame-options");
      if (values.length > 0) {
        return [`X-Frame-Options: ${values.join(", ")} on the final ${context.primaryLabel} response.`];
      }
      if (context.outcome === "x-frame-options-implemented-via-csp") {
        return [`CSP frame-ancestors restricts framing; no X-Frame-Options header on the final ${context.primaryLabel} response.`];
      }
      return [`No X-Frame-Options header on the final ${context.primaryLabel} response.`];
    }
    default:
      return ["No extra detail was recorded for this check."];
  }
}

function finalizeEvidence(items) {
  const evidence = [];
  for (const item of items || []) {
    const text = cleanText(item, MAX_EVIDENCE_LENGTH);
    if (text && !evidence.includes(text)) evidence.push(text);
    if (evidence.length >= MAX_EVIDENCE_ITEMS) break;
  }
  return evidence.length > 0 ? evidence : ["No extra detail was recorded for this check."];
}

export function createBaselineResult({
  target,
  hostname,
  scannedAt,
  durationMs,
  primaryScheme,
  http,
  https,
  cors,
  robots,
  config,
}) {
  const { requests, jar } = buildEngineRequests({
    hostname,
    primaryScheme,
    http,
    https,
    cors,
    robots,
    config,
  });
  const analysis = analyzeScan(requests);
  const primary = primaryScheme === "https" ? https : http;
  const context = {
    primaryScheme,
    primaryLabel: primaryScheme === "https" ? "HTTPS" : "HTTP",
    primaryFinal: primary.final,
    httpEquiv: requests.responses.auto.httpEquiv,
    http,
    https,
    cors,
    jar,
  };

  const checks = Object.entries(analysis.tests).map(([id, output]) => {
    const outcome = typeof output.result === "string" ? output.result : "";
    const modifier = typeof output.scoreModifier === "number" ? output.scoreModifier : 0;
    const title = cleanText(String(output.constructor?.title ?? id), 80) || id;
    let status = modifier < 0 ? "action" : modifier > 0 ? "good" : "neutral";
    let summary = cleanText(htmlToText(output.scoreDescription), 600) || "No plain-language summary is available for this result.";
    let recommendation = cleanText(htmlToText(getRecommendation(outcome)), 600);
    let returnedOutcome = outcome;
    let evidence = finalizeEvidence(evidenceForCheck(id, { ...context, outcome }));

    if (id === "cross-origin-resource-sharing" && (!cors || !cors.completed || !cors.final)) {
      status = "neutral";
      returnedOutcome = CORS_UNCHECKED_OUTCOME;
      summary = "Scout could not complete the CORS preflight, so the site's CORS policy was not evaluated.";
      recommendation = "";
      evidence = finalizeEvidence([corsFailureNote(cors)]);
    }

    const topic = getTopicLink(id);
    let learnMore = MDN_BASE;
    if (topic) {
      try {
        learnMore = new URL(topic, MDN_BASE).href;
      } catch {
        learnMore = MDN_BASE;
      }
    }

    return {
      id,
      group: "headers-cookies",
      title,
      status,
      ...(status === "action" ? { severity: baselineSeverity(id) } : {}),
      outcome: returnedOutcome,
      summary,
      recommendation,
      evidence,
      learnMore,
    };
  });

  return {
    target,
    scannedAt,
    durationMs,
    engine: {
      name: config.engineName,
      version: config.engineVersion,
      algorithmVersion: analysis.scan.algorithmVersion,
    },
    coverage: { kind: "passive-http-baseline", checksRun: checks.length },
    grade: analysis.scan.grade,
    score: analysis.scan.score,
    needsAttention: checks.some((check) => check.status === "action"),
    checks,
  };
}


