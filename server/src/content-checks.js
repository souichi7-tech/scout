import { parseDocument } from "htmlparser2";

const MAX_EVIDENCE = 6;
const MAX_EVIDENCE_LENGTH = 280;
const MAX_EXAMPLES = 5;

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

function headerValues(headers, name) {
  const wanted = name.toLowerCase();
  const values = [];
  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) values.push(...value.map(String));
    else if (value !== undefined && value !== null) values.push(String(value));
  }
  return values;
}

function walkNodes(node, visit) {
  if (!node || typeof node !== "object") return;
  visit(node);
  if (Array.isArray(node.children)) {
    for (const child of node.children) walkNodes(child, visit);
  }
}

function isElement(node) {
  return Boolean(node && typeof node.name === "string" && node.attribs);
}

function textContent(node) {
  let text = "";
  walkNodes(node, (child) => {
    if (child.type === "text" && typeof child.data === "string") text += child.data;
  });
  return text;
}

function parseHtml(html) {
  try {
    return parseDocument(html);
  } catch {
    return null;
  }
}

export function sanitizeDisplayUrl(value, base) {
  if (typeof value !== "string" || !value.trim()) return "";
  try {
    const url = new URL(value.trim(), base);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "";
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return url.href;
  } catch {
    return "";
  }
}

export function isDirectoryListing(html) {
  if (typeof html !== "string" || !html.trim()) return false;
  const doc = parseHtml(html);
  if (!doc) return false;
  let title = "";
  let heading = "";
  let hasParentLink = false;
  let hasEntryLink = false;
  walkNodes(doc, (node) => {
    if (!isElement(node)) return;
    const tag = node.name.toLowerCase();
    if (tag === "title" && !title) title = textContent(node);
    else if (tag === "h1" && !heading) heading = textContent(node);
    else if (tag === "a") {
      const href = String(node.attribs.href || "").trim();
      const text = textContent(node).trim();
      if (/^\.\.\/?$/.test(href) || /^parent directory$/i.test(text)) hasParentLink = true;
      else if (href && !href.startsWith("#") && !/^https?:/i.test(href)) hasEntryLink = true;
    }
  });
  const titleMatch = /^Index of \/.*$/i.test(cleanText(title));
  const headingMatch = /^Index of \/.*$/i.test(cleanText(heading));
  return titleMatch && (hasParentLink || (headingMatch && hasEntryLink));
}

export function parseCsp(headerValuesInput) {
  const rawValues = Array.isArray(headerValuesInput)
    ? headerValuesInput
    : typeof headerValuesInput === "string"
      ? [headerValuesInput]
      : [];
  const policies = [];
  for (const raw of rawValues) {
    if (typeof raw !== "string") continue;
    for (const rawPolicy of raw.split(",")) {
      const policyText = rawPolicy.trim();
      if (!policyText) continue;
      const directives = {};
      for (const segment of policyText.split(";")) {
        const tokens = segment.trim().split(/\s+/).filter(Boolean);
        if (tokens.length === 0) continue;
        const name = tokens[0].toLowerCase();
        if (Object.prototype.hasOwnProperty.call(directives, name)) continue;
        directives[name] = tokens.slice(1).map((token) => token.toLowerCase());
      }
      if (Object.keys(directives).length > 0) policies.push(directives);
    }
  }
  return policies;
}

function evaluateCspPolicy(policy) {
  const hasOwn = (name) => Object.prototype.hasOwnProperty.call(policy, name);
  const effective = hasOwn("script-src")
    ? policy["script-src"]
    : hasOwn("default-src")
      ? policy["default-src"]
      : null;
  if (effective === null) {
    return { noRestriction: true, broad: false, unsafeInline: false, unsafeEval: false, tokens: [] };
  }
  const broadTokens = effective.filter(
    (token) => token === "*" || token === "http:" || token.startsWith("http://"),
  );
  const hasTrustedInlineToken = effective.some(
    (token) =>
      token.startsWith("'nonce-") ||
      token.startsWith("'sha256-") ||
      token.startsWith("'sha384-") ||
      token.startsWith("'sha512-") ||
      token === "'strict-dynamic'",
  );
  const unsafeInline = effective.includes("'unsafe-inline'") && !hasTrustedInlineToken;
  const unsafeEval = effective.includes("'unsafe-eval'");
  return {
    noRestriction: false,
    broad: broadTokens.length > 0,
    broadTokens,
    unsafeInline,
    unsafeEval,
    tokens: effective,
  };
}

function mixedContentEvidence(active, passive) {
  const items = [
    ...active.map((url) => `Active: ${url}`),
    ...passive.map((url) => `Passive: ${url}`),
  ];
  if (items.length <= MAX_EXAMPLES) return finalizeEvidence(items);
  return finalizeEvidence([
    ...items.slice(0, MAX_EXAMPLES),
    `...and ${items.length - MAX_EXAMPLES} more insecure HTTP resource(s).`,
  ]);
}

function evaluateMixedContent({ html, finalUrl, primaryScheme }) {
  if (primaryScheme !== "https") {
    return {
      id: "mixed-content",
      status: "not-checked",
      outcome: "mixed-content-not-https",
      summary: "Mixed content only applies to pages served over HTTPS.",
      recommendation: "No action taken for this check.",
      evidence: ["The primary page was not served over verified HTTPS."],
    };
  }
  if (typeof html !== "string") {
    return {
      id: "mixed-content",
      status: "not-checked",
      outcome: "mixed-content-not-checked",
      summary: "The main HTML page was not available to inspect for mixed content.",
      recommendation: "No action taken for this check.",
      evidence: ["The main HTML page was not available to inspect."],
    };
  }
  const doc = parseHtml(html);
  if (!doc) {
    return {
      id: "mixed-content",
      status: "not-checked",
      outcome: "mixed-content-not-checked",
      summary: "The main HTML page could not be parsed for mixed content.",
      recommendation: "No action taken for this check.",
      evidence: ["The main HTML page could not be parsed."],
    };
  }
  const active = new Set();
  const passive = new Set();
  const add = (set, value) => {
    if (typeof value !== "string") return;
    const trimmed = value.trim();
    if (!/^http:\/\//i.test(trimmed)) return;
    const safe = sanitizeDisplayUrl(trimmed, finalUrl) || cleanText(trimmed.split(/[?#]/)[0]);
    if (safe) set.add(clip(safe, 200));
  };
  const addSrcset = (value) => {
    if (typeof value !== "string") return;
    for (const part of value.split(",")) {
      const url = part.trim().split(/\s+/)[0];
      if (url) add(passive, url);
    }
  };
  walkNodes(doc, (node) => {
    if (!isElement(node)) return;
    const tag = node.name.toLowerCase();
    const attrs = node.attribs;
    if (tag === "script" || tag === "iframe" || tag === "embed") add(active, attrs.src);
    else if (tag === "object") add(active, attrs.data);
    else if (tag === "link") {
      const rel = String(attrs.rel || "").toLowerCase().split(/\s+/);
      if (rel.includes("stylesheet")) add(active, attrs.href);
      else if (rel.includes("icon") || rel.includes("apple-touch-icon") || rel.includes("mask-icon")) {
        add(passive, attrs.href);
      }
    } else if (tag === "img" || tag === "source") {
      add(passive, attrs.src);
      addSrcset(attrs.srcset);
    } else if (tag === "video") {
      add(passive, attrs.src);
      add(passive, attrs.poster);
    } else if (tag === "audio" || tag === "track") {
      add(passive, attrs.src);
    } else if (tag === "input" && String(attrs.type || "").toLowerCase() === "image") {
      add(passive, attrs.src);
    }
  });
  const activeList = [...active];
  const passiveList = [...passive];
  if (activeList.length > 0) {
    const evidence = mixedContentEvidence(activeList, passiveList);
    return {
      id: "mixed-content",
      status: "action",
      severity: "high",
      outcome: "mixed-content-active",
      summary: "This HTTPS page loads active content over insecure HTTP.",
      recommendation:
        "Serve every script, stylesheet, and frame over HTTPS, then update any hard-coded http:// links.",
      evidence: finalizeEvidence(evidence),
    };
  }
  if (passiveList.length > 0) {
    return {
      id: "mixed-content",
      status: "action",
      severity: "medium",
      outcome: "mixed-content-passive",
      summary: "This HTTPS page loads images or media over insecure HTTP.",
      recommendation:
        "Serve images and media over HTTPS to avoid mixed-content warnings and tampering.",
      evidence: mixedContentEvidence([], passiveList),
    };
  }
  return {
    id: "mixed-content",
    status: "good",
    outcome: "mixed-content-none",
    summary: "No insecure http:// resources were found in HTML attributes.",
    recommendation: "No action needed for this check.",
    evidence: ["No active or passive http:// resources were found in HTML attributes."],
  };
}

function collectForms(doc, finalUrl) {
  const forms = [];
  let passwordInputs = 0;
  walkNodes(doc, (node) => {
    if (
      isElement(node) &&
      node.name.toLowerCase() === "input" &&
      String(node.attribs.type || "").toLowerCase() === "password"
    ) {
      passwordInputs += 1;
    }
  });
  walkNodes(doc, (node) => {
    if (!isElement(node) || node.name.toLowerCase() !== "form") return;
    let passwords = 0;
    walkNodes(node, (child) => {
      if (
        isElement(child) &&
        child.name.toLowerCase() === "input" &&
        String(child.attribs.type || "").toLowerCase() === "password"
      ) {
        passwords += 1;
      }
    });
    const rawAction = typeof node.attribs.action === "string" ? node.attribs.action.trim() : "";
    const target = rawAction || finalUrl;
    let resolved = null;
    try {
      resolved = new URL(target, finalUrl);
    } catch {
      resolved = null;
    }
    const rawMethod = typeof node.attribs.method === "string" ? node.attribs.method.trim() : "";
    const method = rawMethod ? rawMethod.toLowerCase() : "get";
    const displayAction =
      sanitizeDisplayUrl(target, finalUrl) ||
      (resolved ? `${resolved.protocol}//${resolved.host}${resolved.pathname}` : "");
    forms.push({
      isGet: method === "get",
      scheme: resolved ? resolved.protocol : "",
      displayAction,
      passwords,
    });
  });
  return { forms, passwordInputs };
}

function evaluateForms({ html, finalUrl, primaryScheme }) {
  if (typeof html !== "string") {
    return {
      id: "forms",
      status: "not-checked",
      outcome: "forms-not-checked",
      summary: "The main HTML page was not available to inspect for insecure forms.",
      recommendation: "No action taken for this check.",
      evidence: ["The main HTML page was not available to inspect."],
    };
  }
  const doc = parseHtml(html);
  if (!doc) {
    return {
      id: "forms",
      status: "not-checked",
      outcome: "forms-not-checked",
      summary: "The main HTML page could not be parsed for insecure forms.",
      recommendation: "No action taken for this check.",
      evidence: ["The main HTML page could not be parsed."],
    };
  }
  const { forms, passwordInputs } = collectForms(doc, finalUrl);
  if (passwordInputs > 0 && primaryScheme === "http") {
    return {
      id: "forms",
      status: "action",
      severity: "high",
      outcome: "forms-password-over-http",
      summary: "This page collects passwords over insecure HTTP.",
      recommendation: "Serve this page and its login form over HTTPS only.",
      evidence: [
        `${passwordInputs} password field(s) appear on a page served over http://.`,
      ],
    };
  }
  const insecureActions = forms.filter((form) => form.scheme === "http:");
  if (insecureActions.length > 0) {
    const actions = [];
    for (const form of insecureActions) {
      const action = form.displayAction || "(unresolved action)";
      if (!actions.includes(action)) actions.push(action);
    }
    const examples = actions.slice(0, MAX_EXAMPLES - 1).map((action) => `Action: ${action}`);
    const extra =
      actions.length > examples.length
        ? [`...and ${actions.length - examples.length} more insecure form action(s).`]
        : [];
    return {
      id: "forms",
      status: "action",
      severity: "high",
      outcome: "forms-insecure-action",
      summary: "At least one form submits to an insecure http:// address.",
      recommendation: "Change form actions to HTTPS so submitted data is encrypted in transit.",
      evidence: finalizeEvidence([
        `${insecureActions.length} form(s) submit to an http:// address.`,
        ...examples,
        ...extra,
      ]),
    };
  }
  const getPasswordForms = forms.filter((form) => form.isGet && form.passwords > 0);
  if (getPasswordForms.length > 0) {
    return {
      id: "forms",
      status: "action",
      severity: "high",
      outcome: "forms-password-get",
      summary: "A password field is inside a form that submits with GET.",
      recommendation:
        "Use method=\"post\" for forms that contain passwords so values do not appear in URLs.",
      evidence: [
        `${getPasswordForms.length} form(s) use GET while containing a password field.`,
      ],
    };
  }
  return {
    id: "forms",
    status: "good",
    outcome: "forms-clean",
    summary: "No insecure form actions or password forms were found.",
    recommendation: "No action needed for this check.",
    evidence: [
      forms.length === 0
        ? "No forms were found on the page."
        : `${forms.length} form(s) checked; no insecure action, GET password, or password over HTTP found.`,
    ],
  };
}

function evaluateCspStrength({ headers }) {
  const enforced = headerValues(headers, "content-security-policy");
  const policies = parseCsp(enforced).map(evaluateCspPolicy);
  if (policies.length === 0) {
    const reportOnly = headerValues(headers, "content-security-policy-report-only").length > 0;
    return {
      id: "csp-strength",
      status: "not-checked",
      outcome: "csp-not-enforced",
      summary: reportOnly
        ? "Only a report-only CSP was present, so scripts are not restricted by it."
        : "No enforced Content-Security-Policy header was present.",
      recommendation: "The baseline CSP check covers adding an enforced policy; this check measures its strength.",
      evidence: [
        reportOnly
          ? "Content-Security-Policy-Report-Only does not enforce restrictions."
          : "No enforced Content-Security-Policy header was present.",
      ],
    };
  }
  const allNoRestriction = policies.every((policy) => policy.noRestriction);
  const allUnrestricted = policies.every((policy) => policy.noRestriction || policy.broad);
  if (allUnrestricted) {
    const broadTokens = [...new Set(policies.flatMap((policy) => policy.broadTokens || []))];
    const outcome = allNoRestriction || broadTokens.length === 0
      ? "csp-no-script-restriction"
      : "csp-broad-script-sources";
    const evidence = outcome === "csp-no-script-restriction"
      ? ["Enforced CSP has no script-src and no default-src restriction."]
      : [
          `Every enforced CSP allows a broad script source: ${broadTokens.join(", ")}.`,
        ];
    return {
      id: "csp-strength",
      status: "action",
      severity: "high",
      outcome,
      summary:
        outcome === "csp-no-script-restriction"
          ? "The enforced CSP does not restrict where scripts can load from."
          : "The enforced CSP allows wildcard or insecure HTTP script sources.",
      recommendation:
        outcome === "csp-no-script-restriction"
          ? "Add a script-src (or default-src) directive that lists only trusted script sources."
          : "Replace wildcard or http: script sources with specific HTTPS origins.",
      evidence: finalizeEvidence(evidence),
    };
  }
  const allUnsafeInline = policies.every((policy) => policy.unsafeInline);
  const allUnsafeEval = policies.every((policy) => policy.unsafeEval);
  if (allUnsafeInline || allUnsafeEval) {
    const allowed = [];
    if (allUnsafeInline) allowed.push("'unsafe-inline'");
    if (allUnsafeEval) allowed.push("'unsafe-eval'");
    return {
      id: "csp-strength",
      status: "action",
      severity: "medium",
      outcome: "csp-unsafe-script-sources",
      summary: `Every enforced CSP allows ${allowed.join(" and ")} for scripts.`,
      recommendation:
        "Remove 'unsafe-inline' and 'unsafe-eval' from script-src; use nonces or hashes for inline scripts.",
      evidence: finalizeEvidence([
        `Every enforced CSP allows ${allowed.join(" and ")} for scripts.`,
        `${policies.length} enforced polic${policies.length === 1 ? "y" : "ies"} checked.`,
      ]),
    };
  }
  return {
    id: "csp-strength",
    status: "good",
    outcome: "csp-strong",
    summary: "The enforced CSP restricts scripts without unsafe-inline or unsafe-eval.",
    recommendation: "No action needed for this check.",
    evidence: [
      `Enforced CSP restricts scripts (${policies.length} polic${policies.length === 1 ? "y" : "ies"} checked).`,
    ],
  };
}

function evaluateDirectoryRoot({ html }) {
  if (typeof html !== "string") {
    return {
      id: "directory-listing",
      status: "not-checked",
      outcome: "directory-root-not-checked",
      summary: "The main HTML page was not available to inspect for a directory listing.",
      recommendation: "No action taken for this check.",
      evidence: ["The main HTML page was not available to inspect."],
      rootListing: null,
    };
  }
  if (isDirectoryListing(html)) {
    return {
      id: "directory-listing",
      status: "action",
      severity: "high",
      outcome: "directory-listing-root",
      summary: "The main page shows a directory listing.",
      recommendation:
        "Disable directory listing (autoindex) for public directories, or add an index page.",
      evidence: ["The main page returned an autoindex-style directory listing."],
      rootListing: true,
    };
  }
  return {
    id: "directory-listing",
    status: "good",
    outcome: "directory-root-clean",
    summary: "The main page is not a directory listing.",
    recommendation: "No action needed for this check.",
    evidence: ["The main page did not contain an autoindex-style directory listing."],
    rootListing: false,
  };
}

function evaluatePermissionsPolicy({ headers }) {
  const values = headerValues(headers, "permissions-policy")
    .map((value) => value.trim())
    .filter(Boolean);
  if (values.length > 0) {
    return {
      id: "permissions-policy",
      status: "good",
      outcome: "permissions-policy-present",
      summary: "The Permissions-Policy header is present.",
      recommendation: "No action needed for this check.",
      evidence: ["Permissions-Policy header present."],
    };
  }
  return {
    id: "permissions-policy",
    status: "action",
    severity: "low",
    outcome: "permissions-policy-missing",
    summary: "The Permissions-Policy header is missing.",
    recommendation:
      "Add a Permissions-Policy header that disables browser features the site does not use.",
    evidence: ["The Permissions-Policy header was not present."],
  };
}

function evaluateInformationDisclosure({ headers }) {
  const entries = [
    ["Server", clip(headerValues(headers, "server").join(", "), 120)],
    ["X-Powered-By", clip(headerValues(headers, "x-powered-by").join(", "), 120)],
  ].filter(([, value]) => value);
  const versioned = entries.filter(([, value]) => /\d/.test(value));
  if (versioned.length > 0) {
    return {
      id: "information-disclosure",
      status: "action",
      severity: "low",
      outcome: "version-disclosure",
      summary: "Response headers reveal software version numbers.",
      recommendation: "Remove or generalize version details from Server and X-Powered-By headers.",
      evidence: finalizeEvidence(versioned.map(([name, value]) => `${name}: ${value}`)),
    };
  }
  if (entries.length > 0) {
    return {
      id: "information-disclosure",
      status: "neutral",
      outcome: "server-info-present",
      summary: "Response headers name server software but include no version numbers.",
      recommendation:
        "No urgent action; consider removing Server and X-Powered-By headers to reduce fingerprinting.",
      evidence: finalizeEvidence(entries.map(([name]) => `${name} header present without a version number.`)),
    };
  }
  return {
    id: "information-disclosure",
    status: "good",
    outcome: "no-version-disclosure",
    summary: "No Server or X-Powered-By headers were returned.",
    recommendation: "No action needed for this check.",
    evidence: ["No Server or X-Powered-By headers were present."],
  };
}

export function evaluateContentChecks({ html, finalUrl, primaryScheme, headers }) {
  const context = { html, finalUrl, primaryScheme, headers: headers || {} };
  return [
    evaluateMixedContent(context),
    evaluateForms(context),
    evaluateCspStrength(context),
    evaluateDirectoryRoot(context),
    evaluatePermissionsPolicy(context),
    evaluateInformationDisclosure(context),
  ];
}
