/* ============================================================
   Scout — Read-only website security audit. Single page, no build step.
   ============================================================ */

const SCAN_API_PATH = "/api/scan";
const GRADE_INFO_URL = "https://developer.mozilla.org/en-US/observatory";
const FREE_SCANS_PER_MONTH = 1;
const PLAN_KEY = "scout-plan";
const USAGE_KEY = "scout-scan-usage";

const ERROR_MESSAGES = {
  INVALID_REQUEST: "Scout couldn't read that request. Please try again.",
  INVALID_URL:
    "That URL can't be checked. Enter a public homepage URL starting with http:// or https:// — no IP addresses, login details, or custom ports.",
  AUTHORIZATION_REQUIRED: "Please confirm you own this site or have permission to scan it.",
  ORIGIN_NOT_ALLOWED: "The live scanner isn't configured for this page's address. Check back soon.",
  TARGET_BLOCKED:
    "Scout only checks public website addresses. That target can't be reached from the public internet.",
  TARGET_TLS_INVALID:
    "That site's HTTPS certificate couldn't be verified. Fix the certificate and try again.",
  TARGET_RESPONSE_UNSUPPORTED:
    "The site's main page returned a status Scout can't evaluate in a read-only audit. Try the address of the page that loads normally.",
  TARGET_UNREACHABLE:
    "We couldn't reach that site. Check the address, or try again when the site is available.",
  TARGET_TIMEOUT: "The check took too long and had to stop. Try again in a moment.",
  RATE_LIMITED: "Too many checks from this network right now.",
  SCANNER_BUSY: "Scout is busy right now.",
  INTERNAL_ERROR: "Something went wrong on Scout's side. Try again in a moment.",
};

const RETRY_SUFFIX = {
  RATE_LIMITED: "Wait a little and try again.",
  SCANNER_BUSY: "Try again in a moment.",
};

/* ============================================================
   Plan & quota (pure helpers, Node-testable)
   ============================================================ */

function getMonthKey(now = new Date()) {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`;
}

function normalizePlan(value) {
  return value === "pro" ? "pro" : "free";
}

function normalizeUsage(usage, now = new Date()) {
  const month = getMonthKey(now);
  let data = usage;
  if (typeof usage === "string") {
    try {
      data = JSON.parse(usage);
    } catch {
      data = null;
    }
  }
  if (!data || typeof data !== "object" || data.month !== month) {
    return { month, count: 0 };
  }
  const count = Number.isFinite(data.count) && data.count > 0 ? Math.floor(data.count) : 0;
  return { month, count };
}

function getScanAllowance(plan, usage, now = new Date()) {
  const { month, count } = normalizeUsage(usage, now);
  if (normalizePlan(plan) === "pro") {
    return { allowed: true, plan: "pro", used: count, limit: null, remaining: null, month };
  }
  const remaining = Math.max(0, FREE_SCANS_PER_MONTH - count);
  return {
    allowed: remaining > 0,
    plan: "free",
    used: count,
    limit: FREE_SCANS_PER_MONTH,
    remaining,
    month,
  };
}

function recordScanUsage(usage, now = new Date()) {
  const { month, count } = normalizeUsage(usage, now);
  return { month, count: count + 1 };
}

function getPlanView(plan, usage, now = new Date()) {
  const allowance = getScanAllowance(plan, usage, now);
  const isPro = allowance.plan === "pro";
  let planLine;
  if (isPro) {
    planLine = "Pro (Demo) · Unlimited scans";
  } else if (allowance.remaining > 0) {
    planLine = `Free plan · ${allowance.remaining} free scan${allowance.remaining === 1 ? "" : "s"} left this month`;
  } else {
    planLine = "Free plan · No free scans left this month";
  }
  return {
    planLine,
    pricingStatus: isPro
      ? "You're on Pro (Demo) — unlimited scans unlocked on this device."
      : "You're on the Free plan — 1 scan per month.",
    upgradeLabel: isPro ? "Pro active (Demo)" : "Upgrade to Pro (Demo)",
    upgradeDisabled: isPro,
    downgradeHidden: !isPro,
    quotaExhausted: !allowance.allowed,
  };
}

/* ============================================================
   Scan request / response helpers (pure, Node-testable)
   ============================================================ */

function validateScanInput(url) {
  const value = String(url || "").trim();
  if (!value) {
    return { ok: false, message: "Please enter a website URL." };
  }
  if (!/^https?:\/\//i.test(value)) {
    return { ok: false, message: "Enter a valid URL starting with http:// or https://." };
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { ok: false, message: "That URL doesn't look valid. Check it and try again." };
  }
  if (!parsed.hostname) {
    return { ok: false, message: "That URL doesn't look valid. Check it and try again." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, message: "Enter the public homepage URL without login details." };
  }
  return { ok: true };
}

function validateAuthorization(checked) {
  if (checked === true) return { ok: true };
  return {
    ok: false,
    message: "Confirm you own this site or have permission to scan it.",
  };
}

function normalizeApiBase(value) {
  const raw = String(value || "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    return raw;
  } catch {
    return "";
  }
}

function buildScanRequest(apiBase, url) {
  return {
    endpoint: `${normalizeApiBase(apiBase)}${SCAN_API_PATH}`,
    init: {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: String(url).trim(), authorized: true }),
      credentials: "omit",
    },
  };
}

function getScanErrorMessage(code, retryAfter) {
  const known = Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, code);
  const base = known ? ERROR_MESSAGES[code] : "We couldn't finish that check. Try again in a moment.";
  if (code === "RATE_LIMITED" || code === "SCANNER_BUSY") {
    if (retryAfter) {
      const seconds = Number.parseInt(String(retryAfter), 10);
      if (Number.isFinite(seconds) && seconds > 0) {
        return `${base} Try again in about ${seconds} seconds.`;
      }
    }
    return `${base} ${RETRY_SUFFIX[code]}`;
  }
  return base;
}

function getErrorField(code) {
  if (code === "AUTHORIZATION_REQUIRED") return "scan-authorized";
  if (code === "INVALID_URL") return "website-url";
  return null;
}

function interpretScanResponse(httpStatus, payload, retryAfter) {
  const result = payload && payload.ok === true ? payload.result : null;
  const coverage = result && result.coverage;
  const summary = result && result.summary;
  const usable =
    httpStatus >= 200 &&
    httpStatus < 300 &&
    result &&
    typeof result === "object" &&
    Array.isArray(result.checks) &&
    result.checks.length === 25 &&
    coverage &&
    typeof coverage === "object" &&
    coverage.kind === "read-only-audit" &&
    coverage.checksRun === 25 &&
    summary &&
    typeof summary === "object" &&
    summary.total === 25;
  if (usable) return { ok: true, result };

  const code = payload && payload.error && typeof payload.error.code === "string"
    ? payload.error.code
    : "";
  const known = Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, code);
  if (known) {
    return { ok: false, code, message: getScanErrorMessage(code, retryAfter) };
  }
  return {
    ok: false,
    code: "UNEXPECTED_RESPONSE",
    message: "The live scanner sent back an unexpected response. Try again in a moment.",
  };
}

function normalizeCheckStatus(status) {
  if (status === "action" || status === "good" || status === "not-checked") return status;
  return "neutral";
}

function statusLabel(status) {
  const normalized = normalizeCheckStatus(status);
  if (normalized === "action") return "Action suggested";
  if (normalized === "good") return "No action needed for this check";
  if (normalized === "not-checked") return "Not checked";
  return "Informational only";
}

const SEVERITY_LABELS = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

const SEVERITY_RANK = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const GROUP_LABELS = {
  "headers-cookies": "Headers & cookies",
  tls: "TLS",
  "dns-email": "DNS & email",
  "page-content": "Page content",
  "exposure-hardening": "Exposure & hardening",
};

function severityKey(value) {
  const key = String(value || "").toLowerCase();
  return Object.prototype.hasOwnProperty.call(SEVERITY_LABELS, key) ? key : "";
}

function severityLabel(value) {
  const key = severityKey(value);
  return key ? SEVERITY_LABELS[key] : "";
}

function groupLabel(value) {
  const key = String(value || "");
  return Object.prototype.hasOwnProperty.call(GROUP_LABELS, key) ? GROUP_LABELS[key] : "";
}

function sortActionChecks(checks) {
  if (!Array.isArray(checks)) return [];
  return checks
    .map((check, index) => ({ check, index }))
    .sort((a, b) => {
      const rankA = severityKey(a.check && a.check.severity);
      const rankB = severityKey(b.check && b.check.severity);
      const valueA = rankA ? SEVERITY_RANK[rankA] : 4;
      const valueB = rankB ? SEVERITY_RANK[rankB] : 4;
      return valueA - valueB || a.index - b.index;
    })
    .map((entry) => entry.check);
}

function formatSummary(summary) {
  const data = summary && typeof summary === "object" ? summary : {};
  const count = (value) => (Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0);
  return `${count(data.urgent)} urgent · ${count(data.recommended)} recommended · ${count(data.passed)} passed · ${count(data.informational)} informational · ${count(data.notChecked)} not checked (${count(data.total)} checks)`;
}

function safeHttpsUrl(value) {
  try {
    const parsed = new URL(String(value));
    return parsed.protocol === "https:" ? parsed.href : "";
  } catch {
    return "";
  }
}

function formatScanTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "an unknown time";
  return new Intl.DateTimeFormat("en-US", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

/* ============================================================
   Plan storage & UI state (browser only)
   ============================================================ */

// shortcut: plan and usage live only in this browser's localStorage, swap for accounts + server payments when Pro is real
let memoryPlan = "free";
let memoryUsage = null;
let planStorageBlocked = false;
let usageStorageBlocked = false;

function readPlan() {
  if (planStorageBlocked) return memoryPlan;
  try {
    return normalizePlan(localStorage.getItem(PLAN_KEY));
  } catch {
    return memoryPlan;
  }
}

function writePlan(plan) {
  const next = normalizePlan(plan);
  memoryPlan = next;
  try {
    localStorage.setItem(PLAN_KEY, next);
  } catch {
    // Storage writes blocked: keep using the in-memory plan for this session
    planStorageBlocked = true;
  }
}

function readUsage() {
  if (usageStorageBlocked) return memoryUsage;
  try {
    const raw = localStorage.getItem(USAGE_KEY);
    memoryUsage = raw;
    return raw;
  } catch {
    return memoryUsage;
  }
}

function writeUsage(usage) {
  const raw = JSON.stringify(usage);
  memoryUsage = raw;
  try {
    localStorage.setItem(USAGE_KEY, raw);
  } catch {
    // Storage writes blocked: keep using the in-memory usage for this session
    usageStorageBlocked = true;
  }
}

/* ============================================================
   UI Elements & State
   ============================================================ */

const elements = typeof document !== "undefined" ? {
  scanForm: document.getElementById("scan-form"),
  websiteUrl: document.getElementById("website-url"),
  urlError: document.getElementById("url-error"),
  scanAuthorized: document.getElementById("scan-authorized"),
  authorizationError: document.getElementById("authorization-error"),
  errorSummary: document.getElementById("error-summary"),
  errorSummaryLink: document.getElementById("error-summary-link"),
  scanSubmit: document.getElementById("scan-submit"),
  startScan: document.getElementById("start-scan"),
  ctaScan: document.getElementById("cta-scan"),
  scannerStatus: document.getElementById("scanner-status"),
  scanStatus: document.getElementById("scan-status"),
  scanStep: document.getElementById("scan-step"),
  scanError: document.getElementById("scan-error"),
  scanErrorText: document.getElementById("scan-error-text"),
  rescan: document.getElementById("rescan"),
  planStatus: document.getElementById("plan-status"),
  quotaNotice: document.getElementById("quota-notice"),
  pricingStatus: document.getElementById("pricing-status"),
  downgradeBtn: document.getElementById("downgrade-btn"),
  upgradeMonthly: document.getElementById("upgrade-monthly"),
  upgradeYearly: document.getElementById("upgrade-yearly"),
  themeToggle: document.getElementById("theme-toggle"),
  themeMeta: document.querySelector('meta[name="theme-color"]'),

  results: document.getElementById("results"),
  resultsIcon: document.getElementById("results-icon"),
  resultsTitle: document.getElementById("results-title"),
  resultsMeta: document.getElementById("results-meta"),
  resultsSummary: document.getElementById("results-summary"),
  actionsTitle: document.getElementById("results-actions-title"),
  actionsList: document.getElementById("results-actions"),
  alsoList: document.getElementById("results-also"),
  limitsText: document.getElementById("results-limits-text"),

  isScanning: false,
} : {};

let apiBase = "";

function renderPlanUI() {
  const view = getPlanView(readPlan(), readUsage());
  if (elements.planStatus) elements.planStatus.textContent = view.planLine;
  if (elements.pricingStatus) elements.pricingStatus.textContent = view.pricingStatus;
  [elements.upgradeMonthly, elements.upgradeYearly].forEach((btn) => {
    if (!btn) return;
    btn.disabled = view.upgradeDisabled;
    btn.textContent = view.upgradeLabel;
  });
  if (elements.downgradeBtn) elements.downgradeBtn.hidden = view.downgradeHidden;
  if (!view.quotaExhausted && elements.quotaNotice) elements.quotaNotice.hidden = true;
}

function showQuotaNotice() {
  if (!elements.quotaNotice) return;
  elements.quotaNotice.hidden = false;
  elements.quotaNotice.focus();
}

function handleUpgrade(event) {
  if (event && event.preventDefault) event.preventDefault();
  writePlan("pro");
  renderPlanUI();
  scrollToElement(document.getElementById("scan"), "start");
  if (elements.websiteUrl) elements.websiteUrl.focus({ preventScroll: true });
}

function handleDowngrade() {
  writePlan("free");
  renderPlanUI();
}

/* ============================================================
   UI Helpers
   ============================================================ */

function prefersReducedMotion() {
  return typeof window !== "undefined" && window.matchMedia
    && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function scrollToElement(el, block) {
  if (!el) return;
  el.scrollIntoView({
    behavior: prefersReducedMotion() ? "auto" : "smooth",
    block: block || "start",
  });
}

function setFieldError(message) {
  if (elements.urlError) elements.urlError.textContent = message || "";
  if (!elements.websiteUrl) return;
  if (message) elements.websiteUrl.setAttribute("aria-invalid", "true");
  else elements.websiteUrl.removeAttribute("aria-invalid");
}

function setAuthError(message) {
  if (elements.authorizationError) elements.authorizationError.textContent = message || "";
  if (!elements.scanAuthorized) return;
  if (message) elements.scanAuthorized.setAttribute("aria-invalid", "true");
  else elements.scanAuthorized.removeAttribute("aria-invalid");
}

function clearFormErrors() {
  setFieldError("");
  setAuthError("");
  if (elements.errorSummary) elements.errorSummary.hidden = true;
  if (elements.scanError) elements.scanError.hidden = true;
  if (elements.scanErrorText) elements.scanErrorText.textContent = "";
}

function hideErrorSummaryIfClear() {
  if (!elements.errorSummary) return;
  const hasInline = Boolean(
    (elements.urlError && elements.urlError.textContent) ||
    (elements.authorizationError && elements.authorizationError.textContent)
  );
  if (!hasInline) elements.errorSummary.hidden = true;
}

function showFieldIssue(message, fieldId) {
  if (fieldId === "scan-authorized") setAuthError(message);
  else setFieldError(message);
  if (elements.errorSummary && elements.errorSummaryLink) {
    elements.errorSummaryLink.textContent = message;
    elements.errorSummaryLink.setAttribute("href", `#${fieldId}`);
    elements.errorSummary.hidden = false;
    elements.errorSummary.focus();
  }
}

function showScanError(message) {
  if (!elements.scanError) return;
  if (elements.scanErrorText) elements.scanErrorText.textContent = message;
  elements.scanError.hidden = false;
  elements.scanError.focus();
}

function setScannerUnavailable() {
  if (elements.scannerStatus) {
    elements.scannerStatus.hidden = false;
    elements.scannerStatus.textContent =
      "The live scanner isn't connected yet. Check back soon.";
  }
  if (elements.scanSubmit) {
    elements.scanSubmit.disabled = true;
    elements.scanSubmit.setAttribute("aria-disabled", "true");
  }
}

function setLoading(loading, url) {
  elements.isScanning = loading;
  if (elements.scanSubmit) {
    elements.scanSubmit.disabled = loading || !apiBase;
    elements.scanSubmit.classList.toggle("is-scanning", loading);
    if (loading) elements.scanSubmit.setAttribute("aria-busy", "true");
    else elements.scanSubmit.removeAttribute("aria-busy");
  }
  const label = elements.scanSubmit && elements.scanSubmit.querySelector
    ? elements.scanSubmit.querySelector(".btn__label")
    : null;
  if (label) label.textContent = loading ? "Checking site…" : "Run security check";
  if (elements.scanStatus) elements.scanStatus.hidden = !loading;
  if (loading && elements.scanStep) {
    let host = "the site";
    try {
      host = new URL(url).hostname || host;
    } catch {
      // Validation already passed; keep the neutral label if parsing somehow fails
    }
    elements.scanStep.textContent = `Running a read-only audit for ${host}…`;
  }
}

/* ============================================================
   Results Rendering
   ============================================================ */

const ICON_IN_PLACE = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.94-9.14"/><polyline points="22 4 12 14 9 10"/></svg>`;
const ICON_ACTIONS = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
const ICON_CHECK = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.94-9.14"/><polyline points="22 4 12 14 9 10"/></svg>`;
const ICON_ALERT = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
const ICON_INFO = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`;
const ICON_NOT_CHECKED = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="8" y1="12" x2="16" y2="12"/></svg>`;

const STATUS_ICONS = {
  action: ICON_ALERT,
  good: ICON_CHECK,
  neutral: ICON_INFO,
  "not-checked": ICON_NOT_CHECKED,
};

function svgSpan(icon, className) {
  const span = document.createElement("span");
  span.className = className;
  span.setAttribute("aria-hidden", "true");
  span.innerHTML = icon;
  return span;
}

function buildCheckDetails(check, guideId) {
  const guide = document.createElement("div");
  guide.className = "results__guide";
  guide.id = guideId;
  guide.inert = true;
  guide.setAttribute("aria-hidden", "true");

  const inner = document.createElement("div");
  inner.className = "results__guide-inner";

  const sawTitle = document.createElement("p");
  sawTitle.className = "results__guide-title";
  sawTitle.textContent = "What we saw";
  inner.append(sawTitle);

  const evidenceList = document.createElement("ul");
  evidenceList.className = "results__evidence";
  const evidence = Array.isArray(check.evidence) && check.evidence.length > 0
    ? check.evidence
    : ["No extra detail was recorded for this check."];
  evidence.forEach((item) => {
    const li = document.createElement("li");
    li.textContent = String(item);
    evidenceList.append(li);
  });
  inner.append(evidenceList);

  const recommendation = typeof check.recommendation === "string" ? check.recommendation.trim() : "";
  if (recommendation) {
    const toDoTitle = document.createElement("p");
    toDoTitle.className = "results__guide-title";
    toDoTitle.textContent = "What to do";
    const rec = document.createElement("p");
    rec.className = "results__recommendation";
    rec.textContent = recommendation;
    inner.append(toDoTitle, rec);
  }

  const learnMore = safeHttpsUrl(check.learnMore);
  if (learnMore) {
    const learnP = document.createElement("p");
    learnP.className = "results__learn";
    const link = document.createElement("a");
    link.href = learnMore;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "Learn more (opens in a new tab)";
    learnP.append(link);
    inner.append(learnP);
  }

  guide.append(inner);
  return guide;
}

function buildCheckItem(check, index, variant) {
  const status = normalizeCheckStatus(check.status);
  const title = typeof check.title === "string" && check.title.trim()
    ? check.title.trim()
    : "Security check";
  const summary = typeof check.summary === "string" ? check.summary : "";
  const isAction = variant === "action";
  const guideId = `check-details-${variant}-${index}`;

  const li = document.createElement("li");
  li.className = `results__item results__item--${variant} results__item--${status}`;
  li.style.setProperty("--i", index);

  const row = document.createElement("div");
  row.className = "results__row";

  const main = document.createElement("div");
  main.className = "results__check-main";

  const label = document.createElement("span");
  label.className = "results__label";
  label.append(
    svgSpan(STATUS_ICONS[status], "results__type-icon"),
    document.createTextNode(statusLabel(status))
  );

  const heading = document.createElement("h5");
  heading.className = "results__check-title";
  heading.textContent = title;

  const summaryP = document.createElement("p");
  summaryP.className = "results__summary";
  summaryP.textContent = summary;

  main.append(label);

  if (isAction) {
    const severity = severityKey(check.severity);
    const severityText = severityLabel(severity);
    const groupText = groupLabel(check.group);
    if (severityText || groupText) {
      const tags = document.createElement("div");
      tags.className = "results__tags";
      if (severityText) {
        const pill = document.createElement("span");
        pill.className = `results__severity results__severity--${severity}`;
        pill.textContent = severityText;
        tags.append(pill);
      }
      if (groupText) {
        const group = document.createElement("span");
        group.className = "results__group-label";
        group.textContent = groupText;
        tags.append(group);
      }
      main.append(tags);
    }
  }

  main.append(heading, summaryP);

  const openLabel = isAction ? "Fix guide" : "Details";
  const closeLabel = isAction ? "Close guide" : "Close details";
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "results__fix";
  btn.setAttribute("aria-expanded", "false");
  btn.setAttribute("aria-controls", guideId);
  btn.textContent = openLabel;

  const guide = buildCheckDetails(check, guideId);

  btn.addEventListener("click", () => {
    const isOpen = btn.getAttribute("aria-expanded") === "true";
    btn.setAttribute("aria-expanded", String(!isOpen));
    guide.classList.toggle("is-open", !isOpen);
    guide.inert = isOpen;
    guide.setAttribute("aria-hidden", String(isOpen));
    btn.textContent = isOpen ? openLabel : closeLabel;
  });

  row.append(main, btn);
  li.append(row, guide);
  return li;
}

function displayHost(target) {
  try {
    const parsed = new URL(String(target));
    return parsed.hostname || "this site";
  } catch {
    return "this site";
  }
}

function showScanResults(result) {
  if (!elements.results) return;

  const checks = result.checks.filter((check) => check && typeof check === "object");
  const actions = sortActionChecks(
    checks.filter((check) => normalizeCheckStatus(check.status) === "action")
  );
  const alsoChecked = checks.filter((check) => normalizeCheckStatus(check.status) !== "action");
  const host = displayHost(result.target);
  const timeLabel = formatScanTime(result.scannedAt);

  const results = elements.results;
  results.classList.remove("results--visible", "results--clean", "results--issues");
  void results.offsetWidth;
  results.classList.add("results--visible");
  results.classList.toggle("results--clean", actions.length === 0);
  results.classList.toggle("results--issues", actions.length > 0);

  if (elements.resultsIcon) {
    elements.resultsIcon.innerHTML = actions.length > 0 ? ICON_ACTIONS : ICON_IN_PLACE;
  }
  if (elements.resultsTitle) {
    elements.resultsTitle.className = actions.length > 0
      ? "results__title results__title--issues"
      : "results__title results__title--clean";
    elements.resultsTitle.textContent = `Read-only security audit for ${host}`;
  }
  if (elements.resultsSummary) {
    elements.resultsSummary.textContent = formatSummary(result.summary);
  }

  if (elements.resultsMeta) {
    const meta = elements.resultsMeta;
    meta.textContent = "";
    const engineName = result.engine && result.engine.name ? result.engine.name : "MDN HTTP Observatory";
    const engineVersion = result.engine && result.engine.version ? ` ${result.engine.version}` : "";
    const algorithm = result.engine && result.engine.algorithmVersion
      ? ` (algorithm ${result.engine.algorithmVersion})`
      : "";
    const grade = result.grade ? result.grade : "—";
    const score = Number.isFinite(result.score) ? result.score : "—";
    meta.append(
      `Scanned ${timeLabel} · ${result.target || host} · ${engineName}${engineVersion}${algorithm} · Header baseline grade ${grade}, ${score}/100 (12 checks only) · `
    );
    const gradeLink = document.createElement("a");
    gradeLink.href = GRADE_INFO_URL;
    gradeLink.target = "_blank";
    gradeLink.rel = "noopener noreferrer";
    gradeLink.textContent = "What does the grade mean?";
    meta.append(gradeLink);
  }

  if (elements.actionsTitle) {
    elements.actionsTitle.textContent = actions.length > 0
      ? `Action items (${actions.length})`
      : "No action items in these 25 read-only checks";
  }
  if (elements.actionsList) {
    elements.actionsList.textContent = "";
    actions.forEach((check, index) => {
      elements.actionsList.append(buildCheckItem(check, index, "action"));
    });
  }
  if (elements.alsoList) {
    elements.alsoList.textContent = "";
    alsoChecked.forEach((check, index) => {
      elements.alsoList.append(buildCheckItem(check, index, "also"));
    });
  }
  if (elements.limitsText) {
    elements.limitsText.textContent =
      `Scanned ${timeLabel}. This read-only audit checked 25 items on the main page and fixed public paths: header baseline, HTTPS certificate and negotiated TLS, DNS/email/CAA records, HTML mixed content/forms/CSP rules, fixed sensitive-file probes, directory listing, security.txt, Permissions-Policy, and Server/X-Powered-By headers. It did not test for XSS, SQL injection, broken login or access control, other pages, subdomains, APIs, JavaScript-rendered content, form submissions, TLS 1.0/1.1 support, DKIM/DNSSEC/MTA-STS, or full file enumeration.`;
  }

  scrollToElement(results, "start");
  // Move keyboard/screen-reader focus to the result heading once the scroll starts
  setTimeout(() => {
    if (elements.resultsTitle) elements.resultsTitle.focus({ preventScroll: true });
  }, 350);
}

/* ============================================================
   Theme (light / dark)
   ============================================================ */

const THEME_KEY = "scout-theme";

function getStoredTheme() {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    return saved === "dark" || saved === "light" ? saved : null;
  } catch {
    return null;
  }
}

function getCurrentTheme() {
  return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
}

function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  if (elements.themeMeta) {
    elements.themeMeta.setAttribute("content", next === "dark" ? "#0b1220" : "#f8fafc");
  }
  if (elements.themeToggle) {
    const label = `Switch to ${next === "dark" ? "light" : "dark"} theme`;
    elements.themeToggle.setAttribute("aria-label", label);
    elements.themeToggle.setAttribute("title", label);
  }
}

function handleThemeToggle() {
  const next = getCurrentTheme() === "dark" ? "light" : "dark";
  applyTheme(next);
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // Theme still switches for this page view when storage is unavailable
  }
}

/* ============================================================
   Event Handlers
   ============================================================ */

async function performScan(url, allowance) {
  const request = buildScanRequest(apiBase, url);
  let httpStatus = 0;
  let payload = null;
  let retryAfter = null;

  if (typeof fetch !== "function") {
    showScanError(
      "We couldn't reach the live scanner. Check your connection and try again."
    );
    return;
  }

  try {
    const response = await fetch(request.endpoint, request.init);
    httpStatus = response.status;
    retryAfter = response.headers && typeof response.headers.get === "function"
      ? response.headers.get("Retry-After")
      : null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
  } catch {
    showScanError(
      "We couldn't reach the live scanner. Check your connection and try again."
    );
    return;
  }

  const outcome = interpretScanResponse(httpStatus, payload, retryAfter);
  if (!outcome.ok) {
    const fieldId = getErrorField(outcome.code);
    if (fieldId) showFieldIssue(outcome.message, fieldId);
    else showScanError(outcome.message);
    return;
  }

  // Only a real, usable result spends a local Free scan
  if (allowance.plan === "free") {
    writeUsage(recordScanUsage(readUsage()));
    renderPlanUI();
  }
  showScanResults(outcome.result);
}

function handleScanSubmit(event) {
  if (event && event.preventDefault) event.preventDefault();
  if (elements.isScanning) return Promise.resolve();

  clearFormErrors();

  const url = elements.websiteUrl ? elements.websiteUrl.value.trim() : "";
  const validation = validateScanInput(url);
  if (!validation.ok) {
    showFieldIssue(validation.message, "website-url");
    return Promise.resolve();
  }

  const authorization = validateAuthorization(Boolean(elements.scanAuthorized && elements.scanAuthorized.checked));
  if (!authorization.ok) {
    showFieldIssue(authorization.message, "scan-authorized");
    return Promise.resolve();
  }

  if (!apiBase) {
    setScannerUnavailable();
    return Promise.resolve();
  }

  const plan = readPlan();
  const allowance = getScanAllowance(plan, readUsage());
  if (!allowance.allowed) {
    renderPlanUI();
    showQuotaNotice();
    return Promise.resolve();
  }

  if (elements.results) elements.results.classList.remove("results--visible");

  setLoading(true, url);
  return performScan(url, allowance).finally(() => setLoading(false));
}

function handleStartScan(event) {
  if (event && event.preventDefault) event.preventDefault();
  scrollToElement(document.getElementById("scan"), "start");
  if (elements.websiteUrl) elements.websiteUrl.focus({ preventScroll: true });
}

function handleRescan() {
  scrollToElement(document.getElementById("scan"), "start");
  if (elements.websiteUrl) {
    elements.websiteUrl.focus({ preventScroll: true });
    elements.websiteUrl.select();
  }
}

/* ============================================================
   Initialization
   ============================================================ */

function init() {
  const apiMeta = document.querySelector('meta[name="scout-api-base"]');
  apiBase = normalizeApiBase(apiMeta ? apiMeta.content || apiMeta.getAttribute("content") : "");
  if (!apiBase) {
    setScannerUnavailable();
  } else if (elements.scannerStatus) {
    elements.scannerStatus.hidden = true;
  }

  // Form submission (also covers Enter key in the URL field)
  if (elements.scanForm) elements.scanForm.addEventListener("submit", handleScanSubmit);

  // Button click (works even where form submission is sandboxed)
  if (elements.scanSubmit) elements.scanSubmit.addEventListener("click", handleScanSubmit);

  // Hero and bottom CTAs scroll to the form
  if (elements.startScan) elements.startScan.addEventListener("click", handleStartScan);
  if (elements.ctaScan) elements.ctaScan.addEventListener("click", handleStartScan);

  // Clear inline errors as soon as the user edits the matching field
  if (elements.websiteUrl) {
    elements.websiteUrl.addEventListener("input", () => {
      if (elements.urlError && elements.urlError.textContent) setFieldError("");
      hideErrorSummaryIfClear();
    });
  }
  if (elements.scanAuthorized) {
    elements.scanAuthorized.addEventListener("change", () => {
      if (elements.authorizationError && elements.authorizationError.textContent) setAuthError("");
      hideErrorSummaryIfClear();
    });
  }

  // Error summary link moves focus to the invalid field
  if (elements.errorSummaryLink) {
    elements.errorSummaryLink.addEventListener("click", (event) => {
      if (event && event.preventDefault) event.preventDefault();
      const targetId = (elements.errorSummaryLink.getAttribute("href") || "#website-url").replace(/^#/, "");
      const target = document.getElementById(targetId) || elements.websiteUrl;
      if (target) target.focus();
    });
  }

  // "Check another site" button in the results
  if (elements.rescan) elements.rescan.addEventListener("click", handleRescan);

  // Demo Pro: upgrade/downgrade buttons and plan status
  if (elements.upgradeMonthly) elements.upgradeMonthly.addEventListener("click", handleUpgrade);
  if (elements.upgradeYearly) elements.upgradeYearly.addEventListener("click", handleUpgrade);
  if (elements.downgradeBtn) elements.downgradeBtn.addEventListener("click", handleDowngrade);
  renderPlanUI();

  // Theme: sync button label/meta with the no-flash value set in <head>
  applyTheme(getCurrentTheme());
  if (elements.themeToggle) {
    elements.themeToggle.addEventListener("click", handleThemeToggle);
  }
  // Follow OS theme changes until the user picks a theme manually
  const darkMedia = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
  if (darkMedia && darkMedia.addEventListener) {
    darkMedia.addEventListener("change", (event) => {
      if (!getStoredTheme()) applyTheme(event.matches ? "dark" : "light");
    });
  }

  // Scroll-reveal sections (progressive enhancement)
  const revealEls = Array.from(document.querySelectorAll("[data-reveal]"));
  if (typeof IntersectionObserver !== "undefined" && !prefersReducedMotion()) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.15, rootMargin: "0px 0px -40px 0px" });
    revealEls.forEach((el) => io.observe(el));
  } else {
    revealEls.forEach((el) => el.classList.add("is-visible"));
  }
}

if (typeof document !== "undefined") {
  init();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    normalizeApiBase,
    validateScanInput,
    validateAuthorization,
    buildScanRequest,
    getScanErrorMessage,
    getErrorField,
    interpretScanResponse,
    normalizeCheckStatus,
    statusLabel,
    severityLabel,
    groupLabel,
    sortActionChecks,
    formatSummary,
    formatScanTime,
    getMonthKey,
    normalizePlan,
    normalizeUsage,
    getScanAllowance,
    recordScanUsage,
    getPlanView,
  };
}
