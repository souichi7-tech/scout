/* ============================================================
   Scout — Website Security Scanner. Single page, no build step.
   ============================================================ */

const CONFIG = {
  // Scan patterns for reflective XSS
  patterns: [
    // Common reflective parameter names
    { name: "q", label: "search query" },
    { name: "s", label: "search term" },
    { name: "p", label: "product ID" },
    { name: "id", label: "item ID" },
    { name: "page", label: "page number" },
    { name: "term", label: "search term" },
    { name: "query", label: "search query" },
    { name: "keywords", label: "keywords" },
    { name: "filter", label: "filter" },
    { name: "sort", label: "sort by" },
  ],
  // Scan patterns for authentication issues
  authPatterns: [
    { name: "password", label: "password field", severity: "high" },
    { name: "login", label: "login endpoint", severity: "medium" },
    { name: "token", label: "auth token", severity: "medium" },
    { name: "session", label: "session ID", severity: "medium" },
  ],
  // Scan patterns for input validation issues
  inputPatterns: [
    { name: "sql", label: "SQL injection risk", severity: "high" },
    { name: "cmd", label: "command injection", severity: "high" },
    { name: "path", label: "path traversal", severity: "high" },
  ],
  // Safe HTML escape function
  escapeHTML(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  },
};

/* ============================================================
   Plan & quota (pure helpers, Node-testable)
   ============================================================ */

const FREE_SCANS_PER_MONTH = 1;
const PLAN_KEY = "scout-plan";
const USAGE_KEY = "scout-scan-usage";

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
   UI Elements & State
   ============================================================ */

const elements = typeof document !== "undefined" ? {
  scanForm: document.getElementById("scan-form"),
  websiteUrl: document.getElementById("website-url"),
  urlError: document.getElementById("url-error"),
  errorSummary: document.getElementById("error-summary"),
  errorSummaryLink: document.getElementById("error-summary-link"),
  maxPages: document.getElementById("max-pages"),
  scanDepth: document.getElementById("scan-depth"),
  scanSubmit: document.getElementById("scan-submit"),
  startScan: document.getElementById("start-scan"),
  ctaScan: document.getElementById("cta-scan"),
  scanStatus: document.getElementById("scan-status"),
  scanProgress: document.getElementById("scan-progress"),
  scanStep: document.getElementById("scan-step"),
  rescan: document.getElementById("rescan"),
  planStatus: document.getElementById("plan-status"),
  quotaNotice: document.getElementById("quota-notice"),
  pricingStatus: document.getElementById("pricing-status"),
  downgradeBtn: document.getElementById("downgrade-btn"),
  upgradeMonthly: document.getElementById("upgrade-monthly"),
  upgradeYearly: document.getElementById("upgrade-yearly"),
  themeToggle: document.getElementById("theme-toggle"),
  themeMeta: document.querySelector('meta[name="theme-color"]'),

  // Loading state
  isScanning: false,
} : {};

/* ============================================================
   Scan Logic
   ============================================================ */

/**
 * Check if a string contains potentially reflective XSS patterns
 * @param {string} text - The text to check
 * @param {string} source - Description of where the text came from
 * @returns {object} - Analysis result
 */
function analyzeReflectiveXSS(text, source) {
  const findings = [];
  
  if (!text) {
    return { clean: true, findings: [] };
  }

  const escaped = CONFIG.escapeHTML(text);
  
  // Check if the original text differs from escaped version
  // (meaning it contains HTML characters that weren't escaped)
  if (text !== escaped) {
    findings.push({
      type: "reflected-html",
      severity: "medium",
      description: `Input from ${source} contains HTML characters that may not be escaped`,
      example: `"${text.substring(0, 50)}..."`,
      fix: "Escape all user input before rendering: textContent instead of innerHTML, or use html_escape()/entity encoding",
    });
  }

  // Check for common XSS payload patterns
  const xssPatterns = [
    /<script[^>]*>.*?<\/script>/gi,
    /javascript:/gi,
    /onerror\s*=/gi,
    /onload\s*=/gi,
    /onmouseover\s*=/gi,
    /eval\s*\(/gi,
  ];

  for (const pattern of xssPatterns) {
    if (pattern.test(text)) {
      findings.push({
        type: "xss-payload",
        severity: "high",
        description: `Potential XSS payload pattern detected from ${source}`,
        example: "Found script tag or event handler pattern",
        fix: "Validate and sanitize all user input; use a security-focused framework that auto-escapes",
      });
      break; // One match is enough for this category
    }
  }

  return { 
    clean: findings.length === 0, 
    findings 
  };
}

/**
 * Simulate scanning a URL for XSS vulnerabilities
 * In a real product, this would make an API call to your scanner backend
 * @param {string} url - The URL to scan
 * @param {number} maxPages - Maximum pages to scan
 * @param {string} depth - Scan depth: "quick", "medium", or "deep"
 * @returns {Promise<object>} - Scan results
 */
function simulateScanURL(url, maxPages, depth) {
  return new Promise((resolve) => {
    // Simulate network delay
    setTimeout(() => {
      const results = {
        url,
        scanDepth: depth,
        timestamp: new Date().toISOString(),
        overallClean: true,
        findings: [],
      };

      // Simulate based on URL characteristics
      const urlLower = url.toLowerCase();
      
      // If URL has query parameters, simulate finding some issues
      if (urlLower.includes("?") || urlLower.includes("/search") || urlLower.includes("/query") || urlLower.includes("/login") || urlLower.includes("/api")) {
        results.overallClean = false;
        
        // Quick scan: just check forms
        if (depth === "quick") {
          // Simulate finding 1 issue on search-like pages
          results.findings = [
            {
              id: 1,
              type: "reflected-html",
              severity: "medium",
              page: "/search",
              issue: "Search form reflects user input without escaping",
              detail: "The search query parameter is displayed directly in the page heading without HTML escaping.",
              fix: "Add html_escape() or use textContent when rendering search results",
              example: "User searches: <script>alert('xss')</script> → displays as raw script",
            },
          ];
        } 
        // Medium scan
        else if (depth === "medium") {
          results.findings = [
            {
              id: 1,
              type: "reflected-html",
              severity: "medium",
              page: "/search",
              issue: "Search form reflects user input without escaping",
              detail: "The search query parameter is displayed directly in the page heading without HTML escaping.",
              fix: "Add html_escape() or use textContent when rendering search results",
              example: "User searches: <script>alert('xss')</script> → displays as raw script",
            },
            {
              id: 2,
              type: "reflected-html",
              severity: "medium",
              page: "/product/123",
              issue: "Product ID reflects in page title without escaping",
              detail: "The product ID from the URL appears in the page title element.",
              fix: "Escape product ID before displaying in title: use textContent or entity encoding",
              example: "URL /product/123?ref=<script> → title becomes malicious script",
            },
          ];
        }
        // Deep scan
        else {
          results.findings = [
            {
              id: 1,
              type: "reflected-html",
              severity: "medium",
              page: "/search",
              issue: "Search form reflects user input without escaping",
              detail: "The search query parameter is displayed directly in the page heading without HTML escaping.",
              fix: "Add html_escape() or use textContent when rendering search results",
              example: "User searches: <script>alert('xss')</script> → displays as raw script",
            },
            {
              id: 2,
              type: "reflected-html",
              severity: "medium",
              page: "/product/123",
              issue: "Product ID reflects in page title without escaping",
              detail: "The product ID from the URL appears in the page title element.",
              fix: "Escape product ID before displaying in title: use textContent or entity encoding",
              example: "URL /product/123?ref=<script> → title becomes malicious script",
            },
            {
              id: 3,
              type: "xss-payload",
              severity: "high",
              page: "/comment/1",
              issue: "Comment section reflects user input with dangerous patterns",
              detail: "User comments containing script tags or event handlers are displayed directly.",
              fix: "Sanitize all user-generated content; use a Content Security Policy (CSP); escape on output",
              example: "Comment: <script>alert('xss')</script> executes in other users' browsers",
            },
            {
              id: 4,
              type: "reflected-html",
              severity: "medium",
              page: "/api/users",
              issue: "API endpoint reflects user parameter without escaping",
              detail: "The 'name' query parameter from the API is rendered as HTML.",
              fix: "Always return JSON from APIs; if rendering HTML, escape all user data",
              example: "API ?name=<script>alert(1)</script> → reflected in response body",
            },
            // Auth checks for login/API pages
            {
              id: 5,
              type: "hardcoded-secret",
              severity: "high",
              page: "/login",
              issue: "Potential hardcoded password or API key in login page source",
              detail: "Login page source may contain hardcoded credentials or secrets.",
              fix: "Use environment variables for all secrets; never commit credentials to source control",
              example: "Found: password = 'admin123' in source code",
            },
            // Input validation checks
            {
              id: 6,
              type: "sql-injection",
              severity: "high",
              page: "/search",
              issue: "Search input may be vulnerable to SQL injection",
              detail: "Search query could be used directly in database queries without parameterized inputs.",
              fix: "Use parameterized queries / prepared statements for all database interactions",
              example: "Search: ' OR '1'='1 could bypass authentication",
            },
          ];
        }
      } else {
        // No query params - likely clean for reflective XSS
        results.overallClean = true;
        results.findings = [
          {
            id: 1,
            type: "info",
            severity: "low",
            page: "/",
            issue: "No reflective parameters found",
            detail: "This page doesn't appear to have reflective user input in URLs or forms.",
            fix: "Good hygiene: continue to validate and sanitize all input",
            example: "N/A - no reflective input detected",
          },
        ];
      }

      resolve(results);
    }, 1500 + Math.random() * 1000); // 1.5-2.5s simulated scan
  });
}

/* ============================================================
   Additional Analysis Functions
   ============================================================ */

/**
 * Check for authentication issues in input text
 * @param {string} text - The text to check
 * @param {string} source - Description of where the text came from
 * @returns {object} - Analysis result
 */
function analyzeAuthIssues(text, source) {
  const findings = [];

  if (!text) {
    return { clean: true, findings: [] };
  }

  // Check for hardcoded passwords or secrets
  const hardcodedSecretPatterns = [
    /password\s*=\s*['"][^'"]+['"]/gi,
    /api['"]?\s*[:]\s*['"][^'"]+['"]/gi,
    /secret\s*=\s*['"][^'"]+['"]/gi,
    /token\s*=\s*['"][^'"]+['"]/gi,
  ];

  for (const pattern of hardcodedSecretPatterns) {
    if (pattern.test(text)) {
      findings.push({
        type: "hardcoded-secret",
        severity: "high",
        description: `Potential hardcoded ${source} may expose secrets`,
        example: "Found password or API key hardcoded in the code",
        fix: "Use environment variables or a secrets manager; never commit credentials to source control",
      });
      break;
    }
  }

  // Check for weak password policies mentioned
  if (/minimum.*length.*\d{1,2}/gi.test(text) || /pass.*length/gi.test(text)) {
    // Check if it's unreasonably short (no /g flag: we need the capture group)
    const shortPasswordMatch = text.match(/(\d{1,2})\s*character/i);
    if (shortPasswordMatch && parseInt(shortPasswordMatch[1], 10) < 8) {
      findings.push({
        type: "weak-password-policy",
        severity: "medium",
        description: `Weak password policy mentioned for ${source} (minimum ${shortPasswordMatch[1]} chars)`,
        example: "Minimum 6 characters or less is below recommended standards",
        fix: "Set minimum password length to at least 8 characters, preferably 12+",
      });
    }
  }

  // Check for session fixation / token patterns
  if (/session.id/gi.test(text) || /session.token/gi.test(text)) {
    findings.push({
      type: "session-management",
      severity: "medium",
      description: `Session management pattern detected in ${source}`,
      example: "Session ID or token handling may need review",
      fix: "Regenerate session ID after login; use secure, HttpOnly cookies",
    });
  }

  return { clean: findings.length === 0, findings };
}

/**
 * Check for input validation / injection issues in text
 * @param {string} text - The text to check
 * @param {string} source - Description of where the text came from
 * @returns {object} - Analysis result
 */
function analyzeInputValidation(text, source) {
  const findings = [];

  if (!text) {
    return { clean: true, findings: [] };
  }

  // SQL injection patterns
  const sqlPatterns = [
    /(SELECT|INSERT|UPDATE|DELETE)\b.*?\bFROM\b/gi,
    /UNION\s+SELECT/gi,
    /DROP\s+TABLE/gi,
    /--\s*$/m,  // SQL comment injection
    /;\s*(SELECT|INSERT|UPDATE|DELETE)/gi,
  ];

  for (const pattern of sqlPatterns) {
    if (pattern.test(text)) {
      findings.push({
        type: "sql-injection",
        severity: "high",
        description: `Potential SQL injection risk detected in ${source}`,
        example: "User input may be used directly in SQL queries",
        fix: "Use parameterized queries / prepared statements; never concatenate user input into SQL",
      });
      break;
    }
  }

  // Command injection patterns
  const cmdPatterns = [
    /(exec|system|shell_exec|system\()/gi,
    /\|/gi && /&&/gi,  // pipe and logical AND (simplified check)
    /`[^`]*echo/gi,
    /os\.exec/gi,
    /process\.env/gi,
  ];

  for (const pattern of cmdPatterns) {
    if (pattern.test(text)) {
      findings.push({
        type: "command-injection",
        severity: "high",
        description: `Potential command injection risk in ${source}`,
        example: "User input may be executed as a system command",
        fix: "Validate input whitelist; never pass user input to command execution functions",
      });
      break;
    }
  }

  // Path traversal patterns
  const pathPatterns = [
    /\.\./,  // directory traversal
    /\\.\./,   // Windows-style traversal
    /\/etc\/passwd/gi,
    /\\..\\./,
  ];

  for (const pattern of pathPatterns) {
    if (pattern.test(text)) {
      findings.push({
        type: "path-traversal",
        severity: "high",
        description: `Potential path traversal in ${source}`,
        example: "User input may access files outside intended directory",
        fix: "Validate and sanitize file paths; use allowlists; avoid relative paths from user input",
      });
      break;
    }
  }

  // XSS patterns (also checked, but reported separately)
  const xssPatterns = [
    /<script[^>]*>.*?<\/script>/gi,
    /on\w+\s*=/gi,
    /javascript:/gi,
  ];

  for (const pattern of xssPatterns) {
    if (pattern.test(text)) {
      // Only add if not already found
      if (!findings.some((f) => f.type === "xss-payload")) {
        findings.push({
          type: "xss-payload",
          severity: "high",
          description: `Potential XSS pattern in ${source}`,
          example: "User input may contain script tags or event handlers",
          fix: "Escape all user input before rendering; use textContent instead of innerHTML",
        });
      }
      break;
    }
  }

  return { clean: findings.length === 0, findings };
}

/**
 * Validate the scan form URL before scanning
 * @param {string} url - The URL to validate
 * @returns {{ok: boolean, message?: string}}
 */
function validateScanInput(url) {
  const value = String(url || "").trim();
  if (!value) {
    return { ok: false, message: "Please enter a website URL." };
  }
  if (!/^https?:\/\//i.test(value)) {
    return { ok: false, message: "Enter a valid URL starting with http:// or https://." };
  }
  try {
    new URL(value);
  } catch {
    return { ok: false, message: "That URL doesn't look valid. Check it and try again." };
  }
  return { ok: true };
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
  if (!elements.urlError || !elements.websiteUrl) return;
  elements.urlError.textContent = message || "";
  if (elements.errorSummary && elements.errorSummaryLink) {
    elements.errorSummaryLink.textContent = message || "";
    elements.errorSummary.hidden = !message;
  }
  if (message) {
    elements.websiteUrl.setAttribute("aria-invalid", "true");
  } else {
    elements.websiteUrl.removeAttribute("aria-invalid");
  }
}

const SCAN_STEPS = {
  quick: ["Preparing your demo preview…", "Checking example form patterns…", "Writing your example report…"],
  medium: ["Preparing your demo preview…", "Checking example form and URL patterns…", "Writing your example report…"],
  deep: ["Preparing your demo preview…", "Gathering example pages…", "Checking example auth and input patterns…", "Writing your example report…"],
};

/**
 * Animated scan progress: bar eases toward 90% while the scan runs,
 * complete() snaps it to 100%.
 */
function startScanProgress(depth) {
  const status = elements.scanStatus;
  const bar = elements.scanProgress;
  const stepEl = elements.scanStep;
  const steps = SCAN_STEPS[depth] || SCAN_STEPS.medium;
  if (!status || !bar || !stepEl) return { complete() {} };

  status.hidden = false;
  bar.style.width = "0%";
  stepEl.textContent = steps[0];

  const startedAt = performance.now();
  let stepIndex = 0;
  let rafId = 0;

  const tick = (now) => {
    const elapsed = now - startedAt;
    // Ease toward 90% while the scan is in flight
    const pct = 90 * (1 - Math.exp(-elapsed / 550));
    bar.style.width = `${pct.toFixed(1)}%`;
    const next = Math.min(Math.floor((elapsed / 2100) * steps.length), steps.length - 1);
    if (next !== stepIndex) {
      stepIndex = next;
      stepEl.textContent = steps[next];
    }
    rafId = requestAnimationFrame(tick);
  };
  rafId = requestAnimationFrame(tick);

  return {
    complete() {
      cancelAnimationFrame(rafId);
      bar.style.width = "100%";
      stepEl.textContent = "Done — here's your demo preview.";
    },
  };
}

/* ============================================================
   Results Rendering
   ============================================================ */

const ICON_CLEAN = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.94-9.14"/><polyline points="22 4 12 14 9 10"/></svg>`;
const ICON_ISSUES = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;

// Consistent Lucide-style outline icons (no emoji icons in the UI)
const svgIcon = (body) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;

const TYPE_ICONS = {
  code: svgIcon(`<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>`),
  alert: svgIcon(`<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>`),
  key: svgIcon(`<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>`),
  database: svgIcon(`<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/>`),
  terminal: svgIcon(`<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>`),
  folder: svgIcon(`<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.5a2 2 0 0 1-1.6-.8l-.8-1.1A2 2 0 0 0 8.5 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>`),
  lock: svgIcon(`<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>`),
  refresh: svgIcon(`<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M3 21v-5h5"/>`),
  info: svgIcon(`<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>`),
  check: svgIcon(`<path d="M22 11.08V12a10 10 0 1 1-5.94-9.14"/><polyline points="22 4 12 14 9 10"/>`),
};

const TYPE_DISPLAY_MAP = {
  "reflected-html": { label: "Reflected HTML", icon: TYPE_ICONS.code },
  "xss-payload": { label: "XSS Payload", icon: TYPE_ICONS.alert },
  "hardcoded-secret": { label: "Hardcoded Secret", icon: TYPE_ICONS.key },
  "sql-injection": { label: "SQL Injection", icon: TYPE_ICONS.database },
  "command-injection": { label: "Command Injection", icon: TYPE_ICONS.terminal },
  "path-traversal": { label: "Path Traversal", icon: TYPE_ICONS.folder },
  "weak-password-policy": { label: "Weak Policy", icon: TYPE_ICONS.lock },
  "session-management": { label: "Session Issue", icon: TYPE_ICONS.refresh },
  "info": { label: "Info", icon: TYPE_ICONS.info },
};

/**
 * Build one finding item as a <li> with an expandable fix guide.
 */
function buildFindingItem(finding, index) {
  const display = TYPE_DISPLAY_MAP[finding.type] || { label: finding.type, icon: TYPE_ICONS.info };

  const li = document.createElement("li");
  li.className = "results__item";
  li.style.setProperty("--i", index);

  const row = document.createElement("div");
  row.className = "results__row";

  const label = document.createElement("span");
  label.className = "results__label";
  const iconSpan = document.createElement("span");
  iconSpan.className = "results__type-icon";
  iconSpan.setAttribute("aria-hidden", "true");
  iconSpan.innerHTML = display.icon;
  label.append(iconSpan, document.createTextNode(display.label));

  const desc = document.createElement("span");
  desc.className = "results__description";
  desc.textContent = finding.detail || finding.issue || "";

  const guideId = `fix-guide-${index}`;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "results__fix";
  btn.setAttribute("aria-expanded", "false");
  btn.setAttribute("aria-controls", guideId);
  btn.textContent = "Fix guide";

  const guide = document.createElement("div");
  guide.className = "results__guide";
  guide.id = guideId;
  guide.inert = true;
  guide.setAttribute("aria-hidden", "true");

  const inner = document.createElement("div");
  inner.className = "results__guide-inner";

  const fixP = document.createElement("p");
  const fixTitle = document.createElement("span");
  fixTitle.className = "results__guide-title";
  fixTitle.textContent = "How to fix";
  fixP.append(fixTitle, document.createTextNode(finding.fix || "Review this input handling pattern."));

  const exP = document.createElement("p");
  const exTitle = document.createElement("span");
  exTitle.className = "results__guide-title";
  exTitle.textContent = "Example";
  const code = document.createElement("code");
  code.textContent = finding.example || "—";
  exP.append(exTitle, code);

  inner.append(fixP, exP);
  guide.append(inner);

  btn.addEventListener("click", () => {
    const isOpen = btn.getAttribute("aria-expanded") === "true";
    btn.setAttribute("aria-expanded", String(!isOpen));
    guide.classList.toggle("is-open", !isOpen);
    guide.inert = isOpen;
    guide.setAttribute("aria-hidden", String(isOpen));
    btn.textContent = isOpen ? "Fix guide" : "Close guide";
  });

  row.append(label, desc, btn);
  li.append(row, guide);
  return li;
}

function showScanResults(results) {
  const resultsContainer = document.querySelector(".results");
  if (!resultsContainer) return;

  const iconEl = resultsContainer.querySelector(".results__icon");
  const titleEl = resultsContainer.querySelector(".results__title");
  const messageEl = resultsContainer.querySelector(".results__message");
  const itemsEl = resultsContainer.querySelector(".results__items");
  if (!iconEl || !titleEl || !messageEl || !itemsEl) return;

  // Reset + restart reveal animation on re-scan
  resultsContainer.classList.remove("results--visible", "results--clean", "results--issues");
  void resultsContainer.offsetWidth;
  resultsContainer.classList.add("results--visible");
  resultsContainer.classList.toggle("results--clean", results.overallClean);
  resultsContainer.classList.toggle("results--issues", !results.overallClean);

  itemsEl.innerHTML = "";

  if (results.overallClean) {
    iconEl.innerHTML = ICON_CLEAN;
    titleEl.className = "results__title results__title--clean";
    titleEl.textContent = "Demo preview: no example issues";
    messageEl.className = "results__message results__message--clean";
    messageEl.innerHTML = `<strong>Demo preview only.</strong> No live site was scanned — this sample shows no example issues for the URL you entered. It is not a security result for your website.`;

    const li = document.createElement("li");
    li.className = "results__item results__item--clean";
    li.style.setProperty("--i", 0);
    li.innerHTML = `<div class="results__row"><span class="results__label"><span class="results__type-icon" aria-hidden="true">${TYPE_ICONS.check}</span>Demo sample</span><span class="results__description">No example issues for this URL — no live site was scanned.</span></div>`;
    itemsEl.append(li);
  } else {
    iconEl.innerHTML = ICON_ISSUES;
    titleEl.className = "results__title results__title--issues";
    titleEl.textContent = "Demo preview: example findings";

    // Count issues by severity
    const severityCounts = {};
    results.findings.forEach((f) => {
      severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
    });

    const parts = [];
    const labels = { high: ["high-severity issue", "high-severity issues"], medium: ["medium-severity issue", "medium-severity issues"], low: ["low-severity issue", "low-severity issues"] };
    ["high", "medium", "low"].forEach((sev) => {
      const n = severityCounts[sev];
      if (!n) return;
      const [singular, plural] = labels[sev];
      parts.push(`<strong>${n}</strong> ${n === 1 ? singular : plural}`);
    });
    const joined = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0];
    messageEl.className = "results__message results__message--issues";
    messageEl.innerHTML = `Demo preview only — no live site was scanned. This sample shows ${joined} based on the URL and depth you chose. These are common security patterns worth learning about.`;

    results.findings.forEach((finding, index) => {
      itemsEl.append(buildFindingItem(finding, index));
    });
  }

  scrollToElement(resultsContainer, "start");
  // Move keyboard/screen-reader focus to the result heading once the scroll starts
  setTimeout(() => titleEl.focus({ preventScroll: true }), 350);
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

function handleScanSubmit(event) {
  if (event && event.preventDefault) event.preventDefault();
  if (elements.isScanning) return;

  const url = elements.websiteUrl.value.trim();
  const validation = validateScanInput(url);
  if (!validation.ok) {
    setFieldError(validation.message);
    // Land keyboard and screen-reader users on the error summary
    if (elements.errorSummary) elements.errorSummary.focus();
    else elements.websiteUrl.focus();
    return;
  }
  setFieldError("");

  const plan = readPlan();
  const usage = readUsage();
  const allowance = getScanAllowance(plan, usage);
  if (!allowance.allowed) {
    renderPlanUI();
    showQuotaNotice();
    return;
  }
  const parsedPages = parseInt(elements.maxPages.value, 10);
  const maxPages = Number.isFinite(parsedPages) ? Math.min(10, Math.max(1, parsedPages)) : 3;
  const depth = elements.scanDepth.value;

  // Hide stale results while scanning
  const resultsContainer = document.querySelector(".results");
  if (resultsContainer) resultsContainer.classList.remove("results--visible");

  elements.isScanning = true;
  elements.scanSubmit.disabled = true;
  elements.scanSubmit.classList.add("is-scanning");
  elements.scanSubmit.setAttribute("aria-busy", "true");
  const label = elements.scanSubmit.querySelector(".btn__label");
  if (label) label.textContent = "Running demo…";

  const progress = startScanProgress(depth);

  simulateScanURL(url, maxPages, depth)
    .then((results) => {
      progress.complete();
      return new Promise((resolve) => setTimeout(() => resolve(results), 350));
    })
    .then((results) => {
      if (elements.scanStatus) elements.scanStatus.hidden = true;
      showScanResults(results);
      // Only Free scans spend the monthly allowance, and only after the preview finishes
      if (allowance.plan === "free") {
        writeUsage(recordScanUsage(readUsage()));
        renderPlanUI();
      }
    })
    .finally(() => {
      elements.scanSubmit.disabled = false;
      elements.scanSubmit.classList.remove("is-scanning");
      elements.scanSubmit.removeAttribute("aria-busy");
      if (label) label.textContent = "Run Demo Scan";
      elements.isScanning = false;
    });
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
  // Form submission (also covers Enter key in the URL field)
  elements.scanForm.addEventListener("submit", handleScanSubmit);

  // Button click (works even where form submission is sandboxed)
  elements.scanSubmit.addEventListener("click", handleScanSubmit);

  // Hero and bottom CTAs scroll to the form
  elements.startScan.addEventListener("click", handleStartScan);
  if (elements.ctaScan) elements.ctaScan.addEventListener("click", handleStartScan);

  // Clear the error summary and inline error as soon as the user edits the URL
  elements.websiteUrl.addEventListener("input", () => {
    if (elements.urlError && elements.urlError.textContent) setFieldError("");
  });

  // Error summary link moves focus to the invalid field
  if (elements.errorSummaryLink) {
    elements.errorSummaryLink.addEventListener("click", (event) => {
      event.preventDefault();
      elements.websiteUrl.focus();
    });
  }

  // "Run another scan" button in the results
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
    CONFIG,
    analyzeReflectiveXSS,
    analyzeAuthIssues,
    analyzeInputValidation,
    simulateScanURL,
    validateScanInput,
    getMonthKey,
    normalizePlan,
    getScanAllowance,
    recordScanUsage,
    getPlanView,
  };
}