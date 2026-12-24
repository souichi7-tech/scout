export const GROUPS = Object.freeze([
  "headers-cookies",
  "tls",
  "dns-email",
  "page-content",
  "exposure-hardening",
]);

export const CHECK_ORDER = Object.freeze([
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
]);

export const BASELINE_SEVERITY = Object.freeze({
  "content-security-policy": "high",
  cookies: "high",
  "cross-origin-resource-sharing": "high",
  redirection: "high",
  "strict-transport-security": "medium",
  "x-frame-options": "medium",
  "x-content-type-options": "medium",
  "referrer-policy": "low",
  "subresource-integrity": "low",
  "cross-origin-opener-policy": "low",
  "cross-origin-embedder-policy": "low",
  "cross-origin-resource-policy": "low",
});

export function baselineSeverity(id) {
  return BASELINE_SEVERITY[id] || "medium";
}

const CATALOG = {
  "content-security-policy": { group: "headers-cookies" },
  cookies: { group: "headers-cookies" },
  "cross-origin-embedder-policy": { group: "headers-cookies" },
  "cross-origin-opener-policy": { group: "headers-cookies" },
  "cross-origin-resource-policy": { group: "headers-cookies" },
  "cross-origin-resource-sharing": { group: "headers-cookies" },
  redirection: { group: "headers-cookies" },
  "referrer-policy": { group: "headers-cookies" },
  "strict-transport-security": { group: "headers-cookies" },
  "subresource-integrity": { group: "headers-cookies" },
  "x-content-type-options": { group: "headers-cookies" },
  "x-frame-options": { group: "headers-cookies" },
  "tls-certificate": {
    group: "tls",
    title: "TLS certificate",
    learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
  },
  "tls-configuration": {
    group: "tls",
    title: "TLS configuration",
    learnMore: "https://ssl-config.mozilla.org/",
  },
  spf: {
    group: "dns-email",
    title: "SPF record",
    learnMore: "https://www.rfc-editor.org/rfc/rfc7208",
  },
  dmarc: {
    group: "dns-email",
    title: "DMARC record",
    learnMore: "https://www.rfc-editor.org/rfc/rfc7489",
  },
  caa: {
    group: "dns-email",
    title: "CAA record",
    learnMore: "https://www.rfc-editor.org/rfc/rfc8659",
  },
  "mixed-content": {
    group: "page-content",
    title: "Mixed content",
    learnMore: "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
  },
  forms: {
    group: "page-content",
    title: "Secure forms",
    learnMore: "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/form",
  },
  "csp-strength": {
    group: "page-content",
    title: "CSP strength",
    learnMore: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP",
  },
  "exposed-files": {
    group: "exposure-hardening",
    title: "Exposed sensitive files",
    learnMore: "https://owasp.org/www-project-web-security-testing-guide/",
  },
  "directory-listing": {
    group: "exposure-hardening",
    title: "Directory listing",
    learnMore: "https://cwe.mitre.org/data/definitions/548.html",
  },
  "security-txt": {
    group: "exposure-hardening",
    title: "security.txt",
    learnMore: "https://www.rfc-editor.org/rfc/rfc9116",
  },
  "permissions-policy": {
    group: "exposure-hardening",
    title: "Permissions-Policy header",
    learnMore: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
  },
  "information-disclosure": {
    group: "exposure-hardening",
    title: "Server version disclosure",
    learnMore: "https://cwe.mitre.org/data/definitions/200.html",
  },
};

export const CHECK_CATALOG = Object.freeze(
  Object.fromEntries(
    Object.entries(CATALOG).map(([id, entry]) => [id, Object.freeze({ ...entry })]),
  ),
);
