export const ERROR_DEFS = {
  INVALID_REQUEST: {
    status: 400,
    message: "Send a JSON body with a website URL and authorization confirmation.",
  },
  INVALID_URL: {
    status: 400,
    message:
      "Enter a public website address with http:// or https://, no login details, and no custom port.",
  },
  AUTHORIZATION_REQUIRED: {
    status: 400,
    message: "Confirm that you own this site or have permission to scan it.",
  },
  ORIGIN_NOT_ALLOWED: {
    status: 403,
    message: "This page isn't allowed to use the live scanner.",
  },
  TARGET_BLOCKED: {
    status: 422,
    message:
      "Scout can only check public website addresses. This address or one of its redirects points to a private or unsupported location.",
  },
  TARGET_TLS_INVALID: {
    status: 422,
    message:
      "Scout couldn't verify the site's HTTPS certificate. Fix the certificate and try again.",
  },
  TARGET_RESPONSE_UNSUPPORTED: {
    status: 422,
    message:
      "Scout couldn't evaluate the site's homepage response. Its status code or page size is outside the read-only audit's limits.",
  },
  RATE_LIMITED: {
    status: 429,
    message: "Too many scans right now. Wait a bit and try again.",
  },
  TARGET_UNREACHABLE: {
    status: 502,
    message:
      "Scout couldn't reach that website. Check the address, or try again when the site is available.",
  },
  SCANNER_BUSY: {
    status: 503,
    message: "Scout is busy with other scans right now. Try again in a moment.",
  },
  TARGET_TIMEOUT: {
    status: 504,
    message: "The site didn't respond in time. Try again in a moment.",
  },
  INTERNAL_ERROR: {
    status: 500,
    message: "Something went wrong in the scanner. Please try again.",
  },
  NOT_FOUND: { status: 404, message: "Not found." },
  METHOD_NOT_ALLOWED: { status: 405, message: "Method not allowed." },
};

export class ScanError extends Error {
  constructor(code, { message, retryAfter, cause } = {}) {
    const def = ERROR_DEFS[code] ?? ERROR_DEFS.INTERNAL_ERROR;
    super(message ?? def.message, cause ? { cause } : undefined);
    this.name = "ScanError";
    this.code = code in ERROR_DEFS ? code : "INTERNAL_ERROR";
    this.status = def.status;
    if (retryAfter !== undefined) this.retryAfter = retryAfter;
  }
}

export function errorBody(code, message) {
  const safeCode = code in ERROR_DEFS ? code : "INTERNAL_ERROR";
  const def = ERROR_DEFS[safeCode];
  return {
    ok: false,
    error: { code: safeCode, message: message ?? def.message },
  };
}
