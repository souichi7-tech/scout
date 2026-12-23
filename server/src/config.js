export const DEFAULT_CONFIG = Object.freeze({
  port: 8787,
  allowedOrigins: Object.freeze(["https://souichi7-tech.github.io"]),
  trustProxyHops: 0,
  rateLimitMax: 5,
  rateLimitWindowMs: 600_000,
  maxConcurrent: 4,
  requestTimeoutMs: 5_000,
  scanTimeoutMs: 25_000,
  maxRedirects: 5,
  maxBodyBytes: 1_048_576,
  corsOrigin: "https://souichi7-tech.github.io",
  userAgent: "Scout/1.0 (+https://souichi7-tech.github.io/scout/)",
  engineName: "MDN HTTP Observatory",
  engineVersion: "1.7.2",
});

function parseInteger(env, name, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  if (!/^\d+$/.test(String(raw).trim())) {
    throw new Error(`${name} must be a whole number`);
  }
  const value = Number(String(raw).trim());
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be between ${min} and ${max}`);
  }
  return value;
}

function normalizeOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`Invalid origin: ${value}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`Origin must use http or https: ${value}`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error(`Origin must be an exact scheme, host, and optional port: ${value}`);
  }
  if (url.pathname !== "/") {
    throw new Error(`Origin must not contain a path: ${value}`);
  }
  return url.origin;
}

function parseAllowedOrigins(raw) {
  if (raw === undefined) return [...DEFAULT_CONFIG.allowedOrigins];
  const origins = String(raw)
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map(normalizeOrigin);
  return [...new Set(origins)];
}

export function loadConfig(env = process.env) {
  const allowedOrigins = parseAllowedOrigins(env.SCOUT_ALLOWED_ORIGINS);
  return {
    port: parseInteger(env, "PORT", DEFAULT_CONFIG.port, { min: 0, max: 65535 }),
    allowedOrigins,
    trustProxyHops: parseInteger(env, "SCOUT_TRUST_PROXY_HOPS", DEFAULT_CONFIG.trustProxyHops, {
      min: 0,
      max: 8,
    }),
    rateLimitMax: parseInteger(env, "SCOUT_RATE_LIMIT_MAX", DEFAULT_CONFIG.rateLimitMax, {
      min: 1,
      max: 10_000,
    }),
    rateLimitWindowMs: parseInteger(
      env,
      "SCOUT_RATE_LIMIT_WINDOW_MS",
      DEFAULT_CONFIG.rateLimitWindowMs,
      { min: 1_000, max: 86_400_000 },
    ),
    maxConcurrent: parseInteger(env, "SCOUT_MAX_CONCURRENT", DEFAULT_CONFIG.maxConcurrent, {
      min: 1,
      max: 100,
    }),
    requestTimeoutMs: parseInteger(
      env,
      "SCOUT_REQUEST_TIMEOUT_MS",
      DEFAULT_CONFIG.requestTimeoutMs,
      { min: 100, max: 60_000 },
    ),
    scanTimeoutMs: parseInteger(env, "SCOUT_SCAN_TIMEOUT_MS", DEFAULT_CONFIG.scanTimeoutMs, {
      min: 100,
      max: 120_000,
    }),
    maxRedirects: parseInteger(env, "SCOUT_MAX_REDIRECTS", DEFAULT_CONFIG.maxRedirects, {
      min: 1,
      max: 20,
    }),
    maxBodyBytes: parseInteger(env, "SCOUT_MAX_BODY_BYTES", DEFAULT_CONFIG.maxBodyBytes, {
      min: 1024,
      max: 10_485_760,
    }),
    corsOrigin: DEFAULT_CONFIG.corsOrigin,
    userAgent: DEFAULT_CONFIG.userAgent,
    engineName: DEFAULT_CONFIG.engineName,
    engineVersion: DEFAULT_CONFIG.engineVersion,
  };
}
