import http from "node:http";

import { DEFAULT_CONFIG } from "./config.js";
import { ERROR_DEFS, ScanError, errorBody } from "./errors.js";
import { createLimiter, selectClientAddress } from "./limiter.js";
import { runScan } from "./scan.js";
import { normalizeTargetUrl } from "./url.js";

const MAX_BODY_BYTES = 2048;
const BODY_TIMEOUT_MS = 10_000;
const MAX_LOGGED_PATH = 200;

function routePathOf(rawUrl) {
  let pathname;
  try {
    pathname = new URL(rawUrl, "http://scout.invalid").pathname;
  } catch {
    pathname = "/";
  }
  const cleaned = pathname.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, MAX_LOGGED_PATH);
  return cleaned || "/";
}

function defaultLog(entry) {
  process.stderr.write(`${JSON.stringify(entry)}\n`);
}

function acceptsJson(contentType) {
  return (
    typeof contentType === "string" &&
    contentType.split(";", 1)[0].trim().toLowerCase() === "application/json"
  );
}

function requestedHeadersAllowed(value) {
  if (value === undefined) return true;
  const raw = Array.isArray(value) ? value.join(",") : value;
  if (typeof raw !== "string") return false;
  return raw
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter(Boolean)
    .every((name) => name === "content-type");
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const timer = setTimeout(() => finish({ timedOut: true }), BODY_TIMEOUT_MS);
    timer.unref?.();
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      if (!tooLarge) chunks.push(chunk);
    });
    req.on("end", () => {
      if (tooLarge) finish({ tooLarge: true });
      else finish({ raw: Buffer.concat(chunks).toString("utf8") });
    });
    req.on("error", () => finish({ aborted: true }));
    req.on("aborted", () => finish({ aborted: true }));
  });
}

function validateScanPayload(raw) {
  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new ScanError("INVALID_REQUEST");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ScanError("INVALID_REQUEST");
  }
  const keys = Object.keys(body);
  if (
    keys.length !== 2 ||
    !Object.hasOwn(body, "url") ||
    !Object.hasOwn(body, "authorized")
  ) {
    throw new ScanError("INVALID_REQUEST");
  }
  if (typeof body.url !== "string" || typeof body.authorized !== "boolean") {
    throw new ScanError("INVALID_REQUEST");
  }
  if (body.authorized !== true) throw new ScanError("AUTHORIZATION_REQUIRED");
  return normalizeTargetUrl(body.url);
}

function baseHeaders() {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return false;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...baseHeaders(),
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
  return true;
}

function isScanError(error) {
  return (
    error instanceof ScanError ||
    (error?.name === "ScanError" &&
      typeof error.code === "string" &&
      Object.hasOwn(ERROR_DEFS, error.code))
  );
}

export function createServer({
  config = {},
  scan,
  now = Date.now,
  limiter,
  log = defaultLog,
} = {}) {
  const settings = { ...DEFAULT_CONFIG, ...config };
  const allowedOrigins = new Set(settings.allowedOrigins);
  const limits = limiter ?? createLimiter({ config: settings, now });
  const scanTarget = scan ?? ((target) => runScan(target, { config: settings }));

  const server = http.createServer((req, res) => {
    const startedAt = Date.now();
    const method = typeof req.method === "string" ? req.method.toUpperCase() : "GET";
    const path = routePathOf(req.url);
    const state = { status: 0, errorCode: null };
    let logged = false;

    const writeLog = () => {
      if (logged) return;
      logged = true;
      const entry = {
        method,
        path,
        status: res.headersSent ? res.statusCode : state.status || 0,
        durationMs: Math.max(0, Date.now() - startedAt),
      };
      if (state.errorCode) entry.errorCode = state.errorCode;
      try {
        log(entry);
      } catch {
        // Logging must never crash a request.
      }
    };
    res.once("finish", writeLog);
    res.once("close", writeLog);

    const originHeader = req.headers.origin;
    const origin = typeof originHeader === "string" ? originHeader : null;
    const originAllowed = Boolean(origin) && allowedOrigins.has(origin);
    const corsHeaders = {};
    if (origin !== null) corsHeaders.Vary = "Origin";
    if (originAllowed) corsHeaders["Access-Control-Allow-Origin"] = origin;

    const sendError = (code, extraHeaders = {}) => {
      const safeCode = Object.hasOwn(ERROR_DEFS, code) ? code : "INTERNAL_ERROR";
      const def = ERROR_DEFS[safeCode];
      state.status = def.status;
      state.errorCode = safeCode;
      sendJson(res, def.status, errorBody(safeCode), {
        ...corsHeaders,
        ...extraHeaders,
      });
    };

    const route = async () => {
      if (path === "/healthz") {
        if (method !== "GET") {
          sendError("METHOD_NOT_ALLOWED", { Allow: "GET" });
          return;
        }
        state.status = 200;
        sendJson(res, 200, { ok: true }, corsHeaders);
        return;
      }

      if (path !== "/api/scan") {
        sendError("NOT_FOUND");
        return;
      }

      if (method === "OPTIONS") {
        if (!originAllowed) {
          sendError("ORIGIN_NOT_ALLOWED");
          return;
        }
        const requestedMethod = req.headers["access-control-request-method"];
        if (
          typeof requestedMethod === "string" &&
          requestedMethod.trim().toUpperCase() !== "POST"
        ) {
          sendError("METHOD_NOT_ALLOWED", { Allow: "POST" });
          return;
        }
        if (!requestedHeadersAllowed(req.headers["access-control-request-headers"])) {
          sendError("ORIGIN_NOT_ALLOWED");
          return;
        }
        state.status = 204;
        res.writeHead(204, {
          ...baseHeaders(),
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": "POST",
          "Access-Control-Allow-Headers": "Content-Type",
          "Access-Control-Max-Age": "600",
          Vary: "Origin",
        });
        res.end();
        return;
      }

      if (method !== "POST") {
        sendError("METHOD_NOT_ALLOWED", { Allow: "POST" });
        return;
      }

      if (origin !== null && !originAllowed) {
        req.resume();
        sendError("ORIGIN_NOT_ALLOWED");
        return;
      }

      if (!acceptsJson(req.headers["content-type"])) {
        req.resume();
        sendError("INVALID_REQUEST");
        return;
      }

      const body = await readJsonBody(req);
      if (body.aborted) {
        state.status = 400;
        state.errorCode = "INVALID_REQUEST";
        return;
      }
      if (body.timedOut) {
        req.resume();
        sendError("INVALID_REQUEST", { Connection: "close" });
        return;
      }
      if (body.tooLarge) {
        sendError("INVALID_REQUEST");
        return;
      }

      let normalized;
      try {
        normalized = validateScanPayload(body.raw);
      } catch (error) {
        if (isScanError(error) && ["INVALID_REQUEST", "INVALID_URL", "AUTHORIZATION_REQUIRED"].includes(error.code)) {
          sendError(error.code);
          return;
        }
        sendError("INTERNAL_ERROR");
        return;
      }

      const clientAddress = selectClientAddress(
        req.socket?.remoteAddress,
        req.headers["x-forwarded-for"],
        settings.trustProxyHops,
      );
      const lease = limits.acquire(clientAddress);
      if (!lease.ok) {
        const extra = {};
        if (Number.isFinite(lease.retryAfter)) {
          extra["Retry-After"] = String(Math.max(1, Math.ceil(lease.retryAfter)));
        }
        sendError(lease.code === "SCANNER_BUSY" ? "SCANNER_BUSY" : "RATE_LIMITED", extra);
        return;
      }

      let result;
      try {
        result = await scanTarget(normalized.target);
      } catch (error) {
        if (isScanError(error)) {
          const extra = {};
          if (Number.isFinite(error.retryAfter)) {
            extra["Retry-After"] = String(Math.max(1, Math.ceil(error.retryAfter)));
          }
          sendError(error.code, extra);
          return;
        }
        sendError("INTERNAL_ERROR");
        return;
      } finally {
        lease.release();
      }

      if (!result || typeof result !== "object") {
        sendError("INTERNAL_ERROR");
        return;
      }
      state.status = 200;
      sendJson(res, 200, { ok: true, result }, corsHeaders);
    };

    route().catch(() => {
      if (!res.headersSent) sendError("INTERNAL_ERROR");
      else if (!res.writableEnded) res.end();
    });
  });

  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  return server;
}
