import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import zlib from "node:zlib";

import { ScanError } from "./errors.js";
import { isPublicAddress } from "./ip-rules.js";
import { validateRedirectUrl } from "./url.js";

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const HTML_MIME_TYPES = new Set(["text/html", "application/xhtml+xml"]);
const HTML_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

// Only these response headers are kept for the engine and evidence builder.
const KEPT_HEADERS = new Set([
  "content-type",
  "content-security-policy",
  "content-security-policy-report-only",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "cross-origin-opener-policy",
  "cross-origin-embedder-policy",
  "cross-origin-resource-policy",
  "access-control-allow-origin",
  "access-control-allow-credentials",
  "access-control-allow-methods",
  "access-control-allow-headers",
  "access-control-expose-headers",
  "access-control-max-age",
  "set-cookie",
  "permissions-policy",
  "server",
  "x-powered-by",
]);

const TLS_CERT_CODE =
  /CERT|SELF_SIGNED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|PATH_LENGTH_EXCEEDED|HOSTNAME_MISMATCH/;

export class FetchFailure extends Error {
  constructor(kind, message) {
    super(message);
    this.name = "FetchFailure";
    this.kind = kind;
  }
}

export function isTlsCertError(error) {
  const seen = new Set();
  const stack = [error];
  while (stack.length) {
    const current = stack.pop();
    if (!current || typeof current !== "object" || seen.has(current)) continue;
    seen.add(current);
    const code = typeof current.code === "string" ? current.code : "";
    if (code && TLS_CERT_CODE.test(code)) return true;
    if (current.cause) stack.push(current.cause);
    if (Array.isArray(current.errors)) stack.push(...current.errors);
  }
  return false;
}

export function isAcceptedStatus(status) {
  return Number.isInteger(status) && status >= 200 && (status < 400 || status === 401 || status === 403);
}

function headersToArray(value) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value.map((item) => String(item));
  return [String(value)];
}

function firstHeader(headers, name) {
  const lc = name.toLowerCase();
  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() === lc) return headersToArray(value)[0] ?? null;
  }
  return null;
}

function headerValues(headers, name) {
  const lc = name.toLowerCase();
  const found = [];
  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() === lc) found.push(...headersToArray(value));
  }
  return found;
}

function pickHeaders(rawHeaders) {
  const picked = {};
  for (const [key, value] of Object.entries(rawHeaders || {})) {
    const lc = key.toLowerCase();
    if (!KEPT_HEADERS.has(lc)) continue;
    const values = headersToArray(value);
    if (values.length === 1) picked[lc] = values[0];
    else if (values.length > 1) picked[lc] = values;
  }
  return picked;
}

function formatDuration(ms) {
  if (ms >= 1000 && ms % 1000 === 0) return `${ms / 1000} seconds`;
  return `${ms} milliseconds`;
}

function raceSignal(promise, signal, makeError) {
  if (signal.aborted) return Promise.reject(makeError());
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(makeError());
    signal.addEventListener("abort", onAbort, { once: true });
    Promise.resolve(promise).then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

function raceTimeout(promise, ms, makeError) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(makeError());
    }, Math.max(1, ms));
    Promise.resolve(promise).then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

function destroyStream(stream) {
  try {
    stream?.destroy?.();
  } catch {
    // Best-effort socket cleanup.
  }
}

export function pinnedLookup(address, family) {
  const fam = family === 6 ? 6 : 4;
  return (hostname, options, callback) => {
    let opts = options;
    let cb = callback;
    if (typeof options === "function") {
      cb = options;
      opts = {};
    }
    if (opts && opts.all) cb(null, [{ address, family: fam }]);
    else cb(null, address, fam);
  };
}

// Low-level connection: always verifies TLS and pins the socket to the validated
// address while keeping the hostname for Host/SNI/certificate checks.
export function defaultSend({ url, method, headers, address, family, signal }) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const transport = isHttps ? https : http;
    const options = {
      hostname: url.hostname,
      host: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      method,
      headers,
      agent: false,
      autoSelectFamily: false,
      lookup: pinnedLookup(address, family),
      signal,
    };
    if (isHttps) {
      options.rejectUnauthorized = true;
      options.servername = url.hostname;
    }
    let req;
    try {
      req = transport.request(options, (res) => {
        resolve({ statusCode: res.statusCode, headers: res.headers, stream: res });
      });
    } catch (error) {
      reject(error);
      return;
    }
    req.on("error", reject);
    req.end();
  });
}

async function defaultResolve(hostname) {
  return dns.lookup(hostname, { all: true, verbatim: true });
}

function decoderFor(encoding) {
  if (encoding === "gzip" || encoding === "x-gzip" || encoding === "deflate") return zlib.createUnzip();
  if (encoding === "br") return zlib.createBrotliDecompress();
  if (encoding === "identity" || encoding === "") return null;
  return undefined;
}

function readDecodedBody(source, contentEncoding, maxBytes, signal, makeClockError, { asBuffer = false } = {}) {
  return new Promise((resolve, reject) => {
    const decoders = [];
    let output = source;
    const encodings = String(contentEncoding || "")
      .toLowerCase()
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean)
      .reverse();

    for (const encoding of encodings) {
      const decoder = decoderFor(encoding);
      if (decoder === undefined) {
        destroyStream(source);
        resolve({ body: null, truncated: false });
        return;
      }
      if (decoder) {
        decoders.push(decoder);
        output.pipe(decoder);
        output = decoder;
      }
    }

    const streams = [source, ...decoders];
    const chunks = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      signal.removeEventListener("abort", onAbort);
      for (const stream of streams) {
        stream.removeListener?.("data", onData);
        stream.removeListener?.("end", onEnd);
        stream.removeListener?.("error", onError);
      }
      for (const stream of streams.reverse()) destroyStream(stream);
    };

    const finish = (raw, truncated) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({ body: asBuffer ? raw : raw.toString("utf8"), truncated });
    };

    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };

    const onAbort = () => fail(makeClockError());
    const onData = (chunk) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const remaining = maxBytes - total;
      if (buffer.length >= remaining) {
        if (remaining > 0) chunks.push(buffer.subarray(0, remaining));
        finish(Buffer.concat(chunks), true);
        return;
      }
      chunks.push(buffer);
      total += buffer.length;
    };
    const onEnd = () => finish(Buffer.concat(chunks), false);
    const onError = (error) => {
      if (signal.aborted) fail(makeClockError());
      else if (error instanceof ScanError || error instanceof FetchFailure) fail(error);
      else fail(new FetchFailure("unreachable", "connection failed while reading the page."));
    };

    if (signal.aborted) {
      fail(makeClockError());
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    output.on("data", onData);
    output.on("end", onEnd);
    output.on("error", onError);
    source.on?.("error", onError);
    for (const decoder of decoders) decoder.on?.("error", onError);
    if (encodings.length === 0) {
      // No decoding needed; output is already source.
    }
  });
}

// PART_TWO

export function createGuardedFetcher(options = {}) {
  const {
    config,
    resolve = defaultResolve,
    classifyAddress = isPublicAddress,
    send = defaultSend,
  } = options;
  const timeoutText = formatDuration(config.requestTimeoutMs);

  function clockError(deadlineAt, hitsDeadline) {
    if (hitsDeadline || Date.now() >= deadlineAt) return new ScanError("TARGET_TIMEOUT");
    return new FetchFailure("timeout", `did not respond within ${timeoutText}.`);
  }

  function buildHeaders(url, method, extraHeaders, compress) {
    const headers = {
      Host: url.host,
      "User-Agent": config.userAgent,
      Accept: method === "OPTIONS" ? "*/*" : HTML_ACCEPT,
      Connection: "close",
    };
    if (compress) headers["Accept-Encoding"] = "gzip, deflate, br";
    for (const [name, value] of Object.entries(extraHeaders || {})) {
      headers[name] = value;
    }
    return headers;
  }

  async function requestHop(url, { method, extraHeaders = {}, wantHtmlBody, bodyKind, bodyMaxBytes, compress, deadlineAt }) {
    const hopStart = Date.now();
    if (hopStart >= deadlineAt) throw new ScanError("TARGET_TIMEOUT");

    // Resolve and validate every answer before opening any socket.
    const resolveBudget = Math.min(config.requestTimeoutMs, deadlineAt - hopStart);
    const hitsDeadlineDuringResolve = deadlineAt - hopStart <= config.requestTimeoutMs;
    let answers;
    try {
      answers = await raceTimeout(resolve(url.hostname), resolveBudget, () =>
        clockError(deadlineAt, hitsDeadlineDuringResolve),
      );
    } catch (error) {
      if (error instanceof ScanError || error instanceof FetchFailure) throw error;
      throw new FetchFailure("unreachable", "DNS lookup failed.");
    }

    if (!Array.isArray(answers) || answers.length === 0) {
      throw new FetchFailure("unreachable", "DNS lookup returned no addresses.");
    }
    const pinnedAnswers = [];
    for (const entry of answers) {
      const address = typeof entry === "string" ? entry : entry?.address;
      const family = typeof address === "string" ? net.isIP(address) : 0;
      if ((family !== 4 && family !== 6) || !classifyAddress(address)) {
        throw new FetchFailure("blocked", "resolves to a non-public address.");
      }
      pinnedAnswers.push({ address, family });
    }
    const pinned = pinnedAnswers[0];

    const elapsed = Date.now() - hopStart;
    const requestRemaining = config.requestTimeoutMs - elapsed;
    const globalRemaining = deadlineAt - Date.now();
    if (globalRemaining <= 0) throw new ScanError("TARGET_TIMEOUT");
    if (requestRemaining <= 0) {
      throw new FetchFailure("timeout", `did not respond within ${timeoutText}.`);
    }
    const budget = Math.min(requestRemaining, globalRemaining);
    const hitsDeadline = globalRemaining <= requestRemaining;
    const controller = new AbortController();
    let timerFired = false;
    const timer = setTimeout(() => {
      timerFired = true;
      controller.abort();
    }, Math.max(1, budget));
    const makeClockError = () => clockError(deadlineAt, hitsDeadline);

    const headers = buildHeaders(url, method, extraHeaders, compress);
    const sendPromise = Promise.resolve().then(() =>
      send({
        url,
        method,
        headers,
        address: pinned.address,
        family: pinned.family,
        signal: controller.signal,
      }),
    );

    let response;
    try {
      response = await raceSignal(sendPromise, controller.signal, makeClockError);
    } catch (error) {
      clearTimeout(timer);
      if (timerFired || controller.signal.aborted) throw makeClockError();
      if (error instanceof ScanError || error instanceof FetchFailure) throw error;
      if (isTlsCertError(error)) throw new ScanError("TARGET_TLS_INVALID");
      if (error?.name === "AbortError" || error?.code === "ABORT_ERR") throw makeClockError();
      throw new FetchFailure("unreachable", "connection failed.");
    }

    const stream = response?.stream;
    try {
      const status = Number(response?.statusCode);
      if (!Number.isInteger(status)) {
        throw new FetchFailure("unreachable", "connection closed without a response.");
      }
      const rawHeaders = response.headers || {};
      const location = firstHeader(rawHeaders, "location");
      const isRedirect = REDIRECT_STATUSES.has(status) && Boolean(location);
      const picked = pickHeaders(rawHeaders);
      const setCookies = headerValues(rawHeaders, "set-cookie");
      const mime = (firstHeader(rawHeaders, "content-type") || "").split(";")[0].trim().toLowerCase();
      const isHtml = mime === "" || HTML_MIME_TYPES.has(mime);

      let body = null;
      let bodyTruncated = false;
      const readMode = bodyKind ?? (wantHtmlBody ? "html" : null);
      const wantsBody =
        method === "GET" &&
        !isRedirect &&
        Boolean(stream) &&
        ((readMode === "html" && isAcceptedStatus(status) && isHtml) ||
          (readMode === "probe" && status >= 200 && status < 300));
      if (wantsBody) {
        const decoded = await readDecodedBody(
          stream,
          firstHeader(rawHeaders, "content-encoding") || "",
          readMode === "probe" ? bodyMaxBytes : config.maxBodyBytes,
          controller.signal,
          makeClockError,
          { asBuffer: readMode === "probe" },
        );
        body = decoded.body;
        bodyTruncated = decoded.truncated;
      } else {
        destroyStream(stream);
      }
      clearTimeout(timer);
      return { status, headers: picked, location, setCookies, body, bodyTruncated };
    } catch (error) {
      clearTimeout(timer);
      destroyStream(stream);
      if (timerFired || controller.signal.aborted) throw makeClockError();
      if (error instanceof ScanError || error instanceof FetchFailure) throw error;
      if (isTlsCertError(error)) throw new ScanError("TARGET_TLS_INVALID");
      throw new FetchFailure("unreachable", "connection failed while reading the page.");
    }
  }

  function failureResult(scheme, requestedUrl, history, cookies, failure) {
    return { scheme, requestedUrl, final: null, history, cookies, failure };
  }

  async function fetchChain(startUrl, { method = "GET", extraHeaders, wantHtmlBody, bodyKind, bodyMaxBytes, compress, deadlineAt }) {
    const scheme = startUrl.protocol.slice(0, -1);
    const requestedUrl = startUrl.href;
    const history = [];
    const cookies = [];
    let current = new URL(startUrl.href);
    let redirects = 0;

    for (;;) {
      let hop;
      try {
        hop = await requestHop(current, { method, extraHeaders, wantHtmlBody, bodyKind, bodyMaxBytes, compress, deadlineAt });
      } catch (error) {
        if (error instanceof ScanError) throw error;
        if (error instanceof FetchFailure) {
          return failureResult(scheme, requestedUrl, history, cookies, {
            kind: error.kind,
            message: error.message,
          });
        }
        throw error;
      }
      history.push({ url: current.href, status: hop.status });
      for (const cookie of hop.setCookies) cookies.push({ cookie, url: current.href });

      if (REDIRECT_STATUSES.has(hop.status) && hop.location) {
        if (redirects >= config.maxRedirects) {
          return failureResult(scheme, requestedUrl, history, cookies, {
            kind: "blocked",
            message: `redirect chain exceeded ${config.maxRedirects} redirects.`,
          });
        }
        let next;
        try {
          next = validateRedirectUrl(hop.location, current);
        } catch {
          return failureResult(scheme, requestedUrl, history, cookies, {
            kind: "blocked",
            message: "redirected to a disallowed or non-public address.",
          });
        }
        redirects += 1;
        current = next;
        continue;
      }

      return {
        scheme,
        requestedUrl,
        final: {
          url: current.href,
          status: hop.status,
          headers: hop.headers,
          body: hop.body,
          bodyTruncated: hop.bodyTruncated,
        },
        history,
        cookies,
        failure: null,
      };
    }
  }

  const probeLimit = Math.min(65_536, config.maxBodyBytes);
  return {
    async fetchRoot(rootUrl, { deadlineAt }) {
      return fetchChain(rootUrl, {
        method: "GET",
        bodyKind: "html",
        compress: true,
        deadlineAt,
      });
    },

    async fetchRobots(robotsUrl, { deadlineAt }) {
      return fetchChain(robotsUrl, {
        method: "GET",
        extraHeaders: { Accept: "text/plain,*/*;q=0.8" },
        bodyKind: null,
        compress: false,
        deadlineAt,
      });
    },

    async fetchProbe(probeUrl, { deadlineAt, maxBytes } = {}) {
      const limit =
        Number.isInteger(maxBytes) && maxBytes > 0
          ? Math.min(maxBytes, probeLimit)
          : probeLimit;
      return fetchChain(probeUrl, {
        method: "GET",
        extraHeaders: { Accept: "*/*" },
        bodyKind: "probe",
        bodyMaxBytes: limit,
        compress: true,
        deadlineAt,
      });
    },

    async fetchCors(corsUrl, { deadlineAt }) {
      try {
        const hop = await requestHop(corsUrl, {
          method: "OPTIONS",
          extraHeaders: {
            Origin: config.corsOrigin,
            "Access-Control-Request-Method": "GET",
          },
          bodyKind: null,
          compress: false,
          deadlineAt,
        });
        return {
          completed: true,
          final: { url: corsUrl.href, status: hop.status, headers: hop.headers },
          failure: null,
          cookies: hop.setCookies.map((cookie) => ({ cookie, url: corsUrl.href })),
        };
      } catch (error) {
        if (error instanceof ScanError) throw error;
        if (error instanceof FetchFailure) {
          return {
            completed: false,
            final: null,
            failure: { kind: error.kind, message: error.message },
            cookies: [],
          };
        }
        throw error;
      }
    },
  };
}
