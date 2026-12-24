import { DEFAULT_CONFIG } from "./config.js";
import { buildAuditResult, fallbackDeepAudit, runDeepAudit } from "./deep-audit.js";
import { ScanError } from "./errors.js";
import { createGuardedFetcher, isAcceptedStatus } from "./fetch.js";
import { createBaselineResult } from "./observatory.js";
import { normalizeTargetUrl } from "./url.js";

function rejectedCorsResult(reason) {
  const tls = reason instanceof ScanError && reason.code === "TARGET_TLS_INVALID";
  return {
    completed: false,
    final: null,
    cookies: [],
    failure: tls
      ? { kind: "tls", message: "failed because the HTTPS certificate could not be verified." }
      : { kind: "unreachable", message: "connection failed." },
  };
}

export async function runScan(
  rawUrl,
  { config = DEFAULT_CONFIG, fetcher, now = Date.now, deepAuditDependencies } = {},
) {
  const normalized = normalizeTargetUrl(rawUrl);
  const startedAt = now();
  const scannedAt = new Date(startedAt).toISOString();
  const deadlineAt = startedAt + config.scanTimeoutMs;
  const guarded = fetcher ?? createGuardedFetcher({ config });

  const httpUrl = new URL(`http://${normalized.hostname}/`);
  const httpsUrl = new URL(`https://${normalized.hostname}/`);

  // Fetch both schemes independently; the whole-scan deadline still aborts both.
  const [httpResult, httpsResult] = await Promise.all([
    guarded.fetchRoot(httpUrl, { deadlineAt }),
    guarded.fetchRoot(httpsUrl, { deadlineAt }),
  ]);

  const primaryScheme = httpsResult?.final ? "https" : httpResult?.final ? "http" : null;
  if (!primaryScheme) {
    const failures = [httpResult?.failure, httpsResult?.failure].filter(Boolean);
    if (failures.some((failure) => failure.kind === "blocked")) throw new ScanError("TARGET_BLOCKED");
    if (failures.some((failure) => failure.kind === "timeout")) throw new ScanError("TARGET_TIMEOUT");
    throw new ScanError("TARGET_UNREACHABLE");
  }

  const primary = primaryScheme === "https" ? httpsResult : httpResult;
  if (!isAcceptedStatus(primary.final.status)) throw new ScanError("TARGET_RESPONSE_UNSUPPORTED");

  const primaryFinalUrl = new URL(primary.final.url);
  const robotsUrl = new URL("/robots.txt", primaryFinalUrl.origin);

  // robots.txt, the CORS preflight, and the deep audit are best-effort;
  // only the shared deadline is fatal.
  const [robotsSettled, corsSettled, deepSettled] = await Promise.allSettled([
    guarded.fetchRobots(robotsUrl, { deadlineAt }),
    guarded.fetchCors(new URL(primaryFinalUrl.href), { deadlineAt }),
    runDeepAudit({
      hostname: normalized.hostname,
      primaryFinal: primary.final,
      primaryScheme,
      guarded,
      config,
      deadlineAt,
      dependencies: deepAuditDependencies,
    }),
  ]);

  for (const settled of [robotsSettled, corsSettled, deepSettled]) {
    if (settled.status === "rejected") {
      const reason = settled.reason;
      if (reason instanceof ScanError && reason.code === "TARGET_TIMEOUT") throw reason;
    }
  }

  const robots = robotsSettled.status === "fulfilled" ? robotsSettled.value : null;
  const cors = corsSettled.status === "fulfilled" ? corsSettled.value : rejectedCorsResult(corsSettled.reason);
  const deep = deepSettled.status === "fulfilled" ? deepSettled.value : fallbackDeepAudit();

  const durationMs = Math.max(0, now() - startedAt);
  const baseline = createBaselineResult({
    target: normalized.target,
    hostname: normalized.hostname,
    scannedAt,
    durationMs,
    primaryScheme,
    http: httpResult,
    https: httpsResult,
    cors,
    robots,
    config,
  });
  return buildAuditResult({
    baseline,
    deepChecks: deep.checks,
    mailDomain: deep.mailDomain,
  });
}
