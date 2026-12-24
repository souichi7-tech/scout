import { isDirectoryListing } from "./content-checks.js";

const SQLITE_HEADER = Buffer.from("SQLite format 3\0", "utf8");
const ABSENT_STATUSES = new Set([401, 403, 404, 410]);
const SECURITY_TXT_MAX_BYTES = 16 * 1024;
const MAX_EVIDENCE = 6;
const MAX_EVIDENCE_LENGTH = 280;

const FILE_PROBES = [
  {
    path: "/.git/HEAD",
    type: "git-metadata",
    severity: "critical",
    outcome: "git-metadata-exposed",
    summary: "Git metadata files are publicly readable on this site.",
    recommendation:
      "Block access to /.git/ at your web server or reverse proxy, then rotate any secrets that may have been committed.",
    evidence: "/.git/HEAD matched a Git metadata signature.",
  },
  {
    path: "/.env",
    type: "env-file",
    severity: "critical",
    outcome: "env-file-exposed",
    summary: "An environment file with secret-like assignments is publicly readable on this site.",
    recommendation:
      "Block access to /.env at your web server or reverse proxy, then rotate any secrets it contains.",
    evidence: "/.env matched an environment-file signature with secret-like assignments.",
  },
  {
    path: "/.svn/wc.db",
    type: "svn-database",
    severity: "high",
    outcome: "svn-database-exposed",
    summary: "A Subversion database file is publicly readable on this site.",
    recommendation: "Block access to /.svn/ at your web server or reverse proxy.",
    evidence: "/.svn/wc.db matched a SQLite database header.",
  },
  {
    path: "/backup.sql",
    type: "sql-dump",
    severity: "high",
    outcome: "sql-dump-exposed",
    summary: "A SQL backup file is publicly readable on this site.",
    recommendation:
      "Remove /backup.sql from the public web root and rotate any credentials it contained.",
    evidence: "/backup.sql matched a SQL dump signature.",
  },
];

const SECURITY_TXT_REASONS = {
  "missing-contact": "security.txt is missing a Contact field.",
  "invalid-contact": "security.txt has a Contact field that is not a recognized URI.",
  "missing-expires": "security.txt is missing an Expires field.",
  "invalid-expires": "security.txt has an Expires field that is not a valid date.",
};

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

function getHeader(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) return String(value[0] ?? "");
    return String(value ?? "");
  }
  return "";
}

function looksHtml(headers, buffer) {
  const mime = getHeader(headers, "content-type").split(";")[0].trim().toLowerCase();
  if (mime === "text/html" || mime === "application/xhtml+xml") return true;
  const head = buffer
    .subarray(0, 512)
    .toString("utf8")
    .replace(/^\uFEFF/, "")
    .trimStart();
  return head.startsWith("<");
}

function isGitConfigText(text) {
  if (!text || text.includes("\u0000")) return false;
  const hasSection = /^\s*\[(?:core|remote|branch|user|diff|merge|color)\]/m.test(text);
  const hasKey =
    /^\s*(?:repositoryformatversion|filemode|bare|logallrefupdates|url|fetch|remote|merge|name|email)\s*=/m.test(
      text,
    );
  return hasSection && hasKey;
}

function isEnvFileText(text) {
  if (!text || text.includes("\u0000")) return false;
  const assignment = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;
  const secretKey =
    /(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|DATABASE_URL|DB_URL|CREDENTIAL|_KEY$)/i;
  let assignments = 0;
  let hasSecretKey = false;
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(assignment);
    if (!match) continue;
    const value = match[2].trim();
    if (!value) continue;
    assignments += 1;
    if (secretKey.test(match[1])) hasSecretKey = true;
  }
  return assignments >= 2 && hasSecretKey;
}

function isSqlDumpText(text) {
  if (!text || text.includes("\u0000")) return false;
  const lower = text.toLowerCase();
  if (
    lower.includes("-- mysql dump") ||
    lower.includes("-- postgresql database dump") ||
    lower.includes("-- sqlite dump")
  ) {
    return true;
  }
  const hasCreate = /\bcreate\s+table\b/i.test(text);
  const hasDataOrLock =
    /\binsert\s+into\b/i.test(text) ||
    /\block\s+tables\b/i.test(text) ||
    /\bdrop\s+table\b/i.test(text);
  return hasCreate && hasDataOrLock;
}

export function detectExposedSignature(path, { status, headers, body } = {}) {
  const code = Number(status);
  if (!Number.isInteger(code) || code < 200 || code >= 300) return null;
  const buffer = Buffer.isBuffer(body)
    ? body
    : typeof body === "string" || body instanceof Uint8Array
      ? Buffer.from(body)
      : null;
  if (!buffer || buffer.length === 0) return null;
  const rawPath = String(path || "").split("?")[0].toLowerCase();
  const normalized = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  const type = normalized.endsWith("/.git/head")
    ? "git-metadata"
    : normalized.endsWith("/.git/config")
      ? "git-config"
      : normalized.endsWith("/.env")
        ? "env-file"
        : normalized.endsWith("/.svn/wc.db")
          ? "svn-database"
          : normalized.endsWith(".sql")
            ? "sql-dump"
            : null;
  if (!type) return null;
  if (type === "svn-database") {
    return buffer.subarray(0, SQLITE_HEADER.length).equals(SQLITE_HEADER) ? type : null;
  }
  if (looksHtml(headers, buffer)) return null;
  const text = buffer.toString("utf8");
  if (type === "git-metadata") {
    const trimmed = text.trim();
    const isRef = /^ref:\s+refs\/[A-Za-z0-9._/-]+\s*$/.test(trimmed);
    const isCommit = /^(?:[0-9a-f]{40}|[0-9a-f]{64})\s*$/i.test(trimmed);
    return isRef || isCommit ? type : null;
  }
  if (type === "git-config") return isGitConfigText(text) ? type : null;
  if (type === "env-file") return isEnvFileText(text) ? type : null;
  if (type === "sql-dump") return isSqlDumpText(text) ? type : null;
  return null;
}

export function parseSecurityTxt(input, now = Date.now) {
  const invalid = (reason) => ({
    status: "invalid",
    reason,
    expiresAt: null,
    contactCount: 0,
  });
  let text;
  if (Buffer.isBuffer(input)) text = input.toString("utf8");
  else if (typeof input === "string") text = input;
  else return invalid("unreadable");
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const fields = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const index = line.indexOf(":");
    if (index <= 0) continue;
    fields.push([line.slice(0, index).trim().toLowerCase(), line.slice(index + 1).trim()]);
  }
  const contacts = fields.filter(([name, value]) => name === "contact" && value).map(([, value]) => value);
  const isContactUri = (value) => /^(?:mailto:[^\s]+|https?:\/\/[^\s]+|tel:[^\s]+)$/i.test(value);
  const validContacts = contacts.filter(isContactUri);
  if (contacts.length === 0) return invalid("missing-contact");
  if (validContacts.length === 0) return invalid("invalid-contact");
  const expiresFields = fields
    .filter(([name, value]) => name === "expires" && value)
    .map(([, value]) => value);
  if (expiresFields.length === 0) return invalid("missing-expires");
  const expiresMs = Date.parse(expiresFields[0]);
  if (!Number.isFinite(expiresMs)) return invalid("invalid-expires");
  const nowMs =
    typeof now === "function" ? Number(now()) : Number.isFinite(now) ? Number(now) : Date.now();
  const expiresAt = new Date(expiresMs).toISOString();
  if (expiresMs <= nowMs) {
    return { status: "expired", reason: "expired", expiresAt, contactCount: validContacts.length };
  }
  return { status: "valid", reason: null, expiresAt, contactCount: validContacts.length };
}

function notCheckedCheck(id, outcome, summary, recommendation, evidence) {
  return {
    id,
    status: "not-checked",
    outcome,
    summary,
    recommendation,
    evidence: finalizeEvidence(Array.isArray(evidence) ? evidence : [evidence]),
  };
}

function actionCheck(id, severity, outcome, summary, recommendation, evidence) {
  return {
    id,
    status: "action",
    severity,
    outcome,
    summary,
    recommendation,
    evidence: finalizeEvidence(evidence),
  };
}

function goodCheck(id, outcome, summary, evidence) {
  return {
    id,
    status: "good",
    outcome,
    summary,
    recommendation: "No action needed for this check.",
    evidence: finalizeEvidence(evidence),
  };
}

function bodyToBuffer(body) {
  if (Buffer.isBuffer(body)) return body;
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (body instanceof Uint8Array) return Buffer.from(body);
  return null;
}

function classifyProbe(response) {
  if (!response || !response.final || response.failure) return { kind: "inconclusive" };
  const status = Number(response.final.status);
  if (!Number.isInteger(status)) return { kind: "inconclusive" };
  if (status >= 200 && status < 300) {
    const body = bodyToBuffer(response.final.body);
    if (!body) return { kind: "inconclusive", status };
    return {
      kind: "body",
      status,
      body,
      bodyTruncated: Boolean(response.final.bodyTruncated),
      headers: response.final.headers || {},
      finalUrl: response.final.url,
    };
  }
  if (ABSENT_STATUSES.has(status)) return { kind: "absent", status };
  return { kind: "inconclusive", status };
}

async function safeProbe(fetcher, url, options) {
  try {
    return await fetcher.fetchProbe(url, options);
  } catch (error) {
    if (error?.code === "TARGET_TIMEOUT") throw error;
    return { final: null, failure: { kind: "error", message: "" }, history: [] };
  }
}

function buildProbeBase(primaryFinal, primaryScheme) {
  if (primaryScheme !== "http" && primaryScheme !== "https") return null;
  try {
    const finalUrl = new URL(primaryFinal?.url);
    return new URL(`${primaryScheme}://${finalUrl.host}/`);
  } catch {
    return null;
  }
}

function evaluateFileProbe(def, response) {
  const classified = classifyProbe(response);
  if (classified.kind === "absent") return { def, conclusive: true, hit: false };
  if (classified.kind === "body") {
    const type = detectExposedSignature(def.path, {
      status: classified.status,
      headers: classified.headers,
      body: classified.body,
      finalUrl: classified.finalUrl,
    });
    return { def, conclusive: true, hit: Boolean(type) };
  }
  return { def, conclusive: false, hit: false };
}

async function collectExposedFiles({ fetcher, base, deadlineAt }) {
  const fileResults = await Promise.all(
    FILE_PROBES.map(async (def) => {
      const response = await safeProbe(fetcher, new URL(def.path, base), { deadlineAt });
      return evaluateFileProbe(def, response);
    }),
  );
  let gitConfigConfirmed = false;
  const gitHead = fileResults.find((result) => result.def.type === "git-metadata");
  if (gitHead?.hit) {
    const response = await safeProbe(fetcher, new URL("/.git/config", base), { deadlineAt });
    const classified = classifyProbe(response);
    if (classified.kind === "body") {
      const type = detectExposedSignature("/.git/config", {
        status: classified.status,
        headers: classified.headers,
        body: classified.body,
        finalUrl: classified.finalUrl,
      });
      gitConfigConfirmed = type === "git-config";
    }
  }
  const hits = fileResults.filter((result) => result.hit);
  if (hits.length > 0) {
    const evidence = [];
    for (const hit of hits) {
      evidence.push(hit.def.evidence);
      if (hit.def.type === "git-metadata" && gitConfigConfirmed) {
        evidence.push("/.git/config matched a Git config signature.");
      }
    }
    const critical = hits.some((hit) => hit.def.severity === "critical");
    const first = hits[0].def;
    const multiple = hits.length > 1;
    return actionCheck(
      "exposed-files",
      critical ? "critical" : "high",
      first.outcome,
      multiple ? "Multiple sensitive files are publicly readable on this site." : first.summary,
      multiple
        ? "Block access to the listed paths at your web server or reverse proxy, then rotate any secrets they contained."
        : first.recommendation,
      evidence,
    );
  }
  const inconclusive = fileResults.filter((result) => !result.conclusive);
  if (inconclusive.length === 0) {
    return goodCheck(
      "exposed-files",
      "exposed-files-none",
      "None of the fixed sensitive-file probes found an exposed file.",
      ["Checked /.git/HEAD, /.env, /.svn/wc.db, and /backup.sql; no exposure signatures matched."],
    );
  }
  if (inconclusive.length < fileResults.length) {
    return {
      id: "exposed-files",
      status: "neutral",
      outcome: "exposed-files-partial",
      summary: "Some sensitive-file probes could not be completed.",
      recommendation: "Re-run the scan later or check the listed paths manually.",
      evidence: finalizeEvidence([
        `${inconclusive.length} of ${fileResults.length} sensitive-file probes were inconclusive.`,
        ...inconclusive.map((result) => `Inconclusive probe: ${result.def.path}.`),
      ]),
    };
  }
  return notCheckedCheck(
    "exposed-files",
    "exposed-files-not-checked",
    "None of the fixed sensitive-file probes completed conclusively.",
    "Re-run the scan later or check these paths manually.",
    "None of the fixed sensitive-file probes completed conclusively.",
  );
}

async function collectDirectorySubdirs({ fetcher, base, deadlineAt }) {
  const paths = ["/uploads/", "/backup/"];
  const results = await Promise.all(
    paths.map(async (path) => {
      const response = await safeProbe(fetcher, new URL(path, base), { deadlineAt });
      const classified = classifyProbe(response);
      if (classified.kind === "absent") return { path, conclusive: true, listing: false };
      if (classified.kind === "body") {
        return {
          path,
          conclusive: true,
          listing: isDirectoryListing(classified.body.toString("utf8")),
        };
      }
      return { path, conclusive: false, listing: false };
    }),
  );
  const hits = results.filter((result) => result.conclusive && result.listing);
  if (hits.length > 0) {
    return actionCheck(
      "directory-listing",
      "medium",
      "directory-listing-subdirectory",
      "A fixed subdirectory returned a directory listing.",
      "Disable directory listing (autoindex) for public directories, or add an index page.",
      hits.map((result) => `${result.path} returned an autoindex-style directory listing.`),
    );
  }
  const inconclusive = results.filter((result) => !result.conclusive);
  if (inconclusive.length === 0) {
    return goodCheck(
      "directory-listing",
      "directory-subdirs-clean",
      "Fixed subdirectory probes did not return a directory listing.",
      ["Checked /uploads/ and /backup/; neither returned a directory listing."],
    );
  }
  if (inconclusive.length < results.length) {
    return {
      id: "directory-listing",
      status: "neutral",
      outcome: "directory-subdirs-partial",
      summary: "Some fixed subdirectory probes could not be completed.",
      recommendation: "Re-run the scan later or check the listed directories manually.",
      evidence: finalizeEvidence([
        `${inconclusive.length} of ${results.length} subdirectory probes were inconclusive.`,
        ...inconclusive.map((result) => `Inconclusive probe: ${result.path}.`),
      ]),
    };
  }
  return notCheckedCheck(
    "directory-listing",
    "directory-subdirs-not-checked",
    "None of the fixed subdirectory probes completed conclusively.",
    "Re-run the scan later or check these directories manually.",
    "None of the fixed subdirectory probes completed conclusively.",
  );
}

async function collectSecurityTxt({ fetcher, base, primaryScheme, deadlineAt, now }) {
  if (primaryScheme !== "https") {
    return notCheckedCheck(
      "security-txt",
      "security-txt-not-checked",
      "security.txt is only checked on verified HTTPS origins.",
      "No action taken for this check.",
      "The primary page was not served over verified HTTPS.",
    );
  }
  const response = await safeProbe(fetcher, new URL("/.well-known/security.txt", base), {
    deadlineAt,
    maxBytes: SECURITY_TXT_MAX_BYTES,
  });
  const classified = classifyProbe(response);
  if (classified.kind === "inconclusive") {
    let evidence = "The security.txt request did not complete.";
    if (Number.isInteger(classified.status)) {
      if (classified.status >= 200 && classified.status < 300) {
        evidence = "The security.txt response body was not readable.";
      } else {
        evidence = `The security.txt request returned HTTP ${classified.status}, so no conclusion was drawn.`;
      }
    }
    return notCheckedCheck(
      "security-txt",
      "security-txt-not-checked",
      "The security.txt request did not complete conclusively.",
      "No action taken for this check.",
      evidence,
    );
  }
  if (classified.kind === "absent") {
    if (classified.status === 401 || classified.status === 403) {
      return actionCheck(
        "security-txt",
        "low",
        "security-txt-unreadable",
        "The security.txt file is present but not publicly readable.",
        "Make /.well-known/security.txt publicly readable over HTTPS.",
        [`/.well-known/security.txt returned HTTP ${classified.status}.`],
      );
    }
    return actionCheck(
      "security-txt",
      "low",
      "security-txt-missing",
      "No security.txt file was found.",
      "Add /.well-known/security.txt with a Contact field and a future Expires date.",
      ["No /.well-known/security.txt file was found."],
    );
  }
  if (classified.bodyTruncated || classified.body.length > SECURITY_TXT_MAX_BYTES) {
    return actionCheck(
      "security-txt",
      "low",
      "security-txt-invalid",
      "The security.txt file exceeds the 16 KiB limit or could not be read completely.",
      "Keep /.well-known/security.txt under 16 KiB with a Contact field and a future Expires date.",
      ["The security.txt file was larger than 16 KiB."],
    );
  }
  const nowMs =
    typeof now === "function" ? Number(now()) : Number.isFinite(now) ? Number(now) : Date.now();
  const parsed = parseSecurityTxt(classified.body, nowMs);
  if (parsed.status === "valid") {
    return goodCheck(
      "security-txt",
      "security-txt-valid",
      "A security.txt file with a Contact field and a future Expires date was found.",
      [`security.txt lists ${parsed.contactCount} Contact field(s) and expires on ${parsed.expiresAt}.`],
    );
  }
  if (parsed.status === "expired") {
    return actionCheck(
      "security-txt",
      "low",
      "security-txt-expired",
      "The security.txt file has expired.",
      "Update the Expires field in /.well-known/security.txt so it is in the future.",
      [`The security.txt Expires date was ${parsed.expiresAt}, which is in the past.`],
    );
  }
  return actionCheck(
    "security-txt",
    "low",
    "security-txt-invalid",
    "The security.txt file has missing or invalid required fields.",
    "Fix the Contact and Expires fields in /.well-known/security.txt; Expires must be a future date.",
    [SECURITY_TXT_REASONS[parsed.reason] || "security.txt has missing or invalid required fields."],
  );
}

export async function collectExposureChecks({
  fetcher,
  primaryFinal,
  primaryScheme,
  deadlineAt,
  now = Date.now,
}) {
  const base = buildProbeBase(primaryFinal, primaryScheme);
  if (!base) {
    const missingEvidence = "The primary page origin was not available for probes.";
    return [
      notCheckedCheck(
        "exposed-files",
        "exposed-files-not-checked",
        "The sensitive-file probes could not be started.",
        "Re-run the scan later.",
        missingEvidence,
      ),
      notCheckedCheck(
        "directory-listing",
        "directory-subdirs-not-checked",
        "The subdirectory probes could not be started.",
        "Re-run the scan later.",
        missingEvidence,
      ),
      notCheckedCheck(
        "security-txt",
        "security-txt-not-checked",
        "The security.txt request could not be started.",
        "No action taken for this check.",
        missingEvidence,
      ),
    ];
  }
  return Promise.all([
    collectExposedFiles({ fetcher, base, deadlineAt }),
    collectDirectorySubdirs({ fetcher, base, deadlineAt }),
    collectSecurityTxt({ fetcher, base, primaryScheme, deadlineAt, now }),
  ]);
}
