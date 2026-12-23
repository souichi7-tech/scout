import crypto from "node:crypto";

import { DEFAULT_CONFIG } from "./config.js";
import { normalizeIPAddress } from "./ip-rules.js";

const RETRY_AFTER_SECONDS = 1;
const PER_CLIENT_ACTIVE_LIMIT = 1;

function normalizeEntry(value) {
  if (typeof value !== "string") return null;
  let text = value.trim();
  if (!text) return null;
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
  return normalizeIPAddress(text);
}

export function selectClientAddress(peerAddress, forwardedForHeader, trustProxyHops = 0) {
  const peer = normalizeEntry(peerAddress) ?? "unknown";
  const hops = Number.isInteger(trustProxyHops) && trustProxyHops > 0 ? trustProxyHops : 0;
  if (hops === 0) return peer;

  const raw = Array.isArray(forwardedForHeader)
    ? forwardedForHeader.join(",")
    : typeof forwardedForHeader === "string"
      ? forwardedForHeader
      : "";
  if (!raw.trim()) return peer;

  const entries = raw.split(",").map((entry) => entry.trim());
  if (entries.length < hops) return peer;
  const start = entries.length - hops;
  // Validate only the selected client entry and the trusted hop entries to its right.
  for (let index = start; index < entries.length; index += 1) {
    if (!normalizeEntry(entries[index])) return peer;
  }
  return normalizeEntry(entries[start]) ?? peer;
}

export function createLimiter({ config, now = Date.now, key } = {}) {
  const settings = { ...DEFAULT_CONFIG, ...(config || {}) };
  const hmacKey = key ?? crypto.randomBytes(32);
  const windows = new Map();
  const active = new Map();
  let globalActive = 0;
  let lastSweep = 0;
  let requestsSinceSweep = 0;

  function bucketFor(address) {
    const normalized = normalizeIPAddress(address) ?? "unknown";
    return crypto.createHmac("sha256", hmacKey).update(normalized).digest("hex");
  }

  function freshStamps(bucket, current) {
    const stamps = windows.get(bucket);
    if (!stamps) return [];
    const fresh = stamps.filter((stamp) => stamp + settings.rateLimitWindowMs > current);
    if (fresh.length > 0) windows.set(bucket, fresh);
    else windows.delete(bucket);
    return fresh;
  }

  function sweep(current) {
    if (windows.size < 1000) return;
    requestsSinceSweep += 1;
    if (requestsSinceSweep % 256 !== 0 && current - lastSweep < settings.rateLimitWindowMs) return;
    requestsSinceSweep = 0;
    lastSweep = current;
    for (const [bucket] of windows) {
      freshStamps(bucket, current);
    }
  }

  return {
    acquire(address) {
      const current = now();
      sweep(current);
      const bucket = bucketFor(address);
      const stamps = freshStamps(bucket, current);

      if (stamps.length >= settings.rateLimitMax) {
        const oldest = stamps[0] ?? current;
        const retryAfter = Math.max(1, Math.ceil((oldest + settings.rateLimitWindowMs - current) / 1000));
        return { ok: false, code: "RATE_LIMITED", retryAfter };
      }
      if ((active.get(bucket) ?? 0) >= PER_CLIENT_ACTIVE_LIMIT) {
        return { ok: false, code: "RATE_LIMITED", retryAfter: RETRY_AFTER_SECONDS };
      }
      if (globalActive >= settings.maxConcurrent) {
        return { ok: false, code: "SCANNER_BUSY", retryAfter: RETRY_AFTER_SECONDS };
      }

      stamps.push(current);
      windows.set(bucket, stamps);
      active.set(bucket, (active.get(bucket) ?? 0) + 1);
      globalActive += 1;

      let released = false;
      return {
        ok: true,
        release() {
          if (released) return;
          released = true;
          const left = (active.get(bucket) ?? 0) - 1;
          if (left > 0) active.set(bucket, left);
          else active.delete(bucket);
          globalActive = Math.max(0, globalActive - 1);
        },
      };
    },
  };
}
