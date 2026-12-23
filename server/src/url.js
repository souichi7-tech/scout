import net from "node:net";
import { ScanError } from "./errors.js";

const MAX_URL_LENGTH = 2048;

function isIpHost(hostname) {
  const bare = hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname;
  return net.isIP(bare) !== 0 || /^[\d.]+$/.test(bare) || /^0x[0-9a-f]+$/i.test(bare);
}

function validateHostnameShape(hostname) {
  if (!hostname) return false;
  if (hostname.startsWith("[") || hostname.includes(":")) return false;
  if (isIpHost(hostname)) return false;
  const bare = hostname.endsWith(".") ? hostname.slice(0, -1) : hostname;
  if (!bare.includes(".")) return false;
  if (bare.length > 253) return false;
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
  return bare.split(".").every((part) => label.test(part));
}

function parseShape(raw) {
  if (typeof raw !== "string") throw new ScanError("INVALID_URL");
  const value = raw.trim();
  if (!value || value.length > MAX_URL_LENGTH) throw new ScanError("INVALID_URL");
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new ScanError("INVALID_URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError("INVALID_URL");
  }
  if (url.username || url.password) throw new ScanError("INVALID_URL");
  if (url.port) throw new ScanError("INVALID_URL");
  if (!validateHostnameShape(url.hostname)) throw new ScanError("INVALID_URL");
  return url;
}

function rootFor(url) {
  return `${url.protocol}//${url.hostname}/`;
}

export function normalizeTargetUrl(raw) {
  const url = parseShape(raw);
  const target = rootFor(url);
  return { target, hostname: url.hostname.toLowerCase(), url: new URL(target) };
}

export function validateRedirectUrl(location, baseUrl) {
  if (typeof location !== "string" || !location.trim()) {
    throw new ScanError("TARGET_BLOCKED");
  }
  let url;
  try {
    url = new URL(location.trim(), baseUrl);
  } catch {
    throw new ScanError("TARGET_BLOCKED");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError("TARGET_BLOCKED");
  }
  if (url.username || url.password || url.port) throw new ScanError("TARGET_BLOCKED");
  if (!validateHostnameShape(url.hostname)) throw new ScanError("TARGET_BLOCKED");
  url.hash = "";
  return url;
}

export function publicUrlForDisplay(href) {
  try {
    const url = new URL(href);
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return url.href;
  } catch {
    return "";
  }
}
