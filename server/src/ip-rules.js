import net from "node:net";

const BLOCKED_V4 = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

function parseIPv4(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    bytes.push(n);
  }
  return bytes;
}

function v4ToInt(bytes) {
  return ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
}

const BLOCKED_V4_NUM = BLOCKED_V4.map(([base, prefix]) => {
  const b = parseIPv4(base);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return [v4ToInt(b) & mask, mask];
});

function parseIPv6(text) {
  if (!net.isIPv6(text)) return null;
  let address = text.toLowerCase();
  const lastColon = address.lastIndexOf(":");
  if (address.includes(".")) {
    const v4 = parseIPv4(address.slice(lastColon + 1));
    if (!v4) return null;
    const high = ((v4[0] << 8) | v4[1]).toString(16);
    const low = ((v4[2] << 8) | v4[3]).toString(16);
    address = `${address.slice(0, lastColon + 1)}${high}:${low}`;
  }
  const halves = address.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = halves.length === 2
    ? [...left, ...Array(missing).fill("0"), ...right]
    : left;
  const bytes = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    const value = Number.parseInt(group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes;
}

function mappedIPv4(bytes) {
  for (let i = 0; i < 10; i += 1) {
    if (bytes[i] !== 0) return null;
  }
  if (bytes[10] !== 0xff || bytes[11] !== 0xff) return null;
  return [bytes[12], bytes[13], bytes[14], bytes[15]];
}

function isPublicIPv4Bytes(bytes) {
  const value = v4ToInt(bytes);
  return !BLOCKED_V4_NUM.some(([base, mask]) => (value & mask) === base);
}

function isPublicIPv6Bytes(bytes) {
  // Only global unicast (2000::/3) can be public.
  if (bytes[0] < 0x20 || bytes[0] > 0x3f) return false;
  // 2001::/23 IETF protocol assignments (includes Teredo/benchmarking).
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && (bytes[2] & 0xfe) === 0) return false;
  // 2001:db8::/32 documentation.
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) {
    return false;
  }
  // 2002::/16 6to4 and 3ffe::/16 deprecated 6bone.
  if (bytes[0] === 0x20 && bytes[1] === 0x02) return false;
  if (bytes[0] === 0x3f && bytes[1] === 0xfe) return false;
  // 3fff::/20 documentation.
  if (bytes[0] === 0x3f && bytes[1] === 0xff && bytes[2] <= 0x0f) return false;
  return true;
}

export function isPublicAddress(input) {
  if (typeof input !== "string") return false;
  let address = input.trim();
  if (!address || address.includes("%")) return false;
  if (address.startsWith("[") && address.endsWith("]")) {
    address = address.slice(1, -1);
  }
  const family = net.isIP(address);
  if (family === 4) {
    const bytes = parseIPv4(address);
    return bytes ? isPublicIPv4Bytes(bytes) : false;
  }
  if (family === 6) {
    const bytes = parseIPv6(address);
    if (!bytes) return false;
    const mapped = mappedIPv4(bytes);
    if (mapped) return isPublicIPv4Bytes(mapped);
    return isPublicIPv6Bytes(bytes);
  }
  return false;
}

export function normalizeIPAddress(input) {
  if (typeof input !== "string") return null;
  const address = input.trim();
  const family = net.isIP(address);
  if (family === 0) return null;
  if (family === 6) {
    const bytes = parseIPv6(address);
    const mapped = bytes ? mappedIPv4(bytes) : null;
    if (mapped) return mapped.join(".");
  }
  return address.toLowerCase();
}
