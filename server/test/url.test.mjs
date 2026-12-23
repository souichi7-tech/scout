import assert from "node:assert/strict";
import test from "node:test";

import { normalizeTargetUrl, publicUrlForDisplay, validateRedirectUrl } from "../src/url.js";

function rejects(fn, code) {
  assert.throws(fn, (error) => error?.name === "ScanError" && error.code === code);
}

test("normalizeTargetUrl keeps only scheme, lowercase host, and root path", () => {
  const result = normalizeTargetUrl("  https://Example.COM:443/path?x=1#frag  ");
  assert.equal(result.target, "https://example.com/");
  assert.equal(result.hostname, "example.com");
  assert.equal(result.url.href, "https://example.com/");

  assert.equal(normalizeTargetUrl("http://example.com:80/a/b").target, "http://example.com/");
  assert.equal(normalizeTargetUrl("https://bücher.example/read").hostname, "xn--bcher-kva.example");
  assert.equal(normalizeTargetUrl("https://sub.example.co.uk/").target, "https://sub.example.co.uk/");
});

test("normalizeTargetUrl rejects invalid shapes", () => {
  for (const value of [
    "",
    "   ",
    "example.com",
    "/relative",
    "ftp://example.com/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:text/html,hi",
    "http://127.0.0.1/",
    "http://8.8.8.8/",
    "http://[2606:4700:4700::1111]/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://127.1/",
    "http://localhost/",
    "http://intranet/",
    "http://example/",
    "http://user:pass@example.com/",
    "http://user@example.com/",
    "https://example.com:8080/",
    "http://example.com:443/",
    "https://example.com:80/",
    "http://-bad.example.com/",
    "http://bad-.example.com/",
    "http://bad_host.example.com/",
    "http://exa mple.com/",
    `https://example.com/${"a".repeat(2049)}`,
    null,
    42,
    {},
  ]) {
    rejects(() => normalizeTargetUrl(value), "INVALID_URL");
  }
});

test("validateRedirectUrl resolves relative and protocol-relative locations", () => {
  const base = new URL("https://example.com/start");
  assert.equal(validateRedirectUrl("/next?token=1#frag", base).href, "https://example.com/next?token=1");
  assert.equal(validateRedirectUrl("//other.example/path", base).href, "https://other.example/path");
  assert.equal(validateRedirectUrl("http://example.com/", base).href, "http://example.com/");
  assert.equal(validateRedirectUrl(" https://example.com:443/ ", base).href, "https://example.com/");
  assert.equal(validateRedirectUrl("http://example.com:80/x", base).href, "http://example.com/x");
});

test("validateRedirectUrl rejects unsafe redirect targets", () => {
  const base = new URL("https://example.com/start");
  for (const value of [
    "",
    "   ",
    "ftp://example.com/file",
    "javascript:alert(1)",
    "data:text/html,hi",
    "http://127.0.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://localhost/",
    "http://intranet/",
    "http://user:pass@example.com/",
    "http://example.com:8080/",
    "https://example.com:80/",
    "http://example.com:443/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://[::1]/",
    null,
    {},
  ]) {
    rejects(() => validateRedirectUrl(value, base), "TARGET_BLOCKED");
  }
});

test("publicUrlForDisplay strips credentials, query, and fragment", () => {
  assert.equal(
    publicUrlForDisplay("https://user:pass@example.com/a/b?token=secret#frag"),
    "https://example.com/a/b",
  );
  assert.equal(publicUrlForDisplay("https://example.com/?x=1"), "https://example.com/");
  assert.equal(publicUrlForDisplay("not a url"), "");
});
