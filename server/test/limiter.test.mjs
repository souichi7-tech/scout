import assert from "node:assert/strict";
import test from "node:test";

import { createLimiter, selectClientAddress } from "../src/limiter.js";

test("selectClientAddress ignores X-Forwarded-For unless trusted hops are configured", () => {
  assert.equal(selectClientAddress("198.51.100.10", "203.0.113.1, 198.51.100.2", 0), "198.51.100.10");
  assert.equal(selectClientAddress("198.51.100.10", undefined, 0), "198.51.100.10");
  assert.equal(selectClientAddress("::ffff:198.51.100.10", "203.0.113.1", 0), "198.51.100.10");
});

test("selectClientAddress takes the Nth entry from the right and ignores spoofed left entries", () => {
  assert.equal(selectClientAddress("192.0.2.1", "203.0.113.99, 198.51.100.20", 1), "198.51.100.20");
  assert.equal(selectClientAddress("192.0.2.1", "203.0.113.99, 198.51.100.20, 192.0.2.50", 2), "198.51.100.20");
  assert.equal(selectClientAddress("192.0.2.1", "203.0.113.99", 1), "203.0.113.99");
  assert.equal(selectClientAddress("192.0.2.1", "[2001:db8::5]", 1), "2001:db8::5");
  assert.equal(selectClientAddress("192.0.2.1", ["spoofed", "203.0.113.9"], 1), "203.0.113.9");
});

test("selectClientAddress falls back to the socket peer for missing, short, or invalid chains", () => {
  const peer = "198.51.100.10";
  assert.equal(selectClientAddress(peer, undefined, 1), peer);
  assert.equal(selectClientAddress(peer, "", 1), peer);
  assert.equal(selectClientAddress(peer, "203.0.113.1", 2), peer);
  assert.equal(selectClientAddress(peer, "203.0.113.1, not-an-ip", 1), peer);
  assert.equal(selectClientAddress(peer, "not-an-ip, 203.0.113.1", 2), peer);
  assert.equal(selectClientAddress(peer, "203.0.113.1, garbage", 2), peer);
  assert.equal(selectClientAddress(peer, "203.0.113.1,", 1), peer);
  assert.equal(selectClientAddress(peer, "not-an-ip", 1), peer);
});

test("limiter allows the configured number of requests per window, then returns Retry-After", () => {
  let clock = 10_000;
  const limiter = createLimiter({
    config: { rateLimitMax: 3, rateLimitWindowMs: 60_000, maxConcurrent: 10 },
    now: () => clock,
  });
  for (let index = 0; index < 3; index += 1) {
    const lease = limiter.acquire("203.0.113.7");
    assert.equal(lease.ok, true);
    lease.release();
  }
  const limited = limiter.acquire("203.0.113.7");
  assert.equal(limited.ok, false);
  assert.equal(limited.code, "RATE_LIMITED");
  assert.equal(limited.retryAfter, 60);

  // A different client has an independent bucket.
  const other = limiter.acquire("203.0.113.8");
  assert.equal(other.ok, true);
  other.release();

  clock += 60_000;
  const later = limiter.acquire("203.0.113.7");
  assert.equal(later.ok, true);
  later.release();

  clock += 20_500;
  for (let index = 0; index < 2; index += 1) {
    const lease = limiter.acquire("203.0.113.7");
    assert.equal(lease.ok, true);
    lease.release();
  }
  const limitedAgain = limiter.acquire("203.0.113.7");
  assert.equal(limitedAgain.ok, false);
  assert.equal(limitedAgain.code, "RATE_LIMITED");
  assert.equal(limitedAgain.retryAfter, 40);
});

test("limiter counts requests even when the scan is released or fails, and ignores frontend plan", () => {
  let clock = 0;
  const limiter = createLimiter({
    config: { rateLimitMax: 2, rateLimitWindowMs: 10_000, maxConcurrent: 4 },
    now: () => clock,
  });
  for (let index = 0; index < 2; index += 1) {
    const lease = limiter.acquire("198.51.100.1");
    assert.equal(lease.ok, true);
    lease.release();
  }
  const limited = limiter.acquire("198.51.100.1");
  assert.equal(limited.ok, false);
  assert.equal(limited.code, "RATE_LIMITED");
});

test("limiter allows one active scan per client and idempotently releases leases", () => {
  let clock = 0;
  const limiter = createLimiter({
    config: { rateLimitMax: 5, rateLimitWindowMs: 60_000, maxConcurrent: 4 },
    now: () => clock,
  });
  const first = limiter.acquire("203.0.113.7");
  assert.equal(first.ok, true);
  const concurrent = limiter.acquire("203.0.113.7");
  assert.equal(concurrent.ok, false);
  assert.equal(concurrent.code, "RATE_LIMITED");
  assert.equal(concurrent.retryAfter, 1);

  const otherClient = limiter.acquire("203.0.113.8");
  assert.equal(otherClient.ok, true);

  first.release();
  first.release();
  const second = limiter.acquire("203.0.113.7");
  assert.equal(second.ok, true);
  second.release();
  otherClient.release();
});

test("limiter enforces the global concurrency cap separately from per-client limits", () => {
  const limiter = createLimiter({
    config: { rateLimitMax: 5, rateLimitWindowMs: 60_000, maxConcurrent: 2 },
    now: () => 0,
  });
  const a = limiter.acquire("203.0.113.1");
  const b = limiter.acquire("203.0.113.2");
  assert.equal(a.ok, true);
  assert.equal(b.ok, true);
  const busy = limiter.acquire("203.0.113.3");
  assert.equal(busy.ok, false);
  assert.equal(busy.code, "SCANNER_BUSY");
  assert.equal(busy.retryAfter, 1);

  a.release();
  const c = limiter.acquire("203.0.113.3");
  assert.equal(c.ok, true);
  b.release();
  c.release();
});

test("limiter normalizes IPv4-mapped IPv6 client addresses into the same bucket", () => {
  const limiter = createLimiter({
    config: { rateLimitMax: 1, rateLimitWindowMs: 60_000, maxConcurrent: 4 },
    now: () => 0,
  });
  const first = limiter.acquire("::ffff:203.0.113.7");
  assert.equal(first.ok, true);
  first.release();
  const second = limiter.acquire("203.0.113.7");
  assert.equal(second.ok, false);
  assert.equal(second.code, "RATE_LIMITED");
});

test("limiter sweeps old client buckets without changing active limits", () => {
  let clock = 0;
  const limiter = createLimiter({
    config: { rateLimitMax: 1, rateLimitWindowMs: 1_000, maxConcurrent: 4 },
    now: () => clock,
  });
  for (let index = 0; index < 1200; index += 1) {
    const lease = limiter.acquire(`203.0.${Math.floor(index / 250)}.${(index % 250) + 1}`);
    assert.equal(lease.ok, true);
    lease.release();
  }
  clock = 5_000;
  const lease = limiter.acquire("203.0.0.1");
  assert.equal(lease.ok, true);
  lease.release();
});
