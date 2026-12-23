import assert from "node:assert/strict";
import test from "node:test";

import { isPublicAddress, normalizeIPAddress } from "../src/ip-rules.js";

test("public IPv4 addresses are allowed", () => {
  for (const address of [
    "8.8.8.8",
    "1.1.1.1",
    "93.184.216.34",
    "100.63.255.255",
    "100.128.0.1",
    "172.15.255.255",
    "172.32.0.1",
    "192.167.255.255",
    "198.17.255.255",
    "203.0.114.1",
  ]) {
    assert.equal(isPublicAddress(address), true, address);
  }
});

test("non-public IPv4 ranges are blocked", () => {
  for (const address of [
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.1",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
});

test("malformed addresses are blocked", () => {
  for (const value of [
    "",
    "   ",
    "example.com",
    "8.8.8",
    "8.8.8.8.8",
    "08.8.8.8",
    "256.1.1.1",
    "8.8.8.8%eth0",
    "fe80::1%eth0",
    "127.0.0.1 ",
    "127.0.0.1",
    null,
    123,
    {},
  ]) {
    if (value === "127.0.0.1 ") {
      assert.equal(isPublicAddress(value), false);
    } else {
      assert.equal(isPublicAddress(value), false, String(value));
    }
  }
});

test("public global-unicast IPv6 addresses are allowed", () => {
  for (const address of [
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "2a00:1450:4001:81b::200e",
    "2400:cb00:2048:1::c629:d7a2",
    "[2606:4700:4700::1111]",
  ]) {
    assert.equal(isPublicAddress(address), true, address);
  }
});

test("non-public IPv6 ranges are blocked", () => {
  for (const address of [
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:7f00:1",
    "64:ff9b::808:808",
    "100::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "ff02::1",
    "2001::1",
    "2001:2::1",
    "2001:db8::1",
    "2002::1",
    "3ffe::1",
    "3fff::1",
    "3fff:fff:ffff::1",
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
});

test("IPv4-mapped IPv6 is classified by its IPv4 address", () => {
  assert.equal(isPublicAddress("::ffff:8.8.8.8"), true);
  assert.equal(isPublicAddress("::ffff:808:808"), true);
  assert.equal(isPublicAddress("::ffff:192.168.1.1"), false);
});

test("normalizeIPAddress canonicalizes addresses and rejects garbage", () => {
  assert.equal(normalizeIPAddress("::ffff:127.0.0.1"), "127.0.0.1");
  assert.equal(normalizeIPAddress("::ffff:7f00:1"), "127.0.0.1");
  assert.equal(normalizeIPAddress("2001:DB8::1"), "2001:db8::1");
  assert.equal(normalizeIPAddress(" 8.8.8.8 "), "8.8.8.8");
  assert.equal(normalizeIPAddress("not-an-ip"), null);
  assert.equal(normalizeIPAddress(""), null);
  assert.equal(normalizeIPAddress(null), null);
});
