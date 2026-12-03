import assert from "node:assert/strict";
import { test } from "node:test";
import {
  byteLength,
  formatBytes,
  formatCountdown,
  parseTags,
  plural,
  safeHttpUrl,
  tagsToText,
  timeAgo,
} from "./format.ts";

test("formatBytes scales units", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(1023), "1023 B");
  assert.equal(formatBytes(1024), "1.00 KiB");
  assert.equal(formatBytes(1536), "1.50 KiB");
  assert.equal(formatBytes(5 * 1024 * 1024), "5.00 MiB");
  assert.equal(formatBytes(-4), "0 B");
});

test("timeAgo buckets", () => {
  const now = 1_800_000_000_000;
  const unix = now / 1000;
  assert.equal(timeAgo(unix - 5, now), "just now");
  assert.equal(timeAgo(unix - 120, now), "2 min ago");
  assert.equal(timeAgo(unix - 7200, now), "2 h ago");
  assert.equal(timeAgo(unix - 86400 * 3, now), "3 d ago");
});

test("formatCountdown pads seconds", () => {
  assert.equal(formatCountdown(65), "1:05");
  assert.equal(formatCountdown(0), "0:00");
  assert.equal(formatCountdown(-3), "0:00");
});

test("parseTags trims and removes duplicates", () => {
  assert.deepEqual(parseTags(" home, Tax ,, home,tax "), ["home", "Tax"]);
  assert.equal(tagsToText(["a", "b"]), "a, b");
  assert.deepEqual(parseTags(""), []);
});

test("safeHttpUrl accepts only http and https", () => {
  assert.equal(safeHttpUrl("example.com/login"), "https://example.com/login");
  assert.equal(safeHttpUrl("http://localhost:8080/"), "http://localhost:8080/");
  assert.equal(safeHttpUrl("javascript:alert(1)"), null);
  assert.equal(safeHttpUrl("data:text/html,hi"), null);
  assert.equal(safeHttpUrl("   "), null);
});

test("byteLength counts utf-8 bytes", () => {
  assert.equal(byteLength("abc"), 3);
  assert.equal(byteLength("é"), 2);
});

test("plural", () => {
  assert.equal(plural(1, "object"), "1 object");
  assert.equal(plural(2, "object"), "2 objects");
  assert.equal(plural(0, "entry", "entries"), "0 entries");
});
