import assert from "node:assert/strict";
import { test } from "node:test";
import { estimateStrength } from "./strength.ts";

test("empty and repetitive passwords are very weak or weak", () => {
  assert.equal(estimateStrength("").score, 0);
  assert.ok(estimateStrength("aaaaaaaaaa").score <= 1);
  assert.ok(estimateStrength("12345678").score <= 1);
});

test("sequences cost bits", () => {
  const plain = estimateStrength("qjzkxwpv");
  const stepped = estimateStrength("abcdefgh");
  assert.ok(stepped.bits < plain.bits);
});

test("long mixed passwords score high", () => {
  assert.ok(estimateStrength("r7!Qx#9mLp2$vTn4Zk8&").score >= 3);
  assert.ok(estimateStrength("correct horse battery staple 7").score >= 3);
});

test("score never decreases when appending distinct characters", () => {
  const short = estimateStrength("Kd7!pQ");
  const long = estimateStrength("Kd7!pQw3$zXm");
  assert.ok(long.bits >= short.bits);
});
