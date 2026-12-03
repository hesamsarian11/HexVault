import assert from "node:assert/strict";
import { test } from "node:test";
import { auditEntries } from "./audit.ts";

const NOW = 1_800_000_000;

const entry = (id: string, password: string, extra: Partial<Parameters<typeof auditEntries>[0][number]> = {}) => ({
  id,
  name: `entry ${id}`,
  password,
  url: "",
  hasTotp: false,
  updatedUnix: NOW - 1000,
  ...extra,
});

test("an empty vault scores 100", () => {
  assert.equal(auditEntries([], NOW).score, 100);
});

test("finds weak, reused, old, and entries without a second step", () => {
  const report = auditEntries(
    [
      entry("a", "password1"),
      entry("b", "r7!Qx#9mLp2$vTn4Zk8&", { url: "example.com" }),
      entry("c", "r7!Qx#9mLp2$vTn4Zk8&", { hasTotp: true }),
      entry("d", "Wq3$kLm8!zXv2#Rt9pYb", { updatedUnix: NOW - 400 * 24 * 3600 }),
    ],
    NOW,
  );
  assert.deepEqual(report.weak.map((f) => f.id), ["a"]);
  assert.equal(report.reused.length, 1);
  assert.equal(report.reused[0]?.names.length, 2);
  assert.deepEqual(report.old.map((f) => f.id), ["d"]);
  assert.deepEqual(report.noSecondStep.map((f) => f.id), ["b"]);
  assert.ok(report.score < 100);
});

test("strong unique recent entries keep a high score", () => {
  const report = auditEntries(
    [entry("a", "r7!Qx#9mLp2$vTn4Zk8&"), entry("b", "Wq3$kLm8!zXv2#Rt9pYb")],
    NOW,
  );
  assert.equal(report.score, 100);
});
