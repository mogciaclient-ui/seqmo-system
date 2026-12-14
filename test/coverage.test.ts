import { test } from "node:test";
import { strict as assert } from "node:assert";
import { calculateCoverage, type Observation } from "../src/platform/coverage.ts";
const start = Date.parse("2026-11-01T00:00:00Z");
const at = (minutes: number) => new Date(start + minutes * 60_000).toISOString();
const sample = (minutes: number, state: Observation["state"], id = String(minutes)): Observation => ({ id, at: at(minutes), state, validForMs: 5 * 60_000 });
test("missing coverage is never counted as healthy; report conserves elapsed duration", () => {
  const data = calculateCoverage([sample(5, "up"), sample(15, "down"), sample(20, "up")], at(0), at(30), start + 30 * 60_000);
  assert.equal(data.upMs, 10 * 60_000); assert.equal(data.downMs, 5 * 60_000); assert.equal(data.unknownMs, 15 * 60_000);
  assert.equal(data.upMs + data.downMs + data.unknownMs, data.elapsedMs);
  assert.equal(data.coverageRate, 50); assert.equal(data.observedUptimeRate, 66.67);
});
test("no observations, future time, duplicates, and conflicting reports fail closed", () => {
  assert.equal(calculateCoverage([], at(0), at(30), start + 30 * 60_000).observedUptimeRate, null);
  const future = calculateCoverage([sample(0, "up"), sample(20, "up")], at(0), at(30), start + 10 * 60_000);
  assert.equal(future.elapsedMs, 10 * 60_000); assert.equal(future.futureMs, 20 * 60_000); assert.equal(future.unknownMs, 5 * 60_000);
  const conflict = calculateCoverage([sample(0, "up", "a"), sample(0, "down", "b"), sample(0, "up", "a")], at(0), at(5), start + 5 * 60_000);
  assert.equal(conflict.unknownMs, 5 * 60_000); assert.equal(conflict.observedUptimeRate, null);
});
test("boundary carry-in and outages longer than the UI cap still aggregate completely", () => {
  const carry = calculateCoverage([sample(-2, "up"), sample(3, "down")], at(0), at(6), start + 6 * 60_000);
  assert.equal(carry.upMs, 3 * 60_000); assert.equal(carry.downMs, 3 * 60_000);
  const observations = Array.from({ length: 300 }, (_, index) => sample(index * 10, "up"));
  const data = calculateCoverage(observations, at(0), at(3000), start + 3000 * 60_000);
  assert.equal(data.interruptions.length, 100); assert.equal(data.unknownMs, 1500 * 60_000); assert.equal(data.intervalCount, 600);
});
