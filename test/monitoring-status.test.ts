import { strict as assert } from "node:assert";
import { test } from "node:test";
import { receiptStatus, RECEIPT_TIMEOUT_MS } from "../src/monitoring-status.ts";
const now = Date.parse("2026-11-23T00:00:00Z");
const at = (offset: number) => new Date(now + offset).toISOString();
test("receipt status never treats missing or invalid evidence as healthy", () => {
  assert.equal(receiptStatus(null, now), "waiting");
  for (const date of ["", "invalid", at(1)]) assert.equal(receiptStatus(date, now), "unknown");
  assert.equal(receiptStatus(at(0), NaN), "unknown");
});
test("receipt timeout is exclusive at exactly fifteen minutes", () => {
  assert.equal(receiptStatus(at(0), now), "receiving");
  assert.equal(receiptStatus(at(-RECEIPT_TIMEOUT_MS + 1), now), "receiving");
  assert.equal(receiptStatus(at(-RECEIPT_TIMEOUT_MS), now), "inactive");
  assert.equal(receiptStatus(at(-86_400_000), now), "inactive");
});
