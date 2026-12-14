import { test } from "node:test";
import { strict as assert } from "node:assert";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { createProject, enqueue, hashKey, openStore, processBatch } from "../src/store.ts";
import { calculateCoverage } from "../src/platform/coverage.ts";
import type { SecurityEvent } from "@seqmo/core";

test("sustained quota traffic, duplicate floods, and queue restart preserve every accepted event", context => {
  const path = mkdtempSync(join(tmpdir(), "seqmo-load-")); const file = join(path, "db.sqlite");
  let db = openStore(file);
  try {
    const project = createProject(db, "load", "Load", "Stress", "https://example.com", "production");
    const secret = hashKey(project.key); const origin = Date.now(); let clock = origin;
    context.mock.method(Date, "now", () => clock);
    let accepted = 0, limited = 0; const start = performance.now();
    // Two simulated hours at the configured maximum: 72,000 events, including controlled duplicates.
    for (let minute = 0; minute < 120; minute++) {
      clock = origin + minute * 60_000;
      const at = new Date(clock).toISOString();
      const events = Array.from({ length: 600 }, (_, index): SecurityEvent => ({ id: `load-${minute}-${index}`, organizationId: "load", projectId: project.id, environment: "production", timestamp: at, receivedAt: at, category: "api", action: "http_request", result: "success", route: "/health" }));
      for (let offset = 0; offset < events.length; offset += 50) { const result = enqueue(db, project.id, secret, events.slice(offset, offset + 50)); if (result && "accepted" in result) accepted += Number(result.accepted ?? 0); }
      const overflow = enqueue(db, project.id, secret, [events[0]]); if (overflow && "limited" in overflow) limited++;
      if (minute % 7 === 0) { db.close(); db = openStore(file); }
      while (processBatch(db)) { /* Drain durable batches after reopening the queue. */ }
    }
    assert.equal(accepted, 72_000); assert.equal(limited, 120);
    assert.equal(db.prepare("SELECT count(*) n FROM events").get()?.n, 72_000);
    assert.equal(db.prepare("SELECT count(*) n FROM queue").get()?.n, 0);
    clock += 60_000;
    const first = JSON.parse(String(db.prepare("SELECT payload FROM events LIMIT 1").get()?.payload)) as SecurityEvent;
    assert.deepEqual(enqueue(db, project.id, secret, [first, first]), { accepted: 0, duplicates: 2 });
    context.diagnostic(JSON.stringify({ accepted, limited, simulatedHours: 2, elapsedMs: Math.round(performance.now() - start) }));
  } finally { db.close(); rmSync(path, { recursive: true, force: true }); }
});
test("worker transaction interrupted by process death rolls back and replays once", () => {
  const path = mkdtempSync(join(tmpdir(), "seqmo-recovery-")); const file = join(path, "db.sqlite"); let db = openStore(file);
  try {
    const project = createProject(db, "recovery", "Recovery", "App", "https://example.com", "production");
    const at = new Date().toISOString();
    enqueue(db, project.id, hashKey(project.key), [{ id: "durable", organizationId: "recovery", projectId: project.id, environment: "production", timestamp: at, receivedAt: at, category: "system", action: "request_error", result: "failure", route: "/api/payment" }]);
    db.close();
    const script = `import { DatabaseSync } from 'node:sqlite'; const db=new DatabaseSync(process.argv[1]); db.exec('BEGIN IMMEDIATE'); db.prepare('DELETE FROM queue').run(); process.kill(process.pid,'SIGKILL');`;
    const crashed = spawnSync(process.execPath, ["--input-type=module", "-e", script, file]); assert.equal(crashed.signal, "SIGKILL");
    db = openStore(file);
    assert.equal(db.prepare("SELECT count(*) n FROM queue").get()?.n, 1);
    assert.equal(processBatch(db), 1); assert.equal(processBatch(db), 0);
    assert.equal(db.prepare("SELECT count(*) n FROM events").get()?.n, 1);
    assert.equal(db.prepare("SELECT count(*) n FROM alerts").get()?.n, 1);
  } finally { db.close(); rmSync(path, { recursive: true, force: true }); }
});
test("month-long telemetry with a known 24-hour outage is fully aggregated", context => {
  const from = Date.parse("2026-11-01T00:00:00Z"), end = from + 30 * 86_400_000;
  const observations = Array.from({ length: 43_200 }, (_, index) => ({ id: `hb-${index}`, at: new Date(from + index * 60_000).toISOString(), state: "up" as const, validForMs: 60_000 })).filter((_, index) => index < 14400 || index >= 15840);
  const start = performance.now(); const result = calculateCoverage(observations, new Date(from).toISOString(), new Date(end).toISOString(), end);
  assert.equal(result.unknownMs, 86_400_000); assert.equal(result.upMs, 29 * 86_400_000); assert.equal(result.coverageRate, 96.67);
  context.diagnostic(JSON.stringify({ observations: observations.length, elapsedMs: Math.round(performance.now() - start) }));
});
