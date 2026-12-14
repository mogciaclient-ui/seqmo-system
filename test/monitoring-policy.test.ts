import { test } from "node:test";
import assert from "node:assert/strict";
import { openStore, createProject, hashKey, enqueue } from "../src/store.ts";
import { internalMonitoringAllowed, monitoringState, monitoringMode } from "../src/monitoring-policy.ts";
import { lostHeartbeatEvent } from "../src/health.ts";
import { monitoringConnection } from "../src/monitoring-snapshot.ts";

test("external-only connection uses completed HTTPS evidence without requiring an SDK", () => {
  const now = Date.parse("2026-12-14T00:00:00Z");
  const base = { id: "signal", org: "o", name: "Signal", url: "https://example.com", environment: "production", monitoring_mode: "external" as const, last_seen: null, last_heartbeat: null, external_enabled: true };
  const observation = (status: string, checkedAt = new Date(now - 1000).toISOString()) => JSON.stringify({status, checkedAt});
  const up = { ...base, external_result: observation("up") };
  assert.equal(monitoringConnection(up, now).connected, true);
  assert.equal(monitoringConnection(up, now).label, "外部応答を確認");
  assert.equal(monitoringConnection({ ...base, external_checked: new Date(now).toISOString() }, now).connected, false);
  for (const external_result of ["invalid", observation("unknown"), observation("down"), observation("up", new Date(now - 600000).toISOString())]) {
    const result = monitoringConnection({ ...base, external_result }, now);
    assert.equal(result.connected, false);
    assert.equal(result.unavailable, true);
  }
  assert.equal(monitoringConnection({ ...up, external_enabled: false }, now).connected, false);
  assert.equal(monitoringConnection({ ...up, monitoring_mode: "total" }, now).connected, false);
  assert.equal(monitoringConnection({ ...up, monitoring_mode: "total", last_heartbeat: new Date(now).toISOString() }, now).connected, true);
  for (const contract_status of ["paused", "ended"] as const) {
    const result = monitoringConnection({ ...up, contract_status }, now);
    assert.equal(result.eligible, false);
    assert.equal(result.connected, false);
    assert.equal(result.unavailable, false);
  }
});

test("same organization supports both modes; external registration never issues an SDK key", () => {
  const db = openStore(":memory:");
  try {
    const external = createProject(db, "tenant", "企業", "外部", "https://example.com", "production", "external");
    const total = createProject(db, "tenant", "企業", "内部", "https://example.com", "production");
    assert.equal(external.key, null);
    assert.ok(total.key);
    assert.equal(db.prepare("SELECT key_hash FROM projects WHERE id=?").get(external.id)?.key_hash, null);
    assert.equal(db.prepare("SELECT count(*) n FROM projects WHERE org='tenant'").get()?.n, 2);
    db.prepare("UPDATE projects SET key_hash=? WHERE id=?").run(hashKey(total.key), external.id);
    assert.equal(enqueue(db, external.id, hashKey(total.key), []), null);
    db.prepare("UPDATE projects SET contract_status='paused' WHERE id=?").run(total.id);
    assert.equal(enqueue(db, total.id, hashKey(total.key), []), null);
    assert.equal(db.prepare("SELECT count(*) n FROM queue").get()?.n, 0);
  } finally { db.close(); }
});

test("legacy policy retains SDK access; unknown policies fail closed", () => {
  assert.equal(monitoringMode({}), "total");
  assert.equal(internalMonitoringAllowed({}), true);
  for (const policy of [ { monitoring_mode: "external" }, { monitoring_mode: "other" }, { contract_status: "paused" }, { contract_status: "ended" }, { contract_status: "other" } ]) assert.equal(internalMonitoringAllowed(policy), false);
});

test("all seven monitoring states depend on evidence independently of entitlement", () => {
  const now = Date.parse("2026-11-29T00:00:00Z");
  const evidence = { configured: true, observedAt: new Date(now - 1000).toISOString(), freshnessMs: 300_000 };
  assert.equal(monitoringState({}, evidence, now), "monitoring");
  assert.equal(monitoringState({}, { ...evidence, configured: false }, now), "unconfigured");
  assert.equal(monitoringState({}, { ...evidence, failed: true }, now), "connection_error");
  assert.equal(monitoringState({}, { ...evidence, observedAt: new Date(now - 300_000).toISOString() }, now), "connection_error");
  assert.equal(monitoringState({}, { ...evidence, partial: true }, now), "partial");
  for (const observedAt of [null, "invalid", new Date(now + 1).toISOString()]) assert.equal(monitoringState({}, { ...evidence, observedAt }, now), "unknown");
  assert.equal(monitoringState({ monitoring_mode: "external" }, { ...evidence, internal: true }, now), "out_of_scope");
  assert.equal(monitoringState({ contract_status: "ended" }, evidence, now), "out_of_scope");
  assert.equal(monitoringState({ contract_status: "paused" }, evidence, now), "paused");
  assert.equal(monitoringState({}, { ...evidence, paused: true }, now), "paused");
});

test("external and suspended systems do not produce SDK disconnection alerts", () => {
  const base = { id: "p", org: "o", name: "n", url: "https://example.com", environment: "production", last_seen: null, last_heartbeat: "2026-11-28T00:00:00Z" };
  const now = Date.parse("2026-11-29T00:00:00Z");
  assert.ok(lostHeartbeatEvent(base, now));
  assert.equal(lostHeartbeatEvent({ ...base, monitoring_mode: "external" }, now), null);
  assert.equal(lostHeartbeatEvent({ ...base, contract_status: "paused" }, now), null);
});

test("scheduler claims cannot masquerade as successful observations", async () => {
  const { monitoringSnapshot } = await import("../src/monitoring-snapshot.ts");
  const now = Date.parse("2026-11-29T00:00:00Z");
  const project = { id: "p", org: "o", name: "n", url: "https://example.com", environment: "production", last_seen: null, external_enabled: true, external_checked: new Date(now).toISOString() };
  assert.equal(monitoringSnapshot(project, now).features.external.state, "unknown");
  const completed = { ...project, external_result: JSON.stringify({ checkedAt: new Date(now - 1000).toISOString(), status: "down" }) };
  assert.equal(monitoringSnapshot(completed, now).features.external.state, "monitoring");
  assert.equal(monitoringSnapshot({ ...completed, external_result: "invalid" }, now).features.external.state, "connection_error");
  assert.equal(monitoringSnapshot({ ...completed, external_result: JSON.stringify({ status: "up", checkedAt: "2026-11-28T00:00:00Z" }) }, now).features.external.state, "connection_error");
});

test("workers retain out-of-scope queued events and continue permitted external observations", async () => {
  const { processBatch } = await import("../src/store.ts");
  const db = openStore(":memory:");
  try {
    const p = createProject(db, "tenant", "企業", "外部", "https://example.com", "production", "external");
    const base = { organizationId: "tenant", projectId: p.id, environment: "production", timestamp: "2026-11-29T00:00:00Z", receivedAt: "2026-11-29T00:00:00Z", category: "system", result: "success" };
    const insert = db.prepare("INSERT INTO queue(project,id,payload) VALUES (?,?,?)");
    for (let n = 0; n < 110; n++) insert.run(p.id, `internal-${n}`, JSON.stringify({ ...base, id: `internal-${n}`, action: "sdk_heartbeat" }));
    insert.run(p.id, "external", JSON.stringify({ ...base, id: "external", action: "external_observation" }));
    assert.equal(processBatch(db), 1);
    assert.equal(db.prepare("SELECT count(*) n FROM events").get()?.n, 1);
    assert.equal(db.prepare("SELECT count(*) n FROM queue").get()?.n, 110);
  } finally { db.close(); }
});
