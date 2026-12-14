import { strict as assert } from "node:assert";
import { test } from "node:test";
import { publicAddress, externalUrl, checkExternal } from "../src/external-monitor.ts";
import { externalEvents } from "../src/external-runner.ts";
import { isOperator } from "../src/access.ts";
import { checkLocalHealth, lostHeartbeatEvent } from "../src/health.ts";
import { createProject, openStore, enqueue, hashKey, processBatch, projectFields, type Project } from "../src/store.ts";
import { initSeQmo, flushSeQmo, stopSeQmo } from "@seqmo/node";

test("technical access fails closed independently of tenant role", () => {
  assert.equal(isOperator({}), false);
  assert.equal(isOperator({ audience: "customer" }), false);
  assert.equal(isOperator({ audience: "operator" }), true);
});
test("external monitor rejects private, reserved, embedded, and non-global IP destinations", async () => {
  for (const address of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "172.20.1.1", "100.64.1.1", "0.0.0.0", "224.0.0.1", "198.18.0.1", "192.0.2.1", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "2002:7f00:1::", "2001:db8::1", "2001::1", "3fff::1"]) assert.equal(publicAddress(address), false, address);
  for (const address of ["8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"]) assert.equal(publicAddress(address), true, address);
  for (const value of ["http://example.com", "https://localhost", "https://127.1", "https://[::1]", "https://example.com:8443", "https://user:pass@example.com", "https://example.com/?token=secret"]) assert.throws(() => externalUrl(value), Error, value);
  assert.equal(externalUrl("https://example.com/health").pathname, "/health");
  assert.equal((await checkExternal("https://169.254.169.254")).status, "unknown");
});
test("lost heartbeats create one issue and alert per outage; inactive systems never appear healthy", () => {
  const db = openStore(":memory:");
  try {
    const created = createProject(db, "a", "A", "App", "https://example.com", "production");
    const now = Date.now();
    const at = new Date(now - 900_001).toISOString();
    db.prepare("UPDATE projects SET last_heartbeat=? WHERE id=?").run(at, created.id);
    const project = db.prepare(`SELECT ${projectFields} FROM projects WHERE id=?`).get(created.id) as Project;
    const first = lostHeartbeatEvent(project, now)!;
    const retry = lostHeartbeatEvent(project, now + 10_000)!;
    assert.equal(first.id, retry.id);
    assert.equal(first.timestamp, retry.timestamp);
    assert.equal(checkLocalHealth(db, now), 1);
    assert.equal(checkLocalHealth(db, now), 0);
    processBatch(db);
    assert.equal(checkLocalHealth(db, now), 0);
    assert.equal(db.prepare("SELECT rule FROM issues").get()?.rule, "MON-001");
    assert.equal(db.prepare("SELECT count(*) n FROM alerts").get()?.n, 1);
    const receivedAt = new Date(now).toISOString();
    enqueue(db, created.id, hashKey(created.key), [{ ...first, id: "heartbeat-new", action: "sdk_heartbeat", result: "success", timestamp: receivedAt, receivedAt }]);
    processBatch(db);
    assert.equal(db.prepare("SELECT last_heartbeat FROM projects").get()?.last_heartbeat, receivedAt);
    assert.equal(checkLocalHealth(db, now + 1000), 0);
  } finally { db.close(); }
});
test("system and business failures notify with evidence", () => {
  const db = openStore(":memory:");
  try {
    const p = createProject(db, "a", "A", "App", "https://example.com", "production");
    const at = new Date().toISOString();
    const events = [{ category: "system" as const, action: "request_error", route: "/api/order" }, { category: "business" as const, action: "business_failed", resource: "invoice" }].map((event, index) => ({ ...event, id: `error-${index}`, organizationId: "a", projectId: p.id, environment: "production", timestamp: at, receivedAt: at, result: "failure" as const }));
    enqueue(db, p.id, hashKey(p.key), events);
    processBatch(db);
    assert.equal(db.prepare("SELECT count(*) n FROM issues").get()?.n, 2);
    assert.equal(db.prepare("SELECT count(*) n FROM alerts").get()?.n, 2);
    assert.equal(db.prepare("SELECT count(*) n FROM evidence").get()?.n, 2);
    const project = db.prepare(`SELECT ${projectFields} FROM projects WHERE id=?`).get(p.id) as Project;
    const generated = externalEvents(project, { checkedAt: at, status: "down", responseMs: 200, dns: [], headers: {}, httpStatus: 503, tlsExpiresAt: at });
    assert.deepEqual(generated.map(event => event.action), ["uptime_failed", "certificate_expiring", "external_observation"]);
  } finally { db.close(); }
});
test("SDK emits heartbeat and stop cancels future collection", async context => {
  const batches: { events: { action: string }[] }[] = [];
  context.mock.method(globalThis, "fetch", async (_url: unknown, init: RequestInit) => {
    batches.push(JSON.parse(String(init.body)));
    return new Response(null, { status: 202 });
  });
  initSeQmo({ endpoint: "http://localhost", projectId: "a", ingestKey: "test", environment: "production" });
  await flushSeQmo();
  stopSeQmo();
  assert.deepEqual(batches.flatMap(batch => batch.events.map(event => event.action)), ["sdk_heartbeat"]);
});

test("external DNS/header changes produce evidence while unsafe targets are monitoring failures", () => {
  const base = { checkedAt: "2026-11-23T00:00:00Z", status: "up" as const, responseMs: 100, dns: ["8.8.8.8"], headers: { "strict-transport-security": true } };
  const project: Project = { id: "p", org: "a", name: "A", url: "https://example.com", environment: "production", last_seen: null, external_result: JSON.stringify(base) };
  const changed = externalEvents(project, { ...base, checkedAt: "2026-11-23T00:05:00Z", dns: ["1.1.1.1"], headers: { "strict-transport-security": false } });
  assert.deepEqual(changed.filter(event => event.action === "external_configuration_changed").map(event => event.resource), ["dns", "headers"]);
  assert.equal(externalEvents(project, { ...base, status: "unknown" })[0].action, "external_monitor_unavailable");
  assert.deepEqual(externalEvents(project, base).map(event => event.action), ["external_observation"]);
});
test("queue envelope rejects tenant mixing and preserves only approved evidence", async () => {
  const { decodeEnvelope, processEvents } = await import("../src/cloud/processing.ts");
  const event = { id: "one", projectId: "p", organizationId: "a", category: "activity", action: "data_exported", result: "success", environment: "production", timestamp: "2026-11-23T00:00:00Z", receivedAt: "2026-11-23T00:00:00Z", sessionId: "session", metadata: { count: 1, password: "secret" } };
  const decoded = decodeEnvelope({ version: 1, events: [event] });
  assert.equal(decoded?.[0].sessionId, "session");
  assert.deepEqual(decoded?.[0].metadata, { count: 1 });
  assert.equal(decodeEnvelope({ version: 1, events: [event, { ...event, organizationId: "b" }] }), null);
  assert.equal(decodeEnvelope({ version: 1, events: [] }), null);
  await processEvents([], async () => assert.fail("empty observations must never write"));
});
test("schema upgrade retains legacy projects and does not reset disabled detection rules", async () => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { DatabaseSync } = await import("node:sqlite");
  const directory = mkdtempSync(join(tmpdir(), "seqmo-upgrade-"));
  const filename = join(directory, "legacy.sqlite");
  try {
    const old = new DatabaseSync(filename);
    old.exec("CREATE TABLE organizations(id TEXT PRIMARY KEY,name TEXT NOT NULL); INSERT INTO organizations VALUES ('a','Legacy'); CREATE TABLE projects(id TEXT PRIMARY KEY,org TEXT NOT NULL,name TEXT NOT NULL,url TEXT NOT NULL,environment TEXT NOT NULL,key_hash TEXT,last_seen TEXT); INSERT INTO projects VALUES ('p','a','Legacy','https://example.com','production','hash',NULL);");
    old.close();
    const first = openStore(filename);
    first.prepare("UPDATE rules SET enabled=0 WHERE project='p' AND id='ERR-001'").run();
    first.close();
    const upgraded = openStore(filename);
    try {
      assert.equal(upgraded.prepare("SELECT name FROM projects WHERE id='p'").get()?.name, "Legacy");
      assert.equal(upgraded.prepare("SELECT last_heartbeat FROM projects WHERE id='p'").get()?.last_heartbeat, null);
      assert.equal(upgraded.prepare("SELECT external_enabled FROM projects WHERE id='p'").get()?.external_enabled, 0);
      assert.equal(upgraded.prepare("SELECT enabled FROM rules WHERE project='p' AND id='ERR-001'").get()?.enabled, 0);
    } finally { upgraded.close(); }
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
