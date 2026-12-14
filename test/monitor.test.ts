import { strict as assert } from "node:assert";
import { test } from "node:test";
import { createClient, normalizeEvent, type SecurityEvent } from "@seqmo/core";
import { withSeQmoRoute } from "@seqmo/nextjs";
import { captureSecurityEvent, flushSeQmo, initSeQmo, stopSeQmo } from "@seqmo/node";
import { createProject, enqueue, hashKey, openStore, processBatch } from "../src/store.ts";

test("redaction keeps approved fields and strips arbitrary payloads", () => {
  const normalized = normalizeEvent({
    category: "authentication", action: "login_failed", result: "failure", route: "/login?token=private",
    metadata: { reason: "invalid_credentials", password: "private", Authorization: "private", headers: { Cookie: "private" } },
  });
  assert.deepEqual(normalized, {
    category: "authentication", action: "login_failed", result: "failure", severity: "info",
    route: "/login", metadata: { reason: "invalid_credentials" },
  });
});

test("deduplicates receipt and groups login failures, isolates projects, and reopens resolved issues", () => {
  const db = openStore(":memory:");
  try {
    const project = createProject(db, "a", "Org A", "Portal", "https://example.com", "production");
    const second = createProject(db, "b", "Org B", "Portal", "https://example.com", "production");
    const at = new Date().toISOString();
    const events = Array.from({ length: 21 }, (_, index): SecurityEvent => ({
      id: `event-${index}`, organizationId: "a", projectId: project.id, environment: "production",
      timestamp: at, receivedAt: at, category: "authentication", action: "login_failed", result: "failure", ip: "192.0.2.42",
    }));
    assert.equal(enqueue(db, second.id, hashKey(project.key), events), null);
    assert.deepEqual(enqueue(db, project.id, hashKey(project.key), events.slice(0, 19)), { accepted: 19, duplicates: 0 });
    assert.equal(processBatch(db), 19);
    assert.equal(db.prepare("SELECT id FROM issues").get(), undefined);
    assert.deepEqual(enqueue(db, project.id, hashKey(project.key), events.slice(18, 20)), { accepted: 1, duplicates: 1 });
    assert.equal(processBatch(db), 1);
    assert.equal(db.prepare("SELECT count FROM issues").get()?.count, 20);
    assert.equal(db.prepare("SELECT count(*) AS n FROM alerts").get()?.n, 1);
    db.prepare("UPDATE issues SET status='Resolved'").run();
    enqueue(db, project.id, hashKey(project.key), events.slice(20));
    processBatch(db);
    assert.equal(db.prepare("SELECT status FROM issues").get()?.status, "New");
    assert.equal(db.prepare("SELECT count FROM issues").get()?.count, 21);
    assert.equal(db.prepare("SELECT count(*) AS n FROM alerts").get()?.n, 1);
    assert.equal(db.prepare("SELECT count(*) AS n FROM events WHERE project=?").get(second.id)?.n, 0);
  } finally { db.close(); }
});

test("SDK retries with the same IDs and correlates Next.js route and explicit events", async (context) => {
  const attempts: { events: SecurityEvent[] }[] = [];
  context.mock.method(globalThis, "fetch", async (_url: URL, init: RequestInit) => {
    attempts.push(JSON.parse(String(init.body)));
    return new Response(null, { status: attempts.length === 1 ? 503 : 202 });
  });
  initSeQmo({ heartbeatIntervalMs: 0, endpoint: "http://localhost:3300", projectId: "example", ingestKey: "example", environment: "development" });
  try {
    const route = withSeQmoRoute("/api/login", () => {
      captureSecurityEvent({ category: "authentication", action: "login_failed", result: "failure" });
      return new Response(null, { status: 401 });
    });
    const response = await route(new Request("http://localhost/api/login"));
    assert.equal(response.status, 401);
    await flushSeQmo();
    assert.equal(attempts.length, 2);
    assert.deepEqual(attempts[0], attempts[1]);
    const [login, request] = attempts[0].events;
    assert.equal(request.metadata?.status, 401);
    assert.ok(login.traceId);
    assert.equal(login.traceId, request.traceId);
    assert.equal(login.requestId, request.requestId);
  } finally { stopSeQmo(); }
});

test("transport exceptions exhaust bounded retries without rejecting the host", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async () => { throw new Error("offline"); });
  const client = createClient({ endpoint: "http://localhost:3300", projectId: "example", ingestKey: "example", environment: "development" });
  client.capture({ category: "system", action: "test_event", result: "success" });
  await client.flush();
  assert.equal(fetch.mock.callCount(), 4);
  client.stop();
});

test("email delivery retries with a stable provider key and records API acceptance", async (context) => {
  const { deliverEmail } = await import("../src/email.ts");
  const db = openStore(":memory:");
  try {
    const project = createProject(db, "a", "Org A", "Portal", "https://example.com", "production");
    const at = new Date().toISOString();
    enqueue(db, project.id, hashKey(project.key), [{
      id: "config-change", organizationId: "a", projectId: project.id, environment: "production",
      timestamp: at, receivedAt: at, category: "configuration", action: "security_config_changed", result: "success",
    }]);
    processBatch(db);
    const alert = String(db.prepare("SELECT id FROM alerts").get()?.id);
    db.prepare(`INSERT INTO email_deliveries(alert,project,recipient,sender,subject,body,created,next_attempt)
      VALUES (?,?,?,?,?,?,?,?)`).run(alert, project.id, "recipient@example.com", "sender@example.com", "Test", "Test issue", Date.now(), 0);

    const keys: string[] = [];
    context.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
      keys.push(new Headers(init.headers).get("idempotency-key") ?? "");
      return new Response(null, { status: keys.length === 1 ? 503 : 200 });
    });
    assert.equal(await deliverEmail(db, "test-key"), true);
    assert.equal(db.prepare("SELECT status FROM email_deliveries").get()?.status, "pending");
    assert.equal(await deliverEmail(db, "test-key"), false);
    db.prepare("UPDATE email_deliveries SET next_attempt=0").run();
    assert.equal(await deliverEmail(db, "test-key"), true);
    assert.deepEqual(keys, [`seqmo-alert/${alert}`, `seqmo-alert/${alert}`]);
    assert.equal(db.prepare("SELECT status FROM email_deliveries").get()?.status, "accepted");
  } finally { db.close(); }
});

test("session and operation evidence survives collection without accepting arbitrary metadata", () => {
  const db = openStore(":memory:");
  try {
    const project = createProject(db, "a", "Org A", "Portal", "https://example.com", "production");
    const normalized = normalizeEvent({ category: "activity", action: "data_exported", result: "success",
      actorId: "actor-1", sessionId: "session-1", metadata: { count: 20, records: ["secret"], token: "secret" } });
    assert.ok(normalized);
    assert.deepEqual(normalized.metadata, { count: 20 });
    const at = new Date().toISOString();
    const event = { ...normalized, id: "operation-1", organizationId: "a", projectId: project.id,
      environment: "production", timestamp: at, receivedAt: at };
    enqueue(db, project.id, hashKey(project.key), [event]);
    processBatch(db);
    const saved = db.prepare("SELECT payload FROM events WHERE project=? AND action=? AND json_extract(payload,'$.sessionId')=?")
      .get(project.id, "data_exported", "session-1");
    assert.equal(JSON.parse(String(saved?.payload)).sessionId, "session-1");
    assert.equal(normalizeEvent({ ...normalized, sessionId: "session?token=secret" })?.sessionId, undefined);
    assert.equal(normalizeEvent({ category: "business", action: "invoice_failed", result: "failure" })?.category, "business");
  } finally { db.close(); }
});
