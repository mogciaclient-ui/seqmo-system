import { test, after } from "node:test";
import { strict as assert } from "node:assert";
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { store, createProject, enqueue, processBatch, hashKey } from "../src/store.ts";
import { updateRecord, record, records, auditHash } from "../src/platform/repository.ts";
import { requestProtection, transitionProtection, controlCommands, acknowledgeControl } from "../src/platform/protection.ts";
import { buildReport } from "../src/platform/reports.ts";
import { reportPdf } from "../src/platform/pdf.ts";
import { sanitizeReplay, saveReplay, readReplay } from "../src/platform/replay.ts";
import { deriveDetections, defaultDetection, matches } from "../src/platform/detection.ts";
import { analyze } from "../src/platform/ai.ts";
import type { SecurityEvent } from "@seqmo/core";
const temporary = mkdtempSync(join(tmpdir(), "seqmo-features-"));
process.env.SEQMO_DB = join(temporary, "features.sqlite");
process.env.SEQMO_BLOB_DIR = join(temporary, "blobs");
process.env.SEQMO_BACKEND = "local";
process.env.SEQMO_AUDIT_SECRET = randomBytes(32).toString("hex");
const access = { uid: "requester", org: "a", name: "A", role: "Owner" as const, audience: "operator" as const };
const approver = { ...access, uid: "approver" };
const other = { ...access, org: "other" };
const project = createProject(store(), "a", "A", "業務管理システム", "https://example.com", "production");
const pid = project.id;
after(() => { store().close(); rmSync(temporary, { recursive: true, force: true }); });

test("platform storage rejects tenant crossing and protects audit evidence", async () => {
  await assert.rejects(() => records(other, pid, "policies"), /not_found/);
  await assert.rejects(() => updateRecord({ ...access, role: "Viewer" }, pid, "config", "test", "configure", true, "bad", () => ({})), /forbidden/);
  await updateRecord(access, pid, "policies", "office", "configure", true, "policy_created", () => ({ cidr: "192.0.2.0/24", enabled: true, mode: "allow" }));
  const audit = store().prepare("SELECT * FROM platform_audit ORDER BY seq DESC LIMIT 1").get()!;
  assert.equal(auditHash(String(audit.previous_hash), String(audit.payload)), audit.hash);
  assert.notEqual(auditHash(String(audit.previous_hash), String(audit.payload) + "tampered"), audit.hash);
});
test("detectors correlate configured networks, time, disabled accounts, and bulk operations", () => {
  assert.equal(matches("192.0.2.10", "192.0.2.0/24"), true);
  assert.equal(matches("2001:db8::10", "2001:db8::/32"), true);
  const event: SecurityEvent = { id: "auth", organizationId: "a", projectId: pid, environment: "production", timestamp: "2026-11-22T18:00:00Z", receivedAt: "2026-11-22T18:00:00Z", category: "authentication", action: "login_success", result: "success", ip: "198.51.100.1", metadata: { accountState: "disabled" } };
  const findings = deriveDetections(event, [{ id: "office", cidr: "192.0.2.0/24", mode: "allow", enabled: true }], defaultDetection);
  assert.deepEqual(findings.map(item => item.action), ["detected_unknown_network", "detected_after_hours_login", "detected_disabled_account"]);
  assert.equal(deriveDetections({ ...event, category: "activity", action: "data_exported", metadata: { count: 2000 } }, [], defaultDetection)[0].action, "detected_bulk_export");
});
test("protection requires a different approver, rejects stale receipts, and records release", async () => {
  const command = await requestProtection(access, pid, { action: "export_disable", target: "all", reason: "不審な大量出力を調査", expiresInMinutes: 60 });
  await assert.rejects(() => transitionProtection(access, pid, command.id, "approve", "承認"), /independent_approval_required/);
  const approved = await transitionProtection(approver, pid, command.id, "approve", "業務影響を確認済み");
  assert.equal(approved.status, "approved");
  const pulled = (await controlCommands(pid)).find(item => item.id === command.id)!;
  await assert.rejects(() => acknowledgeControl(pid, pulled.id, pulled.version - 1, true, {}, {}), /stale_command/);
  const applied = await acknowledgeControl(pid, pulled.id, pulled.version, true, { active: false }, { active: true });
  assert.equal(applied.status, "applied");
  const release = await transitionProtection(approver, pid, command.id, "release", "調査完了");
  const released = await acknowledgeControl(pid, command.id, release.version, true, { active: true }, { active: false });
  assert.equal(released.status, "released");
});
test("replay collection masks secrets, enforces opt-in, bounds duration, and audits viewing", async () => {
  const timestamp = Date.now();
  const events = [{ type: 4, timestamp, data: { href: "https://example.com?secret" } }, { type: 2, timestamp: timestamp + 1, data: { node: { type: 0, id: 1, childNodes: [{ type: 2, id: 2, tagName: "input", attributes: { value: "secret-password", type: "password" }, childNodes: [{ type: 3, id: 3, textContent: "個人情報" }] }] }, initialOffset: { top: 0, left: 0 } } }, { type: 3, timestamp: timestamp + 500, data: { source: 5, text: "secret-password" } }];
  const sanitized = sanitizeReplay(events);
  assert.doesNotMatch(JSON.stringify(sanitized), /secret-password|個人情報|https:/);
  await assert.rejects(() => saveReplay(pid, { sessionId: "test-session", events }), /replay_not_enabled/);
  await updateRecord(access, pid, "config", "replay", "configure", true, "replay_opted_in", () => ({ enabled: true, retentionDays: 7 }));
  const saved = await saveReplay(pid, { sessionId: "test-session", actorId: "actor", events });
  await assert.rejects(() => readReplay({ ...access, audience: "customer" }, pid, saved.id), /forbidden/);
  const read = await readReplay(access, pid, saved.id);
  assert.ok(Array.isArray(read));
  assert.equal((await record(access, pid, "replays", saved.id, true))?.views, 1);
});
test("monthly report derives facts from events and exports a Japanese PDF", async () => {
  const at = new Date().toISOString();
  const event: SecurityEvent = { id: "report-event", organizationId: "a", projectId: pid, environment: "production", timestamp: at, receivedAt: at, category: "system", action: "request_error", result: "failure" };
  enqueue(store(), pid, hashKey(project.key), [event]); processBatch(store());
  const report = await buildReport(access, pid, at.slice(0, 7));
  assert.ok(Number((report.stats as Record<string,number>).errors) >= 1);
  const pdf = await reportPdf(report, "業務管理システム");
  assert.equal(Buffer.from(pdf).subarray(0,4).toString(), "%PDF");
  mkdirSync("output/pdf", { recursive: true }); writeFileSync("output/pdf/monitoring-report-test.pdf", pdf);
});
test("unconfigured AI fails explicitly instead of inventing an analysis", async () => {
  delete process.env.SEQMO_AI_API_KEY;
  await assert.rejects(() => analyze(access, pid, "問題は？"), /ai_not_configured/);
});

test("mail webhook verifies signatures and distinguishes acceptance from delivery", async () => {
  const { Webhook } = await import("svix");
  const { POST } = await import("../app/v1/webhooks/mail/route.ts");
  process.env.SEQMO_SERVICE_ROLE = "dashboard";
  const secret = "whsec_" + randomBytes(32).toString("base64"); process.env.SEQMO_RESEND_WEBHOOK_SECRET = secret;
  await updateRecord(access, pid, "deliveries", "mail-one", "read", false, "accepted", () => ({ status: "accepted", providerId: "provider-one" }));
  const body = JSON.stringify({ type: "email.delivered", data: { email_id: "provider-one" } });
  const date = new Date(); const id = "message-one";
  const signature = new Webhook(secret).sign(id, date, body);
  const headers = { "svix-id": id, "svix-timestamp": String(Math.floor(date.getTime() / 1000)), "svix-signature": signature };
  assert.equal((await POST(new Request("http://localhost/v1/webhooks/mail", { method: "POST", headers: { ...headers, "svix-signature": "invalid" }, body }))).status, 401);
  assert.equal((await POST(new Request("http://localhost/v1/webhooks/mail", { method: "POST", headers, body }))).status, 204);
  assert.equal((await record(access, pid, "deliveries", "mail-one"))?.status, "delivered");
});

test("AI answers are grounded, token use is recorded, and invented evidence is rejected", async context => {
  process.env.SEQMO_AI_API_KEY = "test-provider-key"; process.env.SEQMO_AI_MODEL = "test-model";
  let invented = false;
  let sentPrompt = "";
  let truncated = false;
  context.mock.method(globalThis, "fetch", async (_url: unknown, init?: RequestInit) => {
    const request = JSON.parse(String(init?.body)); sentPrompt = request.messages.at(-1).content;
    const prompt = JSON.parse(sentPrompt);
    assert.equal(prompt.comparison.id, "period-comparison");
    assert.ok(prompt.allowedEvidenceIds.includes("period-comparison"));
    assert.deepEqual(request.response_format.json_schema.schema.properties.facts.items.properties.evidenceIds.items.enum, prompt.allowedEvidenceIds);
    return new Response(JSON.stringify({
    id: "test-response", object: "chat.completion", created: Math.floor(Date.now()/1000), model: "test-model",
    choices: [{ index: 0, message: { role: "assistant", content: truncated ? "{\"summary\":\"" : JSON.stringify({ additionalChecks: [], summary: "エラー記録があります。", facts: [{ description: "エラーが1件記録されています。", evidenceIds: [invented ? "invented-id" : "report-event"] }], normalDifferences: ["前期間の記録が不足しています。"], potentialImpact: ["業務への影響は未確認です。"], causeCandidates: ["原因の確定には追加調査が必要です。"], recommendations: ["担当者が関連ログを確認してください。"], unknowns: ["業務への影響は未確認です。"] }) }, finish_reason: truncated ? "length" : "stop" }],
    usage: { prompt_tokens: 100, completion_tokens: 100, total_tokens: 200 },
  }), { headers: { "content-type": "application/json" } }); });
  const result = await analyze(access, pid, "現在の問題を整理して");
  assert.equal(result.summary, "エラー記録があります。");
  assert.equal(result.tokens, 200);
  invented = true;
  await assert.rejects(() => analyze(access, pid, "現在の問題を整理して"), /ai_invalid_evidence/);
  invented = false; truncated = true;
  await assert.rejects(() => analyze(access, pid, "現在の問題を整理して"), /ai_output_truncated/);
  const usage = await record(access, pid, "usage", new Date().toISOString().slice(0, 7));
  assert.equal(usage?.tokens, 600);
  delete process.env.SEQMO_AI_API_KEY; delete process.env.SEQMO_AI_MODEL;
});

test("dependency monitoring records advisories without executing package code", async context => {
  const { scanDependencies } = await import("../src/platform/vulnerabilities.ts");
  await updateRecord(access, pid, "integrations", "dependencies", "configure", true, "inventory", () => ({ packages: [{ name: "example-dependency", version: "1.0.0" }], lastScan: 0 }));
  context.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-test-test-test" }] }] }), { headers: { "content-type": "application/json" } }));
  await scanDependencies(pid);
  const advisories = await records(access, pid, "vulnerabilities", true);
  assert.equal(advisories[0].advisoryId, "GHSA-test-test-test");
  assert.equal(advisories[0].status, "open");
  assert.equal((await record(access, pid, "integrations", "dependencies"))?.status, "checked");
});

test("all protection guards enforce their own scope and release restores access", async context => {
  const { createSeqmoProtectionAgent } = await import("@seqmo/node");
  const actions = ["ip_restrict", "account_suspend", "session_revoke", "export_disable", "operation_disable", "api_restrict", "read_only"];
  const targets = ["192.0.2.1", "actor-blocked", "session-blocked", "all", "invoice_delete", "/api/private", "all"];
  let desired = true;
  const receipts: { applied: boolean }[] = [];
  context.mock.method(globalThis, "fetch", async (_url: unknown, init?: RequestInit) => {
    if (init?.method === "POST") { receipts.push(JSON.parse(String(init.body))); return Response.json({ ok: true }); }
    return Response.json({ commands: actions.map((action, index) => ({ id: `guard-${index}`, version: desired ? 1 : 2, action, target: targets[index], desired, expiresAt: new Date(Date.now() + 3600000).toISOString() })) });
  });
  const agent = createSeqmoProtectionAgent({ endpoint: "http://localhost", projectId: "project", ingestKey: "key", environment: "production", enforcedActions: actions });
  try {
    assert.equal(agent.ready(), false);
    await agent.sync(); assert.equal(agent.ready(), true);
    assert.equal(agent.allowed({ actorId: "other", sessionId: "other", ip: "192.0.2.2", operation: "view", route: "/api/public", write: false }), true);
    for (const operation of [{ ip: "192.0.2.1" }, { actorId: "actor-blocked" }, { sessionId: "session-blocked" }, { operation: "export" }, { operation: "invoice_delete" }, { route: "/api/private" }, { write: true }]) assert.equal(agent.allowed(operation), false);
    assert.equal(receipts.length, 7); assert.ok(receipts.every(row => row.applied));
    desired = false; await agent.sync();
    assert.equal(agent.allowed({ actorId: "actor-blocked", ip: "192.0.2.1", sessionId: "session-blocked", operation: "export", write: true }), true);
  } finally { agent.stop(); }
});


test("critical-only notification routes exclude high/medium alerts and deduplicate repeated sweeps", async () => {
  const { routeNotifications } = await import("../src/platform/notifications.ts");
  const testProject = createProject(store(), "a", "A", "Notification filter", "https://example.com", "production");
  await updateRecord(access, testProject.id, "config", "notifications", "configure", false, "test_notifications", () => ({ routes: [{ audience: "operator", email: "critical@example.com", minSeverity: "critical" }], monthlyReports: false }));
  for (const [id, status] of [["critical-action", "failed"], ["high-action", "applied"]]) await updateRecord(access, testProject.id, "protections", id, "respond", false, "test_protection_evidence", () => ({ status }));
  await updateRecord(access, testProject.id, "vulnerabilities", "medium-advisory", "read", true, "test_advisory", () => ({ status: "open" }));
  await routeNotifications(testProject.id); await routeNotifications(testProject.id);
  const deliveries = await records(access, testProject.id, "deliveries");
  assert.equal(deliveries.length, 1);
  assert.match(String(deliveries[0].alertId), /^protection-critical-action-/);
  assert.equal(deliveries[0].recipient, "critical@example.com");
});

test("control snapshots retain active restrictions beyond completed history", async () => {
  const command = await requestProtection(access, pid, { action: "export_disable", target: "all", reason: "History pagination regression", expiresInMinutes: 60 });
  await transitionProtection(approver, pid, command.id, "approve", "Independent approval");
  for (let index = 0; index < 105; index++) await updateRecord(access, pid, "protections", `history-${index}`, "respond", false, "history_fixture", () => ({ status: "released" }));
  assert.ok((await controlCommands(pid)).some(item => item.id === command.id));
});

test("a release acknowledged by another instance converges, while outages retain restrictions", async context => {
  const { createSeqmoProtectionAgent } = await import("@seqmo/node");
  let mode = "active";
  context.mock.method(globalThis, "fetch", async (_url: unknown, init?: RequestInit) => {
    if (init?.method === "POST") return Response.json({ ok: true });
    if (mode === "outage") return new Response(null, { status: 503 });
    if (mode === "malformed") return Response.json({ commands: [null] });
    return Response.json({ commands: mode === "released" ? [] : [{ id: "shared", version: 1, action: "export_disable", target: "all", desired: true, expiresAt: new Date(Date.now() + 60_000).toISOString() }] });
  });
  const agent = createSeqmoProtectionAgent({ endpoint: "http://localhost", projectId: "project", ingestKey: "key", environment: "production", enforcedActions: ["export_disable"] });
  try {
    await agent.sync(); assert.equal(agent.allowed({ operation: "export" }), false);
    mode = "outage"; await agent.sync(); assert.equal(agent.allowed({ operation: "export" }), false);
    mode = "malformed"; await agent.sync(); assert.equal(agent.allowed({ operation: "export" }), false);
    mode = "released"; await agent.sync(); assert.equal(agent.allowed({ operation: "export" }), true);
  } finally { agent.stop(); }
});

test("browser relay uses the authenticated session for both error and replay", async context => {
  const { createSeqmoBrowserRelay } = await import("@seqmo/nextjs");
  const sent: { url: string; body: Record<string, any> }[] = [];
  context.mock.method(globalThis, "fetch", async (url: unknown, init?: RequestInit) => {
    sent.push({ url: String(url), body: JSON.parse(String(init?.body)) });
    return Response.json({ accepted: true });
  });
  const relay = createSeqmoBrowserRelay({ endpoint: "http://localhost", projectId: "project", ingestKey: "key", environment: "production", origin: "https://app.example", authenticate: async () => ({ actorId: "server-actor", sessionId: "server-session" }) });
  const response = await relay(new Request("https://app.example/api/relay", { method: "POST", headers: { origin: "https://app.example" }, body: JSON.stringify({ event: "browser_error", sessionId: "client-forged-session", actorId: "client-forged-actor", replay: [{ type: 2 }] }) }));
  assert.equal(response.status, 202);
  const event = sent.find(item => item.url.endsWith("/v1/events/batch"))?.body.events[0];
  assert.equal(event.actorId, "server-actor"); assert.equal(event.sessionId, "server-session");
  const replay = sent.find(item => item.url.endsWith("/v1/replays"))?.body;
  assert.equal(replay?.actorId, "server-actor"); assert.equal(replay?.sessionId, "server-session");
});

test("browser relay can disable replay server-side without losing the error event", async context => {
  const { createSeqmoBrowserRelay } = await import("@seqmo/nextjs");
  const urls: string[] = [];
  context.mock.method(globalThis, "fetch", async (url: unknown) => { urls.push(String(url)); return Response.json({ accepted: true }); });
  const relay = createSeqmoBrowserRelay({ endpoint: "http://localhost", projectId: "project", ingestKey: "key", environment: "production", origin: "https://app.example", allowReplay: false, authenticate: async () => ({ actorId: "server-actor" }) });
  const response = await relay(new Request("https://app.example/api/relay", { method: "POST", headers: { origin: "https://app.example" }, body: JSON.stringify({ event: "browser_error", sessionId: "client-session", replay: [{ type: 2 }] }) }));
  assert.equal(response.status, 202);
  assert.equal(urls.length, 1); assert.ok(urls[0].endsWith("/v1/events/batch"));
});
