import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { PubSub, type Message } from "@google-cloud/pubsub";
import { chromium, type Browser } from "playwright";
import { firebaseAuth } from "../src/cloud/clients.ts";
import { changeMember, orgRef } from "../src/cloud/organizations.ts";
import { projectRef, addProject } from "../src/cloud/projects.ts";
import { updateRecord } from "../src/platform/repository.ts";
import { decodeEnvelope, processEvents } from "../src/cloud/processing.ts";

const projectId = "demo-seqmo";
for (const [environment, host] of Object.entries({
  FIREBASE_AUTH_EMULATOR_HOST: "127.0.0.1:9099", FIRESTORE_EMULATOR_HOST: "127.0.0.1:8088", PUBSUB_EMULATOR_HOST: "127.0.0.1:8085",
})) process.env[environment] = host;
process.env.GOOGLE_CLOUD_PROJECT = projectId;
process.env.SEQMO_BACKEND = "gcp";
process.env.SEQMO_FIRESTORE_DATABASE = "(default)";
process.env.SEQMO_AUDIT_SECRET = randomBytes(32).toString("hex");
delete process.env.SEQMO_RESEND_API_KEY;

const testId = randomBytes(5).toString("hex");
const org = "primary-" + testId;
const other = "secondary-" + testId;
const password = randomBytes(24).toString("hex");
const dashboard = "http://127.0.0.1:3350";
const ingestion = "http://127.0.0.1:3351";
const pubsub = new PubSub({ projectId });
const children: ChildProcess[] = [];
let browser: Browser | undefined;

function start(role: "dashboard" | "ingestion", port: number) {
  children.push(spawn(process.execPath, ["node_modules/next/dist/bin/next", "start", "--hostname", "127.0.0.1", "--port", String(port)], {
    stdio: "inherit",
    env: { ...process.env, SEQMO_BACKEND: "gcp", SEQMO_SERVICE_ROLE: role, SEQMO_EVENTS_TOPIC: "events-" + testId,
      SEQMO_DASHBOARD_ORIGIN: dashboard, SEQMO_FIREBASE_WEB_API_KEY: "fake-emulator-api-key" },
  }));
}

async function waitFor(label: string, callback: () => Promise<boolean>) {
  for (let attempt = 0; attempt < 70; attempt++) {
    try { if (await callback()) return; } catch { /* Ports may not have bound yet. */ }
    await sleep(200);
  }
  throw new Error("Timed out: " + label);
}

try {
  const auth = firebaseAuth();
  const createUser = (role: string) => auth.createUser({ email: `${role}-${testId}@example.com`, password, emailVerified: true });
  const [owner, viewer, developer, otherOwner, limited] = await Promise.all([
    createUser("owner"), createUser("viewer"), createUser("developer"), createUser("other"), createUser("limited"),
  ]);
  await Promise.all([
    changeMember(org, owner.uid, "Owner", "bootstrap", { name: "Primary", audience: "operator" }),
    changeMember(other, otherOwner.uid, "Owner", "bootstrap", { name: "Secondary" }),
  ]);
  const primaryAccess = { uid: owner.uid, org, name: "Primary", role: "Owner" as const };
  const secondaryAccess = { uid: otherOwner.uid, org: other, name: "Secondary", role: "Owner" as const };
  await Promise.all([
    changeMember(org, viewer.uid, "Viewer", primaryAccess),
    changeMember(org, developer.uid, "Developer", primaryAccess),
    changeMember(other, viewer.uid, "Developer", secondaryAccess),
  ]);
  await changeMember(org, limited.uid, "Admin", "bootstrap", { audience: "operator", systemGrants: {} });
  const [topic] = await pubsub.createTopic("events-" + testId);
  const [subscription] = await topic.createSubscription("events-check-" + testId);
  const received: Message[] = [];
  subscription.on("error", error => { console.error("Emulated subscription error:", error.message); });
  subscription.on("message", (message: Message) => received.push(message));

  start("dashboard", 3350);
  start("ingestion", 3351);
  await waitFor("dashboard", async () => (await fetch(dashboard + "/login")).ok);
  await waitFor("ingestion", async () => (await fetch(ingestion + "/login")).status === 404);
  browser = await chromium.launch();
  const login = async (email: string) => {
    const page = await browser!.newPage();
    page.setDefaultTimeout(12_000);
    await page.goto(dashboard + "/login");
    await page.getByLabel("メールアドレス", { exact: true }).fill(email);
    await page.getByLabel("パスワード", { exact: true }).fill(password);
    await page.getByRole("button", { name: "ログイン" }).click();
    await page.getByRole("heading", { name: "ホーム" }).waitFor();
    return page;
  };
  const pending = await auth.createUser({ email: `pending-${testId}@example.com`, password, emailVerified: false });
  await changeMember(org, pending.uid, "Viewer", primaryAccess);
  const pendingPage = await login(pending.email!);
  assert.equal((await pendingPage.context().cookies()).some(cookie => cookie.name === "seqmo_session"), true);
  await pendingPage.close();
  const [ownerPage, viewerPage, developerPage, otherPage, limitedPage] = await Promise.all([owner, viewer, developer, otherOwner, limited].map(account => login(account.email!)));
  await viewerPage.screenshot({ path: "output/cloud-viewer.png", fullPage: true });
  await viewerPage.getByRole("combobox").filter({ has: viewerPage.locator(`option[value="${other}"]`) }).selectOption(other);
  await viewerPage.getByRole("button", { name: "切り替え" }).click();
  await viewerPage.waitForURL(url => url.searchParams.get("org") === other);

  const accessUrl = (path: string, scope = org) => dashboard + path + "?org=" + scope;
  const headers = { Origin: dashboard };
  const body = { monitoringMode: "total", name: "Cloud monitor", url: "https://example.com", environment: "production" };
  const denied = await viewerPage.request.post(accessUrl("/v1/projects"), { headers, data: body });
  assert.equal(denied.status(), 403);
  const csrf = await ownerPage.request.post(accessUrl("/v1/projects"), { headers: { Origin: "https://wrong.example" }, data: body });
  assert.equal(csrf.status(), 401);
  const created = await ownerPage.request.post(accessUrl("/v1/projects"), { headers, data: body });
  assert.equal(created.status(), 201);
  const { id, key } = await created.json();
  const seenUrl = accessUrl(`/v1/projects/${id}/ingestion-status`);
  assert.equal((await viewerPage.request.get(seenUrl)).status(), 200);
  assert.equal((await otherPage.request.get(seenUrl)).status(), 403);
  assert.equal((await otherPage.request.get(accessUrl(`/v1/projects/${id}/ingestion-status`, other))).status(), 404);
  assert.equal((await ownerPage.request.post(accessUrl("/v1/members"), {
    headers, data: { uid: owner.uid, role: "remove" },
  })).status(), 409);
  assert.equal((await viewerPage.request.post(accessUrl("/v1/members"), {
    headers, data: { uid: viewer.uid, role: "Owner" },
  })).status(), 403);

  // Customer pages never expose technical views, even via direct URLs.
  assert.equal((await viewerPage.request.get(dashboard + "/?org=" + org + "&view=traces")).status(), 404);
  assert.equal((await viewerPage.request.get(dashboard + "/?org=" + org + "&view=settings")).status(), 404);
  assert.equal((await viewerPage.request.post(accessUrl("/v1/projects"), { headers, data: body })).status(), 403);
  const customerHome = await viewerPage.request.get(dashboard + "/?view=projects&org=" + org + "&project=" + id);
  assert.doesNotMatch(await customerHome.text(), /SEQMO_INGEST_KEY|SDK キーは/);
  const thirdCreated = await ownerPage.request.post(accessUrl("/v1/projects"), { headers, data: { ...body, name: "Hidden system" } });
  assert.equal(thirdCreated.status(), 201); const third = await thirdCreated.json();
  await changeMember(org, limited.uid, "Admin", primaryAccess, { systemGrants: { [id]: "Viewer" } });
  assert.equal((await limitedPage.request.get(seenUrl)).status(), 200);
  assert.equal((await limitedPage.request.get(accessUrl(`/v1/projects/${third.id}/ingestion-status`))).status(), 404);
  const limitedList = await limitedPage.request.get(dashboard + "/?view=projects&org=" + org);
  assert.doesNotMatch(await limitedList.text(), /Hidden system/);
  const policyApi = accessUrl(`/v1/platform/${id}/policies`);
  assert.equal((await limitedPage.request.get(policyApi)).status(), 200);
  assert.equal((await limitedPage.request.post(policyApi, { headers, data: { cidr: "192.0.2.0/24", mode: "allow", enabled: true, label: "Denied write" } })).status(), 403);
  await changeMember(org, limited.uid, "Admin", primaryAccess, { systemGrants: { [id]: "Admin" } });
  const stale = { ...primaryAccess, uid: limited.uid, role: "Admin" as const, audience: "operator" as const, systemGrants: { [id]: "Admin" as const } };
  await changeMember(org, limited.uid, "Admin", primaryAccess, { systemGrants: {} });
  await assert.rejects(() => updateRecord(stale, id, "config", "test-scope", "configure", true, "must_not_write", () => ({})), /forbidden/);
  assert.equal((await limitedPage.request.post(accessUrl("/v1/projects"), { headers, data: body })).status(), 403);
  assert.equal((await ownerPage.request.post(policyApi, { headers, data: { cidr: "192.0.2.0/24", mode: "allow", enabled: true, label: "Office" } })).status(), 200);
  assert.equal((await viewerPage.request.get(policyApi)).status(), 403);
  assert.equal((await otherPage.request.get(policyApi)).status(), 403);
  assert.equal((await ownerPage.request.post(accessUrl(`/v1/platform/${id}/monitoring-features`), { headers, data: { settings: { protections: { enabled: true } }, reason: "エミュレーターの対象ガード検証" } })).status(), 200);
  const protectionApi = accessUrl(`/v1/platform/${id}/protections`);
  const requested = await ownerPage.request.post(protectionApi, { headers, data: { transition: "request", action: "export_disable", target: "all", reason: "独立承認の検証", expiresInMinutes: 60 } });
  assert.equal(requested.status(), 200);
  const command = await requested.json();
  assert.equal((await ownerPage.request.post(protectionApi, { headers, data: { transition: "approve", id: command.id, reason: "自己承認" } })).status(), 409);
  await changeMember(org, developer.uid, "Admin", primaryAccess);
  assert.equal((await developerPage.request.post(protectionApi, { headers, data: { transition: "approve", id: command.id, reason: "別担当者が確認" } })).status(), 200);
  const controls = await fetch(ingestion + "/v1/control", { headers: { authorization: "Bearer " + key, "x-seqmo-project": id } });
  assert.equal(controls.status, 200);
  const pulled = (await controls.json()).commands.find((item: { id: string; version: number }) => item.id === command.id);
  assert.equal((await fetch(ingestion + "/v1/control", { method: "POST", headers: { authorization: "Bearer " + key, "x-seqmo-project": id, "content-type": "application/json" }, body: JSON.stringify({ id: command.id, version: pulled.version, applied: true, before: { active: false }, after: { active: true } }) })).status, 200);
  await changeMember(org, developer.uid, "Developer", primaryAccess);
  const time = new Date().toISOString();
  const inputs = Array.from({ length: 20 }, (_, i) => ({
    id: "event-" + i, timestamp: time, environment: "production", category: "authentication",
    action: "login_failed", result: "failure", ip: "192.0.2.23", organizationId: other,
    metadata: { reason: "invalid_credentials", password: "drop-me" },
  }));
  const send = () => fetch(ingestion + "/v1/events/batch", {
    method: "POST", headers: { authorization: "Bearer " + key, "x-seqmo-project": id, "content-type": "application/json" },
    body: JSON.stringify({ events: inputs }),
  });
  assert.equal((await send()).status, 202);
  await waitFor("first Pub/Sub message", async () => received.length === 1);
  const first = decodeEnvelope(JSON.parse(received[0].data.toString("utf8")));
  assert.ok(first);
  assert.equal(first[0].organizationId, org);
  assert.deepEqual(first[0].metadata, { reason: "invalid_credentials" });

  await assert.rejects(() => processEvents(first, async () => { throw new Error("BigQuery unavailable"); }), /unavailable/);
  assert.equal((await projectRef(id).collection("issues").get()).size, 0);
  assert.equal((await send()).status, 202);
  await waitFor("second Pub/Sub message", async () => received.length >= 2);
  const duplicate = decodeEnvelope(JSON.parse(received[1].data.toString("utf8")));
  assert.ok(duplicate);
  await processEvents(duplicate, async (events, insertIds) => {
    assert.deepEqual(events, first);
    assert.equal(new Set(insertIds).size, 20);
  });
  await processEvents(first, async () => assert.fail("completed receipts must skip BigQuery"));
  for (const message of received) message.ack();
  const project = projectRef(id);
  const issues = await project.collection("issues").get();
  assert.equal(issues.size, 1);
  const issue = issues.docs[0];
  assert.equal(issue.get("count"), 20);
  assert.equal((await project.collection("alerts").get()).size, 1);
  const updateUrl = accessUrl(`/v1/projects/${id}/issues/${issue.id}`);
  assert.equal((await viewerPage.request.post(updateUrl, { headers, data: { status: "Resolved" } })).status(), 403);
  assert.equal((await developerPage.request.post(updateUrl, { headers, data: { status: "Investigating" } })).status(), 200);
  assert.equal((await issue.ref.get()).get("status"), "Investigating");
  assert.equal((await ownerPage.request.post(accessUrl("/v1/members"), {
    headers, data: { uid: developer.uid, role: "remove" },
  })).status(), 200);
  assert.equal((await developerPage.request.post(updateUrl, { headers, data: { status: "Resolved" } })).status(), 403);
  // Defaults apply atomically to future systems within this tenant only.
  const notificationDefaults = { routes: [{ audience: "operator", email: "critical@example.com", minSeverity: "critical" }], monthlyReports: false };
  await orgRef(org).collection("platform_config").doc("notifications").set(notificationDefaults);
  const inherited = await addProject({ ...primaryAccess, audience: "operator" }, "Inherited notifications", "https://example.com", "production");
  const inheritedConfig = await projectRef(inherited.id).collection("platform_config").doc("notifications").get();
  assert.deepEqual(inheritedConfig.get("routes"), notificationDefaults.routes);
  assert.equal(inheritedConfig.get("monthlyReports"), false);
  await changeMember(other, otherOwner.uid, "Owner", "bootstrap", { audience: "operator" });
  const isolated = await addProject({ ...secondaryAccess, audience: "operator" }, "Other tenant", "https://example.com", "production");
  assert.equal((await projectRef(isolated.id).collection("platform_config").doc("notifications").get()).exists, false);
  const changedNotification = { routes: [], monthlyReports: false };
  await updateRecord(primaryAccess, inherited.id, "config", "notifications", "configure", false, "notifications_disabled", () => changedNotification);
  assert.deepEqual((await projectRef(inherited.id).collection("platform_config").doc("notifications").get()).get("routes"), []);
  const operatorAccess = { ...primaryAccess, audience: "operator" as const };
  const { changeMonitoringPolicy } = await import("../src/platform/monitoring-config.ts");
  const { saveTechnology } = await import("../src/platform/technologies.ts");
  const { managementReport, issueReport } = await import("../src/platform/reporting.ts");
  const { record } = await import("../src/platform/repository.ts");
  const modeChange = await changeMonitoringPolicy(operatorAccess, inherited.id, { mode: "external", contract: "active", expectedVersion: 0, reason: "エミュレーターで監視方式変更を検証" });
  assert.equal(modeChange.monitoring_mode, "external");
  await assert.rejects(changeMonitoringPolicy(operatorAccess, inherited.id, { mode: "total", contract: "active", expectedVersion: 0, reason: "古い版での変更" }), /stale_policy_version/);
  const tech = await saveTechnology(operatorAccess, inherited.id, { name: "Node.js", product: "node", category: "runtime", version: "24.0.0", environment: "production", source: "manual", confidence: "confirmed" });
  assert.equal(tech.technologyVersion, "24.0.0");
  await assert.rejects(saveTechnology({ ...operatorAccess, org: other }, inherited.id, { name: "Node", product: "node", category: "runtime", environment: "production", source: "manual", confidence: "unknown" }), /not_found|forbidden/);
  const draft = await managementReport(operatorAccess, inherited.id, { type: "management", title: "クラウド保存の管理報告", from: new Date(Date.now() - 86400000).toISOString(), to: new Date().toISOString() });
  const edition = await issueReport(operatorAccess, inherited.id, draft.id, draft.version, "エミュレーター承認確認");
  assert.ok((await record(operatorAccess, inherited.id, "report_editions", edition.id))?.snapshotHash);
  assert.ok((await projectRef(inherited.id).collection("platform_management").get()).size > 0);
  // New workers use the same Firestore transaction/tenant paths; provider responses are fixtures.
  const diagnosticProject = await addProject(operatorAccess, "Diagnostic emulator fixture", "https://example.com", "production", "total");
  const { configureCollector } = await import("../src/platform/collectors/config.ts");
  const { runCollector } = await import("../src/platform/collectors/index.ts");
  process.env.SEQMO_COLLECTOR_BINDINGS = JSON.stringify([{ organizationId: org, projectId: diagnosticProject.id, provider: "supabase", targetId: "fixture-project", secretRef: "seqmo-connector-fixture", resources: {} }]);
  const collector = await configureCollector(operatorAccess, diagnosticProject.id, { provider: "supabase", targetId: "fixture-project", enabled: true, permissionReference: "エミュレーター限定の収集許可" });
  let collectorRequests = 0;
  const collectorOptions = { credential: async () => "fixture-token", fetcher: (async () => { collectorRequests++; return new Response(JSON.stringify({ lints: [] })); }) as typeof fetch };
  await Promise.all([runCollector(diagnosticProject.id, collector.id, collectorOptions), runCollector(diagnosticProject.id, collector.id, collectorOptions)]);
  assert.equal(collectorRequests, 1, "Firestore collector lease must exclude concurrent claims");
  assert.equal((await record(operatorAccess, diagnosticProject.id, "integrations", collector.id))?.status, "connected");
  const { configureScans, queueScan, runScanJob } = await import("../src/platform/scans.ts");
  const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const sourceFixture = await mkdtemp(join(tmpdir(), "seqmo-cloud-source-"));
  try {
    await writeFile(join(sourceFixture, "app.ts"), "eval(input);");
    process.env.SEQMO_SOURCE_BINDINGS = JSON.stringify([{ organizationId: org, projectId: diagnosticProject.id, root: sourceFixture }]);
    await configureScans(operatorAccess, diagnosticProject.id, { enabled: true, targetUrl: "https://example.com", permissionConfirmed: true, permissionReference: "詳細診断のエミュレーター検証", allowedChecks: ["source_static"], weekly: false });
    const scan = await queueScan(operatorAccess, diagnosticProject.id, "detail-emulator", ["source_static"]);
    const noNetwork = async () => { throw new Error("Source-only jobs must never call external probes"); };
    await runScanJob(diagnosticProject.id, scan.id, noNetwork);
    assert.equal((await record(operatorAccess, diagnosticProject.id, "scan_jobs", scan.id))?.status, "queued");
    await runScanJob(diagnosticProject.id, scan.id, noNetwork, { allowDetailed: true });
    assert.equal((await record(operatorAccess, diagnosticProject.id, "scan_jobs", scan.id))?.status, "completed");
    const result = await record(operatorAccess, diagnosticProject.id, "scan_results", scan.id);
    assert.equal((result?.results as { state: string }[])[0].state, "finding");
    await assert.rejects(record({ ...operatorAccess, org: other }, diagnosticProject.id, "scan_results", scan.id), /not_found|forbidden/);
  } finally {
    delete process.env.SEQMO_SOURCE_BINDINGS;
    delete process.env.SEQMO_COLLECTOR_BINDINGS;
    await rm(sourceFixture, { recursive: true, force: true });
  }
  await subscription.close();
  await subscription.delete();
  await topic.delete();
  console.log("Cloud emulators verified Firebase session cookies, organization boundaries, role changes, Pub/Sub ingestion, retry recovery Firestore Issues, collector leases and dedicated source diagnostics.");
} finally {
  await browser?.close();
  await pubsub.close();
  await Promise.all(children.map(child => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    return new Promise(resolve => { child.once("close", resolve); child.kill(); });
  }));
}
