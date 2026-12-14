import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { chromium } from "playwright";

const monitorPort = Number(process.env.SEQMO_E2E_MONITOR_PORT ?? 3340);
const samplePort = Number(process.env.SEQMO_E2E_SAMPLE_PORT ?? 3341);
const monitor = `http://127.0.0.1:${monitorPort}`;
const sample = `http://127.0.0.1:${samplePort}`;
const temporary = await mkdtemp(join(tmpdir(), "seqmo-e2e-"));
const password = randomBytes(24).toString("hex");
const children = [];
let browser;

function start(args, env) {
  const processChild = spawn(process.execPath, args, { stdio: "inherit", env: { ...process.env, ...env } });
  children.push(processChild);
  return processChild;
}

async function waitFor(callback) {
  for (let attempt = 0; attempt < 100; attempt++) {
    try { if (await callback()) return; } catch { /* Server startup and worker delivery are asynchronous. */ }
    await sleep(250);
  }
  throw new Error("Timed out waiting for seQmo verification");
}

try {
  const env = {
    SEQMO_BACKEND: "local", SEQMO_SERVICE_ROLE: "dashboard",
    SEQMO_DB: join(temporary, "monitor.sqlite"), SEQMO_ADMIN_PASSWORD: password,
    SEQMO_SESSION_SECRET: randomBytes(32).toString("hex"), SEQMO_AUDIT_SECRET: randomBytes(32).toString("hex"), SEQMO_DASHBOARD_ORIGIN: monitor,
  };
  const next = "node_modules/next/dist/bin/next";
  start([next, "start", "--hostname", "127.0.0.1", "--port", String(monitorPort)], env);
  start(["scripts/worker.ts"], env);
  await waitFor(async () => (await fetch(monitor + "/login")).ok);
  browser = await chromium.launch();
  const page = await browser.newPage();
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.goto(monitor);
  await page.getByLabel("管理者パスワード").fill(password);
  await page.getByRole("button", { name: "ログイン" }).click();
  await page.getByRole("heading", { name: "ホーム" }).waitFor();
  await page.getByRole("link", { name: "企業・システム管理" }).click();
  await page.getByLabel("プロジェクト名").fill("Next.js Integration");
  await page.getByLabel("対象 URL").fill(sample);
  await page.getByLabel("環境", { exact: true }).selectOption("development");
  await page.getByLabel("監視方式", { exact: true }).selectOption("total");
  await page.getByRole("button", { name: "プロジェクトを作成" }).click();
  await page.locator(".secret").waitFor();
  const [id, key] = (await page.locator(".secret code").allTextContents()).map(value => value.split("=")[1]);
  assert.ok(id && key);
  const projectApi = monitor + "/v1/projects/" + id;
  const statusWithSDKKey = await fetch(projectApi + "/ingestion-status", { headers: { authorization: "Bearer " + key } });
  assert.equal(statusWithSDKKey.status, 401);
  const wrongProject = await fetch(monitor + "/v1/events", {
    method: "POST", headers: { authorization: "Bearer " + key, "x-seqmo-project": "different" }, body: "{}",
  });
  assert.equal(wrongProject.status, 401);

  start([next, "dev", "test/fixtures/next-target", "--webpack", "--hostname", "127.0.0.1", "--port", String(samplePort)], {
    SEQMO_SAMPLE_ORIGIN: sample, SEQMO_ENDPOINT: monitor, SEQMO_PROJECT_ID: id, SEQMO_INGEST_KEY: key,
  });
  await waitFor(async () => (await fetch(sample + "/api/example")).status === 405);
  for (let i = 0; i < 20; i++) {
    const response = await fetch(sample + "/api/example", { method: "POST" });
    assert.equal(response.status, 401);
  }
  await waitFor(async () => {
    const response = await page.request.get(projectApi + "/ingestion-status");
    return (await response.json()).status === "receiving";
  });
  const issuesUrl = monitor + "/?view=issues&project=" + id;
  await waitFor(async () => (await (await page.request.get(issuesUrl)).text()).includes("ログイン失敗の急増"));
  await page.goto(monitor + "/?project=" + id);
  await page.getByRole("heading", { name: "最近の問題" }).waitFor();
  await page.getByRole("link", { name: "7日", exact: true }).click();
  await page.waitForURL(url => url.searchParams.get("period") === "7d");
  await page.getByRole("textbox", { name: "IP・API・ユーザーで検索" }).fill("192.0.2.50");
  await page.getByRole("button", { name: "記録を検索" }).click();
  await page.getByText("20 件（最大 100 件）").waitFor();
  await page.goto(issuesUrl);
  await page.getByRole("link", { name: "ログイン失敗の急増" }).click();
  await page.getByRole("heading", { name: "根拠イベント" }).waitFor();
  assert.equal(await page.getByRole("row").count(), 21);
  await page.getByLabel("ステータス").selectOption("Investigating");
  await page.getByRole("button", { name: "更新" }).click();
  await page.getByText("保存しました").waitFor();
  await page.goto(monitor + "/?project=" + id + "&view=alerts");
  await page.getByRole("link", { name: "ログイン失敗の急増" }).waitFor();
  await page.getByRole("button", { name: "確認済みにする" }).click();
  await page.getByText("確認済み", { exact: true }).waitFor();
  await page.getByText("技術詳細・既存連携", { exact: true }).click();
  await page.getByRole("link", { name: "セキュリティイベント" }).click();
  await page.getByLabel("IP", { exact: true }).fill("192.0.2.50");
  await page.getByRole("button", { name: "検索", exact: true }).click();
  await page.getByText("20 件（最大 100 件）").waitFor();
  await page.locator("tbody a").first().click();
  await page.getByRole("heading", { name: "処理の流れ" }).waitFor();
  await page.getByText("http_request", { exact: true }).waitFor();
  assert.doesNotMatch(await page.locator("body").innerText(), /must-be-removed/);
  const operation = await fetch(monitor + "/v1/events", {
    method: "POST", headers: { authorization: "Bearer " + key, "x-seqmo-project": id, "content-type": "application/json" },
    body: JSON.stringify({ id: "operation-e2e", timestamp: new Date().toISOString(), environment: "development",
      category: "activity", action: "data_exported", result: "success", sessionId: "session-e2e", actorId: "actor-e2e", metadata: { count: 25 } }),
  });
  assert.equal(operation.status, 202);
  const sessionUrl = monitor + "/?" + new URLSearchParams({ view: "explore", project: id, session: "session-e2e", action: "data_exported" });
  await waitFor(async () => (await (await page.request.get(sessionUrl)).text()).includes("actor-e2e"));
  await page.goto(sessionUrl);
  await page.getByRole("cell").filter({ hasText: "actor-e2e" }).waitFor();
  assert.equal(await page.locator("tbody tr").count(), 1);
  await page.goto(monitor + "/?project=" + id);
  await page.getByText("イベント受信あり", { exact: true }).first().waitFor();
  await page.getByRole("heading", { name: "現在の監視・保護状況" }).waitFor();
  await page.getByText("適用中と確認できる操作はありません", { exact: false }).waitFor();
  await page.getByRole("link", { name: "対象・範囲を確認" }).waitFor();
  const health = await page.request.get(monitor + "/health");
  assert.equal((await health.json()).status, "alive");
  const ingestionHealth = await page.request.get(projectApi + "/ingestion-status");
  assert.ok((await ingestionHealth.json()).lastHeartbeatAt);
  const invalidExternal = await page.request.post(projectApi + "/monitoring", { data: { enabled: true } });
  assert.equal(invalidExternal.status(), 400); // HTTP fixture is not a public HTTPS monitoring target.
  const { openStore } = await import("../src/store.ts");
  const { checkLocalHealth } = await import("../src/health.ts");
  const db = openStore(env.SEQMO_DB);
  try {
    db.prepare("UPDATE projects SET last_heartbeat=? WHERE id=?").run(new Date(Date.now() - 901_000).toISOString(), id);
    assert.equal(checkLocalHealth(db), 1);
  } finally { db.close(); }
  await waitFor(async () => (await (await page.request.get(issuesUrl)).text()).includes("SDKの接続確認が途絶えています"));
  await page.goto(monitor + "/?project=" + id);
  await page.locator(".connection-card").getByText("監視不能・接続確認が途絶", { exact: false }).waitFor();
  await page.screenshot({ path: "output/phase1-monitoring.png", fullPage: true });
  assert.equal((await page.request.post(monitor + `/v1/platform/${id}/monitoring-features`, { data: { settings: { protections: { enabled: true }, replay: { enabled: true } }, reason: "結合テスト対象の保護ガード・Replay接続確認" } })).status(), 200);
  const platformApi = (feature) => monitor + `/v1/platform/${id}/${feature}`;
  assert.equal((await page.request.post(platformApi("config"), { data: { section: "replay", enabled: true, retentionDays: 7, explainedToCustomer: true } })).status(), 200);
  const targetPage = await browser.newPage();
  const browserUploads = [];
  targetPage.on("request", request => { if (request.url().includes("/api/monitor-relay")) browserUploads.push(request.postData() ?? ""); });
  await targetPage.goto(sample);
  await targetPage.getByRole("heading", { name: "テスト用業務システム" }).waitFor();
  await targetPage.getByRole("button", { name: "テストエラー" }).click();
  let replays = [];
  await waitFor(async () => { replays = await (await page.request.get(platformApi("replays"))).json(); return replays.length > 0; });
  const replay = await page.request.get(platformApi("replays") + "?id=" + replays[0].id);
  assert.equal(replay.status(), 200);
  assert.ok(browserUploads.length);
  assert.doesNotMatch(browserUploads.join(""), /private-customer-value|private-secret-region|private-error-message/);
  assert.doesNotMatch(await replay.text(), /private-customer-value|private-secret-region|private-error-message/);
  await page.goto(monitor + "/?project=" + id + "&view=replays");
  await page.locator(".panel summary").first().click();
  await page.getByRole("button", { name: "監査記録を残して再生" }).click();
  await page.locator(".replay-player iframe").waitFor();
  const month = new Date().toISOString().slice(0, 7);
  assert.equal((await page.request.post(platformApi("reports"), { data: { month } })).status(), 200);
  const pdf = await page.request.get(platformApi("reports") + "?id=" + month + "&format=pdf");
  assert.equal(pdf.status(), 200);
  assert.equal(pdf.headers()["content-type"], "application/pdf");
  const command = await page.request.post(platformApi("protections"), { data: { transition: "request", action: "export_disable", target: "all", reason: "E2Eで安全性を確認", expiresInMinutes: 60 } });
  assert.equal(command.status(), 200);
  const requested = await command.json();
  assert.equal((await page.request.post(platformApi("protections"), { data: { transition: "approve", id: requested.id, reason: "自己承認は拒否される" } })).status(), 409);
  // A second authorized principal exercises the same transaction used by the authenticated approval route.
  const { transitionProtection } = await import("../src/platform/protection.ts");
  process.env.SEQMO_DB = env.SEQMO_DB; process.env.SEQMO_AUDIT_SECRET = env.SEQMO_AUDIT_SECRET; process.env.SEQMO_BACKEND = "local";
  const approvalDb = openStore(env.SEQMO_DB);
  const scope = String(approvalDb.prepare("SELECT org FROM projects WHERE id=?").get(id).org); approvalDb.close();
  const approval = { uid: "second-fixture-approver", org: scope, name: "MOGCIA", role: "Owner", audience: "operator" };
  await transitionProtection(approval, id, requested.id, "approve", "別の権限者が確認");
  await waitFor(async () => (await fetch(sample + "/api/export", { method: "POST" })).status === 403);
  let commands = await (await page.request.get(platformApi("protections"))).json();
  assert.equal(commands.find(item => item.id === requested.id).status, "applied");
  assert.equal((await page.request.post(platformApi("protections"), { data: { transition: "release", id: requested.id, reason: "検証完了" } })).status(), 200);
  await waitFor(async () => (await fetch(sample + "/api/export", { method: "POST" })).status === 200);
  await targetPage.close();
  await page.goto(monitor + "/?project=" + id + "&view=reports");
  await page.screenshot({ path: "output/platform-report.png", fullPage: true });
  const externalRegistration = await page.request.post(monitor + "/v1/projects", { data: { name: "外部監視検証", url: "https://example.com", environment: "production" } });
  assert.equal(externalRegistration.status(), 201);
  const externalProject = await externalRegistration.json();
  assert.equal(externalProject.key, null);
  const policy = await (await page.request.get(monitor + `/v1/projects/${externalProject.id}/monitoring-status`)).json();
  assert.equal(policy.mode, "external");
  assert.equal(policy.features.external.state, "unconfigured");
  assert.equal(policy.features.internal.state, "out_of_scope");
  // Even an accidentally retained legacy key must not bypass a system's monitoring mode.
  const { hashKey } = await import("../src/store.ts");
  const policyDb = openStore(env.SEQMO_DB);
  try { policyDb.prepare("UPDATE projects SET key_hash=? WHERE id=?").run(hashKey(key), externalProject.id); }
  finally { policyDb.close(); }
  const sdkHeaders = { authorization: "Bearer " + key, "x-seqmo-project": externalProject.id };
  for (const [path, method] of [["events", "POST"], ["inventory", "POST"], ["replays", "GET"], ["control", "GET"]]) {
    const response = await fetch(monitor + "/v1/" + path, { method, headers: sdkHeaders, ...(method === "POST" ? { body: "{}" } : {}) });
    assert.equal(response.status, 401, path);
  }
  assert.equal((await page.request.post(monitor + `/v1/projects/${externalProject.id}/rotate-key`, { data: {} })).status(), 403);
  assert.equal((await page.request.post(monitor + `/v1/platform/${externalProject.id}/config`, { data: { section: "replay", enabled: true, retentionDays: 7, explainedToCustomer: true } })).status(), 403);
  await page.goto(monitor + "/?view=projects");
  await page.getByText("公開URLを外部から監視します。SDK・内部ログ・データベース接続は不要です。", { exact: true }).waitFor();
  await page.screenshot({ path: "output/redesign-monitoring-modes.png", fullPage: true });
  await page.goto(monitor + `/?project=${externalProject.id}&view=technology`);
  await page.getByLabel("技術名", { exact: true }).fill("Next.js");
  await page.getByLabel("製品識別子", { exact: true }).fill("next");
  await page.getByRole("button", { name: "台帳に登録" }).click();
  await page.getByText("バージョン未確認", { exact: false }).waitFor();
  await page.goto(monitor + `/?project=${externalProject.id}&view=monitoring-settings`);
  await page.getByLabel("契約状態", { exact: true }).selectOption("paused");
  await page.getByLabel("変更理由", { exact: true }).first().fill("一時停止の結合テスト");
  page.once("dialog", dialog => dialog.accept());
  await page.getByRole("button", { name: "保存", exact: true }).first().click();
  await waitFor(async () => (await (await page.request.get(monitor + `/v1/projects/${externalProject.id}/monitoring-status`)).json()).contract === "paused");
  await page.goto(monitor + `/?project=${externalProject.id}&view=security`);
  await page.getByRole("heading", { name: "実際の監視範囲", exact: true }).waitFor();
  assert.equal((await (await page.request.get(monitor + `/v1/platform/${externalProject.id}/feature-status`)).json()).external.state, "paused");
  await page.screenshot({ path: "output/redesign-security-desktop.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "output/redesign-security-mobile.png", fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  const managementDraft = await page.request.post(platformApi("reports"), { data: { type: "management", title: "対外的な管理実施報告書", from: new Date(Date.now() - 86400000).toISOString(), to: new Date().toISOString() } });
  assert.equal(managementDraft.status(), 200);
  const draft = await managementDraft.json();
  const issuance = await page.request.post(platformApi("report-approval"), { data: { id: draft.id, expectedVersion: draft.version, note: "結合テストで監視範囲・未確認事項を確認" } });
  assert.equal(issuance.status(), 200);
  const edition = await issuance.json();
  const finalPdf = await page.request.get(platformApi("report-editions") + "?id=" + edition.id + "&format=pdf");
  assert.equal(finalPdf.status(), 200);
  const { writeFile } = await import("node:fs/promises");
  await writeFile("output/redesign-management-issued.pdf", await finalPdf.body());
  await page.goto(monitor + `/?project=${id}&view=security-reports`);
  await page.getByRole("heading", { name: "発行済みの報告書" }).waitFor();
  await page.screenshot({ path: "output/redesign-reports.png", fullPage: true });
  // Regression from the live Signal launch test: external-only systems need no SDK.
  const { createProject } = await import("../src/store.ts");
  const fixtureDb = openStore(join(temporary, "monitor.sqlite"));
  const externalFixture = createProject(fixtureDb, "workspace", "MOGCIA", "Signal external fixture", "https://example.com", "production", "external");
  fixtureDb.prepare("UPDATE projects SET external_enabled=1,external_result=? WHERE id=?").run(JSON.stringify({status:"up",checkedAt:new Date().toISOString(),responseMs:50,dns:["93.184.216.34"],headers:{}}), externalFixture.id);
  fixtureDb.prepare("UPDATE projects SET contract_status='paused' WHERE id=?").run(id);
  fixtureDb.close();
  await page.goto(monitor + `/?project=${externalFixture.id}&view=overview`);
  await page.getByRole("heading", { name: "ホーム", exact: true }).waitFor();
  assert.match(await page.locator(".page-heading").innerText(), /外部応答を確認/);
  assert.match(await page.locator(".summary-tile.tone-teal strong").innerText(), /1\s*\/\s*1/);
  const externalCard = page.locator(".system-detail").filter({hasText:"Signal external fixture"});
  assert.match(await externalCard.locator("summary").innerText(), /外部応答を確認/);
  assert.doesNotMatch(await page.locator(".connection-card").innerText(), /SDK接続確認待ち/);
  await externalCard.locator("summary").click();
  assert.match(await externalCard.innerText(), /SDK接続確認：対象外/);
  await page.screenshot({path:"output/verification/signal-external-home-fixed.png",fullPage:true});
  await page.goto(monitor + "/demo");
  assert.equal(await page.getByRole("navigation", { name: "デモのメニュー" }).getByRole("button").count(), 5);
  await page.getByRole("button", { name: "セキュリティ", exact: true }).click();
  await page.getByRole("heading", { name: "実際の監視範囲" }).waitFor();
  await page.screenshot({ path: "output/redesign-demo.png", fullPage: true });
  assert.deepEqual(errors, []);
  console.log("Browser verified project creation, Next.js SDK ingestion, rules, evidence, Issue updates, notifications, search and traces.");
} finally {
  await browser?.close();
  await Promise.all(children.map(child => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    return new Promise(resolve => {
      child.once("close", resolve);
      child.kill();
    });
  }));
  await rm(temporary, { recursive: true, force: true });
}
