import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { openStore, createProject } from "../src/store.ts";
const duration = Math.max(60_000, Number(process.env.SEQMO_SOAK_MS ?? 180_000));
const directory = await mkdtemp(join(tmpdir(), "seqmo-soak-")); const file = join(directory, "monitor.sqlite");
const db = openStore(file); const project = createProject(db, "soak", "Soak", "Test", "https://example.com", "development");
const other = createProject(db, "other", "Other", "Isolated", "https://example.com", "development");
const origin = "http://127.0.0.1:3360"; const children = [];
const environment = { ...process.env, SEQMO_BACKEND: "local", SEQMO_SERVICE_ROLE: "dashboard", SEQMO_DB: file, SEQMO_BLOB_DIR: join(directory,"blobs"), SEQMO_ADMIN_PASSWORD: randomBytes(24).toString("hex"), SEQMO_SESSION_SECRET: randomBytes(32).toString("hex"), SEQMO_AUDIT_SECRET: randomBytes(32).toString("hex"), SEQMO_DASHBOARD_ORIGIN: origin, SEQMO_AI_API_KEY: "", SEQMO_RESEND_API_KEY: "" };
const start = args => { const child = spawn(process.execPath, args, { env: environment, stdio: ["ignore", "ignore", "pipe"] }); children.push(child); child.stderr.on("data", () => {}); return child; };
let worker; let accepted = 0, duplicates = 0, restarts = 0;
async function stop(child, signal = "SIGTERM") {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise(resolve => { child.once("close", resolve); child.kill(signal); });
}
async function send(events, pid = project.id) {
  return fetch(origin + "/v1/events/batch", { method: "POST", headers: { authorization: "Bearer " + project.key, "x-seqmo-project": pid, "content-type": "application/json" }, body: JSON.stringify({ events }), signal: AbortSignal.timeout(5000) });
}
try {
  start(["node_modules/next/dist/bin/next", "start", "--hostname", "127.0.0.1", "--port", "3360"]);
  for (let i=0; i<100; i++) { try { if ((await fetch(origin + "/health")).ok) break; } catch {} await sleep(100); }
  worker = start(["scripts/worker.ts"]);
  const begin = Date.now(); let iteration = 0;
  while (Date.now() - begin < duration) {
    const at = new Date().toISOString();
    const events = Array.from({ length: 10 }, (_, index) => ({ id: `soak-${iteration}-${index}`, timestamp: at, environment: "development", category: iteration % 40 === 0 ? "system" : "api", action: iteration % 40 === 0 ? "request_error" : "http_request", result: iteration % 40 === 0 ? "failure" : "success", route: "/api/test", organizationId: "other" }));
    const response = await send(events); assert.equal(response.status, 202); accepted += (await response.json()).accepted;
    if (iteration % 25 === 0) {
      const retry = await send(events); assert.equal(retry.status, 202); duplicates += (await retry.json()).duplicates;
      assert.equal((await send(events, other.id)).status, 401);
      await stop(worker, "SIGKILL"); worker = start(["scripts/worker.ts"]); restarts++;
    }
    iteration++; await sleep(1100);
  }
  for (let i=0; i<100 && db.prepare("SELECT count(*) n FROM queue").get().n; i++) await sleep(100);
  const stored = Number(db.prepare("SELECT count(*) n FROM events WHERE project=?").get(project.id).n);
  assert.equal(stored, accepted); assert.equal(db.prepare("SELECT count(*) n FROM queue").get().n, 0);
  assert.equal(db.prepare("SELECT count(*) n FROM events WHERE project=?").get(other.id).n, 0);
  const result = { passed: true, requestedDurationMs: duration, elapsedMs: Date.now()-begin, accepted, stored, duplicates, workerRestarts: restarts, queueRemaining: 0, crossTenantEvents: 0, alerts: Number(db.prepare("SELECT count(*) n FROM alerts").get().n), finishedAt: new Date().toISOString() };
  await mkdir("output/verification", { recursive: true }); await writeFile("output/verification/soak-local.json", JSON.stringify(result, null, 2)); console.log(JSON.stringify(result));
} finally { await Promise.all(children.map(child => stop(child))); db.close(); await rm(directory, { recursive:true, force:true }); }
