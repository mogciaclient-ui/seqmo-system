import { featureEnabled } from "./platform/technologies.ts";
import { internalMonitoringAllowed, contractActive } from "./monitoring-policy.ts";
import { createHash } from "node:crypto";
import type { SecurityEvent } from "@seqmo/core";
import { RECEIPT_TIMEOUT_MS, receiptStatus } from "./monitoring-status.ts";
import { type Project, type openStore } from "./store.ts";

export function lostHeartbeatEvent(project: Project, now = Date.now()): SecurityEvent | null {
  if (!internalMonitoringAllowed(project)) return null;
  if (receiptStatus(project.last_heartbeat ?? null, now) !== "inactive") return null;
  // A stable ID ensures each outage is reported once across retries and parallel sweeps.
  const id = createHash("sha256").update(`${project.id}/${project.last_heartbeat}/monitoring_lost`).digest("hex");
  const at = new Date(now).toISOString();
  return { id, organizationId: project.org, projectId: project.id, environment: project.environment,
    timestamp: new Date(Date.parse(project.last_heartbeat!) + RECEIPT_TIMEOUT_MS).toISOString(), receivedAt: at, category: "system", action: "monitoring_lost", result: "failure", severity: "high", resource: "sdk" };
}

export function checkLocalHealth(db: ReturnType<typeof openStore>, now = Date.now()) {
  // Internal observations do not require or expose SDK credentials.
  const projects = db.prepare("SELECT * FROM projects WHERE last_heartbeat IS NOT NULL").all() as (Project & { key_hash: string | null })[];
  let count = 0;
  for (const project of projects) {
    const settingsRow = db.prepare("SELECT payload FROM platform_records WHERE project=? AND kind='config' AND id='monitoring_features'").get(project.id);
    const internal = settingsRow ? JSON.parse(String(settingsRow.payload)).settings?.internal : undefined;
    if (internal?.enabled === false || internal?.paused) continue;
    const event = lostHeartbeatEvent(project, now);
    if (!event) continue;
    const exists = db.prepare("SELECT 1 FROM events WHERE project=? AND id=? UNION ALL SELECT 1 FROM queue WHERE project=? AND id=?").get(project.id, event.id, project.id, event.id);
    if (exists) continue;
    db.prepare("INSERT OR IGNORE INTO queue(project,id,payload) VALUES (?,?,?)").run(project.id, event.id, JSON.stringify(event));
    count++;
  }
  return count;
}

export async function checkLocalExternal(db: ReturnType<typeof openStore>) {
  const { checkExternal } = await import("./external-monitor.ts");
  const { externalEvents, EXTERNAL_INTERVAL_MS } = await import("./external-runner.ts");
  const now = new Date().toISOString();
  const before = new Date(Date.now() - EXTERNAL_INTERVAL_MS).toISOString();
  const projects = db.prepare("SELECT * FROM projects WHERE external_enabled=1 AND (external_checked IS NULL OR external_checked<=?) LIMIT 100").all(before) as Project[];
  for (const project of projects) {
    if (!contractActive(project) || !await featureEnabled({ system: true }, project.id, "external")) continue;
    const claimed = db.prepare("UPDATE projects SET external_checked=? WHERE id=? AND external_enabled=1 AND (external_checked IS NULL OR external_checked<=?)").run(now, project.id, before);
    if (!claimed.changes) continue;
    const result = await checkExternal(project.url);
    // Keep the previous result visible until a new observation is persisted.
    db.prepare("UPDATE projects SET external_result=? WHERE id=? AND external_checked=?").run(JSON.stringify(result), project.id, now);
    for (const event of externalEvents(project, result)) db.prepare("INSERT OR IGNORE INTO queue(project,id,payload) VALUES (?,?,?)").run(project.id, event.id, JSON.stringify(event));
  }
}

export async function checkLocalPlatform(db: ReturnType<typeof openStore>) {
  const { scheduledPlatform } = await import("./platform/scheduled.ts");
  const { collectOfficialInformation } = await import("./platform/intelligence.ts");
  await collectOfficialInformation();
  for (const project of db.prepare("SELECT id FROM projects LIMIT 100").all()) await scheduledPlatform(String(project.id));
}
