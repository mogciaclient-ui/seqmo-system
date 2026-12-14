import { externalActions, monitoringEventAllowed, internalMonitoringAllowed, type MonitoringMode, type ContractStatus } from "./monitoring-policy.ts";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { deriveDetections, defaultDetection, type Policy } from "./platform/detection.ts";
import type { SecurityEvent } from "@seqmo/core";

export const statuses = ["New", "Acknowledged", "Investigating", "In Progress", "Resolved", "Verified", "Ignored"] as const;
export const initialRules = [
  { id: "AUTH-001", title: "ログイン失敗の急増", category: "authentication", action: "login_failed", result: "failure", threshold: 20, severity: "high", scope: "ip" },
  { id: "API-002", title: "認可エラーの急増", category: "authorization", action: "access_denied", result: "failure", threshold: 10, severity: "high", scope: "route" },
  { id: "PERM-001", title: "管理者権限の付与", category: "authorization", action: "admin_granted", result: "success", threshold: 1, severity: "high", scope: "resource" },
  { id: "CONF-001", title: "セキュリティ設定の変更", category: "configuration", action: "security_config_changed", result: "success", threshold: 1, severity: "high", scope: "resource" },
  { id: "ERR-001", title: "システムエラーの発生", category: "system", action: "request_error", result: "failure", threshold: 1, severity: "high", scope: "route" },
  { id: "BIZ-001", title: "重要業務処理の失敗", category: "business", action: "business_failed", result: "failure", threshold: 1, severity: "high", scope: "resource" },
  { id: "MON-001", title: "SDKの接続確認が途絶えています", category: "system", action: "monitoring_lost", result: "failure", threshold: 1, severity: "high", scope: "resource" },
  { id: "EXT-001", title: "外部監視で応答異常を検知", category: "system", action: "uptime_failed", result: "failure", threshold: 1, severity: "high", scope: "resource" },
  { id: "TLS-001", title: "証明書の有効期限が近づいています", category: "system", action: "certificate_expiring", result: "failure", threshold: 1, severity: "medium", scope: "resource" },
  { id: "CFG-002", title: "外部公開設定の変化を検知", category: "configuration", action: "external_configuration_changed", result: "success", threshold: 1, severity: "medium", scope: "resource" },
  { id: "MON-002", title: "外部監視を実行できません", category: "system", action: "external_monitor_unavailable", result: "failure", threshold: 1, severity: "high", scope: "resource" },
  { id: "ERR-B001", title: "画面内エラーの発生", category: "system", action: "browser_error", result: "failure", threshold: 1, severity: "medium", scope: "resource" },
  { id: "NET-003", title: "アクセス拒否の急増", category: "network", action: "waf_event", result: "blocked", threshold: 100, severity: "medium", scope: "ip" },
  ...[
    ["NET-001", "未登録ネットワークからの利用", "detected_unknown_network"],
    ["NET-002", "拒否対象ネットワークからの利用", "detected_denied_network"],
    ["AUTH-002", "通常時間外のログイン", "detected_after_hours_login"],
    ["AUTH-003", "無効化済みアカウントの利用", "detected_disabled_account"],
    ["DATA-001", "大量データの取得・出力", "detected_bulk_export"],
    ["DATA-002", "大量データの削除", "detected_bulk_delete"],
  ].map(([id, title, action]) => ({ id, title, action, category: "system", result: "failure", threshold: 1, severity: "high", scope: "resource" as const })),
] as const;
export type Project = { policy_version?: number; monitoring_mode?: MonitoringMode; contract_status?: ContractStatus; id: string; org: string; name: string; url: string; environment: string; last_seen: string | null; last_heartbeat?: string | null; external_enabled?: boolean | number; external_checked?: string | null; external_result?: string | null };
export type Issue = {
  id: string; rule: string; title: string; severity: string; status: typeof statuses[number];
  scope: string; count: number; first_seen: string; last_seen: string; assignee: string | null;
};
export const hashKey = (key: string) => createHash("sha256").update(key).digest("hex");

export function openStore(filename = process.env.SEQMO_DB ?? ".data/monitor.sqlite") {
  if (filename !== ":memory:") mkdirSync(dirname(resolve(filename)), { recursive: true });
  const db = new DatabaseSync(filename);
  db.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS projects (
      id TEXT PRIMARY KEY, org TEXT NOT NULL REFERENCES organizations(id), name TEXT NOT NULL,
      url TEXT NOT NULL, environment TEXT NOT NULL, key_hash TEXT, last_seen TEXT
    );
    CREATE TABLE IF NOT EXISTS events (
      project TEXT NOT NULL REFERENCES projects(id), id TEXT NOT NULL, received TEXT NOT NULL,
      category TEXT NOT NULL, action TEXT NOT NULL, result TEXT NOT NULL, route TEXT, ip TEXT,
      scope TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(project, id)
    );
    CREATE INDEX IF NOT EXISTS event_time ON events(project, received);
    CREATE INDEX IF NOT EXISTS event_detection ON events(project, category, action, result, scope, received);
    CREATE TABLE IF NOT EXISTS queue (
      seq INTEGER PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), id TEXT NOT NULL,
      payload TEXT NOT NULL, UNIQUE(project,id)
    );
    CREATE TABLE IF NOT EXISTS rules (
      project TEXT NOT NULL REFERENCES projects(id), id TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
      threshold INTEGER NOT NULL, PRIMARY KEY(project,id)
    );
    CREATE TABLE IF NOT EXISTS issues (
      id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), rule TEXT NOT NULL,
      title TEXT NOT NULL, severity TEXT NOT NULL, scope TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'New',
      count INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, assignee TEXT,
      UNIQUE(project,rule,scope)
    );
    CREATE TABLE IF NOT EXISTS evidence (
      issue TEXT NOT NULL REFERENCES issues(id), project TEXT NOT NULL, event TEXT NOT NULL,
      PRIMARY KEY(issue,event), FOREIGN KEY(project,event) REFERENCES events(project,id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), issue TEXT NOT NULL REFERENCES issues(id),
      created TEXT NOT NULL, read_at TEXT
    );
    CREATE INDEX IF NOT EXISTS alert_cooldown ON alerts(issue,created);
    CREATE TABLE IF NOT EXISTS email_settings (
      project TEXT PRIMARY KEY REFERENCES projects(id), recipient TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS email_deliveries (
      alert TEXT PRIMARY KEY REFERENCES alerts(id), project TEXT NOT NULL REFERENCES projects(id),
      recipient TEXT NOT NULL, sender TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
      created INTEGER NOT NULL, next_attempt INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending'
    );
    CREATE INDEX IF NOT EXISTS email_pending ON email_deliveries(status,next_attempt);
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), action TEXT NOT NULL,
      target TEXT NOT NULL, created TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS platform_records (
      org TEXT NOT NULL, project TEXT NOT NULL REFERENCES projects(id), kind TEXT NOT NULL, id TEXT NOT NULL,
      payload TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(org,project,kind,id)
    );
    CREATE INDEX IF NOT EXISTS platform_updated ON platform_records(org,project,kind,updated);
    CREATE TABLE IF NOT EXISTS platform_audit (
      seq INTEGER PRIMARY KEY, org TEXT NOT NULL, project TEXT NOT NULL, payload TEXT NOT NULL,
      previous_hash TEXT NOT NULL, hash TEXT NOT NULL, created TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS shared_records (kind TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(kind,id));
    CREATE TABLE IF NOT EXISTS rate_limits (
      project TEXT PRIMARY KEY REFERENCES projects(id), minute INTEGER NOT NULL, count INTEGER NOT NULL
    );
  `);
  const columns = db.prepare("PRAGMA table_info(projects)").all();
  if (!columns.some(column => column.name === "last_heartbeat")) db.exec("ALTER TABLE projects ADD COLUMN last_heartbeat TEXT");
  if (!columns.some(column => column.name === "external_enabled")) db.exec("ALTER TABLE projects ADD COLUMN external_enabled INTEGER NOT NULL DEFAULT 0");
  if (!columns.some(column => column.name === "external_checked")) db.exec("ALTER TABLE projects ADD COLUMN external_checked TEXT");
  if (!columns.some(column => column.name === "external_result")) db.exec("ALTER TABLE projects ADD COLUMN external_result TEXT");
  if (!columns.some(column => column.name === "monitoring_mode")) db.exec("ALTER TABLE projects ADD COLUMN monitoring_mode TEXT NOT NULL DEFAULT 'total'");
  if (!columns.some(column => column.name === "contract_status")) db.exec("ALTER TABLE projects ADD COLUMN contract_status TEXT NOT NULL DEFAULT 'active'");
  if (!columns.some(column => column.name === "policy_version")) db.exec("ALTER TABLE projects ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 0");
  for (const rule of initialRules) db.prepare("INSERT OR IGNORE INTO rules(project,id,enabled,threshold) SELECT id,?,1,? FROM projects").run(rule.id, rule.threshold);
  return db;
}

type Store = ReturnType<typeof openStore>;
let current: Store | undefined;
export function store() { return current ??= openStore(); }
export function transaction<T>(db: Store, callback: () => T) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const value = callback();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

export function audit(db: Store, project: string, action: string, target: string) {
  db.prepare("INSERT INTO audit(project,action,target,created) VALUES (?,?,?,?)")
    .run(project, action, target, new Date().toISOString());
}

export function createProject(db: Store, org: string, orgName: string, name: string, url: string, environment: string): { id: string; key: string };
export function createProject(db: Store, org: string, orgName: string, name: string, url: string, environment: string, mode: MonitoringMode): { id: string; key: string | null };
export function createProject(db: Store, org: string, orgName: string, name: string, url: string, environment: string, mode: MonitoringMode = "total"): { id: string; key: string | null } {
  const id = randomUUID();
  const key = "sq_" + randomBytes(32).toString("base64url");
  transaction(db, () => {
    db.prepare("INSERT OR IGNORE INTO organizations VALUES (?,?)").run(org, orgName);
    db.prepare("INSERT INTO projects(id,org,name,url,environment,key_hash,monitoring_mode,contract_status) VALUES (?,?,?,?,?,?,?,'active')")
      .run(id, org, name, url, environment, mode === "total" ? hashKey(key) : null, mode);
    for (const rule of initialRules) db.prepare("INSERT INTO rules VALUES (?,?,1,?)").run(id, rule.id, rule.threshold);
    audit(db, id, "project_created", id);
  });
  return { id, key: mode === "total" ? key : null };
}

export const projectFields = "id,org,name,url,environment,last_seen,last_heartbeat,external_enabled,external_checked,external_result,monitoring_mode,contract_status,policy_version";

export function enqueue(db: Store, project: string, keyHash: string, events: SecurityEvent[]) {
  return transaction(db, () => {
    const policy = db.prepare("SELECT monitoring_mode,contract_status FROM projects WHERE id=? AND key_hash=?").get(project, keyHash);
    if (!policy || !internalMonitoringAllowed(policy)) return null;
    const feature = db.prepare("SELECT payload FROM platform_records WHERE project=? AND kind='config' AND id='monitoring_features'").get(project);
    const internal = feature ? JSON.parse(String(feature.payload)).settings?.internal : undefined;
    if (internal?.enabled === false || internal?.paused) return null;
    const minute = Math.floor(Date.now() / 60_000);
    const rate = db.prepare("SELECT count FROM rate_limits WHERE project=? AND minute=?").get(project, minute);
    const count = Number(rate?.count ?? 0) + events.length;
    if (count > 600) return { limited: true } as const;
    db.prepare(`INSERT INTO rate_limits VALUES (?,?,?)
      ON CONFLICT(project) DO UPDATE SET minute=excluded.minute,count=excluded.count`).run(project, minute, count);
    const insert = db.prepare(`INSERT OR IGNORE INTO queue(project,id,payload)
      SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM events WHERE project=? AND id=?)`);
    let accepted = 0;
    for (const event of events) accepted += Number(insert.run(project, event.id, JSON.stringify(event), project, event.id).changes);
    if (accepted) db.prepare("UPDATE projects SET last_seen=max(coalesce(last_seen,''),?) WHERE id=?").run(events[0].receivedAt, project);
    return { accepted, duplicates: events.length - accepted };
  });
}

function processEvent(db: Store, event: SecurityEvent) {
  const { projectId, receivedAt, category, action, result } = event;
  const rule = initialRules.find(candidate => candidate.category === category && candidate.action === action && candidate.result === result);
  const scope = rule ? (event[rule.scope] ?? (rule.scope === "ip" ? "" : "unknown")) : "";
  db.prepare("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)")
    .run(projectId, event.id, receivedAt, category, action, result, event.route ?? null, event.ip ?? null, scope, JSON.stringify(event));
  if (category === "system" && action === "sdk_heartbeat" && result === "success") {
    db.prepare("UPDATE projects SET last_heartbeat=max(coalesce(last_heartbeat,''),?) WHERE id=?").run(receivedAt, projectId);
  }
  if (!rule || !scope) return;
  const config = db.prepare("SELECT enabled,threshold FROM rules WHERE project=? AND id=?").get(projectId, rule.id);
  if (!config?.enabled) return;
  const from = new Date(Date.parse(receivedAt) - 300_000).toISOString();
  const matches = db.prepare(`SELECT id,received FROM events
    WHERE project=? AND category=? AND action=? AND result=? AND scope=? AND received BETWEEN ? AND ?
    ORDER BY received DESC, rowid DESC LIMIT ?`).all(projectId, category, action, result, scope, from, receivedAt, Number(config.threshold));
  if (matches.length < Number(config.threshold)) return;

  const previous = db.prepare("SELECT * FROM issues WHERE project=? AND rule=? AND scope=?").get(projectId, rule.id, scope) as Issue | undefined;
  const id = previous?.id ?? randomUUID();
  if (previous) {
    db.prepare(`UPDATE issues SET last_seen=?, status=CASE WHEN status IN ('Resolved','Verified') THEN 'New' ELSE status END WHERE id=?`)
      .run(receivedAt, id);
  } else {
    db.prepare(`INSERT INTO issues(id,project,rule,title,severity,scope,count,first_seen,last_seen)
      VALUES (?,?,?,?,?,?,0,?,?)`).run(id, projectId, rule.id, rule.title, rule.severity, scope, String(matches.at(-1)?.received), receivedAt);
  }
  const addEvidence = db.prepare("INSERT OR IGNORE INTO evidence VALUES (?,?,?)");
  let added = 0;
  for (const match of matches) added += Number(addEvidence.run(id, projectId, String(match.id)).changes);
  if (!added) return;
  db.prepare("UPDATE issues SET count=count+? WHERE id=?").run(added, id);
  const cooldown = new Date(Date.parse(receivedAt) - 900_000).toISOString();
  if (previous?.status !== "Ignored" && !db.prepare("SELECT 1 FROM alerts WHERE issue=? AND created>=? LIMIT 1").get(id, cooldown)) {
    const alertId = randomUUID();
    db.prepare("INSERT INTO alerts(id,project,issue,created) VALUES (?,?,?,?)").run(alertId, projectId, id, receivedAt);
    const sender = process.env.SEQMO_EMAIL_FROM;
    const origin = URL.parse(process.env.SEQMO_DASHBOARD_ORIGIN ?? "");
    const setting = db.prepare("SELECT recipient FROM email_settings WHERE project=?").get(projectId);
    if (process.env.SEQMO_RESEND_API_KEY && sender && origin && setting) {
      const link = new URL("/", origin);
      link.search = new URLSearchParams({ view: "issues", project: projectId, issue: id }).toString();
      const created = Date.now();
      db.prepare(`INSERT INTO email_deliveries(alert,project,recipient,sender,subject,body,created,next_attempt)
        VALUES (?,?,?,?,?,?,?,?)`).run(alertId, projectId, String(setting.recipient), sender,
        `[seQmo] ${rule.title}`, `ルール: ${rule.id}\n重要度: ${rule.severity}\n詳細: ${link}`, created, created);
    }
  }
}

export function processBatch(db: Store) {
  return transaction(db, () => {
    const records = db.prepare("SELECT q.seq,q.payload FROM queue q JOIN projects p ON p.id=q.project WHERE p.contract_status='active' AND (p.monitoring_mode='total' OR (p.monitoring_mode='external' AND json_extract(q.payload,'$.action') IN ('uptime_failed','certificate_expiring','external_observation','external_configuration_changed','external_monitor_unavailable'))) AND NOT EXISTS (SELECT 1 FROM platform_records f WHERE f.project=q.project AND f.kind='config' AND f.id='monitoring_features' AND (json_extract(f.payload, CASE WHEN json_extract(q.payload,'$.action') IN ('uptime_failed','certificate_expiring','external_observation','external_configuration_changed','external_monitor_unavailable') THEN '$.settings.external.enabled' ELSE '$.settings.internal.enabled' END)=0 OR json_extract(f.payload, CASE WHEN json_extract(q.payload,'$.action') IN ('uptime_failed','certificate_expiring','external_observation','external_configuration_changed','external_monitor_unavailable') THEN '$.settings.external.paused' ELSE '$.settings.internal.paused' END)=1)) ORDER BY q.seq LIMIT 100").all();
    for (const record of records) {
      const event = JSON.parse(String(record.payload)) as SecurityEvent;
      const project = db.prepare("SELECT monitoring_mode,contract_status FROM projects WHERE id=?").get(event.projectId);
      // Retain queued data while a contract is inactive or an internal source is out of scope.
      if (!project || !monitoringEventAllowed(project, event.action)) continue;
      const feature = db.prepare("SELECT payload FROM platform_records WHERE project=? AND kind='config' AND id='monitoring_features'").get(event.projectId);
      const channel = externalActions.has(event.action) ? "external" : "internal";
      const setting = feature ? JSON.parse(String(feature.payload)).settings?.[channel] : undefined;
      if (setting?.enabled === false || setting?.paused) continue;
      processEvent(db, event);
      const rows = db.prepare("SELECT kind,payload FROM platform_records WHERE project=? AND kind IN ('policies','config')").all(event.projectId);
      const policies = rows.filter(row => row.kind === "policies").map(row => JSON.parse(String(row.payload))) as Policy[];
      const settings = rows.filter(row => row.kind === "config").map(row => JSON.parse(String(row.payload))).find(row => row.id === "detection");
      for (const derived of deriveDetections(event, policies, { ...defaultDetection, ...settings })) processEvent(db, derived);
      db.prepare("DELETE FROM queue WHERE seq=?").run(Number(record.seq));
    }
    return records.length;
  });
}

export function expireEvents(db: Store) {
  db.prepare("DELETE FROM platform_records WHERE (kind!='replays' OR json_extract(payload,'$.deletedAt') IS NOT NULL) AND json_extract(payload,'$.expiresAt') IS NOT NULL AND json_extract(payload,'$.expiresAt')<?").run(new Date().toISOString());
  db.prepare("DELETE FROM platform_audit WHERE created<? AND seq NOT IN (SELECT MAX(seq) FROM platform_audit GROUP BY org)").run(new Date(Date.now() - 365 * 86_400_000).toISOString());
  return db.prepare("DELETE FROM events WHERE received < ?")
    .run(new Date(Date.now() - 90 * 86_400_000).toISOString()).changes;
}
