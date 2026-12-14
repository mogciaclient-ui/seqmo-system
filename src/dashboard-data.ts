import { canProject, type Access } from "./access.ts";
import type { SecurityEvent } from "@seqmo/core";
import { cloudMode } from "./cloud/config.ts";
import * as cloud from "./cloud/projects.ts";
import { activity, findEvents } from "./cloud/analytics.ts";
import { projectFields, store, type Issue, type Project } from "./store.ts";

const localEvents = (rows: { payload?: unknown }[]) => rows.map(row => JSON.parse(String(row.payload)) as SecurityEvent);

export const filters = [
  { key: "session", label: "セッション ID", column: "json_extract(payload,'$.sessionId')" },
  { key: "action", label: "操作種別", column: "action" },
  { key: "category", label: "カテゴリ", column: "category" }, { key: "ip", label: "IP", column: "ip" },
  { key: "route", label: "API パス", column: "route" },
  { key: "actor", label: "ユーザー ID", column: "json_extract(payload,'$.actorId')" },
  { key: "country", label: "国", column: "json_extract(payload,'$.country')" },
  { key: "result", label: "結果", column: "result" },
  { key: "trace", label: "Trace ID", column: "json_extract(payload,'$.traceId')" },
];

export async function projectsFor(access: Access) {
  const org = access.org;
  const projects = cloudMode() ? await cloud.listProjects(org) :
    store().prepare(`SELECT ${projectFields} FROM projects WHERE org=? ORDER BY name,id`).all(org) as Project[];
  return projects.filter(project => canProject(access, project.id, "read"));
}

export async function overview(project: Project, since: string, width: number) {
  const pid = project.id;
  if (cloudMode()) {
    const [events, issueCounts, recent] = await Promise.all([
      activity(project.org, pid, since, width), cloud.issueTotals(pid), cloud.listIssues(pid, since, { limit: 5 }),
    ]);
    return { ...events, issueCounts, recent };
  }
  const db = store();
  const counts = db.prepare(`SELECT count(*) AS total, coalesce(sum(category='network' AND result='blocked'),0) AS blocks
    FROM events WHERE project=? AND received>=?`).get(pid, since)!;
  const issueCounts = db.prepare(`SELECT count(*) AS open,coalesce(sum(severity='critical'),0) AS critical
    FROM issues WHERE project=? AND status NOT IN ('Resolved','Verified','Ignored')`).get(pid)!;
  const recent = db.prepare("SELECT * FROM issues WHERE project=? AND last_seen>=? ORDER BY last_seen DESC LIMIT 5").all(pid, since) as Issue[];
  const points = db.prepare(`SELECT CAST((unixepoch(received,'subsec')*1000-?)/? AS INTEGER) AS bucket,
    sum(category='api') AS api, sum(category='authentication' AND action='login_failed' AND result='failure') AS auth
    FROM events WHERE project=? AND received>=? GROUP BY bucket`).all(Date.parse(since), width, pid, since);
  return { counts, issueCounts, recent, points };
}

export async function explore(project: Project, since: string, query: Record<string, string>, trace: boolean) {
  if (trace && !query.trace) return [];
  if (cloudMode()) return findEvents(project.org, project.id, since, query, { trace });
  const active = filters.filter(filter => query[filter.key]);
  const conditions = active.map(filter => ` AND ${filter.column}=?`).join("") + (query.until ? " AND received<?" : "");
  return localEvents(store().prepare(
    `SELECT payload FROM events WHERE project=? AND received>=?${conditions} ORDER BY received ${trace ? "ASC" : "DESC"},rowid LIMIT 100`,
  ).all(project.id, since, ...active.map(filter => query[filter.key]), ...(query.until ? [query.until] : [])));
}

export async function issueFor(project: Project | undefined, key: string): Promise<(Issue & { evidenceIds?: string[] }) | undefined> {
  if (!project || !key) return;
  return cloudMode() ? cloud.readIssue(project.id, key) :
    store().prepare("SELECT * FROM issues WHERE project=? AND id=?").get(project.id, key) as Issue | undefined;
}

export async function evidence(project: Project, issue: Issue & { evidenceIds?: string[] }) {
  if (cloudMode()) return findEvents(project.org, project.id, new Date(Date.now() - 90 * 86_400_000).toISOString(), {},
    { ids: issue.evidenceIds ?? [] });
  return localEvents(store().prepare(`SELECT e.payload FROM evidence s JOIN events e ON e.project=s.project AND e.id=s.event
      WHERE s.project=? AND s.issue=? ORDER BY e.received DESC,e.rowid DESC LIMIT 100`).all(project.id, issue.id));
}

export async function issuesFor(project: Project, since: string, status: string, severity: string, keyword: string) {
  if (cloudMode()) {
    const issues = await cloud.listIssues(project.id, since, { status, severity, limit: keyword ? 500 : 100 });
    const rank = (value: string) => value === "critical" ? 0 : value === "high" ? 1 : 2;
    return issues.filter(issue => !keyword || `${issue.title} ${issue.scope} ${issue.rule}`.toLowerCase().includes(keyword.toLowerCase()))
      .sort((a, b) => rank(a.severity) - rank(b.severity)).slice(0, 100);
  }
  return store().prepare(`SELECT * FROM issues WHERE project=? AND last_seen>=?
    AND (?='' OR status=?) AND (?='' OR severity=?) AND (?='' OR instr(lower(title || ' ' || scope || ' ' || rule),lower(?))>0)
    ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,last_seen DESC LIMIT 100`)
    .all(project.id, since, status, status, severity, severity, keyword, keyword) as Issue[];
}

export async function alertsFor(project: Project, since: string) {
  return cloudMode() ? cloud.listAlerts(project.id, since) :
    store().prepare(`SELECT a.*,i.title,i.severity,d.status AS email_status FROM alerts a JOIN issues i ON i.id=a.issue
      LEFT JOIN email_deliveries d ON d.alert=a.id
      WHERE a.project=? AND a.created>=? ORDER BY a.created DESC LIMIT 100`).all(project.id, since);
}

export async function recipientFor(project: Project) {
  return cloudMode() ? (await cloud.projectRef(project.id).collection("settings").doc("email").get()).get("recipient") :
    store().prepare("SELECT recipient FROM email_settings WHERE project=?").get(project.id)?.recipient;
}

export async function rulesFor(project: Project) {
  return cloudMode() ? cloud.listRules(project.id) : store().prepare("SELECT * FROM rules WHERE project=? ORDER BY id").all(project.id);
}

export async function legacyIssueTotals(project: Project) {
  if (cloudMode()) return cloud.issueTotals(project.id);
  const row = store().prepare("SELECT count(*) open,coalesce(sum(severity='critical'),0) critical FROM issues WHERE project=? AND status NOT IN ('Resolved','Verified','Ignored')").get(project.id)!;
  return { open: Number(row.open), critical: Number(row.critical) };
}
