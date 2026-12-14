import {
  contractActive,
  internalMonitoringAllowed,
} from "../monitoring-policy.ts";
import { randomUUID, createHmac, createHash } from "node:crypto";
import { cloudMode } from "../cloud/config.ts";
import { firestore } from "../cloud/clients.ts";
import {
  authorizeTransaction,
  auditRef,
  safeId,
} from "../cloud/organizations.ts";
import { getProject, projectRef } from "../cloud/projects.ts";
import {
  AccessError,
  canProject,
  isOperator,
  type Access,
  type Capability,
} from "../access.ts";
import { store, transaction, projectFields, type Project } from "../store.ts";

export type Principal = Access | { system: true };
export type RecordKind =
  | "technologies"
  | "impacts"
  | "scan_jobs"
  | "scan_results"
  | "findings"
  | "checks"
  | "management"
  | "report_editions"
  | "availability"
  | "vulnerabilities"
  | "policies"
  | "config"
  | "analyses"
  | "reports"
  | "replays"
  | "protections"
  | "integrations"
  | "incidents"
  | "usage"
  | "deliveries";
export type RecordData = {
  id: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  [key: string]: unknown;
};
const key = () =>
  process.env.SEQMO_AUDIT_SECRET ?? process.env.SEQMO_SESSION_SECRET;
export function canonical(value: unknown): string {
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (
    value &&
    typeof value === "object" &&
    "toDate" in value &&
    typeof value.toDate === "function"
  )
    return canonical(value.toDate());
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object")
    return (
      "{" +
      Object.entries(value)
        .filter(([, item]) => item !== undefined)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, item]) => JSON.stringify(key) + ":" + canonical(item))
        .join(",") +
      "}"
    );
  return JSON.stringify(value) ?? "null";
}
export const contentHash = (value: unknown) =>
  createHash("sha256").update(canonical(value)).digest("hex");
export function auditHash(previous: string, payload: string) {
  const secret = key();
  if (!secret || secret.length < 32)
    throw new AccessError(503, "audit_secret_required");
  return createHmac("sha256", secret)
    .update(previous + "\n" + payload)
    .digest("hex");
}
export async function scopedProject(
  principal: Principal,
  id: string,
  capability: Capability = "read",
  technical = false,
): Promise<Project> {
  if (!safeId(id)) throw new AccessError(404, "not_found");
  if (
    !("system" in principal) &&
    (!canProject(principal, id, capability) ||
      (technical && !isOperator(principal)))
  )
    throw new AccessError(403, "forbidden");
  const project = cloudMode()
    ? "system" in principal
      ? await projectRef(id)
          .get()
          .then((doc) =>
            doc.exists ? ({ ...doc.data(), id: doc.id } as Project) : undefined,
          )
      : await getProject(principal.org, id)
    : (store()
        .prepare(
          `SELECT ${projectFields} FROM projects WHERE id=?${"system" in principal ? "" : " AND org=?"}`,
        )
        .get(id, ...("system" in principal ? [] : [principal.org])) as
        | Project
        | undefined);
  if (!project) throw new AccessError(404, "not_found");
  return project;
}
export async function records(
  principal: Principal,
  pid: string,
  kind: RecordKind,
  technical = false,
): Promise<RecordData[]> {
  const p = await scopedProject(principal, pid, "read", technical);
  const rows: RecordData[] = cloudMode()
    ? (
        await projectRef(pid)
          .collection("platform_" + kind)
          .orderBy("updatedAt", "desc")
          .limit(100)
          .get()
      ).docs.map((doc) => doc.data() as RecordData)
    : store()
        .prepare(
          "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind=? ORDER BY updated DESC LIMIT 100",
        )
        .all(p.org, pid, kind)
        .map((row) => JSON.parse(String(row.payload)));
  return kind === "analyses" &&
    !("system" in principal) &&
    !isOperator(principal)
    ? rows.filter((row) => !row.technicalOnly)
    : rows;
}
// Control snapshots must never be truncated by newer, completed history entries.
export async function activeProtectionRecords(
  pid: string,
): Promise<RecordData[]> {
  const project = await scopedProject({ system: true }, pid);
  const statuses = ["approved", "applied", "release_pending"];
  const rows: RecordData[] = cloudMode()
    ? (
        await projectRef(pid)
          .collection("platform_protections")
          .where("status", "in", statuses)
          .limit(101)
          .get()
      ).docs.map((doc) => doc.data() as RecordData)
    : store()
        .prepare(
          "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind='protections' AND json_extract(payload,'$.status') IN ('approved','applied','release_pending') LIMIT 101",
        )
        .all(project.org, pid)
        .map((row) => JSON.parse(String(row.payload)));
  if (rows.length > 100)
    throw new AccessError(503, "control_capacity_exceeded");
  return rows;
}
export async function record(
  principal: Principal,
  pid: string,
  kind: RecordKind,
  id: string,
  technical = false,
): Promise<RecordData | undefined> {
  const p = await scopedProject(principal, pid, "read", technical);
  if (!safeId(id)) throw new AccessError(400, "invalid_id");
  if (cloudMode())
    return (
      await projectRef(pid)
        .collection("platform_" + kind)
        .doc(id)
        .get()
    ).data() as RecordData | undefined;
  const row = store()
    .prepare(
      "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind=? AND id=?",
    )
    .get(p.org, pid, kind, id);
  return row ? JSON.parse(String(row.payload)) : undefined;
}
export async function updateRecord(
  principal: Principal,
  pid: string,
  kind: RecordKind,
  id: string,
  capability: Capability,
  technical: boolean,
  action: string,
  change: (previous: RecordData | undefined) => Record<string, unknown>,
): Promise<RecordData> {
  const project = await scopedProject(principal, pid, capability, technical);
  if (!safeId(id)) throw new AccessError(400, "invalid_id");
  const actor = "system" in principal ? "system-worker" : principal.uid;
  const now = new Date().toISOString();
  const build = (previous: RecordData | undefined): RecordData => {
    const changed = change(previous);
    if (changed === previous) return previous!;
    const next = {
      ...changed,
      id,
      version: (previous?.version ?? 0) + 1,
      createdAt: previous?.createdAt ?? now,
      updatedAt: now,
    } as RecordData;
    const days: Partial<Record<RecordKind, number>> = {
      analyses: 90,
      reports: 730,
      incidents: 365,
      protections: 365,
      deliveries: 365,
      usage: 400,
      replays: 30,
    };
    if (days[kind]) {
      const expires =
        typeof next.expiresAt === "string"
          ? next.expiresAt
          : (previous?.expiresAt ??
            new Date(
              Date.parse(next.createdAt) + days[kind]! * 86_400_000,
            ).toISOString());
      next.expiresAt = expires;
      next.retentionAt = new Date(
        Date.parse(String(expires)) + (kind === "replays" ? 2 * 86_400_000 : 0),
      );
    }
    return next;
  };
  const enforce = (
    currentProject: Project,
    next: RecordData,
    protectionRows: RecordData[],
    pendingJobs: number,
    featureConfig?: RecordData,
  ) => {
    const settings = featureConfig?.settings as
      | Record<string, { enabled?: boolean; paused?: boolean }>
      | undefined;
    const startsProtection =
      kind === "protections" &&
      ["protection_requested", "protection_approve"].includes(action);
    const startsInternal =
      ["checks", "policies", "replays"].includes(kind) &&
      !action.includes("expired");
    if (
      (startsProtection || startsInternal) &&
      !internalMonitoringAllowed(currentProject)
    )
      throw new AccessError(403, "internal_monitoring_not_available");
    if (
      startsProtection &&
      (settings?.protections?.enabled === false ||
        settings?.protections?.paused)
    )
      throw new AccessError(403, "monitoring_feature_not_available");
    const feature =
      kind === "checks"
        ? String(next.kind)
        : kind === "replays"
          ? "replay"
          : null;
    if (
      feature &&
      (settings?.[feature]?.enabled === false || settings?.[feature]?.paused)
    )
      throw new AccessError(403, "monitoring_feature_not_available");
    if (
      kind === "scan_jobs" &&
      action === "scan_queued" &&
      !contractActive(currentProject)
    )
      throw new AccessError(403, "monitoring_feature_not_available");
    if (
      kind === "scan_jobs" &&
      action === "scan_queued" &&
      pendingJobs >= 20 &&
      next.version === 1
    )
      throw new AccessError(429, "scan_queue_full");
    if (kind === "config" && id === "scans" && pendingJobs)
      throw new AccessError(409, "finish_scans_before_permission_change");
    if (kind === "config" && id === "monitoring_features") {
      const nextSettings = next.settings as
        | Record<string, { enabled?: boolean; paused?: boolean }>
        | undefined;
      if (
        !internalMonitoringAllowed(currentProject) &&
        Object.entries(nextSettings ?? {}).some(
          ([name, setting]) =>
            !["external", "official", "scans"].includes(name) &&
            setting.enabled,
        )
      )
        throw new AccessError(403, "internal_monitoring_not_available");
      const protection = nextSettings?.protections;
      if (
        (protection?.enabled === false || protection?.paused) &&
        protectionRows.some(
          (row) =>
            ["pending", "approved", "applied", "release_pending"].includes(
              String(row.status),
            ) ||
            (row.status === "failed" && row.desired !== false),
        )
      )
        throw new AccessError(409, "active_protection_requires_release");
    }
  };
  const evidenceFor = (before: unknown, after: unknown) =>
    JSON.stringify({
      project: pid,
      kind,
      target: id,
      action,
      actor,
      at: now,
      beforeHash: contentHash(before ?? null),
      afterHash: contentHash(after),
    });
  if (cloudMode())
    return firestore().runTransaction(async (tx) => {
      if (!("system" in principal))
        await authorizeTransaction(tx, principal, capability, technical, pid);
      const parent = await tx.get(projectRef(pid));
      if (parent.get("org") !== project.org)
        throw new AccessError(404, "not_found");
      const ref = projectRef(pid)
        .collection("platform_" + kind)
        .doc(id);
      const head = firestore()
        .collection("organizations")
        .doc(project.org)
        .collection("auditHeads")
        .doc("platform");
      const [previous, chain] = await tx.getAll(ref, head);
      const before = previous.data() as RecordData | undefined;
      const next = build(before);
      if (next === before) return next;
      const needsGuard =
        ["protections", "checks", "policies", "replays", "scan_jobs"].includes(
          kind,
        ) ||
        (kind === "config" && ["scans", "monitoring_features"].includes(id));
      if (needsGuard) {
        const [feature, protectionRows, jobs] = await Promise.all([
          tx.get(
            projectRef(pid)
              .collection("platform_config")
              .doc("monitoring_features"),
          ),
          kind === "config" && id === "monitoring_features"
            ? tx.get(
                projectRef(pid)
                  .collection("platform_protections")
                  .where("status", "in", [
                    "pending",
                    "approved",
                    "applied",
                    "release_pending",
                    "failed",
                  ])
                  .limit(101),
              )
            : Promise.resolve({
                docs: [] as FirebaseFirestore.QueryDocumentSnapshot[],
              }),
          kind === "scan_jobs" || (kind === "config" && id === "scans")
            ? tx.get(
                projectRef(pid)
                  .collection("platform_scan_jobs")
                  .where("status", "in", ["queued", "running"])
                  .limit(20),
              )
            : Promise.resolve({ size: 0 }),
        ]);
        if (protectionRows.docs.length > 100)
          throw new AccessError(503, "control_capacity_exceeded");
        enforce(
          { ...parent.data(), id: pid } as Project,
          next,
          protectionRows.docs.map((row) => row.data() as RecordData),
          jobs.size,
          feature.data() as RecordData | undefined,
        );
      }
      if (kind === "report_editions" && previous.exists)
        throw new AccessError(409, "issued_report_is_immutable");
      if (kind === "report_editions") {
        const source = await tx.get(
          projectRef(pid)
            .collection("platform_reports")
            .doc(String(next.sourceReportId)),
        );
        if (!source.exists || source.get("version") !== next.sourceVersion)
          throw new AccessError(409, "stale_report_version");
      }
      const prev = chain.get("hash") ?? "";
      const evidence = evidenceFor(previous.data(), next);
      const hash = auditHash(prev, evidence);
      tx.set(ref, next);
      if (
        [
          "technologies",
          "impacts",
          "scan_jobs",
          "scan_results",
          "findings",
          "checks",
          "reports",
          "report_editions",
          "config",
        ].includes(kind)
      ) {
        const logId = contentHash([kind, id, next.version]).slice(0, 40);
        tx.create(
          projectRef(pid).collection("platform_management").doc(logId),
          {
            id: logId,
            version: 1,
            createdAt: now,
            updatedAt: now,
            actor,
            action,
            targetKind: kind,
            targetId: id,
            targetVersion: next.version,
            contentHash: contentHash(next),
          },
        );
      }
      tx.set(head, { hash, at: now });
      tx.create(auditRef(project.org), {
        actor,
        project: pid,
        action,
        target: id,
        created: now,
        payload: evidence,
        previousHash: prev,
        hash,
        retentionAt: new Date(Date.now() + 365 * 86_400_000),
      });
      return next;
    });
  const db = store();
  return transaction(db, () => {
    const row = db
      .prepare(
        "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind=? AND id=?",
      )
      .get(project.org, pid, kind, id);
    const before = row
      ? (JSON.parse(String(row.payload)) as RecordData)
      : undefined;
    const next = build(before);
    if (next === before) return next;
    const needsGuard =
      ["protections", "checks", "policies", "replays", "scan_jobs"].includes(
        kind,
      ) ||
      (kind === "config" && ["scans", "monitoring_features"].includes(id));
    if (needsGuard) {
      const parent = db
        .prepare(`SELECT ${projectFields} FROM projects WHERE id=? AND org=?`)
        .get(pid, project.org) as Project;
      const feature = db
        .prepare(
          "SELECT payload FROM platform_records WHERE project=? AND kind='config' AND id='monitoring_features'",
        )
        .get(pid);
      const protectionRows =
        kind === "config" && id === "monitoring_features"
          ? db
              .prepare(
                "SELECT payload FROM platform_records WHERE project=? AND kind='protections' AND json_extract(payload,'$.status') IN ('pending','approved','applied','release_pending','failed') LIMIT 101",
              )
              .all(pid)
              .map((row) => JSON.parse(String(row.payload)) as RecordData)
          : [];
      if (protectionRows.length > 100)
        throw new AccessError(503, "control_capacity_exceeded");
      const jobs = Number(
        db
          .prepare(
            "SELECT count(*) n FROM platform_records WHERE project=? AND kind='scan_jobs' AND json_extract(payload,'$.status') IN ('queued','running')",
          )
          .get(pid)?.n ?? 0,
      );
      enforce(
        parent,
        next,
        protectionRows,
        jobs,
        feature ? JSON.parse(String(feature.payload)) : undefined,
      );
    }
    if (kind === "report_editions" && row)
      throw new AccessError(409, "issued_report_is_immutable");
    if (kind === "report_editions") {
      const source = db
        .prepare(
          "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind='reports' AND id=?",
        )
        .get(project.org, pid, String(next.sourceReportId));
      if (
        !source ||
        JSON.parse(String(source.payload)).version !== next.sourceVersion
      )
        throw new AccessError(409, "stale_report_version");
    }
    const prev = String(
      db
        .prepare(
          "SELECT hash FROM platform_audit WHERE org=? ORDER BY seq DESC LIMIT 1",
        )
        .get(project.org)?.hash ?? "",
    );
    const evidence = evidenceFor(
      row ? JSON.parse(String(row.payload)) : null,
      next,
    );
    const hash = auditHash(prev, evidence);
    db.prepare(
      "INSERT INTO platform_records(org,project,kind,id,payload,updated) VALUES (?,?,?,?,?,?) ON CONFLICT(org,project,kind,id) DO UPDATE SET payload=excluded.payload,updated=excluded.updated",
    ).run(project.org, pid, kind, id, JSON.stringify(next), now);
    if (
      [
        "technologies",
        "impacts",
        "scan_jobs",
        "scan_results",
        "findings",
        "checks",
        "reports",
        "report_editions",
        "config",
      ].includes(kind)
    ) {
      const logId = contentHash([kind, id, next.version]).slice(0, 40);
      db.prepare(
        "INSERT INTO platform_records(org,project,kind,id,payload,updated) VALUES (?,?,?,?,?,?)",
      ).run(
        project.org,
        pid,
        "management",
        logId,
        JSON.stringify({
          id: logId,
          version: 1,
          createdAt: now,
          updatedAt: now,
          actor,
          action,
          targetKind: kind,
          targetId: id,
          targetVersion: next.version,
          contentHash: contentHash(next),
        }),
        now,
      );
    }
    db.prepare(
      "INSERT INTO platform_audit(org,project,payload,previous_hash,hash,created) VALUES (?,?,?,?,?,?)",
    ).run(project.org, pid, evidence, prev, hash, now);
    return next;
  });
}
export const newId = () => randomUUID();

export async function auditTrail(access: Access, pid: string) {
  const project = await scopedProject(access, pid, "read", true);
  const rows = cloudMode()
    ? (
        await firestore()
          .collection("organizations")
          .doc(project.org)
          .collection("auditLogs")
          .where("project", "==", pid)
          .limit(500)
          .get()
      ).docs.map((doc) => doc.data())
    : store()
        .prepare(
          "SELECT payload,previous_hash previousHash,hash,created FROM platform_audit WHERE org=? AND project=? ORDER BY seq DESC LIMIT 500",
        )
        .all(project.org, pid);
  return rows
    .map(
      (
        row,
      ): Record<string, unknown> & {
        created: unknown;
        valid: boolean | null;
      } => {
        let valid: boolean | null = null;
        if (typeof row.payload === "string" && typeof row.hash === "string")
          valid =
            auditHash(String(row.previousHash ?? ""), row.payload) === row.hash;
        let details: Record<string, unknown> = {};
        try {
          details = JSON.parse(String(row.payload));
        } catch {
          /* Legacy unchained evidence remains explicitly unverified. */
        }
        return { ...details, created: row.created, valid };
      },
    )
    .sort((a, b) => String(b.created).localeCompare(String(a.created)));
}

export async function replaysForSession(
  access: Access,
  pid: string,
  sessionId: string,
) {
  const project = await scopedProject(access, pid, "read", true);
  if (!/^[\w.-]{1,100}$/.test(sessionId))
    throw new AccessError(400, "invalid_session");
  if (cloudMode())
    return (
      await projectRef(pid)
        .collection("platform_replays")
        .where("sessionId", "==", sessionId)
        .limit(100)
        .get()
    ).docs.map((doc) => doc.data() as RecordData);
  return store()
    .prepare(
      "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind='replays' AND json_extract(payload,'$.sessionId')=? ORDER BY updated DESC LIMIT 100",
    )
    .all(project.org, pid, sessionId)
    .map((row) => JSON.parse(String(row.payload)) as RecordData);
}

// Aggregation must not reuse the latest-100 UI listing.
export async function recordsInWindow(
  principal: Principal,
  pid: string,
  kind: RecordKind,
  from: string,
  to: string,
) {
  const project = await scopedProject(principal, pid);
  if (!cloudMode())
    return store()
      .prepare(
        "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind=? AND json_extract(payload,'$.createdAt')>=? AND json_extract(payload,'$.createdAt')<? ORDER BY updated",
      )
      .all(project.org, pid, kind, from, to)
      .map((row) => JSON.parse(String(row.payload)) as RecordData);
  const result: RecordData[] = [];
  let after: FirebaseFirestore.QueryDocumentSnapshot | undefined;
  for (;;) {
    let query = projectRef(pid)
      .collection("platform_" + kind)
      .where("createdAt", ">=", from)
      .where("createdAt", "<", to)
      .orderBy("createdAt")
      .limit(500);
    if (after) query = query.startAfter(after);
    const page = await query.get();
    result.push(...page.docs.map((doc) => doc.data() as RecordData));
    if (result.length > 100_000)
      throw new AccessError(413, "aggregation_limit_exceeded");
    if (page.size < 500) return result;
    after = page.docs.at(-1);
  }
}

/** Full bounded domain collection. Operational decisions must not use the latest-100 UI list. */
export async function allRecords(
  principal: Principal,
  pid: string,
  kind: RecordKind,
  maximum = 10000,
): Promise<RecordData[]> {
  const project = await scopedProject(principal, pid);
  if (!cloudMode()) {
    const rows = store()
      .prepare(
        "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind=? ORDER BY id LIMIT ?",
      )
      .all(project.org, pid, kind, maximum + 1);
    if (rows.length > maximum)
      throw new AccessError(413, "domain_collection_limit_exceeded");
    return rows
      .map((row) => JSON.parse(String(row.payload)) as RecordData)
      .filter(
        (row) =>
          kind !== "analyses" ||
          "system" in principal ||
          isOperator(principal) ||
          !row.technicalOnly,
      );
  }
  const output: RecordData[] = [];
  let after: FirebaseFirestore.QueryDocumentSnapshot | undefined;
  for (;;) {
    let query = projectRef(pid)
      .collection("platform_" + kind)
      .orderBy("id")
      .limit(500);
    if (after) query = query.startAfter(after);
    const page = await query.get();
    output.push(...page.docs.map((doc) => doc.data() as RecordData));
    if (output.length > maximum)
      throw new AccessError(413, "domain_collection_limit_exceeded");
    if (page.size < 500)
      return output.filter(
        (row) =>
          kind !== "analyses" ||
          "system" in principal ||
          isOperator(principal) ||
          !row.technicalOnly,
      );
    after = page.docs.at(-1);
  }
}
export async function activeScanJobs(principal: Principal, pid: string) {
  const project = await scopedProject(principal, pid);
  return cloudMode()
    ? (
        await projectRef(pid)
          .collection("platform_scan_jobs")
          .where("status", "in", ["queued", "running"])
          .limit(25)
          .get()
      ).docs.map((doc) => doc.data() as RecordData)
    : store()
        .prepare(
          "SELECT payload FROM platform_records WHERE org=? AND project=? AND kind='scan_jobs' AND json_extract(payload,'$.status') IN ('queued','running') ORDER BY updated LIMIT 25",
        )
        .all(project.org, pid)
        .map((row) => JSON.parse(String(row.payload)) as RecordData);
}
