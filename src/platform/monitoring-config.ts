import { z } from "zod";
import { AccessError, type Access } from "../access.ts";
import { cloudMode } from "../cloud/config.ts";
import { firestore } from "../cloud/clients.ts";
import { projectFrom, projectRef } from "../cloud/projects.ts";
import { authorizeTransaction, auditRef } from "../cloud/organizations.ts";
import { store, transaction, projectFields, type Project } from "../store.ts";
import { auditHash, contentHash, scopedProject } from "./repository.ts";
export const policyChangeSchema = z.object({
  mode: z.enum(["external", "total"]),
  contract: z.enum(["active", "paused", "ended"]),
  expectedVersion: z.number().int().nonnegative(),
  reason: z.string().trim().min(1).max(500),
  mogciaMaintained: z.boolean().default(false),
});
export const featureNames = [
  "external",
  "official",
  "scans",
  "internal",
  "dependencies",
  "source",
  "cloud",
  "backup",
  "protections",
  "replay",
] as const;
export type FeatureName = (typeof featureNames)[number];
export const featureSettingsSchema = z.object({
  settings: z.partialRecord(
    z.enum(featureNames),
    z.object({ enabled: z.boolean(), paused: z.boolean().default(false) }),
  ),
  reason: z.string().trim().min(1).max(500),
});
export async function changeMonitoringPolicy(
  access: Access,
  pid: string,
  input: unknown,
) {
  const data = policyChangeSchema.parse(input);
  const project = await scopedProject(access, pid, "configure", true);
  const now = new Date().toISOString();
  const check = (
    current: Project & { policy_version?: number },
    protections: { status?: unknown; desired?: unknown }[],
    queued: boolean,
  ) => {
    if (Number(current.policy_version ?? 0) !== data.expectedVersion)
      throw new AccessError(409, "stale_policy_version");
    if (
      data.mode === "total" &&
      (current.monitoring_mode ?? "total") !== "total" &&
      !data.mogciaMaintained
    )
      throw new AccessError(400, "mogcia_maintenance_confirmation_required");
    if (
      (data.mode !== (current.monitoring_mode ?? "total") ||
        data.contract !== "active") &&
      protections.some(
        (p) =>
          ["pending", "approved", "applied", "release_pending"].includes(
            String(p.status),
          ) ||
          (p.status === "failed" && p.desired !== false),
      )
    )
      throw new AccessError(409, "release_protections_before_policy_change");
    if (data.mode !== (current.monitoring_mode ?? "total") && queued)
      throw new AccessError(409, "drain_jobs_before_mode_change");
    return {
      monitoring_mode: data.mode,
      contract_status: data.contract,
      policy_version: data.expectedVersion + 1,
      policy_updated_at: now,
    };
  };
  const evidence = (before: unknown, after: unknown) =>
    JSON.stringify({
      project: pid,
      action: "monitoring_policy_changed",
      actor: access.uid,
      at: now,
      reason: data.reason,
      beforeHash: contentHash(before),
      afterHash: contentHash(after),
    });
  if (cloudMode())
    return firestore().runTransaction(async (tx) => {
      await authorizeTransaction(tx, access, "configure", true, pid);
      const ref = projectRef(pid),
        head = firestore()
          .collection("organizations")
          .doc(project.org)
          .collection("auditHeads")
          .doc("platform");
      const [current, chain, protections, jobs, receipts] = await Promise.all([
        tx.get(ref),
        tx.get(head),
        tx.get(
          ref
            .collection("platform_protections")
            .where("status", "in", [
              "pending",
              "approved",
              "applied",
              "release_pending",
              "failed",
            ]),
        ),
        tx.get(
          ref
            .collection("platform_scan_jobs")
            .where("status", "in", ["queued", "running"])
            .limit(1),
        ),
        tx.get(
          ref.collection("eventReceipts").where("done", "==", false).limit(1),
        ),
      ]);
      if (current.get("org") !== project.org)
        throw new AccessError(404, "not_found");
      const next = check(
        {
          ...projectFrom(current),
          policy_version: current.get("policy_version"),
        },
        protections.docs.map((doc) => doc.data()),
        !jobs.empty || !receipts.empty,
      );
      const payload = evidence(current.data(), next),
        previousHash = String(chain.get("hash") ?? ""),
        hash = auditHash(previousHash, payload);
      tx.update(ref, next);
      tx.set(head, { hash, at: now });
      tx.create(auditRef(project.org), {
        actor: access.uid,
        project: pid,
        action: "monitoring_policy_changed",
        created: now,
        payload,
        previousHash,
        hash,
        retentionAt: new Date(Date.now() + 365 * 86400000),
      });
      return next;
    });
  const db = store();
  return transaction(db, () => {
    const current = db
      .prepare(`SELECT ${projectFields} FROM projects WHERE id=? AND org=?`)
      .get(pid, project.org) as Project;
    const protections = db
      .prepare(
        "SELECT payload FROM platform_records WHERE project=? AND kind='protections'",
      )
      .all(pid)
      .map((row) => JSON.parse(String(row.payload)));
    const queued =
      !!db.prepare("SELECT 1 FROM queue WHERE project=? LIMIT 1").get(pid) ||
      !!db
        .prepare(
          "SELECT 1 FROM platform_records WHERE project=? AND kind='scan_jobs' AND json_extract(payload,'$.status') IN ('queued','running') LIMIT 1",
        )
        .get(pid);
    const next = check(current, protections, queued),
      payload = evidence(current, next);
    const previousHash = String(
        db
          .prepare(
            "SELECT hash FROM platform_audit WHERE org=? ORDER BY seq DESC LIMIT 1",
          )
          .get(project.org)?.hash ?? "",
      ),
      hash = auditHash(previousHash, payload);
    db.prepare(
      "UPDATE projects SET monitoring_mode=?,contract_status=?,policy_version=? WHERE id=?",
    ).run(next.monitoring_mode, next.contract_status, next.policy_version, pid);
    db.prepare(
      "INSERT INTO platform_audit(org,project,payload,previous_hash,hash,created) VALUES (?,?,?,?,?,?)",
    ).run(project.org, pid, payload, previousHash, hash, now);
    return next;
  });
}

export const systemProfileSchema = z.object({
  purpose: z.string().trim().max(500),
  importance: z.enum(["high", "normal", "low"]),
  cloudEnvironment: z.string().max(300),
  externalServices: z.array(z.string().max(100)).max(30),
  monitoringStartDate: z.string().date().nullable().default(null),
  contact: z.string().max(200),
  permissionScope: z.string().max(2000),
  contractReference: z.string().max(200),
  predecessorId: z
    .string()
    .regex(/^[\w-]{1,100}$/)
    .nullable()
    .default(null),
  migrationStartedAt: z.string().date().nullable().default(null),
  cutoverAt: z.string().date().nullable().default(null),
});
export async function saveSystemProfile(
  access: Access,
  pid: string,
  input: unknown,
) {
  const data = systemProfileSchema.parse(input);
  await scopedProject(access, pid, "configure", true);
  if (data.predecessorId) {
    const visited = new Set([pid]);
    let current: string | null = data.predecessorId;
    for (let depth = 0; current; depth++) {
      if (depth >= 25 || visited.has(current))
        throw new AccessError(400, "invalid_migration_lineage");
      visited.add(current);
      await scopedProject(access, current);
      const { record } = await import("./repository.ts");
      current =
        ((await record(access, current, "config", "system_profile"))
          ?.predecessorId as string) ?? null;
    }
  }
  const { updateRecord } = await import("./repository.ts");
  return updateRecord(
    access,
    pid,
    "config",
    "system_profile",
    "configure",
    true,
    "system_profile_updated",
    (previous) => ({ ...previous, ...data }),
  );
}
