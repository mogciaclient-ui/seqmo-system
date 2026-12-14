import { z } from "zod";
import { AccessError } from "../access.ts";
import {
  contentHash,
  record,
  scopedProject,
  updateRecord,
} from "./repository.ts";
import { requireFeature } from "./technologies.ts";
import { observeFinding } from "./findings.ts";
export const inspectionSchema = z
  .object({
    requestId: z.string().uuid(),
    kind: z.enum(["source", "dependencies", "cloud", "backup"]),
    environment: z.enum(["production", "staging", "development"]),
    engine: z.string().regex(/^[\w.-]{1,80}$/),
    engineVersion: z.string().max(80),
    status: z.enum(["passed", "failed", "partial", "unknown"]),
    observedAt: z.string().datetime(),
    commit: z
      .string()
      .regex(/^[a-f0-9]{40,64}$/)
      .nullable()
      .default(null),
    deployment: z
      .string()
      .regex(/^[\w.-]{1,100}$/)
      .nullable()
      .default(null),
    lastSuccessfulBackupAt: z.string().datetime().nullable().default(null),
    restoredAt: z.string().datetime().nullable().default(null),
    coveredRules: z.array(z.string().regex(/^[\w./:-]{1,150}$/)).max(500),
    findings: z
      .array(
        z
          .object({
            rule: z.string().regex(/^[\w./:-]{1,150}$/),
            title: z.string().trim().min(1).max(300),
            severity: z.enum(["info", "low", "medium", "high", "critical"]),
            confidence: z.enum(["confirmed", "estimated"]),
            reference: z
              .string()
              .max(200)
              .regex(/^[\w./:#-]*$/),
            recommendation: z.string().max(500),
          })
          .strict(),
      )
      .max(100),
  })
  .strict();
export async function receiveInspection(pid: string, input: unknown) {
  const data = inspectionSchema.parse(input),
    system = { system: true } as const,
    project = await scopedProject(system, pid);
  await requireFeature(system, pid, data.kind);
  if (
    data.environment !== project.environment ||
    Date.parse(data.observedAt) > Date.now() + 60000 ||
    Date.now() - Date.parse(data.observedAt) > 30 * 86400000
  )
    throw new AccessError(400, "invalid_inspection_scope_or_time");
  for (const at of [data.lastSuccessfulBackupAt, data.restoredAt])
    if (at && Date.parse(at) > Date.parse(data.observedAt))
      throw new AccessError(400, "invalid_backup_time");
  if (
    ["source", "dependencies"].includes(data.kind) &&
    !data.commit &&
    !data.deployment
  )
    throw new AccessError(400, "deployment_reference_required");
  if (data.status === "passed" && data.findings.length)
    throw new AccessError(400, "inconsistent_inspection_status");
  if (data.findings.some((item) => !data.coveredRules.includes(item.rule)))
    throw new AccessError(400, "finding_rule_out_of_scope");
  const minute = Math.floor(Date.now() / 60000);
  await updateRecord(
    system,
    pid,
    "usage",
    "inspection_quota",
    "read",
    true,
    "inspection_quota_checked",
    (previous) => {
      const count =
        previous?.minute === minute ? Number(previous?.count ?? 0) : 0;
      if (count >= 60) throw new AccessError(429, "inspection_rate_limited");
      return { minute, count: count + 1 };
    },
  );
  const id = contentHash(data.requestId).slice(0, 40),
    digest = contentHash(data);
  const saved = await updateRecord(
    system,
    pid,
    "checks",
    id,
    "read",
    true,
    "inspection_received",
    (previous) => {
      if (previous && previous.digest !== digest)
        throw new AccessError(409, "inspection_id_conflict");
      return (
        previous ?? {
          ...data,
          digest,
          provenance: "authenticated_ci_or_sdk",
          productionMapping:
            data.environment === "production" && !!data.deployment && data.deployment !== "repository-alerts-not-deployment" && data.deployment !== "local-source-snapshot"
              ? "reported"
              : "unconfirmed",
        }
      );
    },
  );
  // Latest per-engine observation is monotonic. Delayed CI runs must never clear newer findings.
  let latest = false;
  await updateRecord(
    system,
    pid,
    "config",
    "inspection-" + data.kind + "-" + contentHash(data.engine).slice(0, 16),
    "read",
    true,
    "inspection_latest_updated",
    (previous) => {
      latest = !previous || String(previous.observedAt) <= data.observedAt;
      return latest ? { resultId: id, observedAt: data.observedAt } : previous!;
    },
  );
  if (!latest) return saved;
  for (const rule of data.coveredRules) {
    const match = data.findings.find((item) => item.rule === rule);
    if (!match && !["passed", "failed"].includes(data.status)) continue;
    await observeFinding(
      pid,
      {
        key: `inspection:${data.kind}:${data.engine}:${rule}`,
        title: match?.title ?? rule,
        category: data.kind,
        severity: match?.severity ?? "info",
        confidence: match?.confidence ?? "confirmed",
        evidenceIds: [`inspection:${id}:${rule}`],
        recommendation:
          match?.recommendation ??
          "検査結果と本番構成の対応を確認してください。",
      },
      !!match,
      id,
    );
  }
  if (data.kind === "backup") {
    const unknown = !data.lastSuccessfulBackupAt;
    await observeFinding(
      pid,
      {
        key: "backup:" + data.engine,
        title: unknown
          ? "バックアップ成功記録が未確認です"
          : "バックアップ成功記録の確認",
        category: "backup",
        severity: "high",
        confidence: unknown ? "unknown" : "confirmed",
        evidenceIds: ["inspection:" + id],
        recommendation:
          "バックアップの成功時刻・保持設定と、独立した復元試験の結果を確認してください。",
      },
      unknown ||
        Date.parse(data.observedAt) - Date.parse(data.lastSuccessfulBackupAt!) >
          2 * 86400000 ||
        data.status === "failed",
      id,
    );
  }
  return saved;
}
