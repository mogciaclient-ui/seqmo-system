import { z } from "zod";
import { createRequire } from "node:module";
import { AccessError } from "../access.ts";
import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import {
  contentHash,
  record,
  scopedProject,
  updateRecord,
  type Principal,
  type RecordData,
} from "./repository.ts";
const semver = createRequire(import.meta.url)("semver") as {
  valid(v: string): string | null;
  validRange(v: string): string | null;
  satisfies(
    v: string,
    range: string,
    options?: { includePrerelease: boolean },
  ): boolean;
};
export const technologySchema = z.object({
  id: z
    .string()
    .regex(/^[\w-]{1,100}$/)
    .optional(),
  name: z.string().trim().min(1).max(100),
  product: z.string().trim().min(1).max(150),
  ecosystem: z.enum(["npm", "composer", "other"]).default("other"),
  category: z.enum([
    "language",
    "framework",
    "cms",
    "runtime",
    "server",
    "os",
    "database",
    "auth",
    "cloud",
    "hosting",
    "cdn",
    "api",
    "ai",
    "package",
  ]),
  version: z.string().trim().max(80).nullable().default(null),
  environment: z.enum(["production", "staging", "development"]),
  source: z.enum([
    "manual",
    "external_scan",
    "sdk",
    "github",
    "ci",
    "cloud_api",
    "sbom",
  ]),
  confidence: z.enum(["confirmed", "estimated", "unknown"]),
  sourceReference: z.string().max(300).default(""),
  confirmedAt: z.string().datetime().nullable().default(null),
  supportStatus: z
    .enum(["supported", "ending", "ended", "unknown"])
    .default("unknown"),
  supportEndsAt: z.string().date().nullable().default(null),
});
export type Technology = z.infer<typeof technologySchema>;
export async function saveTechnology(
  principal: Principal,
  pid: string,
  input: unknown,
) {
  const data = technologySchema.parse(input),
    project = await scopedProject(principal, pid, "configure", true);
  if (
    !internalMonitoringAllowed(project) &&
    !["manual", "external_scan"].includes(data.source)
  )
    throw new AccessError(403, "internal_monitoring_not_available");
  if (data.environment !== project.environment)
    throw new AccessError(400, "technology_environment_mismatch");
  if (data.source === "external_scan" && data.confidence === "confirmed")
    throw new AccessError(400, "external_detection_is_estimated");
  if (data.confirmedAt && Date.parse(data.confirmedAt) > Date.now() + 60_000)
    throw new AccessError(400, "future_confirmation");
  const id =
    data.id ??
    contentHash([
      data.product,
      data.ecosystem,
      data.environment,
      data.source,
    ]).slice(0, 40);
  return updateRecord(
    principal,
    pid,
    "technologies",
    id,
    "configure",
    true,
    "technology_registered",
    (previous) => ({
      ...previous,
      ...Object.fromEntries(
        Object.entries(data).filter(([key]) => key !== "version"),
      ),
      technologyVersion: data.version || null,
      retiredAt: null,
      confirmedAt:
        data.confidence === "confirmed"
          ? (data.confirmedAt ?? new Date().toISOString())
          : null,
    }),
  );
}
export type ImpactStatus =
  | "affected"
  | "not_affected"
  | "possible"
  | "version_unknown"
  | "conditions_required"
  | "resolved";
export const impactLabels: Record<ImpactStatus, string> = {
  affected: "対象バージョンに該当",
  not_affected: "対象外",
  possible: "影響の可能性あり",
  version_unknown: "バージョン未確認",
  conditions_required: "利用条件の確認が必要",
  resolved: "対応済み",
};
export function matchVersion(
  version: string | null | undefined,
  range: string,
  ecosystem = "npm",
  estimated = false,
): ImpactStatus {
  if (!version) return "version_unknown";
  if (
    ecosystem !== "npm" ||
    !semver.valid(version) ||
    !semver.validRange(range)
  )
    return "conditions_required";
  if (!semver.satisfies(version, range, { includePrerelease: true }))
    return "not_affected";
  return estimated ? "possible" : "affected";
}
export async function featureEnabled(
  principal: Principal,
  pid: string,
  feature: string,
) {
  const project = await scopedProject(principal, pid);
  if (project.contract_status && project.contract_status !== "active")
    return false;
  if (
    !["external", "official", "scans"].includes(feature) &&
    !internalMonitoringAllowed(project)
  )
    return false;
  const settings = (
    await record(principal, pid, "config", "monitoring_features")
  )?.settings as
    | Record<string, { enabled: boolean; paused: boolean }>
    | undefined;
  return settings?.[feature]
    ? settings[feature].enabled && !settings[feature].paused
    : true;
}
export async function requireFeature(
  principal: Principal,
  pid: string,
  feature: string,
) {
  if (!(await featureEnabled(principal, pid, feature)))
    throw new AccessError(403, "monitoring_feature_not_available");
}
export function technologyFromRecord(row: RecordData) {
  return technologySchema.parse({ ...row, version: row.technologyVersion });
}
