import {
  detailedChecks,
  runExternalDetails,
  type DetailedCheck,
  type DetailedResult,
} from "./diagnostics/external.ts";
import {
  sourceEngines,
  sourceRoot,
  runSourceEngine,
  type SourceEngine,
} from "./diagnostics/source.ts";
import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import { receiveInspection } from "./evidence.ts";
import { z } from "zod";
import { randomUUID } from "node:crypto";
import { AccessError } from "../access.ts";
import {
  checkExternal,
  externalUrl,
  type ExternalResult,
} from "../external-monitor.ts";
import {
  activeScanJobs,
  record,
  records,
  scopedProject,
  updateRecord,
  contentHash,
  type Principal,
} from "./repository.ts";
import {
  saveTechnology,
  requireFeature,
  featureEnabled,
} from "./technologies.ts";
import { observeFinding } from "./findings.ts";
export const basicChecks = [
  "https_response",
  "security_headers",
  "certificate",
  "dns_change",
] as const;
export const scanChecks = [
  ...basicChecks,
  ...detailedChecks,
  ...sourceEngines,
] as const;
export type ScanCheck = (typeof scanChecks)[number];
export const isDetailedJob = (checks: readonly string[]) =>
  checks.some(
    (check) => !basicChecks.includes(check as (typeof basicChecks)[number]),
  );
export const scanPermissionSchema = z.object({
  enabled: z.boolean(),
  targetUrl: z.string().url().max(240),
  permissionConfirmed: z.literal(true),
  permissionReference: z.string().trim().min(1).max(300),
  allowedChecks: z.array(z.enum(scanChecks)).min(1).max(11),
  allowedPaths: z
    .array(z.enum(["/.git/HEAD", "/.env"]))
    .max(2)
    .default([]),
  weekly: z.boolean().default(true),
});
export async function configureScans(
  principal: Principal,
  pid: string,
  input: unknown,
) {
  const data = scanPermissionSchema.parse(input),
    project = await scopedProject(principal, pid, "configure", true);
  if (
    data.allowedChecks.some((check) =>
      sourceEngines.includes(check as SourceEngine),
    ) &&
    !internalMonitoringAllowed(project)
  )
    throw new AccessError(403, "internal_monitoring_not_available");
  const target = externalUrl(data.targetUrl),
    registered = externalUrl(project.url);
  if (target.href !== registered.href)
    throw new AccessError(400, "scan_scope_must_match_registered_url");
  return updateRecord(
    principal,
    pid,
    "config",
    "scans",
    "configure",
    true,
    "scan_permission_recorded",
    () => ({
      ...data,
      targetUrl: target.href,
      engineVersion: "seqmo-diagnostics-3.0",
      maxRequests: 6,
      maxDurationMs: 90_000,
    }),
  );
}
export async function queueScan(
  principal: Principal,
  pid: string,
  requestId: string,
  requestedChecks?: ScanCheck[],
  trigger: "manual" | "scheduled" | "ai_followup" = "manual",
) {
  await scopedProject(principal, pid, "configure", true);
  await requireFeature(principal, pid, "scans");
  if (!/^[\w-]{1,100}$/.test(requestId))
    throw new AccessError(400, "invalid_request_id");
  const project = await scopedProject(principal, pid),
    config = await record(principal, pid, "config", "scans");
  if (
    !config?.enabled ||
    config.permissionConfirmed !== true ||
    config.targetUrl !== externalUrl(project.url).href
  )
    throw new AccessError(409, "scan_permission_required");
  const checks = requestedChecks ?? (config.allowedChecks as ScanCheck[]);
  if (
    !checks.length ||
    checks.length > 11 ||
    checks.some(
      (check) =>
        !scanChecks.includes(check) ||
        !(config.allowedChecks as string[]).includes(check),
    )
  )
    throw new AccessError(403, "scan_check_not_authorized");
  if (
    checks.some((check) => sourceEngines.includes(check as SourceEngine)) &&
    !internalMonitoringAllowed(project)
  )
    throw new AccessError(403, "internal_monitoring_not_available");
  if (trigger === "ai_followup" && checks.length > 1)
    throw new AccessError(400, "ai_scan_budget_exceeded");
  const id = contentHash([pid, requestId]).slice(0, 40);
  const existing = await record(principal, pid, "scan_jobs", id);
  if (existing) return existing;
  if ((await activeScanJobs(principal, pid)).length >= 20)
    throw new AccessError(429, "scan_queue_full");
  return updateRecord(
    principal,
    pid,
    "scan_jobs",
    id,
    "configure",
    true,
    "scan_queued",
    (previous) =>
      previous ?? {
        status: "queued",
        requestedBy: "system" in principal ? "system" : principal.uid,
        requestedChecks: [...new Set(checks)],
        trigger,
        targetUrl: config.targetUrl,
        permissionHash: contentHash(config),
        attempts: 0,
        leaseUntil: 0,
      },
  );
}
export type CheckResult = {
  key: ScanCheck;
  state: "pass" | "finding" | "unknown";
  title: string;
  severity: string;
  confidence: string;
  evidence: Record<string, unknown>;
  recommendation: string;
};
export function inspectObservation(
  observation: ExternalResult,
  previous: ExternalResult | null,
  checks: ScanCheck[],
): CheckResult[] {
  const observed = observation.status !== "unknown" && !!observation.httpStatus;
  return checks.map((key) => {
    const base = {
      key,
      state: "unknown" as CheckResult["state"],
      title: "確認情報が不足しています",
      severity: "medium",
      confidence: "unknown",
      evidence: { checkedAt: observation.checkedAt } as Record<string, unknown>,
      recommendation: "診断対象の応答と許可範囲を確認してください。",
    };
    if (key === "https_response")
      return {
        ...base,
        state:
          observation.status === "unknown"
            ? "unknown"
            : observation.status === "up"
              ? "pass"
              : "finding",
        title: "HTTPS応答の確認",
        severity: "high",
        confidence: observation.status === "unknown" ? "unknown" : "confirmed",
        evidence: {
          status: observation.status,
          httpStatus: observation.httpStatus ?? null,
          responseMs: observation.responseMs,
        },
      };
    if (key === "security_headers" && observed) {
      const missing = Object.entries(observation.headers)
        .filter(([, present]) => !present)
        .map(([name]) => name);
      return {
        ...base,
        state: missing.length ? "finding" : "pass",
        title: "公開ページのセキュリティヘッダー",
        confidence: "confirmed",
        evidence: {
          missing,
          scope:
            "ヘッダーの存在のみ確認。値の妥当性とページ全体の安全性は未確認。",
        },
        recommendation:
          "対象ページに必要なヘッダーを保守担当者が確認してください。",
      };
    }
    if (key === "certificate" && observation.tlsExpiresAt)
      return {
        ...base,
        state:
          Date.parse(observation.tlsExpiresAt) - Date.now() < 30 * 86400000
            ? "finding"
            : "pass",
        title: "TLS証明書の有効期限",
        confidence: "confirmed",
        evidence: { expiresAt: observation.tlsExpiresAt },
        recommendation: "証明書の自動更新と期限を確認してください。",
      };
    if (key === "dns_change" && observation.dns.length && previous?.dns.length)
      return {
        ...base,
        state:
          contentHash(observation.dns) === contentHash(previous.dns)
            ? "pass"
            : "finding",
        title: "DNS接続先の変化",
        confidence: "confirmed",
        severity: "low",
        evidence: { previous: previous.dns, current: observation.dns },
        recommendation:
          "予定された構成変更か確認してください。変化だけで不正と断定しません。",
      };
    return base;
  });
}
export async function runScanJob(
  pid: string,
  id: string,
  runner: typeof checkExternal = checkExternal,
  options: { allowDetailed?: boolean; signal?: AbortSignal } = {},
) {
  const system = { system: true } as const,
    project = await scopedProject(system, pid);
  if (!(await featureEnabled(system, pid, "scans"))) return;
  const config = await record(system, pid, "config", "scans"),
    job = await record(system, pid, "scan_jobs", id);
  if (!job || !["queued", "running"].includes(String(job.status))) return;
  if (isDetailedJob(job.requestedChecks as string[]) && !options.allowDetailed)
    return;
  if (
    !config?.enabled ||
    config.permissionConfirmed !== true ||
    contentHash(config) !== job.permissionHash ||
    externalUrl(project.url).href !== job.targetUrl
  ) {
    await updateRecord(
      system,
      pid,
      "scan_jobs",
      id,
      "read",
      true,
      "scan_scope_invalidated",
      (previous) => ({
        ...previous,
        status: "cancelled",
        reason: "permission_changed",
      }),
    );
    return;
  }
  const token = randomUUID();
  let claimed = false;
  await updateRecord(
    system,
    pid,
    "scan_jobs",
    id,
    "read",
    true,
    "scan_claimed",
    (previous) => {
      claimed = false;
      if (
        !previous ||
        !["queued", "running"].includes(String(previous.status)) ||
        Number(previous.leaseUntil) > Date.now()
      )
        return previous ?? {};
      claimed = true;
      return {
        ...previous,
        status: "running",
        leaseToken: token,
        leaseUntil: Date.now() + 120_000,
        startedAt: new Date().toISOString(),
        attempts: Number(previous.attempts ?? 0) + 1,
      };
    },
  );
  if (!claimed) return;
  if (Number(job.attempts ?? 0) >= 3) {
    await updateRecord(
      system,
      pid,
      "scan_jobs",
      id,
      "read",
      true,
      "scan_retry_limit_reached",
      (previous) => ({
        ...previous,
        status: "failed",
        error: "retry_limit_reached",
        leaseUntil: 0,
      }),
    );
    return;
  }
  let results: CheckResult[] = [],
    observation: ExternalResult | null = null;
  try {
    const selected = job.requestedChecks as ScanCheck[],
      signal = options.signal
        ? AbortSignal.any([options.signal, AbortSignal.timeout(90_000)])
        : AbortSignal.timeout(90_000);
    const basic = selected.filter((check) =>
      basicChecks.includes(check as (typeof basicChecks)[number]),
    );
    if (basic.length) {
      observation = await runner(String(job.targetUrl));
      let baseline: ExternalResult | null = null;
      const last = await record(system, pid, "config", "last_scan");
      if (last?.resultId)
        baseline =
          ((await record(system, pid, "scan_results", String(last.resultId)))
            ?.observation as ExternalResult) ?? null;
      results = inspectObservation(observation, baseline, basic);
    }
    const checkpoint = async () => {
      await updateRecord(
        system,
        pid,
        "scan_results",
        id,
        "read",
        true,
        "diagnostic_checkpoint_saved",
        () => ({
          status: "running",
          targetUrl: job.targetUrl,
          engineVersion: "seqmo-diagnostics-3.0",
          observation,
          results,
          checkpointAt: new Date().toISOString(),
        }),
      );
    };
    if (isDetailedJob(selected)) {
      const current = await record(system, pid, "config", "scans");
      if (
        !current ||
        contentHash(current) !== job.permissionHash ||
        !(await featureEnabled(system, pid, "scans"))
      )
        throw new Error("scan_permission_changed");
      const extra = selected.filter((check) =>
        detailedChecks.includes(check as DetailedCheck),
      ) as DetailedCheck[];
      await runExternalDetails(
        String(job.targetUrl),
        extra,
        (config.allowedPaths as string[]) ?? [],
        signal,
        async (item) => {
          results.push(item);
          await checkpoint();
        },
      );
      for (const engine of selected.filter((check) =>
        sourceEngines.includes(check as SourceEngine),
      ) as SourceEngine[]) {
        const sourceResult = {
          key: engine,
          state: "unknown" as "pass" | "finding" | "unknown",
          title: "ソースコードの詳細診断",
          severity: "high",
          confidence: "estimated",
          evidence: {} as Record<string, unknown>,
          recommendation: "CI・開発環境で根拠を確認してください。",
        };
        try {
          await requireFeature(system, pid, "source");
          const root = await sourceRoot(project.org, pid),
            output = await runSourceEngine(engine, root, signal);
          sourceResult.state = output.state;
          sourceResult.evidence = {
            filesInspected: output.filesInspected,
            snapshotHash: output.snapshotHash,
            unknownItems: output.unknownItems,
            findings: output.findings,
          };
          const prior = (await records(system, pid, "checks"))
            .filter((row) => row.engine === "diagnostic-" + engine)
            .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
          const covered = [
            ...new Set([
              ...output.coveredRules,
              ...(output.state !== "unknown" &&
              Array.isArray(prior?.coveredRules)
                ? (prior.coveredRules as string[])
                : []),
            ]),
          ];
          await receiveInspection(pid, {
            requestId: randomUUID(),
            kind: "source",
            environment: project.environment,
            engine: "diagnostic-" + engine,
            engineVersion: "1.0.0",
            status:
              output.state === "unknown"
                ? "partial"
                : output.findings.length
                  ? "failed"
                  : "passed",
            observedAt: new Date().toISOString(),
            deployment: "local-source-snapshot",
            coveredRules: covered,
            findings: output.findings,
          });
        } catch {
          sourceResult.evidence = {
            error: "source_engine_unavailable_or_incomplete",
          };
        }
        results.push(sourceResult);
        await checkpoint();
      }
    }
    for (const tech of observation?.technologies ?? [])
      await saveTechnology(system, pid, {
        ...tech,
        ecosystem: tech.product === "next" ? "npm" : "other",
        environment: project.environment,
        source: "external_scan",
        confidence: "estimated",
        sourceReference: "scan:" + id,
      });
    await updateRecord(
      system,
      pid,
      "scan_results",
      id,
      "read",
      true,
      "scan_observation_saved",
      () => ({
        status: results.some((item) => item.state === "unknown")
          ? "partial"
          : "completed",
        targetUrl: job.targetUrl,
        engineVersion: "seqmo-diagnostics-3.0",
        observation,
        results,
        unknownItems: [
          "ドメイン有効期限",
          "未許可パスの公開状態",
          "危険サイト登録",
          "全暗号スイートの網羅検査",
          "内部構成",
          ...results
            .filter((item) => item.state === "unknown")
            .map((item) => item.title),
        ],
        durationMs: observation?.responseMs ?? 0,
      }),
    );
    for (const check of results)
      if (check.state !== "unknown")
        await observeFinding(
          pid,
          {
            key: "scan:" + check.key,
            title: check.title,
            category: "scan",
            severity: check.severity,
            confidence: check.confidence,
            evidenceIds: ["scan:" + id + ":" + check.key],
            recommendation: check.recommendation,
          },
          check.state === "finding",
          id,
        );
    await updateRecord(
      system,
      pid,
      "config",
      "last_scan",
      "read",
      true,
      "scan_baseline_updated",
      (previous) => ({
        ...previous,
        resultId: id,
        completedAt: new Date().toISOString(),
      }),
    );
    await updateRecord(
      system,
      pid,
      "scan_jobs",
      id,
      "read",
      true,
      "scan_completed",
      (previous) =>
        previous?.leaseToken !== token
          ? (previous ?? {})
          : {
              ...previous,
              status: results.some((item) => item.state === "unknown")
                ? "partial"
                : "completed",
              completedAt: new Date().toISOString(),
              leaseUntil: 0,
              resultId: id,
            },
    );
  } catch {
    await updateRecord(
      system,
      pid,
      "scan_results",
      id,
      "read",
      true,
      "scan_partial_result_saved",
      (previous) => ({
        ...previous,
        status: "failed",
        observation,
        results,
        unknownItems: (job.requestedChecks as string[]).filter(
          (check) => !results.some((r) => r.key === check),
        ),
        engineVersion: "seqmo-diagnostics-3.0",
      }),
    );
    await updateRecord(
      system,
      pid,
      "scan_jobs",
      id,
      "read",
      true,
      "scan_failed",
      (previous) =>
        previous?.leaseToken !== token
          ? (previous ?? {})
          : {
              ...previous,
              status: "failed",
              error: "scan_execution_failed",
              leaseUntil: 0,
              resultId: id,
            },
    );
  }
}
export async function scheduledScans(pid: string) {
  const system = { system: true } as const;
  if (!(await featureEnabled(system, pid, "scans"))) return;
  const config = await record(system, pid, "config", "scans");
  if (config?.enabled && config.weekly)
    await queueScan(
      system,
      pid,
      "weekly-" + Math.floor(Date.now() / (7 * 86400000)),
      undefined,
      "scheduled",
    );
  for (const job of (await activeScanJobs(system, pid))
    .filter((job) => !isDetailedJob(job.requestedChecks as string[]))
    .slice(0, 1))
    await runScanJob(pid, job.id);
}

export async function cancelScan(
  principal: Principal,
  pid: string,
  id: string,
  expectedVersion: number,
  reason: string,
) {
  return updateRecord(
    principal,
    pid,
    "scan_jobs",
    id,
    "configure",
    true,
    "scan_cancelled",
    (previous) => {
      if (!previous) throw new AccessError(404, "not_found");
      if (previous.version !== expectedVersion)
        throw new AccessError(409, "stale_scan_version");
      if (previous.status !== "queued")
        throw new AccessError(409, "scan_already_running_or_finished");
      return {
        ...previous,
        status: "cancelled",
        cancelledBy: "system" in principal ? "system" : principal.uid,
        cancellationReason: reason,
      };
    },
  );
}
