import { z } from "zod";
import { contentHash } from "../repository.ts";
import { inspectionSchema } from "../evidence.ts";
import type { Binding } from "./config.ts";
import type { Reader } from "./transport.ts";
export type InspectionFinding = z.infer<
  typeof inspectionSchema
>["findings"][number];
export type CollectionResult = {
  retryAfterMs?: number;
  coveredRules: string[];
  findings: InspectionFinding[];
  unknownRules: string[];
  completePrefixes: string[];
  diagnostics: { rule: string; code: string }[];
  backup?: {
    coveredRules: string[];
    findings: InspectionFinding[];
    lastSuccessfulBackupAt: string | null;
    partial: boolean;
  };
};
const bindingsSchema = z.object({
  bindings: z
    .array(
      z.object({
        role: z.string(),
        members: z.array(z.string()).default([]),
        condition: z.unknown().optional(),
      }),
    )
    .default([]),
});
function result(): CollectionResult {
  return {
    coveredRules: [],
    findings: [],
    unknownRules: [],
    completePrefixes: [],
    diagnostics: [],
  };
}
function finding(
  rule: string,
  title: string,
  reference = "provider-api",
  confidence: "confirmed" | "estimated" = "confirmed",
): InspectionFinding {
  return {
    rule,
    title,
    reference: reference.replace(/[^\w./:#-]/g, "_").slice(0, 200),
    confidence,
    severity: "high",
    recommendation:
      "意図した公開範囲と最小権限を保守担当者が確認してください。設定の自動変更は行いません。",
  };
}
async function check(
  output: CollectionResult,
  rule: string,
  run: () => Promise<InspectionFinding[]>,
) {
  try {
    const found = await run();
    if (output.findings.length + found.length > 100)
      throw new Error("collector_result_budget_exceeded");
    output.coveredRules.push(rule, ...found.map((item) => item.rule));
    output.findings.push(...found);
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "retryAfterMs" in error &&
      typeof error.retryAfterMs === "number" &&
      Number.isFinite(error.retryAfterMs)
    )
      output.retryAfterMs = Math.max(
        output.retryAfterMs ?? 0,
        Math.min(86400000, Math.max(0, error.retryAfterMs)),
      );
    output.unknownRules.push(rule);
    output.diagnostics.push({
      rule,
      code:
        error &&
        typeof error === "object" &&
        "code" in error &&
        typeof error.code === "string" &&
        /^[a-z_]+$/.test(error.code)
          ? error.code
          : "collector_invalid_or_unavailable",
    });
  }
}
const publicMember = (member: string) =>
  ["allUsers", "allAuthenticatedUsers"].includes(member);
export async function collectGcp(
  binding: Binding,
  read: Reader,
): Promise<CollectionResult> {
  const output = result(),
    project = binding.targetId,
    resources = binding.resources;
  await check(output, "gcp:project:public-iam", async () => {
    const policy = bindingsSchema.parse(
      await read(
        `https://cloudresourcemanager.googleapis.com/v1/projects/${project}:getIamPolicy`,
        "POST",
        { options: { requestedPolicyVersion: 3 } },
      ),
    );
    return policy.bindings
      .filter((row) => row.members.some(publicMember))
      .map(() =>
        finding(
          "gcp:project:public-iam",
          "プロジェクトIAMに公開主体への権限付与があります",
        ),
      );
  });
  for (const bucket of resources.buckets) {
    const rule = "gcp:storage:" + contentHash(bucket).slice(0, 12) + ":public";
    await check(output, rule, async () => {
      const policy = bindingsSchema.parse(
        await read(
          `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bucket)}/iam?optionsRequestedPolicyVersion=3`,
        ),
      );
      return !resources.expectedPublic.includes("bucket:" + bucket) &&
        policy.bindings.some((row) => row.members.some(publicMember))
        ? [finding(rule, "Cloud Storageバケットに想定外の公開IAMがあります")]
        : [];
    });
  }
  for (const service of resources.runServices) {
    const rule = "gcp:run:" + contentHash(service).slice(0, 12) + ":public";
    await check(output, rule, async () => {
      const policy = bindingsSchema.parse(
        await read(`https://run.googleapis.com/v2/${service}:getIamPolicy`),
      );
      return !resources.expectedPublic.includes("run:" + service) &&
        policy.bindings.some(
          (row) =>
            row.role === "roles/run.invoker" && row.members.some(publicMember),
        )
        ? [finding(rule, "Cloud Runに想定外の公開呼び出し権限があります")]
        : [];
    });
  }
  if (resources.firebaseRules) {
    await check(output, "firebase:firestore:unconditional-rule", async () => {
      const release = z
        .object({
          rulesetName: z.string().regex(/^projects\/[\w-]+\/rulesets\/[\w-]+$/),
        })
        .parse(
          await read(
            `https://firebaserules.googleapis.com/v1/projects/${project}/releases/cloud.firestore`,
          ),
        );
      if (!release.rulesetName.startsWith(`projects/${project}/`))
        throw new Error("ruleset_scope_mismatch");
      const rules = z
        .object({
          source: z.object({
            files: z
              .array(z.object({ content: z.string().max(500000) }))
              .max(20),
          }),
        })
        .parse(
          await read(
            `https://firebaserules.googleapis.com/v1/${release.rulesetName}`,
          ),
        );
      const candidate = rules.source.files.some((file) =>
        /allow\s+[^;]+:\s*if\s+true\s*;/m.test(
          file.content.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, ""),
        ),
      );
      return candidate
        ? [
            finding(
              "firebase:firestore:unconditional-rule",
              "Firestore Rulesに無条件許可の記述候補があります",
              "firestore.rules",
              "estimated",
            ),
          ]
        : [];
    });
  }
  if (resources.databases.length) {
    const backup = {
      coveredRules: [] as string[],
      findings: [] as InspectionFinding[],
      lastSuccessfulBackupAt: null as string | null,
      partial: false,
    };
    for (const database of resources.databases) {
      const rule = "gcp:backup:" + contentHash(database).slice(0, 12);
      const before = output.unknownRules.length;
      await check(output, rule, async () => {
        const response = z
          .object({
            backupSchedules: z
              .array(
                z.object({
                  name: z.string(),
                  retention: z.string().optional(),
                }),
              )
              .default([]),
          })
          .parse(
            await read(
              `https://firestore.googleapis.com/v1/projects/${project}/databases/${encodeURIComponent(database)}/backupSchedules`,
            ),
          );
        const backups = z
          .object({
            backups: z
              .array(
                z.object({
                  database: z.string(),
                  snapshotTime: z.string(),
                  state: z.string(),
                }),
              )
              .default([]),
            nextPageToken: z.string().optional(),
            unreachable: z.array(z.string()).optional(),
          })
          .parse(
            await read(
              `https://firestore.googleapis.com/v1/projects/${project}/locations/${resources.backupLocation}/backups`,
            ),
          );
        if (backups.nextPageToken || backups.unreachable?.length)
          throw new Error("backup_pagination_incomplete");
        const successful = backups.backups
          .filter(
            (item) =>
              item.database === `projects/${project}/databases/${database}` &&
              item.state === "READY" &&
              Number.isFinite(Date.parse(item.snapshotTime)) &&
              Date.parse(item.snapshotTime) <= Date.now(),
          )
          .sort((a, b) => b.snapshotTime.localeCompare(a.snapshotTime));
        const latest = successful[0]?.snapshotTime ?? null;
        if (latest)
          backup.lastSuccessfulBackupAt =
            !backup.lastSuccessfulBackupAt ||
            latest < backup.lastSuccessfulBackupAt
              ? latest
              : backup.lastSuccessfulBackupAt;
        backup.coveredRules.push(rule);
        const stale = !latest || Date.now() - Date.parse(latest) > 2 * 86400000;
        if (!response.backupSchedules.length || stale)
          backup.findings.push(
            finding(
              rule,
              "Firestoreのバックアップ設定または成功記録の確認が必要です",
            ),
          );
        return [];
      });
      if (output.unknownRules.length !== before) backup.partial = true;
    }
    output.backup = backup;
  }
  return output;
}
export async function collectSupabase(
  binding: Binding,
  read: Reader,
): Promise<CollectionResult> {
  const output = result();
  await check(output, "supabase:security-advisors", async () => {
    const data = z
      .object({
        lints: z
          .array(
            z.object({
              name: z.string(),
              level: z.string(),
              cache_key: z.string().optional(),
            }),
          )
          .max(500),
      })
      .parse(
        await read(
          `https://api.supabase.com/v1/projects/${binding.targetId}/advisors/security`,
        ),
      );
    if (data.lints.some((lint) => lint.name === "advisor_check_unavailable"))
      throw new Error("advisor_check_unavailable");
    if (data.lints.length > 100)
      throw new Error("advisor_result_budget_exceeded");
    output.completePrefixes.push("supabase:advisor:");
    return data.lints
      .filter((lint) => ["ERROR", "WARN"].includes(lint.level.toUpperCase()))
      .slice(0, 100)
      .map((lint) => ({
        ...finding(
          "supabase:security-advisors",
          "Supabase Security Advisorに設定上の指摘があります",
          lint.name,
          "estimated",
        ),
        severity:
          lint.level.toUpperCase() === "ERROR"
            ? ("high" as const)
            : ("medium" as const),
      }));
  });
  // Stable per-advisor identities ensure a partial set cannot clear unrelated advisor findings.
  if (output.findings.length) {
    output.findings = output.findings.map((item) => ({
      ...item,
      rule: "supabase:advisor:" + contentHash(item.reference).slice(0, 20),
    }));
    output.coveredRules = [
      ...new Set(output.findings.map((item) => item.rule)),
    ];
  }
  return output;
}
export async function collectVercel(
  binding: Binding,
  read: Reader,
): Promise<CollectionResult> {
  const output = result(),
    suffix = binding.resources.teamId
      ? `?teamId=${encodeURIComponent(binding.resources.teamId)}`
      : "";
  await check(output, "vercel:project:protection", async () => {
    const project = z
      .object({
        id: z.string(),
        ssoProtection: z.unknown().nullable().optional(),
        passwordProtection: z.unknown().nullable().optional(),
      })
      .parse(
        await read(
          `https://api.vercel.com/v9/projects/${binding.targetId}${suffix}`,
        ),
      );
    if (project.id !== binding.targetId)
      throw new Error("project_scope_mismatch");
    // Lack of protection is a review candidate, not proof of data exposure.
    return !project.ssoProtection && !project.passwordProtection
      ? [
          finding(
            "vercel:project:protection",
            "Vercelのデプロイ保護設定を確認してください",
            "deployment-protection",
            "estimated",
          ),
        ]
      : [];
  });
  await check(output, "vercel:production:deployment", async () => {
    const params = new URLSearchParams({
      projectId: binding.targetId,
      target: "production",
      limit: "1",
      ...(binding.resources.teamId ? { teamId: binding.resources.teamId } : {}),
    });
    const response = z
      .object({
        deployments: z
          .array(
            z.object({
              projectId: z.string().optional(),
              readyState: z.string(),
              uid: z.string(),
            }),
          )
          .max(1),
      })
      .parse(await read(`https://api.vercel.com/v6/deployments?${params}`));
    if (!response.deployments.length)
      throw new Error("deployment_not_observed");
    if (
      response.deployments.some(
        (row) => row.projectId && row.projectId !== binding.targetId,
      )
    )
      throw new Error("deployment_scope_mismatch");
    return response.deployments[0].readyState === "ERROR"
      ? [
          finding(
            "vercel:production:deployment",
            "Vercelの本番デプロイ失敗を確認しました",
          ),
        ]
      : [];
  });
  return output;
}
export async function collectGithub(
  binding: Binding,
  read: Reader,
): Promise<CollectionResult> {
  const output = result();
  for (const [endpoint, label] of [
    ["code-scanning/alerts", "コードスキャン"],
    ["secret-scanning/alerts", "秘密情報検出"],
    ["dependabot/alerts", "依存関係"],
  ] as const) {
    const rule = "github:" + endpoint.split("/")[0];
    await check(output, rule, async () => {
      const rows = z
        .array(
          z
            .object({
              number: z.number().int().positive(),
              state: z.string(),
              rule: z
                .object({ security_severity_level: z.string().optional() })
                .passthrough()
                .optional(),
            })
            .passthrough(),
        )
        .max(100)
        .parse(
          await read(
            `https://api.github.com/repos/${binding.targetId}/${endpoint}?state=open&per_page=100`,
          ),
        );
      if (rows.length === 100)
        throw new Error("github_alert_pagination_incomplete");
      // Never retain provider messages, secret values, code snippets or locations.
      output.completePrefixes.push(rule + ":");
      return rows
        .filter((row) => row.state === "open")
        .map((row) =>
          finding(
            rule + ":" + row.number,
            `GitHub ${label}に未解決の指摘があります`,
            `alert:${row.number}`,
            "estimated",
          ),
        );
    });
  }
  return output;
}
