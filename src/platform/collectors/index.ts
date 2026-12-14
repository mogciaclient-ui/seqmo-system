import { randomUUID } from "node:crypto";
import { z } from "zod";
import { AccessError } from "../../access.ts";
import {
  bindingFor,
  collectorCredential,
  type Binding,
  type Provider,
} from "./config.ts";
import { CollectorError, cloudReader } from "./transport.ts";
import {
  collectGcp,
  collectSupabase,
  collectVercel,
  collectGithub,
  type CollectionResult,
} from "./adapters.ts";
import {
  allRecords,
  contentHash,
  record,
  scopedProject,
  updateRecord,
} from "../repository.ts";
import { featureEnabled } from "../technologies.ts";
import { receiveInspection } from "../evidence.ts";
const adapters = {
  gcp: collectGcp,
  supabase: collectSupabase,
  vercel: collectVercel,
  github: collectGithub,
};
const system = { system: true } as const;
export async function runCollector(
  pid: string,
  id: string,
  options: {
    fetcher?: typeof fetch;
    credential?: (binding: Binding) => Promise<string>;
  } = {},
) {
  const project = await scopedProject(system, pid),
    integration = await record(system, pid, "integrations", id);
  if (!integration?.enabled || !integration.collectorProvider) return;
  const provider = z
    .enum(["gcp", "supabase", "vercel", "github"])
    .parse(integration.collectorProvider);
  if (
    !(await featureEnabled(
      system,
      pid,
      provider === "github" ? "source" : "cloud",
    ))
  )
    return;
  const binding = bindingFor(
    project.org,
    pid,
    provider,
    String(integration.targetId),
  );
  let claimed = false;
  const token = randomUUID(),
    now = Date.now();
  await updateRecord(
    system,
    pid,
    "integrations",
    id,
    "read",
    true,
    "collector_claimed",
    (previous) => {
      claimed = false;
      if (
        !previous?.enabled ||
        Number(previous.leaseUntil ?? 0) > now ||
        Number(previous.nextAttempt ?? 0) > now
      )
        return previous ?? {};
      claimed = true;
      return {
        ...previous,
        leaseToken: token,
        leaseUntil: now + 120000,
        lastAttempt: now,
        nextAttempt: now + Number(previous.intervalMinutes ?? 60) * 60000,
      };
    },
  );
  if (!claimed) return;
  try {
    const credential = await (options.credential ?? collectorCredential)(
      binding,
    );
    const output = await adapters[provider](
      binding,
      cloudReader(
        credential,
        options.fetcher,
        AbortSignal.timeout(90000),
        provider,
      ),
    );
    // Settings may have changed while an API request was in flight. Never let an old run overwrite a new configuration.
    const current = await record(system, pid, "integrations", id);
    if (
      !current?.enabled ||
      current.leaseToken !== token ||
      contentHash(
        bindingFor(project.org, pid, provider, String(current.targetId)),
      ) !== contentHash(binding) ||
      !(await featureEnabled(
        system,
        pid,
        provider === "github" ? "source" : "cloud",
      ))
    )
      return;
    const engine = `collector-${provider}-${contentHash(binding.targetId).slice(0, 16)}`;
    const previousChecks = (await allRecords(system, pid, "checks"))
      .filter((row) => row.engine === engine)
      .sort((a, b) => String(b.observedAt).localeCompare(String(a.observedAt)));
    if (!output.unknownRules.length) {
      const previousRules = [
        ...new Set(
          previousChecks.flatMap((row) =>
            Array.isArray(row.coveredRules)
              ? (row.coveredRules as string[])
              : [],
          ),
        ),
      ].filter((rule) =>
        output.completePrefixes.some((prefix) => rule.startsWith(prefix)),
      );
      if (new Set([...output.coveredRules, ...previousRules]).size > 500)
        output.unknownRules.push("historical_rule_budget");
      else output.coveredRules.push(...previousRules);
    }
    const kind = provider === "github" ? "source" : "cloud";
    if (output.coveredRules.length || output.unknownRules.length)
      await receiveInspection(pid, {
        requestId: randomUUID(),
        kind,
        environment: project.environment,
        engine,
        engineVersion: "1.0.0",
        observedAt: new Date().toISOString(),
        // Source API findings do not prove which commit is deployed; use the target only as a declared reference.
        deployment:
          provider === "github" ? "repository-alerts-not-deployment" : null,
        status: output.unknownRules.length
          ? "partial"
          : output.findings.length
            ? "failed"
            : "passed",
        coveredRules: [...new Set(output.coveredRules)],
        findings: output.findings,
      });
    if (output.backup && (await featureEnabled(system, pid, "backup")))
      await receiveInspection(pid, {
        requestId: randomUUID(),
        kind: "backup",
        environment: project.environment,
        engine: engine + "-backup",
        engineVersion: "1.0.0",
        observedAt: new Date().toISOString(),
        status: output.backup.partial
          ? "partial"
          : output.backup.findings.length ||
              !output.backup.lastSuccessfulBackupAt
            ? "failed"
            : "passed",
        coveredRules: output.backup.coveredRules,
        findings: output.backup.findings,
        lastSuccessfulBackupAt: output.backup.lastSuccessfulBackupAt,
      });
    await updateRecord(
      system,
      pid,
      "integrations",
      id,
      "read",
      true,
      "collector_completed",
      (previous) =>
        previous?.leaseToken !== token
          ? (previous ?? {})
          : {
              ...previous,
              leaseUntil: 0,
              status: output.unknownRules.length
                ? output.coveredRules.length
                  ? "partial"
                  : "unavailable"
                : "connected",
              lastSuccess: output.unknownRules.length
                ? (previous.lastSuccess ?? null)
                : new Date().toISOString(),
              lastResultAt: new Date().toISOString(),
              coveredRules: [...new Set(output.coveredRules)],
              unknownRules: output.unknownRules,
              diagnostics: output.diagnostics,
              findingCount: output.findings.length,
              nextAttempt: Math.max(
                Number(previous.nextAttempt ?? 0),
                Date.now() + (output.retryAfterMs ?? 0),
              ),
            },
    );
  } catch (error) {
    const code =
      error instanceof AccessError || error instanceof CollectorError
        ? error.code
        : "collector_failed";
    await updateRecord(
      system,
      pid,
      "integrations",
      id,
      "read",
      true,
      "collector_failed",
      (previous) =>
        previous?.leaseToken !== token
          ? (previous ?? {})
          : {
              ...previous,
              leaseUntil: 0,
              status: "unavailable",
              error: /^[a-z_]+$/.test(code) ? code : "collector_failed",
              failedAt: new Date().toISOString(),
              nextAttempt: Math.max(
                Number(previous.nextAttempt ?? 0),
                Date.now() +
                  (error instanceof CollectorError ? error.retryAfterMs : 0),
              ),
            },
    );
  }
}
export async function scheduledCollectors(pid: string) {
  const configured = (await allRecords(system, pid, "integrations"))
    .filter(
      (row) =>
        row.collectorProvider &&
        row.enabled &&
        Number(row.nextAttempt ?? 0) <= Date.now(),
    )
    .slice(0, 1);
  for (const integration of configured) await runCollector(pid, integration.id);
}
