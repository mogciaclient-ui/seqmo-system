import { officialSources, officialSourceStates } from "./intelligence.ts";
import {
  monitoringState,
  monitoringStates,
  monitoringMode,
  type MonitoringState,
} from "../monitoring-policy.ts";
import { monitoringSnapshot } from "../monitoring-snapshot.ts";
import {
  allRecords,
  record,
  records,
  scopedProject,
  type Principal,
} from "./repository.ts";
import { featureNames, type FeatureName } from "./monitoring-config.ts";
import { sharedRecords } from "./shared.ts";
export async function featureStatuses(
  principal: Principal,
  pid: string,
  now = Date.now(),
) {
  const project = await scopedProject(principal, pid),
    snapshot = monitoringSnapshot(project, now);
  const [settingsRecord, scans, integration, checks, sources, replay] =
    await Promise.all([
      record(principal, pid, "config", "monitoring_features"),
      record(principal, pid, "config", "scans"),
      records(principal, pid, "integrations"),
      allRecords(principal, pid, "checks"),
      officialSourceStates(),
      record(principal, pid, "config", "replay"),
    ]);
  const settings = settingsRecord?.settings as
    | Record<string, { enabled: boolean; paused: boolean }>
    | undefined;
  const output: Record<
    string,
    { state: MonitoringState; label: string; entitled: boolean }
  > = {};
  for (const name of featureNames) {
    let configured = false,
      at: string | null = null,
      failed = false,
      partial = false,
      freshnessMs = 86400000;
    let fallback: MonitoringState | null = null;
    if (name === "external") {
      configured = !!project.external_enabled;
      fallback = snapshot.features.external.state;
    }
    if (name === "internal") {
      configured = !!project.last_heartbeat;
      fallback = snapshot.features.internal.state;
    }
    if (name === "official") {
      configured = process.env.SEQMO_OFFICIAL_MONITORING === "true";
      const relevant = sources.filter((row) =>
        Object.hasOwn(officialSources, row.id),
      );
      at =
        relevant.length === Object.keys(officialSources).length
          ? relevant.map((row) => String(row.lastSuccessAt ?? "")).sort()[0]
          : null;
      failed = relevant.some((row) => row.status === "connection_error");
      partial =
        relevant.some((row) => row.status === "partial") ||
        relevant.length < Object.keys(officialSources).length;
      freshnessMs = 2 * 86400000;
    }
    if (name === "scans") {
      configured = scans?.enabled === true;
      const last = await record(principal, pid, "config", "last_scan");
      at = (last?.completedAt as string) ?? null;
      freshnessMs = 8 * 86400000;
      const result = last?.resultId
        ? await record(principal, pid, "scan_results", String(last.resultId))
        : undefined;
      partial = result?.status === "partial";
      failed = result?.status === "failed";
    }
    if (["dependencies", "source", "cloud", "backup"].includes(name)) {
      const observed = checks
        .filter((row) => row.kind === name)
        .sort((a, b) =>
          String(b.observedAt).localeCompare(String(a.observedAt)),
        )[0];
      const legacy =
        name === "dependencies"
          ? integration.find((row) => row.id === "dependencies")
          : name === "cloud"
            ? integration.find((row) => row.id === "cloudflare")
            : undefined;
      configured = !!observed || !!legacy;
      at =
        (observed?.observedAt as string) ??
        (legacy?.checkedAt as string) ??
        (legacy?.lastSuccess as string) ??
        null;
      failed =
        observed?.status === "unknown" || legacy?.status === "unavailable";
      partial = observed?.status === "partial";
      const collectors = integration.filter(row => row.collectorProvider && row.feature === name && row.enabled);
      if (collectors.length) {
        configured = true;
        failed = failed || collectors.some(row => row.status === "unavailable");
        partial = partial || collectors.some(row => row.status === "partial" || row.status === "waiting");
        const successes = collectors.map(row => typeof row.lastResultAt === "string" ? row.lastResultAt : "");
        at = successes.every(Boolean) ? successes.sort()[0] : null;
      }
      freshnessMs = name === "source" ? 8 * 86400000 : 2 * 86400000;
    }
    if (name === "protections")
      configured = settings?.protections?.enabled === true;
    if (name === "replay") configured = replay?.enabled === true;
    if (settings?.[name]?.enabled === false) {
      configured = false;
      fallback = null;
    }
    let state = monitoringState(
      project,
      {
        internal: !["external", "official", "scans"].includes(name),
        configured,
        observedAt: at,
        failed,
        partial,
        freshnessMs,
        paused: settings?.[name]?.paused,
      },
      now,
    );
    if (
      fallback &&
      !settings?.[name]?.paused &&
      settings?.[name]?.enabled !== false
    )
      state = fallback;
    output[name] = {
      state,
      label: monitoringStates[state],
      entitled:
        monitoringMode(project) === "total" ||
        ["external", "official", "scans"].includes(name),
    };
  }
  return output as Record<FeatureName, (typeof output)[string]>;
}
