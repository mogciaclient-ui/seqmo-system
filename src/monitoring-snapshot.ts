import { monitoringMode, monitoringState, monitoringStates } from "./monitoring-policy.ts";
import type { Project } from "./store.ts";
/** A scheduler claim is not an observation. Only completed result timestamps count. */
export function monitoringSnapshot(project: Project, now = Date.now()) {
  let observedAt: string | null = null;
  let failed = false;
  try {
    const result: unknown = JSON.parse(project.external_result ?? "null");
    if (result && typeof result === "object" && "status" in result && "checkedAt" in result) {
      const row = result as { status: unknown; checkedAt: unknown };
      observedAt = typeof row.checkedAt === "string" ? row.checkedAt : null;
      failed = !["up", "down"].includes(String(row.status));
    }
  } catch { failed = true; }
  const external = monitoringState(project, { configured: !!project.external_enabled, observedAt, failed, freshnessMs: 600_000 }, now);
  const internal = monitoringState(project, { internal: true, configured: !!project.last_heartbeat, observedAt: project.last_heartbeat, freshnessMs: 900_000 }, now);
  return { mode: monitoringMode(project), contract: project.contract_status ?? "active", features: {
    external: { state: external, label: monitoringStates[external] }, internal: { state: internal, label: monitoringStates[internal] },
  } };
}
