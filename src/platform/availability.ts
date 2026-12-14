import { monitoringSnapshot } from "../monitoring-snapshot.ts";
import { receiptStatus } from "../monitoring-status.ts";
import { record, scopedProject, updateRecord } from "./repository.ts";
export async function recordAvailability(pid: string) {
  const system = { system: true } as const;
  const project = await scopedProject(system, pid);
  let external: { checkedAt: string; status: string } | undefined;
  try { external = project.external_result ? JSON.parse(project.external_result) : undefined; } catch { /* Unknown. */ }
  const externalFresh = external && Date.now() - Date.parse(external.checkedAt) < 600_000;
  const states = { sdk: receiptStatus(project.last_heartbeat ?? null), external: !project.external_enabled ? "not_configured" : externalFresh ? external!.status : "unknown" };
  const snapshot = monitoringSnapshot(project);
  for (const [channel, status] of Object.entries(states)) {
    const previous = await record(system, pid, "availability", channel);
    if (previous?.status === status) continue;
    const now = new Date().toISOString();
    await updateRecord(system, pid, "availability", channel, "read", true, "monitoring_state_changed", row => ({
      channel, status, monitoringState: channel === "sdk" ? snapshot.features.internal.state : snapshot.features.external.state, since: now, history: [...(Array.isArray(row?.history) ? row.history : []), ...(row ? [{ status: row.status, from: row.since, to: now }] : [])].slice(-100),
      scope: channel === "sdk" ? "SDK接続確認の観測状態" : "外部HTTPS監視の観測状態",
    }));
  }
}
