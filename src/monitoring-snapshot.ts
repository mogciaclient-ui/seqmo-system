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

/** Connection evidence follows the contracted mode; external-only projects need no SDK. */
export function monitoringConnection(project: Project, now = Date.now()) {
  const snapshot = monitoringSnapshot(project, now);
  const external = snapshot.mode === "external";
  const feature = snapshot.features[external ? "external" : "internal"];
  const eligible = snapshot.contract === "active" && snapshot.mode !== null;
  let observedAt = external ? null : project.last_heartbeat ?? null;
  let responding = true;
  if (external && feature.state === "monitoring") {
    const result = JSON.parse(project.external_result!);
    observedAt = result.checkedAt;
    responding = result.status === "up";
  }
  const connected = eligible && feature.state === "monitoring" && responding;
  const unavailable = eligible && (feature.state === "connection_error" || (feature.state === "monitoring" && !responding));
  const label = feature.state === "paused" || feature.state === "out_of_scope"
    ? feature.label
    : external
      ? connected ? "外部応答を確認" : unavailable ? "外部監視の異常・接続状況を確認" : project.external_enabled ? "外部監視の結果待ち" : "外部監視が未設定"
      : connected ? "接続確認あり" : unavailable ? "監視不能・接続確認が途絶" : feature.state === "unknown" ? "情報不足" : "接続確認待ち";
  return { connected, unavailable, eligible, label, observedAt, source: external ? "external" as const : "internal" as const };
}
