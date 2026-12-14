/** Shared contract policy. Missing fields are legacy total projects, never new defaults. */
export type MonitoringMode = "external" | "total";
export type ContractStatus = "active" | "paused" | "ended";
export type MonitoringPolicy = { monitoring_mode?: string; contract_status?: string };
export const monitoringStates = {
  monitoring: "監視中", unconfigured: "未設定", connection_error: "接続異常",
  partial: "一部監視", unknown: "未確認", out_of_scope: "対象外", paused: "一時停止",
} as const;
export type MonitoringState = keyof typeof monitoringStates;
export function monitoringMode(project: MonitoringPolicy): MonitoringMode | null {
  return project.monitoring_mode === undefined ? "total" :
    project.monitoring_mode === "external" || project.monitoring_mode === "total" ? project.monitoring_mode : null;
}
export function contractActive(project: MonitoringPolicy) {
  return project.contract_status === undefined || project.contract_status === "active";
}
export function internalMonitoringAllowed(project: MonitoringPolicy) {
  return monitoringMode(project) === "total" && contractActive(project);
}
export function monitoringState(project: MonitoringPolicy, evidence: {
  internal?: boolean; configured: boolean; paused?: boolean; failed?: boolean;
  observedAt?: string | null; partial?: boolean; freshnessMs: number;
}, now = Date.now()): MonitoringState {
  if (!monitoringMode(project) || (evidence.internal && monitoringMode(project) !== "total") || project.contract_status === "ended") return "out_of_scope";
  if (project.contract_status !== undefined && !["active", "paused", "ended"].includes(project.contract_status)) return "unknown";
  if (!contractActive(project) || evidence.paused) return "paused";
  if (!evidence.configured) return "unconfigured";
  if (evidence.failed) return "connection_error";
  const at = Date.parse(evidence.observedAt ?? "");
  if (!Number.isFinite(now) || !Number.isFinite(at) || at > now || !Number.isFinite(evidence.freshnessMs) || evidence.freshnessMs <= 0) return "unknown";
  if (now - at >= evidence.freshnessMs) return "connection_error";
  return evidence.partial ? "partial" : "monitoring";
}

export const externalActions = new Set(["uptime_failed", "certificate_expiring", "external_observation", "external_configuration_changed", "external_monitor_unavailable"]);
export function monitoringEventAllowed(project: MonitoringPolicy, action: string) {
  return contractActive(project) && (internalMonitoringAllowed(project) || (monitoringMode(project) === "external" && externalActions.has(action)));
}
