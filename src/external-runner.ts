import { createHash } from "node:crypto";
import type { SecurityEvent } from "@seqmo/core";
import type { Project } from "./store.ts";
import type { ExternalResult } from "./external-monitor.ts";
export const EXTERNAL_INTERVAL_MS = 300_000;
export function externalEvents(project: Project, result: ExternalResult): SecurityEvent[] {
  const actions: string[] = [];
  if (result.status === "unknown") actions.push("external_monitor_unavailable");
  if (result.status === "down") actions.push("uptime_failed");
  if (result.tlsExpiresAt && Date.parse(result.tlsExpiresAt) - Date.parse(result.checkedAt) <= 7 * 86_400_000) actions.push("certificate_expiring");
  const events: SecurityEvent[] = actions.map(action => ({
    id: createHash("sha256").update(`${project.id}/${result.checkedAt}/${action}`).digest("hex"),
    organizationId: project.org, projectId: project.id, environment: project.environment,
    timestamp: result.checkedAt, receivedAt: result.checkedAt, category: "system", action, result: "failure",
    resource: "external", metadata: { durationMs: result.responseMs, ...(result.httpStatus ? { status: result.httpStatus } : {}) },
  }));
  let previous: ExternalResult | undefined;
  try { previous = project.external_result ? JSON.parse(project.external_result) : undefined; } catch { /* No trusted baseline. */ }
  if (previous && result.status === "up") {
    const changed = [
      ...(previous.dns?.length && JSON.stringify(previous.dns) !== JSON.stringify(result.dns) ? ["dns"] : []),
      ...(previous.status === "up" && (JSON.stringify(previous.headers) !== JSON.stringify(result.headers) || (previous.headerFingerprint && result.headerFingerprint && previous.headerFingerprint !== result.headerFingerprint)) ? ["headers"] : []),
    ];
    for (const resource of changed) events.push({
      id: createHash("sha256").update(`${project.id}/${result.checkedAt}/${resource}`).digest("hex"),
      organizationId: project.org, projectId: project.id, environment: project.environment,
      timestamp: result.checkedAt, receivedAt: result.checkedAt, category: "configuration", action: "external_configuration_changed", result: "success", resource,
    });
  }
  // Keep a time-series of completed observations in event storage, separate from the current snapshot.
  events.push({ id: createHash("sha256").update(`${project.id}/${result.checkedAt}/observation`).digest("hex"),
    organizationId: project.org, projectId: project.id, environment: project.environment,
    timestamp: new Date(Date.parse(result.checkedAt) + result.responseMs).toISOString(), receivedAt: new Date(Date.parse(result.checkedAt) + result.responseMs).toISOString(), category: "system", action: "external_observation", result: result.status === "up" ? "success" : result.status === "down" ? "failure" : "unknown",
    resource: "external", metadata: { durationMs: result.responseMs, ...(result.httpStatus ? { status: result.httpStatus } : {}) },
  });
  return events;
}
