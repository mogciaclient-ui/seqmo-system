import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import { Timestamp } from "firebase-admin/firestore";
import type { SecurityEvent } from "@seqmo/core";
import { eventTopic, firestore } from "./clients.ts";
import { safeId } from "./organizations.ts";
import { projectFrom, projectRef } from "./projects.ts";

export async function authenticateIngestion(id: string, hash: string) {
  if (!safeId(id)) return undefined;
  const project = projectRef(id);
  const [row, secret] = await firestore().getAll(project, project.collection("private").doc("ingest"));
  return row.exists && internalMonitoringAllowed(projectFrom(row)) && secret.get("keyHash") === hash ? projectFrom(row) : undefined;
}

export async function publishEvents(projectId: string, hash: string, events: SecurityEvent[]) {
  const project = projectRef(projectId);
  const minute = Math.floor(Date.now() / 60_000);
  const quota = project.collection("ingestionQuota").doc(String(minute));
  const result = await firestore().runTransaction(async tx => {
    const [row, secret, feature] = await tx.getAll(project, project.collection("private").doc("ingest"), project.collection("platform_config").doc("monitoring_features"));
    if (!row.exists || !internalMonitoringAllowed(projectFrom(row)) || secret.get("keyHash") !== hash) return "unauthorized";
    const internal = feature.get("settings.internal");
    if (internal?.enabled === false || internal?.paused) return "unauthorized";
    const current = await tx.get(quota);
    const count = Number(current.get("count") ?? 0) + events.length;
    if (count > 600) return "limited";
    tx.set(quota, { count, expiresAt: Timestamp.fromMillis(Date.now() + 86_400_000) });
    return "ok";
  });
  if (result === "unauthorized") return null;
  if (result === "limited") return { limited: true } as const;
  await eventTopic().publishMessage({ json: { version: 1, events } });
  return { accepted: events.length };
}
