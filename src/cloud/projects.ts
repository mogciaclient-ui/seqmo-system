import { type MonitoringMode } from "../monitoring-policy.ts";
import { randomBytes, randomUUID } from "node:crypto";
import { Timestamp } from "@google-cloud/firestore";
import { AccessError, type Access, type Capability } from "../access.ts";
import { hashKey, initialRules, type Issue, type Project } from "../store.ts";
import { firestore } from "./clients.ts";
import { auditRef, authorizeTransaction, orgRef, safeId } from "./organizations.ts";

import { notificationConfigSchema } from "../platform/notification-config.ts";

export const projectRef = (id: string) => firestore().collection("monitorProjects").doc(id);
export const projectFrom = (row: FirebaseFirestore.DocumentSnapshot): Project => ({
  monitoring_mode: row.get("monitoring_mode") === undefined ? "total" : row.get("monitoring_mode"), contract_status: row.get("contract_status") === undefined ? "active" : row.get("contract_status"),
  policy_version: row.get("policy_version") ?? 0,
  id: row.id, org: row.get("org"), name: row.get("name"), url: row.get("url"),
  environment: row.get("environment"), last_seen: row.get("last_seen") ?? null, last_heartbeat: row.get("last_heartbeat") ?? null,
  external_enabled: row.get("external_enabled") === true, external_checked: row.get("external_checked") ?? null, external_result: row.get("external_result") ?? null,
});

export async function getProject(org: string, id: string) {
  if (!safeId(id)) return undefined;
  const doc = await projectRef(id).get();
  return doc.get("org") === org ? projectFrom(doc) : undefined;
}

export async function listProjects(org: string) {
  const docs = await firestore().collection("monitorProjects").where("org", "==", org).get();
  return docs.docs.map(projectFrom).sort((a, b) => a.name.localeCompare(b.name));
}

export const newKey = () => "sq_" + randomBytes(32).toString("base64url");

export async function addProject(access: Access, name: string, url: string, environment: string, mode: MonitoringMode = "total") {
  const id = randomUUID();
  const key = newKey();
  const project = projectRef(id);
  await firestore().runTransaction(async tx => {
    await authorizeTransaction(tx, access, "configure", true);
    const defaults = await tx.get(orgRef(access.org).collection("platform_config").doc("notifications"));
    const notifications = defaults.exists ? notificationConfigSchema.parse(defaults.data()) : undefined;
    tx.create(project, { org: access.org, name, url, environment, monitoring_mode: mode, contract_status: "active", last_seen: null, last_heartbeat: null });
    if (notifications) {
      const now = new Date().toISOString();
      tx.create(project.collection("platform_config").doc("notifications"), { ...notifications, id: "notifications", version: 1, createdAt: now, updatedAt: now, inheritedFromOrganization: true });
    }
    tx.create(project.collection("private").doc("ingest"), { keyHash: mode === "total" ? hashKey(key) : null });
    for (const rule of initialRules) {
      tx.create(project.collection("detectionRules").doc(rule.id), { enabled: true, threshold: rule.threshold });
    }
    tx.create(auditRef(access.org), { actor: access.uid, project: id, action: "project_created", created: Timestamp.now() });
  });
  return { id, key: mode === "total" ? key : null };
}

type Change = { collection: string; target: string; fields: Record<string, unknown>; action: string; create?: boolean;
  capability: Capability; onlyUnread?: boolean };

export async function changeProject(access: Access, id: string, change: Change) {
  if (!safeId(id) || !safeId(change.target)) throw new AccessError(404, "not_found");
  const project = projectRef(id);
  await firestore().runTransaction(async tx => {
    await authorizeTransaction(tx, access, change.capability, ["private", "detectionRules"].includes(change.collection), id);
    const row = await tx.get(project);
    if (row.get("org") !== access.org) throw new AccessError(404, "not_found");
    const target = project.collection(change.collection).doc(change.target);
    const previous = await tx.get(target);
    if (!change.create && !previous.exists) throw new AccessError(404, "not_found");
    if (change.onlyUnread && previous.get("read_at")) return;
    tx.set(target, change.fields, { merge: true });
    tx.create(auditRef(access.org), {
      actor: access.uid, project: id, action: change.action,
      target: change.target, created: Timestamp.now(),
    });
  });
}

export async function readIssue(id: string, issueId: string) {
  if (!safeId(issueId)) return undefined;
  const row = await projectRef(id).collection("issues").doc(issueId).get();
  return row.exists ? { ...row.data(), id: row.id } as Issue : undefined;
}

export async function listIssues(id: string, since: string, options: { status?: string; severity?: string; limit: number }) {
  let query = projectRef(id).collection("issues").where("last_seen", ">=", since);
  if (options.status) query = query.where("status", "==", options.status);
  if (options.severity) query = query.where("severity", "==", options.severity);
  return (await query.orderBy("last_seen", "desc").limit(options.limit).get()).docs
    .map(row => ({ ...row.data(), id: row.id }) as Issue);
}

export async function issueTotals(id: string) {
  const query = projectRef(id).collection("issues").where("status", "in", ["New", "Acknowledged", "Investigating", "In Progress"]);
  const [all, critical] = await Promise.all([query.count().get(), query.where("severity", "==", "critical").count().get()]);
  return { open: all.data().count, critical: critical.data().count };
}

export async function listAlerts(id: string, since: string) {
  const snapshot = await projectRef(id).collection("alerts").where("created", ">=", since).orderBy("created", "desc").limit(100).get();
  return snapshot.docs.map(row => ({ ...row.data(), id: row.id }) as Record<string, unknown>);
}

export async function listRules(id: string) {
  const snapshot = await projectRef(id).collection("detectionRules").get();
  const saved = new Map(snapshot.docs.map(row => [row.id, { ...row.data(), id: row.id } as Record<string, unknown>]));
  return initialRules.map(rule => saved.get(rule.id) ?? { id: rule.id, enabled: !["AUTH-001", "API-002", "PERM-001", "CONF-001"].includes(rule.id), threshold: rule.threshold });
}

export async function setMonitoring(access: Access, id: string, enabled: boolean) {
  if (!safeId(id)) throw new AccessError(404, "not_found");
  await firestore().runTransaction(async tx => {
    await authorizeTransaction(tx, access, "configure", true, id);
    const ref = projectRef(id);
    const current = await tx.get(ref);
    if (current.get("org") !== access.org) throw new AccessError(404, "not_found");
    tx.update(ref, { external_enabled: enabled });
    tx.create(auditRef(access.org), { actor: access.uid, project: id, action: "external_monitoring_changed", enabled, created: Timestamp.now() });
  });
}
