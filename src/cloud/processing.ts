import { externalActions } from "../monitoring-policy.ts";
import { monitoringEventAllowed } from "../monitoring-policy.ts";
import { projectFrom } from "./projects.ts";
import { deriveDetections, defaultDetection, type Policy } from "../platform/detection.ts";
import { Timestamp } from "@google-cloud/firestore";
import { normalizeEvent, validIdentifier, type SecurityEvent } from "@seqmo/core";
import { initialRules, type Issue } from "../store.ts";
import { insertEvents } from "./analytics.ts";
import { firestore } from "./clients.ts";
import { docKey, safeId } from "./organizations.ts";
import { projectRef } from "./projects.ts";

const windowMs = 300_000;
const receiptDays = 97;
type Recent = { id: string; at: string; counted: boolean };
type Claimed = { event: SecurityEvent; digest: string; key: string };

export function decodeEnvelope(data: unknown): SecurityEvent[] | null {
  if (!data || typeof data !== "object") return null;
  const { version, events } = data as { version: unknown; events: unknown };
  if (version !== 1 || !Array.isArray(events) || !events.length || events.length > 50) return null;
  const output: SecurityEvent[] = [];
  for (const item of events) {
    const normalized = normalizeEvent(item);
    if (!normalized || !validIdentifier(item.id) || typeof item.projectId !== "string" || !safeId(item.projectId) ||
        typeof item.organizationId !== "string" || !safeId(item.organizationId) || !validIdentifier(item.environment) ||
        typeof item.receivedAt !== "string" || typeof item.timestamp !== "string" ||
        !Number.isFinite(Date.parse(item.receivedAt)) || !Number.isFinite(Date.parse(item.timestamp))) return null;
    const first = output[0];
    if (first && (first.projectId !== item.projectId || first.organizationId !== item.organizationId ||
        first.environment !== item.environment)) return null;
    output.push({ ...normalized, id: item.id, projectId: item.projectId, organizationId: item.organizationId,
      environment: item.environment, receivedAt: new Date(item.receivedAt).toISOString(), timestamp: new Date(item.timestamp).toISOString() });
  }
  return output;
}

async function claim(events: SecurityEvent[]): Promise<Claimed[]> {
  const first = events[0];
  const ref = projectRef(first.projectId);
  const distinct = new Map<string, SecurityEvent>();
  for (const event of events) if (!distinct.has(event.id)) distinct.set(event.id, event);
  const unique = [...distinct.values()];
  const refs = unique.map(event => ref.collection("eventReceipts").doc(docKey(event.id)));
  return firestore().runTransaction(async tx => {
    const [project, feature, ...receipts] = await tx.getAll(ref, ref.collection("platform_config").doc("monitoring_features"), ...refs);
    if (project.get("org") !== first.organizationId || project.get("environment") !== first.environment) return [];
    const output: Claimed[] = [];
    for (const [index, event] of unique.entries()) {
      if (!monitoringEventAllowed(projectFrom(project), event.action)) continue;
      const setting = feature.get("settings." + (externalActions.has(event.action) ? "external" : "internal"));
      if (setting?.enabled === false || setting?.paused) continue;
      if (Date.now() - Date.parse(event.receivedAt) >= 90 * 86_400_000) continue;
      const { receivedAt, ...content } = event;
      const digest = docKey(JSON.stringify(content));
      const key = docKey(event.projectId + "/" + event.id);
      const receipt = receipts[index];
      if (receipt.get("done") || (receipt.exists && receipt.get("digest") !== digest)) continue;
      if (!receipt.exists) tx.create(refs[index], {
        digest, receivedAt, done: false, expiresAt: Timestamp.fromMillis(Date.parse(receivedAt) + receiptDays * 86_400_000),
      });
      output.push({ event: { ...event, receivedAt: receipt.get("receivedAt") ?? receivedAt }, digest, key });
    }
    const last = output.filter(record => !["monitoring_lost", "uptime_failed", "certificate_expiring", "external_observation", "external_configuration_changed", "external_monitor_unavailable"].includes(record.event.action)).reduce((latest, record) => record.event.receivedAt > latest ? record.event.receivedAt : latest,
      (project.get("last_seen") as string | null) ?? "");
    if (last && last !== project.get("last_seen")) tx.update(ref, { last_seen: last });
    return output;
  });
}

export function evaluateWindow(previous: Recent[], event: { id: string; receivedAt: string }, threshold: number) {
  const anchor = Math.max(Date.parse(event.receivedAt), ...previous.map(record => Date.parse(record.at)));
  const recent = [...previous, { id: event.id, at: event.receivedAt, counted: false }]
    .filter(record => Date.parse(record.at) >= anchor - windowMs).sort((a, b) => a.at.localeCompare(b.at)).slice(-500);
  const additions = recent.length >= threshold ? recent.filter(record => !record.counted) : [];
  return { recent: additions.length ? recent.map(record => ({ ...record, counted: true })) : recent, additions };
}

async function complete({ event, digest }: Claimed) {
  const project = projectRef(event.projectId);
  const receipt = project.collection("eventReceipts").doc(docKey(event.id));
  const rule = initialRules.find(candidate => candidate.category === event.category && candidate.action === event.action && candidate.result === event.result);
  const scope = rule ? event[rule.scope] ?? (rule.scope === "ip" ? "" : "unknown") : "";
  await firestore().runTransaction(async tx => {
    const saved = await tx.get(receipt);
    if (!saved.exists || saved.get("done") || saved.get("digest") !== digest) return;
    if (rule && scope) {
      const id = docKey(rule.id + "/" + scope);
      const bucket = project.collection("detectionWindows").doc(id);
      const issue = project.collection("issues").doc(id);
      const [config, snapshot, prior, email] = await tx.getAll(
        project.collection("detectionRules").doc(rule.id), bucket, issue, project.collection("settings").doc("email"),
      );
      const addedRule = !["AUTH-001", "API-002", "PERM-001", "CONF-001"].includes(rule.id);
      const threshold = Number(config.exists ? config.get("threshold") : addedRule ? rule.threshold : 0);
      if ((config.exists ? config.get("enabled") : addedRule) && threshold >= 1 && threshold <= 500) {
        const { recent, additions } = evaluateWindow(snapshot.get("recent") ?? [], event, threshold);
        tx.set(bucket, { recent, expiresAt: Timestamp.fromMillis(Date.now() + 86_400_000) });
        if (additions.length) {
          const previous = prior.data() as (Issue & { evidenceIds: string[]; lastAlertAt?: string }) | undefined;
          const status = previous?.status;
          const last = recent.at(-1)!.at;
          const notify = status !== "Ignored" && (!previous?.lastAlertAt || Date.parse(last) - Date.parse(previous.lastAlertAt) >= 900_000);
          tx.set(issue, {
            rule: rule.id, title: rule.title, severity: rule.severity, scope,
            first_seen: previous?.first_seen ?? recent[0].at,
            last_seen: previous && previous.last_seen > last ? previous.last_seen : last,
            status: !status || status === "Resolved" || status === "Verified" ? "New" : status,
            assignee: previous?.assignee ?? null, count: (previous?.count ?? 0) + additions.length,
            evidenceIds: [...(previous?.evidenceIds ?? []), ...additions.map(record => record.id)].slice(-100),
            lastAlertAt: notify ? last : previous?.lastAlertAt ?? null,
          });
          if (notify) {
            const alert = project.collection("alerts").doc(docKey(id + "/" + event.id));
            const recipient = email.get("recipient") as string | undefined;
            const sender = process.env.SEQMO_EMAIL_FROM;
            const origin = URL.parse(process.env.SEQMO_DASHBOARD_ORIGIN ?? "");
            tx.create(alert, { issue: id, title: rule.title, severity: rule.severity, created: last,
              read_at: null, email_status: recipient && sender && origin && process.env.SEQMO_RESEND_API_KEY ? "pending" : null });
            if (recipient && sender && origin && process.env.SEQMO_RESEND_API_KEY) {
              const link = new URL("/", origin);
              link.search = new URLSearchParams({ org: event.organizationId, view: "issues", project: event.projectId, issue: id }).toString();
              tx.create(firestore().collection("emailOutbox").doc(docKey(event.projectId + "/" + alert.id)), {
                project: event.projectId, alert: alert.id, recipient, sender, subject: `[seQmo] ${rule.title}`,
                body: `ルール: ${rule.id}\n重要度: ${rule.severity}\n詳細: ${link}`,
                created: Date.now(), nextAttempt: Date.now(), attempts: 0,
              });
            }
          }
        }
      }
    }
    // Heartbeat only advances after durable event storage and successful processing.
    if (event.category === "system" && event.action === "sdk_heartbeat" && event.result === "success") {
      const previous = await tx.get(project);
      if (!previous.get("last_heartbeat") || previous.get("last_heartbeat") < event.receivedAt) tx.update(project, { last_heartbeat: event.receivedAt });
    }
    tx.update(receipt, { done: true });
  });
}

export async function processEvents(events: SecurityEvent[], append = insertEvents) {
  if (!events.length) return;
  const configRef = projectRef(events[0].projectId);
  const [policies, settings] = await Promise.all([configRef.collection("platform_policies").limit(100).get(), configRef.collection("platform_config").doc("detection").get()]);
  const expanded = events.flatMap(event => [event, ...deriveDetections(event, policies.docs.map(doc => doc.data()) as Policy[], { ...defaultDetection, ...settings.data() })]);
  const claimed = await claim(expanded);
  if (!claimed.length) return;
  await append(claimed.map(entry => entry.event), claimed.map(entry => entry.key));
  for (const entry of claimed) await complete(entry);
}
