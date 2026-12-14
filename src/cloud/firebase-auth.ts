import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import { projectFrom, projectRef } from "./projects.ts";
import { isIP } from "node:net";
import { createHash } from "node:crypto";
import { GoogleAuth } from "google-auth-library";
import { z } from "zod";
import type { SecurityEvent } from "@seqmo/core";
import { firestore } from "./clients.ts";
import { processEvents } from "./processing.ts";

const sourceSchema = z.object({
  sourceProject: z.string().regex(/^[a-z][a-z0-9-]{4,61}[a-z0-9]$/),
  view: z.string(), organizationId: z.string().regex(/^[\w-]{1,100}$/),
  projectId: z.string().regex(/^[\w-]{1,100}$/), environment: z.string().regex(/^[\w.-]{1,100}$/),
}).refine(s => new RegExp(`^projects/${s.sourceProject}/locations/[a-z0-9-]+/buckets/[\\w-]+/views/[\\w-]+$`).test(s.view));
export type AuthSource = z.infer<typeof sourceSchema>;
export function authSources(value = process.env.SEQMO_FIREBASE_AUTH_SOURCES ?? "[]") {
  return z.array(sourceSchema).max(10).parse(JSON.parse(value));
}
const method = "google.cloud.identitytoolkit.v1.AuthenticationService.SignInWithPassword";
// Raw requests are never persisted, forwarded, or used to identify a person.
export function failedAuthEvent(raw: unknown, source: AuthSource, now = Date.now()): SecurityEvent | null {
  if (!raw || typeof raw !== "object") return null;
  const entry = raw as { logName?: string; insertId?: string; timestamp?: string; jsonPayload?: { methodName?: string; status?: { code?: number; message?: string }; requestMetadata?: { callerIp?: string } } };
  const payload = entry.jsonPayload;
  if (entry.logName !== `projects/${source.sourceProject}/logs/identitytoolkit.googleapis.com%2Frequests` || payload?.methodName !== method ||
      typeof payload.status?.code !== "number" || payload.status.code === 0 || !entry.insertId || !entry.timestamp || !Number.isFinite(Date.parse(entry.timestamp)) || Date.parse(entry.timestamp) > now + 60_000) return null;
  const id = createHash("sha256").update(`${source.sourceProject}/${entry.insertId}/${entry.timestamp}`).digest("hex");
  return { id, timestamp: new Date(entry.timestamp).toISOString(), receivedAt: new Date(now).toISOString(),
    organizationId: source.organizationId, projectId: source.projectId, environment: source.environment,
    ...(typeof payload.requestMetadata?.callerIp === "string" && isIP(payload.requestMetadata.callerIp) ? { ip: payload.requestMetadata.callerIp } : {}),
    category: "authentication", action: "login_failed", result: "failure", severity: "low",
    metadata: { reason: payload.status.code === 8 ? "rate_limited" : payload.status.code === 13 ? "internal_error" : "invalid_credentials" } };
}
const auth = new GoogleAuth({ scopes: ["https://www.googleapis.com/auth/logging.read"] });
export async function syncFirebaseAuth(now = Date.now()) {
  let total = 0;
  for (const source of authSources()) {
    const project = await projectRef(source.projectId).get();
    if (!project.exists || project.get("org") !== source.organizationId || project.get("environment") !== source.environment || !internalMonitoringAllowed(projectFrom(project))) continue;
    const ref = firestore().collection("runtimeHealth").doc("firebaseAuth-" + source.projectId);
    const row = await ref.get();
    // A fixed query window and persistent page token allow backlogs to span invocations.
    const from = String(row.get("windowFrom") ?? new Date(Number(row.get("through") ?? now - 86_400_000) - 300_000).toISOString());
    const until = String(row.get("windowUntil") ?? new Date(now - 30_000).toISOString());
    let pageToken: string | undefined = row.get("pageToken") || undefined;
    const client = await auth.getClient();
    try {
      for (let page = 0; page < 5; page++) {
        const response = await client.request<{ entries?: unknown[]; nextPageToken?: string }>({
          url: "https://logging.googleapis.com/v2/entries:list", method: "POST", timeout: 30_000,
          data: { resourceNames: [source.view], filter: `logName="projects/${source.sourceProject}/logs/identitytoolkit.googleapis.com%2Frequests" AND jsonPayload.methodName="${method}" AND jsonPayload.status.code>0 AND receiveTimestamp>="${from}" AND receiveTimestamp<="${until}"`,
            orderBy: "timestamp asc", pageSize: 50, ...(pageToken ? { pageToken } : {}) },
        });
        const events = (response.data.entries ?? []).flatMap(entry => { const event = failedAuthEvent(entry, source, now); return event ? [event] : []; });
        await processEvents(events);
        total += events.length;
        pageToken = response.data.nextPageToken;
        await ref.set({ sourceProject: source.sourceProject, projectId: source.projectId, status: "connected", checkedAt: new Date(now).toISOString(),
          through: pageToken ? (row.get("through") ?? now - 86_400_000) : Date.parse(until),
          pageToken: pageToken ?? null, windowFrom: pageToken ? from : null, windowUntil: pageToken ? until : null }, { merge: true });
        if (!pageToken) break;
      }
    } catch {
      await ref.set({ status: "unavailable", failedAt: new Date(now).toISOString() }, { merge: true });
      throw new Error("firebase_auth_sync_failed"); // Never expose raw provider requests or log payloads.
    }
  }
  return total;
}
