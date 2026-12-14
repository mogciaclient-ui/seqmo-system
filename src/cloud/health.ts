import { featureEnabled } from "../platform/technologies.ts";
import { collectOfficialInformation } from "../platform/intelligence.ts";
import { contractActive } from "../monitoring-policy.ts";
import { syncFirebaseAuth } from "./firebase-auth.ts";
import { randomUUID } from "node:crypto";
import { scheduledPlatform } from "../platform/scheduled.ts";
import { checkExternal } from "../external-monitor.ts";
import { externalEvents, EXTERNAL_INTERVAL_MS } from "../external-runner.ts";
import { FieldPath } from "@google-cloud/firestore";
import { firestore } from "./clients.ts";
import { projectFrom } from "./projects.ts";
import { lostHeartbeatEvent } from "../health.ts";
import { processEvents } from "./processing.ts";

async function checkProject(doc: FirebaseFirestore.QueryDocumentSnapshot, now: number) {
  if (!contractActive(projectFrom(doc))) return;
  await scheduledPlatform(doc.id);
  const event = lostHeartbeatEvent(projectFrom(doc), now);
  if (event && await featureEnabled({ system: true }, doc.id, "internal")) await processEvents([event]);
  if (doc.get("external_enabled") !== true || !await featureEnabled({ system: true }, doc.id, "external")) return;
  const claimTime = new Date().toISOString();
  const claimed = await firestore().runTransaction(async tx => {
    const current = await tx.get(doc.ref);
    const last = Date.parse(current.get("external_checked") ?? "");
    if (!contractActive(projectFrom(current)) || current.get("external_enabled") !== true || (Number.isFinite(last) && Date.now() - last < EXTERNAL_INTERVAL_MS)) return false;
    tx.update(doc.ref, { external_checked: claimTime });
    return true;
  });
  if (!claimed) return;
  const result = await checkExternal(doc.get("url"));
  await processEvents(externalEvents(projectFrom(doc), result));
  await firestore().runTransaction(async tx => {
    const current = await tx.get(doc.ref);
    if (current.get("external_checked") === claimTime) tx.update(doc.ref, { external_result: JSON.stringify(result) });
  });
}

export async function checkCloudHealth(now = Date.now()) {
  // Bound each invocation and continue from a persistent cursor instead of letting one large tenant list time out.
  const checkpoint = firestore().collection("runtimeHealth").doc("monitoringSweep");
  const token = randomUUID();
  const lease = await firestore().runTransaction(async tx => {
    const row = await tx.get(checkpoint);
    if (Number(row.get("leaseUntil") ?? 0) > Date.now()) return null;
    tx.set(checkpoint, { leaseToken: token, leaseUntil: Date.now() + 540_000 }, { merge: true });
    return { cursor: row.get("after") };
  });
  if (!lease) return 0;
  const cursor = lease.cursor;
  let query = firestore().collection("monitorProjects").orderBy(FieldPath.documentId()).limit(25);
  if (typeof cursor === "string" && cursor) query = query.startAfter(cursor);
  const page = await query.get();
  let failures = 0;
  const sweepStarted = Date.now();
  let processed = 0;
  try { await collectOfficialInformation(); } catch { failures++; }
  try { await syncFirebaseAuth(now); } catch { failures++; }
  for (let offset = 0; offset < page.size; offset += 5) {
    if (Date.now() - sweepStarted > 300_000) break;
    const results = await Promise.allSettled(page.docs.slice(offset, offset + 5).map(doc => checkProject(doc, now)));
    failures += results.filter(result => result.status === "rejected").length;
    processed = Math.min(offset + 5,page.size);
  }
  await checkpoint.set({ after: processed < page.size ? (processed ? page.docs[processed-1].id : cursor ?? null) : page.size === 25 ? page.docs.at(-1)!.id : null, deferred: page.size - processed, checkedAt: new Date().toISOString(), checked: processed, failures, leaseToken: token, leaseUntil: 0 });
  if (failures) throw new Error("monitoring_sweep_failed");
  return processed;
}
