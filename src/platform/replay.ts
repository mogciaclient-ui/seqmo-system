import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import { createHash } from "node:crypto";
import { AccessError } from "../access.ts";
import { putBlob, getBlob } from "./blobs.ts";
import { scopedProject, record, newId, updateRecord, type Principal } from "./repository.ts";
import { validIdentifier } from "@seqmo/core";

// Defense in depth: discard links, attributes, input values, custom events and embedded resources before storage.
export function sanitizeReplay(input: unknown): { type: number; timestamp: number; data: unknown }[] {
  if (!Array.isArray(input) || !input.length || input.length > 2000) throw new AccessError(400, "invalid_replay");
  let nodes = 0;
  function clean(value: unknown, key = "", depth = 0): unknown {
    if (++nodes > 80_000 || depth > 100) throw new AccessError(413, "replay_too_complex");
    if (["textContent", "text", "value", "url", "href", "src", "baseHref", "cssText"].includes(key)) return "***";
    if (key === "attributes") return {}; // No private data hidden in DOM attributes.
    if (key === "tagName" && ["script", "iframe", "object", "embed"].includes(String(value))) return "div";
    if (Array.isArray(value)) return value.map(item => clean(item, "", depth + 1));
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).filter(([name]) => !["password", "token", "cookie", "headers", "payload"].includes(name.toLowerCase())).map(([name, item]) => [name, clean(item, name, depth + 1)]));
    if (typeof value === "string") return key === "tagName" && /^[a-z][a-z0-9-]{0,30}$/i.test(value) ? value : "***";
    return typeof value === "number" || typeof value === "boolean" || value === null ? value : null;
  }
  const events = input.filter(item => item && [2, 3, 4].includes(item.type) && Number.isFinite(item.timestamp)).map(item => ({ type: Number(item.type), timestamp: Number(item.timestamp), data: clean(item.data) }));
  if (!events.some(event => event.type === 2)) throw new AccessError(400, "full_snapshot_required");
  return events.sort((a, b) => a.timestamp - b.timestamp);
}
export async function saveReplay(pid: string, data: { sessionId?: unknown; actorId?: unknown; events?: unknown }) {
  const principal = { system: true } as const;
  const project = await scopedProject(principal, pid);
  if (!internalMonitoringAllowed(project)) throw new AccessError(403, "internal_monitoring_not_available");
  const config = await record(principal, pid, "config", "replay");
  if (!config?.enabled) throw new AccessError(409, "replay_not_enabled");
  if (!validIdentifier(data.sessionId)) throw new AccessError(400, "invalid_session");
  const events = sanitizeReplay(data.events);
  const id = createHash("sha256").update(data.sessionId + JSON.stringify(events)).digest("hex");
  const existing = await record(principal, pid, "replays", id);
  if (existing) return existing;
  const minute = `replay-${Math.floor(Date.now() / 60_000)}`;
  await updateRecord(principal, pid, "usage", minute, "read", true, "replay_upload_reserved", previous => {
    const count = Number(previous?.count ?? 0);
    if (count >= 10) throw new AccessError(429, "replay_rate_limited");
    return { count: count + 1, expiresAt: new Date(Date.now() + 86_400_000).toISOString() };
  });
  const key = `${project.org}/${pid}/${id}.json`;
  const duration = events.at(-1)!.timestamp - events[0].timestamp;
  if (duration > 300_000 || duration < 0) throw new AccessError(400, "invalid_duration");
  const encoded = JSON.stringify(events);
  await updateRecord(principal, pid, "usage", `replay-day-${new Date().toISOString().slice(0,10)}`, "read", true, "replay_storage_reserved", previous => {
    const bytes = Number(previous?.bytes ?? 0) + Buffer.byteLength(encoded);
    if (bytes > 50_000_000) throw new AccessError(429, "replay_daily_limit");
    return { bytes, expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString() };
  });
  const expiresAt = new Date(Date.now() + Number(config.retentionDays ?? 7) * 86_400_000).toISOString();
  await putBlob(key, encoded, expiresAt);
  return updateRecord(principal, pid, "replays", id, "read", true, "replay_saved", () => ({ sessionId: data.sessionId, actorId: validIdentifier(data.actorId) ? data.actorId : null,
    key, duration, eventCount: events.length, errorOffset: duration, expiresAt }));
}
export async function readReplay(principal: Principal, pid: string, id: string) {
  const replay = await record(principal, pid, "replays", id, true);
  if (!replay || Date.parse(String(replay.expiresAt)) <= Date.now()) throw new AccessError(404, "not_found");
  await updateRecord(principal, pid, "replays", id, "read", true, "replay_viewed", previous => ({ ...previous, views: Number(previous?.views ?? 0) + 1 }));
  return JSON.parse(await getBlob(String(replay.key)));
}
