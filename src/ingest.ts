import { featureEnabled } from "./platform/technologies.ts";
import { internalMonitoringAllowed } from "./monitoring-policy.ts";
import { isIP } from "node:net";
import { normalizeEvent, validIdentifier, type SecurityEvent } from "@seqmo/core";
import { cloudMode } from "./cloud/config.ts";
import { authenticateIngestion, publishEvents } from "./cloud/ingestion.ts";
import { enqueue, hashKey, store, type Project } from "./store.ts";

export class BodyError extends Error {
  readonly status: number;
  constructor(status: number) { super(status === 413 ? "body_too_large" : "invalid_json"); this.status = status; }
}

export async function readText(request: Request, limit = 131_072): Promise<string> {
  if (Number(request.headers.get("content-length")) > limit) throw new BodyError(413);
  if (!request.body) throw new BodyError(400);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel();
        throw new BodyError(413);
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  } catch (error) {
    throw error instanceof BodyError ? error : new BodyError(400);
  } finally {
    reader.releaseLock();
  }
}

export async function readJSON(request: Request, limit = 131_072): Promise<unknown> {
  try { return JSON.parse(await readText(request, limit)); } catch (error) { throw error instanceof BodyError ? error : new BodyError(400); }
}

export const errorResponse = (error: string, status: number) => Response.json({ error }, { status });

export async function ingest(request: Request, batch: boolean) {
  const key = request.headers.get("authorization")?.match(/^Bearer (sq_[\w-]{43})$/)?.[1];
  const projectId = request.headers.get("x-seqmo-project");
  if (!key || !validIdentifier(projectId)) return errorResponse("invalid_ingest_credentials", 401);
  const keyHash = hashKey(key);
  const db = cloudMode() ? null : store();
  const project = db ? db.prepare("SELECT org,environment,monitoring_mode,contract_status FROM projects WHERE id=? AND key_hash=?").get(projectId, keyHash) as Project | undefined : await authenticateIngestion(projectId, keyHash);
  if (!project || !internalMonitoringAllowed(project)) return errorResponse("invalid_ingest_credentials", 401);

  if (!await featureEnabled({ system: true }, projectId, "internal")) return errorResponse("monitoring_feature_not_available", 403);
  let payload: unknown;
  try { payload = await readJSON(request); } catch (error) {
    if (error instanceof BodyError) return errorResponse(error.message, error.status);
    throw error;
  }
  const inputs = batch ? (payload as { events?: unknown } | null)?.events : [payload];
  if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 50) return errorResponse("invalid_batch_size", 400);
  const receivedAt = new Date().toISOString();
  const events: SecurityEvent[] = [];
  for (const input of inputs) {
    const normalized = normalizeEvent(input);
    if (!normalized || !validIdentifier(input.id) || input.environment !== project.environment ||
        typeof input.timestamp !== "string" || !Number.isFinite(Date.parse(input.timestamp))) {
      return errorResponse("invalid_event", 400);
    }
    if (normalized.ip && !isIP(normalized.ip)) delete normalized.ip;
    events.push({
      ...normalized,
      id: input.id,
      organizationId: project.org,
      projectId,
      environment: project.environment,
      timestamp: new Date(input.timestamp).toISOString(),
      receivedAt,
    });
  }
  const result = db ? enqueue(db, projectId, keyHash, events) : await publishEvents(projectId, keyHash, events);
  if (!result) return errorResponse("invalid_ingest_credentials", 401);
  if ("limited" in result) return Response.json({ error: "rate_limited" }, { status: 429, headers: { "Retry-After": "60" } });
  return Response.json(result, { status: 202 });
}
