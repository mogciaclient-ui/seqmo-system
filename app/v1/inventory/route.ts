import { featureEnabled } from "../../../src/platform/technologies";
import { internalMonitoringAllowed } from "../../../src/monitoring-policy";
import { AccessError } from "../../../src/access";
import { z } from "zod";
import { authenticateIngestion } from "../../../src/cloud/ingestion";
import { cloudMode, serviceRole } from "../../../src/cloud/config";
import { hashKey, store } from "../../../src/store";
import { readJSON, errorResponse } from "../../../src/ingest";
import { updateRecord } from "../../../src/platform/repository";
export async function POST(request: Request) {
  if (cloudMode() && serviceRole() !== "ingestion") return errorResponse("not_found", 404);
  const key = request.headers.get("authorization")?.match(/^Bearer (sq_[\w-]{43})$/)?.[1];
  const pid = request.headers.get("x-seqmo-project") ?? "";
  if (!key || !/^[\w-]{1,100}$/.test(pid)) return errorResponse("unauthorized", 401);
  const project = cloudMode() ? await authenticateIngestion(pid, hashKey(key)) : store().prepare("SELECT id,monitoring_mode,contract_status FROM projects WHERE id=? AND key_hash=?").get(pid, hashKey(key));
  if (!project || !internalMonitoringAllowed(project)) return errorResponse("unauthorized", 401);
  if (!await featureEnabled({ system: true }, pid, "dependencies")) return errorResponse("monitoring_feature_not_available", 403);
  try {
    const data = z.object({ complete: z.boolean().default(false), deployment: z.string().regex(/^[\w.-]{1,100}$/).nullable().default(null), commit: z.string().regex(/^[a-f0-9]{40,64}$/).nullable().default(null), packages: z.array(z.object({ name: z.string().regex(/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/).max(150), version: z.string().regex(/^\d+\.\d+\.\d+[-+a-zA-Z0-9.]*$/).max(80) })).max(100) }).parse(await readJSON(request, 32768));
    await updateRecord({ system: true }, pid, "integrations", "dependencies", "read", true, "dependency_inventory_received", previous => ({ ...previous, packages: data.packages, complete: data.complete, deployment: data.deployment, commit: data.commit, status: "pending", lastScan: 0 }));
    return Response.json({ accepted: data.packages.length }, { status: 202 });
  } catch (error) { return errorResponse(error instanceof AccessError ? error.code : "invalid_inventory", error instanceof AccessError ? error.status : 400); }
}
