import { featureEnabled } from "../../../src/platform/technologies";
import { internalMonitoringAllowed } from "../../../src/monitoring-policy";
import { authenticateIngestion } from "../../../src/cloud/ingestion";
import { cloudMode, serviceRole } from "../../../src/cloud/config";
import { store, hashKey } from "../../../src/store";
import { readJSON, errorResponse, BodyError } from "../../../src/ingest";
import { saveReplay } from "../../../src/platform/replay";
import { AccessError } from "../../../src/access";
import { record } from "../../../src/platform/repository";
async function authenticatedProject(request: Request): Promise<string | null> {
  if (cloudMode() && serviceRole() !== "ingestion") return null;
  const key = request.headers.get("authorization")?.match(/^Bearer (sq_[\w-]{43})$/)?.[1];
  const pid = request.headers.get("x-seqmo-project") ?? "";
  if (!key || !/^[\w-]{1,100}$/.test(pid)) return null;
  const hash = hashKey(key);
  const project = cloudMode() ? await authenticateIngestion(pid, hash) : store().prepare("SELECT id,monitoring_mode,contract_status FROM projects WHERE id=? AND key_hash=?").get(pid, hash);
  return project && internalMonitoringAllowed(project) && await featureEnabled({ system: true }, pid, "replay") ? pid : null;
}
export async function GET(request: Request) {
  const pid = await authenticatedProject(request);
  if (!pid) return errorResponse("unauthorized", 401);
  const config = await record({ system: true }, pid, "config", "replay");
  return Response.json({ enabled: config?.enabled === true, bufferMs: 60_000, maxBytes: 500_000 }, { headers: { "Cache-Control": "no-store" } });
}
export async function POST(request: Request) {
  const pid = await authenticatedProject(request);
  if (!pid) return errorResponse("unauthorized", 401);
  try {
    const data = await readJSON(request, 1_100_000);
    if (!data || typeof data !== "object" || Array.isArray(data)) return errorResponse("invalid_replay", 400);
    const replay = await saveReplay(pid, data);
    return Response.json({ id: replay.id }, { status: 202 });
  } catch (error) {
    if (error instanceof AccessError) return errorResponse(error.code, error.status);
    if (error instanceof BodyError) return errorResponse(error.message, error.status);
    throw error;
  }
}
