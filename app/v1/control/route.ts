import { internalMonitoringAllowed } from "../../../src/monitoring-policy";
import { authenticateIngestion } from "../../../src/cloud/ingestion";
import { cloudMode, serviceRole } from "../../../src/cloud/config";
import { hashKey, store } from "../../../src/store";
import { readJSON, errorResponse } from "../../../src/ingest";
import { controlCommands, acknowledgeControl } from "../../../src/platform/protection";
import { AccessError } from "../../../src/access";
import { z } from "zod";
const receipt = z.object({ id: z.string().uuid(), version: z.number().int().positive(), applied: z.boolean(), before: z.record(z.string().max(50), z.boolean()), after: z.record(z.string().max(50), z.boolean()) });
async function authenticateSdk(request: Request) {
  if (cloudMode() && serviceRole() !== "ingestion") return null;
  const key = request.headers.get("authorization")?.match(/^Bearer (sq_[\w-]{43})$/)?.[1];
  const pid = request.headers.get("x-seqmo-project") ?? "";
  if (!key || !/^[\w-]{1,100}$/.test(pid)) return null;
  const p = cloudMode() ? await authenticateIngestion(pid, hashKey(key)) : store().prepare("SELECT id,monitoring_mode,contract_status FROM projects WHERE id=? AND key_hash=?").get(pid, hashKey(key));
  return p && internalMonitoringAllowed(p) ? pid : null;
}
export async function GET(request: Request) {
  const pid = await authenticateSdk(request);
  if (!pid) return errorResponse("unauthorized", 401);
  return Response.json({ commands: await controlCommands(pid) }, { headers: { "Cache-Control": "no-store" } });
}
export async function POST(request: Request) {
  const pid = await authenticateSdk(request);
  if (!pid) return errorResponse("unauthorized", 401);
  try {
    const data = receipt.parse(await readJSON(request, 8192));
    await acknowledgeControl(pid, data.id, data.version, data.applied, data.before, data.after);
    return Response.json({ ok: true });
  } catch (error) { return errorResponse(error instanceof AccessError ? error.code : "invalid_receipt", error instanceof AccessError ? error.status : 400); }
}
