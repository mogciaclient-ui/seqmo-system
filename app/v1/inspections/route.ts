import { z } from "zod";
import { authenticateIngestion } from "../../../src/cloud/ingestion";
import { cloudMode, serviceRole } from "../../../src/cloud/config";
import { store, hashKey } from "../../../src/store";
import { internalMonitoringAllowed } from "../../../src/monitoring-policy";
import { readJSON, BodyError, errorResponse } from "../../../src/ingest";
import { AccessError } from "../../../src/access";
import { receiveInspection } from "../../../src/platform/evidence";
export async function POST(request: Request) {
  if (cloudMode() && serviceRole() !== "ingestion")
    return errorResponse("not_found", 404);
  const key = request.headers
      .get("authorization")
      ?.match(/^Bearer (sq_[\w-]{43})$/)?.[1],
    pid = request.headers.get("x-seqmo-project") ?? "";
  if (!key || !/^[\w-]{1,100}$/.test(pid))
    return errorResponse("unauthorized", 401);
  const project = cloudMode()
    ? await authenticateIngestion(pid, hashKey(key))
    : store()
        .prepare(
          "SELECT monitoring_mode,contract_status FROM projects WHERE id=? AND key_hash=?",
        )
        .get(pid, hashKey(key));
  if (!project || !internalMonitoringAllowed(project))
    return errorResponse("unauthorized", 401);
  try {
    const result = await receiveInspection(
      pid,
      await readJSON(request, 131072),
    );
    return Response.json({ id: result.id }, { status: 202 });
  } catch (error) {
    return errorResponse(
      error instanceof AccessError
        ? error.code
        : error instanceof BodyError
          ? error.message
          : error instanceof z.ZodError
            ? "invalid_inspection"
            : "inspection_failed",
      error instanceof AccessError || error instanceof BodyError
        ? error.status
        : error instanceof z.ZodError
          ? 400
          : 500,
    );
  }
}
