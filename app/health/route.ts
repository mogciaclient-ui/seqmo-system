import { serviceRole } from "../../src/cloud/config";
export const dynamic = "force-dynamic";
export function GET() {
  // Liveness only; queue health is independently observed through Cloud Monitoring.
  return Response.json({ service: "seqmo", role: serviceRole(), status: "alive" }, { headers: { "Cache-Control": "no-store" } });
}
