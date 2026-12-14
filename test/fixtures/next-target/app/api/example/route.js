import { after } from "next/server";
import { captureSecurityEvent, flushSeQmo, withSeQmoRoute } from "@seqmo/nextjs";

export const runtime = "nodejs";

export const POST = withSeQmoRoute("/api/example", () => {
  captureSecurityEvent({
    category: "authentication", action: "login_failed", result: "failure", ip: "192.0.2.50",
    metadata: { reason: "invalid_credentials", password: "must-be-removed" },
  });
  after(flushSeQmo);
  return Response.json({ ok: false }, { status: 401 });
});
