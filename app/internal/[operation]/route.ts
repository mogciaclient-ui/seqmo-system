import { checkCloudHealth } from "../../../src/cloud/health";
import { OAuth2Client } from "google-auth-library";
import { errorResponse, readJSON } from "../../../src/ingest";
import { cloudMode, required, serviceRole } from "../../../src/cloud/config";
import { decodeEnvelope, processEvents } from "../../../src/cloud/processing";
import { drainMail } from "../../../src/cloud/mail";

export const runtime = "nodejs";
const verifier = new OAuth2Client();

export async function POST(request: Request, { params }: { params: Promise<{ operation: string }> }) {
  if (!cloudMode() || serviceRole() !== "worker") return errorResponse("not_found", 404);
  const { operation } = await params;
  if (operation !== "events" && operation !== "mail" && operation !== "health") return errorResponse("not_found", 404);
  const token = request.headers.get("authorization")?.match(/^Bearer (\S+)$/)?.[1];
  if (!token) return errorResponse("unauthorized", 401);
  try {
    const ticket = await verifier.verifyIdToken({ idToken: token, audience: required("SEQMO_WORKER_AUDIENCE") });
    const identity = ticket.getPayload();
    const invoker = required(operation === "events" ? "SEQMO_PUSH_INVOKER" : "SEQMO_SCHEDULER_INVOKER");
    if (!identity?.email_verified || identity.email !== invoker) return errorResponse("forbidden", 403);
  } catch { return errorResponse("unauthorized", 401); }

  if (operation === "health") {
    await checkCloudHealth();
    return new Response(null, { status: 204 });
  }

  if (operation === "mail") {
    await drainMail();
    return new Response(null, { status: 204 });
  }

  let envelope: { subscription?: string; message?: { data?: string } };
  try { envelope = await readJSON(request, 262_144) as typeof envelope; }
  catch { return errorResponse("invalid_envelope", 400); }
  if (envelope?.subscription !== required("SEQMO_EVENTS_SUBSCRIPTION")) return errorResponse("invalid_subscription", 400);
  let events;
  try {
    const data = envelope.message?.data;
    events = typeof data === "string" && data.length <= 225_000 ? decodeEnvelope(JSON.parse(Buffer.from(data, "base64").toString("utf8"))) : null;
  } catch { events = null; }
  if (!events) return errorResponse("invalid_event_message", 400);
  await processEvents(events);
  return new Response(null, { status: 204 });
}
