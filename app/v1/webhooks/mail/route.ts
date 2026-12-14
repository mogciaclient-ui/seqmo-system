import { Webhook } from "svix";
import { cloudMode, serviceRole } from "../../../../src/cloud/config.ts";
import { firestore } from "../../../../src/cloud/clients.ts";
import { store } from "../../../../src/store.ts";
import { updateRecord } from "../../../../src/platform/repository.ts";
import { errorResponse, readText, BodyError } from "../../../../src/ingest.ts";
export async function POST(request: Request) {
  if (serviceRole() !== "dashboard") return errorResponse("not_found", 404);
  if (!process.env.SEQMO_RESEND_WEBHOOK_SECRET) return errorResponse("not_configured", 503);
  let raw: string;
  try { raw = await readText(request, 65_536); } catch (error) { return errorResponse("invalid_body", error instanceof BodyError ? error.status : 400); }
  let event: { type: string; data: { email_id: string } };
  try { new Webhook(process.env.SEQMO_RESEND_WEBHOOK_SECRET).verify(raw, { "svix-id": request.headers.get("svix-id") ?? "", "svix-timestamp": request.headers.get("svix-timestamp") ?? "", "svix-signature": request.headers.get("svix-signature") ?? "" }); event = JSON.parse(raw); }
  catch { return errorResponse("invalid_signature", 401); }
  const states: Record<string,string> = { "email.delivered": "delivered", "email.bounced": "bounced", "email.complained": "complained", "email.failed": "failed" };
  const state = states[event.type];
  if (!state || typeof event.data?.email_id !== "string") return new Response(null, { status: 204 });
  let deliveries: { project: string; id: string }[];
  if (cloudMode()) {
    const results = await firestore().collectionGroup("platform_deliveries").where("providerId", "==", event.data.email_id).limit(10).get();
    deliveries = results.docs.map(doc => ({ project: doc.ref.parent.parent!.id, id: doc.id }));
  } else deliveries = store().prepare("SELECT project,id FROM platform_records WHERE kind='deliveries' AND json_extract(payload,'$.providerId')=? LIMIT 10").all(event.data.email_id) as typeof deliveries;
  for (const delivery of deliveries) await updateRecord({ system: true }, delivery.project, "deliveries", delivery.id, "read", false, "notification_delivery_result", previous => {
    const events = Array.isArray(previous?.deliveryEvents) ? previous.deliveryEvents : [];
    if (events.some(event => event.id === request.headers.get("svix-id"))) return previous ?? {};
    const rank = ["pending", "accepted", "delivered", "failed", "bounced", "complained"];
    return { ...previous,
    status: rank.indexOf(state) >= rank.indexOf(String(previous?.status)) ? state : previous?.status, deliveryEvents: [...(Array.isArray(previous?.deliveryEvents) ? previous.deliveryEvents : []), { id: request.headers.get("svix-id"), status: state, at: new Date().toISOString() }].slice(-20),
  }; } );
  return new Response(null, { status: 204 });
}
