import { firestore } from "./clients.ts";
import { projectRef } from "./projects.ts";

export async function drainMail() {
  const key = process.env.SEQMO_RESEND_API_KEY;
  if (!key) return;
  const db = firestore();
  const due = await db.collection("emailOutbox").where("nextAttempt", "<=", Date.now()).orderBy("nextAttempt").limit(10).get();
  for (const entry of due.docs) {
    const now = Date.now();
    const delivery = await db.runTransaction(async tx => {
      const row = await tx.get(entry.ref);
      const data = row.data() as { project: string; alert: string; recipient: string; sender: string;
        subject: string; body: string; created: number; nextAttempt: number; attempts: number } | undefined;
      if (!data || data.nextAttempt > now) return;
      const project = projectRef(data.project);
      const setting = await tx.get(project.collection("settings").doc("email"));
      const alert = project.collection("alerts").doc(data.alert);
      const expired = data.attempts >= 5 || now - data.created >= 23 * 3_600_000;
      const changed = setting.get("recipient") !== data.recipient;
      if (expired || changed) {
        tx.update(alert, { email_status: changed ? "cancelled" : "failed" });
        tx.delete(entry.ref);
        return;
      }
      tx.update(entry.ref, { attempts: data.attempts + 1, nextAttempt: now + 30_000 * (2 ** data.attempts) });
      return { ...data, alert };
    });
    if (!delivery) continue;

    let status: string | undefined;
    try {
      const response = await fetch("https://api.resend.com/emails", {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
        headers: { authorization: `Bearer ${key}`, "content-type": "application/json", "idempotency-key": `seqmo-alert/${entry.id}` },
        body: JSON.stringify({ from: delivery.sender, to: [delivery.recipient], subject: delivery.subject, text: delivery.body }),
      });
      await response.body?.cancel();
      if (response.ok) status = "accepted";
      else if (response.status < 500 && ![408, 409, 429].includes(response.status)) status = "failed";
    } catch { /* The lease makes the delivery eligible for another attempt. */ }
    if (status) {
      const batch = db.batch();
      batch.update(delivery.alert, { email_status: status });
      batch.delete(entry.ref);
      await batch.commit();
    }
  }
}
