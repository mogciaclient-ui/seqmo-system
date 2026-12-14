import { transaction, type openStore } from "./store.ts";

type Database = ReturnType<typeof openStore>;
type Delivery = { alert: string; sender: string; recipient: string; subject: string; body: string; attempts: number };

export async function deliverEmail(db: Database, apiKey: string) {
  const now = Date.now();
  const delivery = transaction(db, () => {
    db.prepare(`UPDATE email_deliveries SET status='failed' WHERE status='pending' AND next_attempt<=?
      AND (created<? OR attempts>=5)`).run(now, now - 23 * 3_600_000);
    const row = db.prepare(`SELECT alert,sender,recipient,subject,body,attempts FROM email_deliveries
      WHERE status='pending' AND next_attempt<=? ORDER BY next_attempt LIMIT 1`).get(now) as Delivery | undefined;
    if (!row) return;
    db.prepare("UPDATE email_deliveries SET attempts=attempts+1,next_attempt=? WHERE alert=?")
      .run(now + 30_000 * (2 ** row.attempts), row.alert);
    return row;
  });
  if (!delivery) return false;

  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json", "idempotency-key": `seqmo-alert/${delivery.alert}` },
      body: JSON.stringify({ from: delivery.sender, to: [delivery.recipient], subject: delivery.subject, text: delivery.body }),
    });
    await response.body?.cancel();
    const permanent = response.status < 500 && ![408, 409, 429].includes(response.status);
    if (response.ok || permanent) {
      db.prepare("UPDATE email_deliveries SET status=? WHERE alert=?")
        .run(response.ok ? "accepted" : "failed", delivery.alert);
    }
  } catch { /* The delivery remains queued for a bounded retry. */ }
  return true;
}
