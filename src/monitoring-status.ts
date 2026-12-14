// Event receipt is evidence of collection, not proof of uptime or protection.
export const RECEIPT_TIMEOUT_MS = 15 * 60_000;
export type ReceiptStatus = "waiting" | "receiving" | "inactive" | "unknown";
export function receiptStatus(lastReceivedAt: string | null, now = Date.now()): ReceiptStatus {
  if (lastReceivedAt === null) return "waiting";
  const received = Date.parse(lastReceivedAt);
  if (!Number.isFinite(now) || !Number.isFinite(received) || received > now) return "unknown";
  return now - received < RECEIPT_TIMEOUT_MS ? "receiving" : "inactive";
}
export const receiptLabels: Record<ReceiptStatus, string> = {
  waiting: "情報不足・受信待ち", receiving: "イベント受信あり", inactive: "監視不能・受信途絶", unknown: "情報不足・日時を確認",
};
export const receiptDescriptions: Record<ReceiptStatus, string> = {
  waiting: "イベントはまだ受信していません。SDKの導入と接続設定を確認してください。",
  receiving: "直近15分以内にイベントを受信しました。システムの稼働や保護の有効性は、この情報だけでは確認できません。",
  inactive: "15分以上イベントを受信していません。利用がない場合もあるため、対象システムの停止とは断定できません。接続状況を確認してください。",
  unknown: "受信日時を確認できないため、監視状態を判定できません。",
};
