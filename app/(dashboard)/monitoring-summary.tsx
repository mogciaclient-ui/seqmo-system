import type { Project } from "../../src/store";
import type { ExternalResult } from "../../src/external-monitor";
import { receiptStatus } from "../../src/monitoring-status";
import { monitoringSnapshot } from "../../src/monitoring-snapshot";
export function MonitoringSummary({ project, now }: { project: Project; now: number }) {
  const snapshot = monitoringSnapshot(project, now);
  const heartbeat = receiptStatus(project.last_heartbeat ?? null, now);
  const heartbeatLabel = { waiting: "接続確認待ち", receiving: "接続確認あり", inactive: "監視不能・接続確認が途絶", unknown: "情報不足" }[heartbeat];
  let result: ExternalResult | undefined;
  try { result = project.external_result ? JSON.parse(project.external_result) : undefined; } catch { /* Fail closed for legacy invalid data. */ }
  const at = result ? Date.parse(result.checkedAt) : NaN;
  const fresh = Number.isFinite(at) && at <= now && now - at < 600_000;
  const externalLabel = !project.external_enabled ? "未設定" : !fresh ? "情報不足・監視結果待ち" : result?.status === "up" ? "応答を確認" : result?.status === "down" ? "応答異常を検知" : "監視不能・接続先を確認";
  return <div className="monitoring-summary"><p><strong>SDK接続確認：</strong>{["out_of_scope", "paused"].includes(snapshot.features.internal.state) ? snapshot.features.internal.label : heartbeatLabel}</p><p><strong>外部監視：</strong>{["out_of_scope", "paused"].includes(snapshot.features.external.state) ? snapshot.features.external.label : externalLabel}</p>
    {Boolean(project.external_enabled) && fresh && result && <><small>最終確認：{new Date(result.checkedAt).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })} · {result.responseMs}ms{result.httpStatus ? ` · HTTP ${result.httpStatus}` : ""}</small>
      {result.tlsExpiresAt && <small>証明書の有効期限：{new Date(result.tlsExpiresAt).toLocaleDateString("ja-JP", { timeZone: "Asia/Tokyo" })}</small>}</>}
    <small>接続確認とシステムの正常稼働は別の確認項目です。未設定の監視・保護は有効と表示しません。</small>
  </div>;
}
