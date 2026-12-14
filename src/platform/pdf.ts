import { PDFDocument, rgb } from "pdf-lib";
import fontkit from "@pdf-lib/fontkit";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { RecordData } from "./repository.ts";
export async function reportPdf(report: RecordData, systemName: string) {
  const document = await PDFDocument.create();
  document.registerFontkit(fontkit);
  const font = await document.embedFont(await readFile(resolve("public/fonts/NotoSansJP-Regular.ttf")), { subset: false });
  let page = document.addPage([595, 842]);
  let y = 780;
  function line(value: string, size = 11) {
    if (y < 65) { page = document.addPage([595, 842]); y = 780; }
    let row = "";
    for (const character of value) {
      if (character === "\n" || font.widthOfTextAtSize(row + character, size) > 490) { page.drawText(row, { x: 52, y, font, size, color: rgb(.15,.2,.3) }); y -= size * 1.8; row = ""; if (y < 65) { page = document.addPage([595, 842]); y = 780; } if (character === "\n") continue; }
      row += character;
    }
    page.drawText(row, { x: 52, y, font, size, color: rgb(.15,.2,.3) }); y -= size * 1.8;
  }
  line(report.reportType === "management" ? "seQmo. セキュリティ対策実施報告書" : report.reportType === "incident" ? "seQmo. インシデント対応報告書" : "seQmo. 月次監視レポート", 18); y -= 10;
  line(`${String(report.month ?? report.title ?? "")} / ${systemName}`, 14); y -= 15;
  line(String(report.summary)); y -= 15;
  line(report.state === "issued" ? "発行済み・担当者確認済み" : "下書き・担当者確認前", 11);
  if (report.approvedBy) { line(`確認・承認者：${String(report.approvedBy)}`); line(`承認日時：${new Date(String(report.approvedAt)).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })}（日本時間）`); }
  const stats = (report.stats ?? {}) as Record<string, number | null>;
  const labels: Record<string,string> = { monitoringCoverageRate: "監視実施率（%）", observedUptimeRate: "観測区間の稼働率（%）", unknownMinutes: "未観測時間（分）", downtimeMinutes: "応答異常を観測した時間（分）", events: "受信記録", blocked: "アクセス拒否", loginFailures: "ログイン失敗", errors: "システムエラー", businessFailures: "業務処理失敗", observations: "外部監視の観測回数", heartbeats: "SDK接続確認", anomalies: "異常検知", observationSuccessRate: "外部監視の観測成功率（%）" };
  labels.findings = "報告対象の問題"; labels.openFindings = "未解決の問題"; labels.resolvedFindings = "対応完了の問題"; labels.scans = "診断結果数";
  labels.securityScans = "セキュリティスキャン実施数"; labels.managementRecords = "管理記録数"; labels.notifications = "通知記録数";
  for (const [key, label] of Object.entries(labels).filter(([key]) => key in stats)) line(`${label}：${stats[key] == null ? "情報不足" : stats[key]}`);
  if (Array.isArray(report.unknownItems)) { y -= 15; line("監視対象外・未確認事項（作成時点）", 14); for (const item of report.unknownItems) {
    const names: Record<string,string> = { external: "外部HTTPS監視", official: "技術・公式情報", scans: "セキュリティスキャン", internal: "内部セキュリティ", dependencies: "依存パッケージ", source: "ソースコード", cloud: "クラウド設定", backup: "バックアップ", protections: "緊急保護（任意）", replay: "障害調査用の画面記録（任意）" };
    line(String(item).replace(/^([a-z_]+):/, (_, key: string) => (names[key] ?? key) + "："));
  } }
  if (report.incident && typeof report.incident === "object") { y -= 15; line("問題・対応の確認", 14); const incident = report.incident as Record<string, unknown>; for (const key of ["title", "status", "cause", "impact", "prevention"]) if (incident[key]) line(String(incident[key])); }
  if (Array.isArray(report.findings)) {
    y -= 15; line("問題と対応内容", 14); line(String(report.findingScope ?? ""));
    for (const finding of report.findings) {
      y -= 8; line(String(finding.title), 12);
      line(`状態：${finding.status} / 担当：${finding.assignee}`);
      line(`対応内容：${finding.note}`);
      if (finding.dueAt) line(`期限：${finding.dueAt}`);
      for (const entry of finding.history ?? []) if (entry.note) {
        line(`${new Date(String(entry.at)).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })} / ${entry.status}`);
        line(String(entry.note));
      }
    }
  }
  if (report.aiSummary) { y -= 15; line("AIによる補足説明", 14); line(String(report.aiSummary)); }
  y -= 20; line("監視範囲と集計条件", 14); line(String(report.coverage));
  line("本レポートは完全な安全性や、未観測期間の正常稼働を保証するものではありません。");
  line(`作成日時：${new Date(report.updatedAt).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })}`);
  return document.save();
}
