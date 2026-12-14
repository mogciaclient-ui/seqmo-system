import { reportFindings } from "./reporting.ts";
import { featureStatuses } from "./feature-status.ts";
import { monitoringSnapshot } from "../monitoring-snapshot.ts";
import { coverageFor } from "./coverage.ts";
import { analyze } from "./ai.ts";
import { record } from "./repository.ts";
import { cloudMode } from "../cloud/config.ts";
import { bigQuery } from "../cloud/clients.ts";
import { required } from "../cloud/config.ts";
import { store } from "../store.ts";
import { scopedProject, updateRecord, type Principal } from "./repository.ts";
import { projectRef } from "../cloud/projects.ts";
import { recordsInWindow } from "./repository.ts";
import { AccessError } from "../access.ts";
export function monthRange(month: string) {
  if (!/^20\d\d-(0[1-9]|1[0-2])$/.test(month)) throw new AccessError(400, "invalid_month");
  const [year, number] = month.split("-").map(Number);
  return { from: new Date(Date.UTC(year, number - 1, 1) - 9 * 3_600_000).toISOString(), to: new Date(Date.UTC(year, number, 1) - 9 * 3_600_000).toISOString() };
}
export async function buildReport(principal: Principal, pid: string, month: string) {
  const project = await scopedProject(principal, pid);
  const { from, to } = monthRange(month);
  let rows: { category: string; action: string; result: string; count: number }[];
  if (cloudMode()) {
    const table = [required("GOOGLE_CLOUD_PROJECT"), required("SEQMO_BQ_DATASET"), "security_events"];
    if (table.some(value => !/^[\w-]+$/.test(value))) throw new Error("invalid_table");
    const [data] = await bigQuery().query({ query: `WITH e AS (SELECT * FROM \`${table.join(".")}\` WHERE organization_id=@org AND project_id=@project AND received_at>=TIMESTAMP(@from) AND received_at<TIMESTAMP(@to) QUALIFY ROW_NUMBER() OVER(PARTITION BY event_id ORDER BY received_at)=1) SELECT category,action,result,COUNT(*) count FROM e GROUP BY category,action,result`,
      params: { org: project.org, project: pid, from, to }, maximumBytesBilled: required("SEQMO_BQ_MAX_BYTES") });
    rows = data;
  } else rows = store().prepare("SELECT category,action,result,count(*) count FROM events WHERE project=? AND received>=? AND received<? GROUP BY category,action,result").all(pid, from, to) as typeof rows;
  const sum = (match: (row: typeof rows[number]) => boolean) => rows.filter(match).reduce((total, row) => total + Number(row.count), 0);
  const observations = sum(row => row.action === "external_observation");
  const available = sum(row => row.action === "external_observation" && row.result === "success");
  const failed = sum(row => row.result === "failure" && ["request_error", "business_failed", "uptime_failed"].includes(row.action));
  const issueCounts = { open: 0, resolved: 0 };
  const countIssue = (status: string) => { if (["Resolved", "Verified"].includes(status)) issueCounts.resolved++; else if (status !== "Ignored") issueCounts.open++; };
  if (cloudMode()) {
    let after: FirebaseFirestore.QueryDocumentSnapshot | undefined;
    for (;;) {
      let query = projectRef(pid).collection("issues").where("first_seen", ">=", from).where("first_seen", "<", to).orderBy("first_seen").limit(500);
      if (after) query = query.startAfter(after);
      const page = await query.get(); page.docs.forEach(doc => countIssue(String(doc.get("status"))));
      if (page.size < 500) break;
      after = page.docs.at(-1);
    }
  } else for (const row of store().prepare("SELECT status FROM issues WHERE project=? AND first_seen>=? AND first_seen<?").all(pid, from, to)) countIssue(String(row.status));
  const protections = await recordsInWindow(principal, pid, "protections", from, to);
  const availability = await coverageFor(principal, pid, from, to);
  const stats = { monitoringCoverageRate: availability.external.coverageRate, observedUptimeRate: availability.external.observedUptimeRate, unknownMinutes: Math.round(availability.external.unknownMs / 60000), downtimeMinutes: Math.round(availability.external.downMs / 60000),
    accesses: sum(row => ["api", "network"].includes(row.category)), importantOperations: sum(row => row.category === "activity"),
    openIssues: issueCounts.open,
    resolvedIssues: issueCounts.resolved,
    protectionApplications: protections.filter(item => Array.isArray(item.applicationHistory) ? item.applicationHistory.some(receipt => receipt.desired === true && receipt.success === true) : item.status === "applied").length,
    events: sum(() => true), blocked: sum(row => row.result === "blocked"), loginFailures: sum(row => row.action === "login_failed"),
    errors: sum(row => row.action === "request_error"), businessFailures: sum(row => row.action === "business_failed"), observations, available,
    observationSuccessRate: observations ? Math.round(available / observations * 10000) / 100 : null,
    heartbeats: sum(row => row.action === "sdk_heartbeat"), anomalies: sum(row => row.action.startsWith("detected_")) };
  const coverageText = ` 外部監視の実施率は${stats.monitoringCoverageRate ?? "未算出"}%、未観測時間は${stats.unknownMinutes}分です。未観測時間は正常稼働に算入していません。`;
  const summary = (stats.events ? `${month}の保存済み監視記録は${stats.events}件です。ログイン失敗${stats.loginFailures}件、アクセス拒否${stats.blocked}件、システム・業務・外部応答の失敗記録${failed}件を確認しました。外部監視の観測${observations}回のうち${available}回で応答を確認しました。` : "対象月の保存済み監視記録はありません。監視の実施状況を確認してください。") + coverageText;
  const [scanResults, management, notificationRecords, features] = await Promise.all([recordsInWindow(principal, pid, "scan_results", from, to), recordsInWindow(principal, pid, "management", from, to), recordsInWindow(principal, pid, "deliveries", from, to), featureStatuses(principal, pid)]);
  const findingData = await reportFindings(principal, pid, from, to);
  let report = await updateRecord(principal, pid, "reports", month, "read", false, "report_generated", () => ({ reportType: "monthly", state: "draft", title: "月次監視レポート", systemName: project.name, month, from, to, ...findingData, stats: { ...stats, ...findingData.findingStats, securityScans: scanResults.length, managementRecords: management.length, notifications: notificationRecords.length }, summary: `問題${findingData.findingStats.findings}件（未解決${findingData.findingStats.openFindings}件、対応完了${findingData.findingStats.resolvedFindings}件）。${summary}`, rows, availability, featureStatusesAtDraft: features, unknownItems: Object.entries(features).filter(([, state]) => state.state !== "monitoring").map(([name, state]) => `${name}: ${state.label}`), monitoring: monitoringSnapshot(project),
    coverage: "保存期間内の受信済み記録から集計。観測成功率は連続したシステム稼働率ではありません。欠損期間の正常性・保護の有効性は確認できません。", protection: "実際の適用結果を保護操作履歴で確認してください。" }));
  const config = await record(principal, pid, "config", "ai");
  if (config?.enabled && process.env.SEQMO_AI_API_KEY) {
    try {
      const analysis = await analyze(principal, pid, "月次集計を経営者向けに説明し、未確認事項と改善提案を分けてください。", "report", { from, to, reportSummary: summary });
      report = await updateRecord(principal, pid, "reports", month, "read", false, "ai_report_created", previous => ({ ...previous, aiSummary: analysis.summary, aiAnalysisId: analysis.id, aiStatus: "completed" }));
    } catch { report = await updateRecord(principal, pid, "reports", month, "read", false, "ai_report_failed", previous => ({ ...previous, aiStatus: "failed" })); }
  }
  return report;
}
