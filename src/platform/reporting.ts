import { AccessError } from "../access.ts";
import {
  scopedProject,
  record,
  allRecords,
  recordsInWindow,
  updateRecord,
  contentHash,
  newId,
  type Principal,
} from "./repository.ts";
import { featureStatuses } from "./feature-status.ts";
/** Findings in the period, plus unresolved carryovers. Status is captured at draft creation. */
export async function reportFindings(principal: Principal, pid: string, from: string, to: string) {
  const rows = await allRecords(principal, pid, "findings");
  const completed = ["対応完了", "対象外と確認"];
  const findings = rows.filter(row => row.createdAt < to &&
    (!completed.includes(String(row.status)) || row.updatedAt >= from)).map(row => ({
      id: row.id, title: row.title, severity: row.severity, status: row.status,
      assignee: row.assignee ?? "未割当", dueAt: row.dueAt ?? null,
      recommendation: row.recommendation, verification: row.verification ?? null,
      history: Array.isArray(row.history) ? row.history.filter(item => item.at >= from && item.at < to) : [],
      note: row.note ?? "対応記録なし",
    }));
  return { findings, findingStats: { findings: findings.length,
    openFindings: findings.filter(row => !completed.includes(String(row.status))).length,
    resolvedFindings: findings.filter(row => row.status === "対応完了").length },
    findingScope: "対象期間に作成・更新された問題と未解決の繰越問題。状態・担当者は下書き作成時点、対応履歴は対象期間内の記録です。" };
}
export async function managementReport(
  principal: Principal,
  pid: string,
  input: {
    type: "management" | "incident";
    from: string;
    to: string;
    incidentId?: string;
    title: string;
  },
) {
  await scopedProject(principal, pid, "respond");
  const span = Date.parse(input.to) - Date.parse(input.from);
  if (
    !Number.isFinite(span) ||
    span <= 0 ||
    span > 93 * 86400000 ||
    Date.parse(input.to) > Date.now() + 60000
  )
    throw new AccessError(400, "invalid_report_range");
  const incident = input.incidentId
    ? await record(principal, pid, "findings", input.incidentId)
    : undefined;
  if (input.type === "incident" && !incident)
    throw new AccessError(400, "incident_finding_required");
  const project = await scopedProject(principal, pid);
  const [management, scans, notifications, features] = await Promise.all([
    recordsInWindow(principal, pid, "management", input.from, input.to),
    recordsInWindow(principal, pid, "scan_results", input.from, input.to),
    recordsInWindow(principal, pid, "deliveries", input.from, input.to),
    featureStatuses(principal, pid),
  ]);
  const findingData = await reportFindings(principal, pid, input.from, input.to);
  const id = newId();
  return updateRecord(
    principal,
    pid,
    "reports",
    id,
    "respond",
    false,
    "management_report_drafted",
    () => ({
      reportType: input.type,
      title: input.title,
      from: input.from,
      to: input.to,
      systemName: project.name,
      organizationId: project.org,
      monitoringMode: project.monitoring_mode ?? "total",
      state: "draft",
      ...findingData,
      summary: `問題${findingData.findingStats.findings}件（未解決${findingData.findingStats.openFindings}件、対応完了${findingData.findingStats.resolvedFindings}件）。対象期間の管理記録${management.length}件、診断結果${scans.length}件、通知記録${notifications.length}件を確認しました。`,
      stats: {
        ...findingData.findingStats,
        managementRecords: management.length,
        scans: scans.length,
        notifications: notifications.length,
      },
      featureStatusesAtDraft: features,
      incident: incident
        ? {
            id: incident.id,
            title: incident.title,
            status: incident.status,
            history: incident.history,
            verification: incident.verification ?? null,
            cause: "原因は未確定。担当者による調査結果の確認が必要です。",
            impact: "実際の影響は未確認。",
            prevention: "担当者による確認が必要です。",
          }
        : null,
      evidence: [
        ...management.map((row) => `management:${row.id}`),
        ...scans.map((row) => `scan:${row.id}`),
        ...notifications.map((row) => `delivery:${row.id}`),
      ],
      coverage:
        "保存済みの監視・点検・対応の実施記録。未観測の安全性、第三者認証、法的責任の免除を意味しません。監視状態は下書き作成時点であり対象期間全体の実施証明ではありません。",
      unknownItems: Object.entries(features)
        .filter(([, feature]) => feature.state !== "monitoring")
        .map(([name, feature]) => `${name}: ${feature.label}`),
    }),
  );
}
export async function issueReport(
  principal: Principal,
  pid: string,
  reportId: string,
  expectedVersion: number,
  note: string,
) {
  if ("system" in principal)
    throw new AccessError(403, "human_approval_required");
  await scopedProject(principal, pid, "configure", true);
  const source = await record(principal, pid, "reports", reportId);
  if (!source) throw new AccessError(404, "not_found");
  if (source.version !== expectedVersion)
    throw new AccessError(409, "stale_report_version");
  if (!note.trim()) throw new AccessError(400, "approval_note_required");
  const id = contentHash([reportId, expectedVersion]).slice(0, 40);
  return updateRecord(
    principal,
    pid,
    "report_editions",
    id,
    "configure",
    true,
    "report_approved_and_issued",
    (previous) => {
      if (previous) throw new AccessError(409, "report_version_already_issued");
      const snapshot = {
        ...source,
        state: "issued",
        summary: String(source.summary ?? "").replace("担当者の確認・承認前の下書きです。", ""),
        approvedBy: "system" in principal ? "system" : principal.uid,
        approvedAt: new Date().toISOString(),
        approvalNote: note,
      };
      return {
        sourceReportId: reportId,
        sourceVersion: expectedVersion,
        snapshot,
        snapshotHash: contentHash(snapshot),
        approvedBy: "system" in principal ? "system" : principal.uid,
        approvalNote: note,
        issuedAt: new Date().toISOString(),
      };
    },
  );
}

export async function reviseReport(
  principal: Principal,
  pid: string,
  input: {
    id: string;
    expectedVersion: number;
    summary: string;
    note: string;
    cause?: string;
    impact?: string;
    prevention?: string;
    nextSteps?: string;
  },
) {
  return updateRecord(
    principal,
    pid,
    "reports",
    input.id,
    "respond",
    false,
    "report_draft_reviewed",
    (previous) => {
      if (!previous) throw new AccessError(404, "not_found");
      if (previous.version !== input.expectedVersion)
        throw new AccessError(409, "stale_report_version");
      const incident =
        previous.incident && typeof previous.incident === "object"
          ? {
              ...previous.incident,
              ...Object.fromEntries(
                ["cause", "impact", "prevention", "nextSteps"]
                  .filter(
                    (key) => input[key as keyof typeof input] !== undefined,
                  )
                  .map((key) => [
                    key,
                    input[key as keyof typeof input] || "未確認",
                  ]),
              ),
            }
          : null;
      return {
        ...previous,
        summary: input.summary,
        incident,
        state: "draft",
        reviewNote: input.note,
        reviewedBy: "system" in principal ? "system" : principal.uid,
        reviewedAt: new Date().toISOString(),
      };
    },
  );
}
