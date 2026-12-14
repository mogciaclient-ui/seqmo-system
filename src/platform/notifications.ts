import { cloudMode } from "../cloud/config.ts";
import { projectRef } from "../cloud/projects.ts";
import { store } from "../store.ts";
import { createHash } from "node:crypto";
import { alertsFor } from "../dashboard-data.ts";
import {
  allRecords,
  contentHash,
  record,
  records,
  scopedProject,
  updateRecord,
} from "./repository.ts";
export async function routeNotifications(pid: string) {
  const principal = { system: true } as const;
  const project = await scopedProject(principal, pid);
  const config = await record(principal, pid, "config", "notifications");
  const routes = config?.routes as
    | { email: string; audience: string; minSeverity: string }[]
    | undefined;
  if (!routes?.length) return;
  const alerts = await alertsFor(
    project,
    new Date(Date.now() - 86_400_000).toISOString(),
  );
  const protections = await records(principal, pid, "protections");
  for (const protection of protections)
    if (
      ["applied", "released", "failed"].includes(String(protection.status)) &&
      Date.now() - Date.parse(protection.updatedAt) < 86_400_000
    )
      alerts.push({
        id: `protection-${protection.id}-${protection.version}`,
        title:
          protection.status === "failed"
            ? "保護操作に失敗しました"
            : protection.status === "released"
              ? "保護機能の解除報告"
              : "保護機能の適用報告",
        severity: protection.status === "failed" ? "critical" : "high",
      });
  const impacts = await allRecords(principal, pid, "impacts");
  const canonicalIds = new Set(impacts.map((row) => String(row.advisoryId)));
  for (const vulnerability of (
    await records(principal, pid, "vulnerabilities")
  ).filter((row) => !canonicalIds.has(String(row.advisoryId))))
    if (vulnerability.status === "open")
      alerts.push({
        id: `vulnerability-${vulnerability.id}`,
        title: "依存関係の脆弱性情報との一致を確認",
        severity: "medium",
        technicalOnly: 1,
      });
  const groups = new Map<string, typeof impacts>();
  for (const impact of impacts.filter(
    (row) => !["not_affected", "resolved"].includes(String(row.status)),
  )) {
    const key = String(impact.advisoryId ?? impact.id);
    groups.set(key, [...(groups.get(key) ?? []), impact]);
  }
  for (const [key, group] of groups) {
    const impact =
      group.find((row) => row.severity === "critical") ??
      group.find((row) => row.severity === "high") ??
      group[0];
    const digest = contentHash(
      [
        ...new Set(group.map((row) => String(row.evidenceHash ?? row.status))),
      ].sort(),
    ).slice(0, 24);
    alerts.push({
      id: `impact-${key}-${digest}`,
      title: String(impact.title),
      severity: ["high", "critical"].includes(String(impact.severity))
        ? String(impact.severity)
        : "medium",
      detail: `対象: ${project.name}\n判定: ${[...new Set(group.map((row) => String(row.status)))].join("、")}\n公式発表: ${String(impact.publishedAt ?? "未確認")}\n取得: ${String(impact.acquiredAt ?? "未確認")}\n根拠: ${String(impact.sourceUrl ?? "管理画面参照")}\n推奨対応: ${String(impact.recommendation ?? "担当者が確認してください。")}\nバージョンへの該当は悪用可能性の実証ではありません。`,
    });
  }
  for (const finding of await allRecords(principal, pid, "findings"))
    if (
      finding.category !== "vulnerability" &&
      finding.presence === "present" &&
      !["対象外と確認", "対応完了"].includes(String(finding.status))
    )
      alerts.push({
        id: `finding-${finding.id}-${finding.recurrences ?? 0}`,
        title: String(finding.title),
        severity: String(finding.severity),
      });
  for (const job of await records(principal, pid, "scan_jobs"))
    if (
      ["failed", "partial"].includes(String(job.status)) &&
      Date.now() - Date.parse(job.updatedAt) < 86400000
    )
      alerts.push({
        id: `scan-status-${job.id}`,
        title:
          job.status === "failed"
            ? "セキュリティ点検を完了できませんでした"
            : "セキュリティ点検に未確認の項目があります",
        severity: job.status === "failed" ? "high" : "medium",
      });
  const rank = ["info", "low", "medium", "high", "critical"];
  for (const alert of alerts)
    for (const route of routes) {
      if (
        route.audience === "maintainer" &&
        config?.maintainerApprovedByCustomer !== true
      )
        continue;
      if (alert.technicalOnly && route.audience === "customer") continue;
      if (
        rank.indexOf(String(alert.severity)) < rank.indexOf(route.minSeverity)
      )
        continue;
      const id = createHash("sha256")
        .update(`${alert.id}/${route.email}`)
        .digest("hex");
      if (await record(principal, pid, "deliveries", id)) continue;
      await updateRecord(
        principal,
        pid,
        "deliveries",
        id,
        "read",
        false,
        "notification_queued",
        (previous) =>
          previous ?? {
            alertId: alert.id,
            audience: route.audience,
            recipient: route.email,
            status: "pending",
            attempts: 0,
            nextAttempt: Date.now(),
            subject: `[seQmo] ${String(alert.title)}`,
            body: `${String(alert.detail ?? "確認が必要な問題があります。管理画面で状況と担当者をご確認ください。")} \n${process.env.SEQMO_DASHBOARD_ORIGIN ?? ""}/?${new URLSearchParams({ org: project.org, project: pid, view: "issues" })}`,
          },
      );
    }
}
export async function dispatchNotifications(pid: string) {
  if (!process.env.SEQMO_RESEND_API_KEY || !process.env.SEQMO_EMAIL_FROM)
    return;
  const principal = { system: true } as const;
  const due = cloudMode()
    ? (
        await projectRef(pid)
          .collection("platform_deliveries")
          .where("status", "==", "pending")
          .where("nextAttempt", "<=", Date.now())
          .orderBy("nextAttempt")
          .limit(10)
          .get()
      ).docs.map((doc) => doc.data())
    : store()
        .prepare(
          "SELECT payload FROM platform_records WHERE project=? AND kind='deliveries' AND json_extract(payload,'$.status')='pending' AND json_extract(payload,'$.nextAttempt')<=? ORDER BY json_extract(payload,'$.nextAttempt') LIMIT 10",
        )
        .all(pid, Date.now())
        .map((row) => JSON.parse(String(row.payload)));
  for (const delivery of due) {
    let leased = false;
    const item = await updateRecord(
      principal,
      pid,
      "deliveries",
      delivery.id,
      "read",
      false,
      "notification_attempted",
      (previous) => {
        leased = false;
        if (
          !previous ||
          previous.status !== "pending" ||
          Number(previous.nextAttempt) > Date.now()
        )
          return previous ?? {};
        leased = true;
        const attempts = Number(previous.attempts ?? 0) + 1;
        return {
          ...previous,
          attempts,
          status: attempts > 5 ? "failed" : "pending",
          nextAttempt: Date.now() + 30_000 * 2 ** attempts,
        };
      },
    );
    if (!leased || item.status !== "pending") continue;
    try {
      const response = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          authorization: `Bearer ${process.env.SEQMO_RESEND_API_KEY}`,
          "content-type": "application/json",
          "idempotency-key": `seqmo-platform-${pid}-${item.id}`,
        },
        body: JSON.stringify({
          from: process.env.SEQMO_EMAIL_FROM,
          to: [item.recipient],
          subject: item.subject,
          text: item.body,
        }),
        signal: AbortSignal.timeout(5000),
        redirect: "error",
      });
      const body = (await response.json()) as { id?: string };
      if (response.ok && body.id)
        await updateRecord(
          principal,
          pid,
          "deliveries",
          item.id,
          "read",
          false,
          "notification_accepted",
          (previous) => ({
            ...previous,
            status: "accepted",
            providerId: body.id,
            acceptedAt: new Date().toISOString(),
          }),
        );
      else if (
        response.status < 500 &&
        ![408, 409, 429].includes(response.status)
      )
        await updateRecord(
          principal,
          pid,
          "deliveries",
          item.id,
          "read",
          false,
          "notification_failed",
          (previous) => ({ ...previous, status: "failed" }),
        );
    } catch {
      /* Retry via the persisted lease and stable idempotency key. */
    }
  }
}
