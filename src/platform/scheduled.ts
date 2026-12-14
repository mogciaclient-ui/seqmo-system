import { scheduledCollectors } from "./collectors/index.ts";
import { observeFinding } from "./findings.ts";
import { evaluateSystemIntelligence } from "./intelligence.ts";
import { scheduledScans } from "./scans.ts";
import { contentHash } from "./repository.ts";
import {
  internalMonitoringAllowed,
  contractActive,
} from "../monitoring-policy.ts";
import { recordAvailability } from "./availability.ts";
import { alertsFor } from "../dashboard-data.ts";
import { scanDependencies } from "./vulnerabilities.ts";
import { syncCloudflare } from "./cloudflare.ts";
import { analyze } from "./ai.ts";
import { buildReport } from "./reports.ts";
import { record, records, updateRecord, scopedProject } from "./repository.ts";
import { deleteBlob } from "./blobs.ts";
import { routeNotifications, dispatchNotifications } from "./notifications.ts";
import { createHash } from "node:crypto";
export async function scheduledPlatform(pid: string) {
  const system = { system: true } as const;
  const project = await scopedProject(system, pid);
  if (!contractActive(project)) {
    for (const entry of await records(system, pid, "replays"))
      if (
        !entry.deletedAt &&
        Date.parse(String(entry.expiresAt)) <= Date.now()
      ) {
        await deleteBlob(String(entry.key));
        await updateRecord(
          system,
          pid,
          "replays",
          entry.id,
          "read",
          true,
          "replay_expired",
          (previous) => ({
            ...previous,
            key: null,
            deletedAt: new Date().toISOString(),
          }),
        );
      }
    return;
  }
  if (process.env.SEQMO_AUDIT_SECRET || process.env.SEQMO_SESSION_SECRET)
    await recordAvailability(pid);
  // Optional features only run when explicitly configured.
  const [ai, replay, notification] = await Promise.all([
    record(system, pid, "config", "ai"),
    record(system, pid, "config", "replay"),
    record(system, pid, "config", "notifications"),
  ]);
  const stage = async (name: string, operation: () => Promise<unknown>) => {
    try {
      await operation();
      const old = await record(system, pid, "config", "stage-" + name);
      if (old?.failed)
        await updateRecord(
          system,
          pid,
          "config",
          "stage-" + name,
          "read",
          true,
          "monitoring_stage_recovered",
          () => ({ failed: false, recoveredAt: new Date().toISOString() }),
        );
    } catch {
      const state = await updateRecord(
        system,
        pid,
        "config",
        "stage-" + name,
        "read",
        true,
        "monitoring_stage_failed",
        (previous) => ({
          ...previous,
          failed: true,
          failedAt: new Date().toISOString(),
        }),
      );
      await observeFinding(
        pid,
        {
          key: "monitoring-stage:" + name,
          title: "監視処理を完了できませんでした",
          category: "monitoring",
          severity: "high",
          confidence: "confirmed",
          evidenceIds: ["config:" + state.id],
          recommendation:
            "技術担当者が情報取得・処理基盤の接続状態を確認してください。",
        },
        true,
        state.id + "-" + state.version,
      );
    }
  };
  await stage("intelligence", () => evaluateSystemIntelligence(pid));
  // Primary alerts do not wait for scans or AI providers.
  await routeNotifications(pid);
  await dispatchNotifications(pid);
  await stage("scans", () => scheduledScans(pid));
  await routeNotifications(pid);
  await dispatchNotifications(pid);
  if (ai?.enabled && process.env.SEQMO_AI_API_KEY) {
    const now = Date.now();
    const status = await record(system, pid, "config", "ai_schedule");
    const recent = await alertsFor(
      project,
      new Date(now - 300_000).toISOString(),
    );
    const latest = recent.find((item) =>
      ["critical", "high"].includes(String(item.severity)),
    );
    const incident =
      latest && status?.lastAlertId !== latest.id ? String(latest.id) : null;
    const crossData = await Promise.all(
      ["impacts", "scan_results", "checks", "findings"].map((kind) =>
        records(
          system,
          pid,
          kind as "impacts" | "scan_results" | "checks" | "findings",
        ),
      ),
    );
    const fingerprint = contentHash(
      crossData.map((items) => items.map((item) => [item.id, item.version])),
    );
    const changed =
      crossData.some((items) => items.length) &&
      status?.fingerprint !== fingerprint;
    if (
      incident ||
      changed ||
      (ai.periodic === true &&
        now - Number(status?.lastRun ?? 0) >=
          Number(ai.intervalHours) * 3_600_000)
    ) {
      let claimed = false;
      await updateRecord(
        system,
        pid,
        "config",
        "ai_schedule",
        "read",
        true,
        "ai_scheduled",
        (previous) => {
          claimed = false;
          if (
            now - Number(previous?.lastRun ?? 0) < 300_000 ||
            (!incident && !changed && ai.periodic !== true)
          )
            return previous ?? {};
          claimed = true;
          return {
            lastRun: now,
            lastAlertId: incident ?? previous?.lastAlertId ?? null,
          };
        },
      );
      if (claimed)
        try {
          await analyze(
            system,
            pid,
            "関連する異常、通常との差、影響、原因候補、推奨対応、追加調査事項を整理してください。",
            incident ? "incident" : "scheduled",
          );
          await updateRecord(
            system,
            pid,
            "config",
            "ai_schedule",
            "read",
            true,
            "ai_analysis_completed",
            (previous) => ({
              ...previous,
              lastSuccessAt: new Date().toISOString(),
              fingerprint,
              failedAt: null,
              failureCode: null,
            }),
          );
        } catch (error) {
          const code =
            error instanceof Error && /^[a-z][a-z_]{0,60}$/.test(error.message)
              ? error.message
              : "ai_provider_failed";
          await updateRecord(
            system,
            pid,
            "config",
            "ai_schedule",
            "read",
            true,
            "ai_analysis_failed",
            (previous) => ({
              ...previous,
              failedAt: new Date().toISOString(),
              failureCode: code,
            }),
          );
        }
    }
  }
  if (replay)
    for (const entry of await records(system, pid, "replays")) {
      if (
        !entry.deletedAt &&
        Date.parse(String(entry.expiresAt)) <= Date.now()
      ) {
        await deleteBlob(String(entry.key));
        await updateRecord(
          system,
          pid,
          "replays",
          entry.id,
          "read",
          true,
          "replay_expired",
          (previous) => ({
            ...previous,
            key: null,
            deletedAt: new Date().toISOString(),
          }),
        );
      }
    }
  if (notification?.monthlyReports) {
    const date = new Date(Date.now() + 9 * 3_600_000);
    const previous = new Date(
      Date.UTC(date.getUTCFullYear(), date.getUTCMonth() - 1, 15),
    );
    const month = previous.toISOString().slice(0, 7);
    const report =
      (await record(system, pid, "reports", month)) ??
      (await buildReport(system, pid, month));
    const issued = (await records(system, pid, "report_editions")).find(
      (row) => row.sourceReportId === month,
    );
    for (const route of (notification.routes ?? []) as {
      email: string;
      audience: string;
    }[]) {
      if (
        route.audience === "maintainer" &&
        notification.maintainerApprovedByCustomer !== true
      )
        continue;
      if (!issued && route.audience !== "operator") continue;
      const id = createHash("sha256")
        .update(`report/${month}/${issued?.id ?? "draft"}/${route.email}`)
        .digest("hex");
      if (!(await record(system, pid, "deliveries", id)))
        await updateRecord(
          system,
          pid,
          "deliveries",
          id,
          "read",
          false,
          "monthly_report_queued",
          () => ({
            audience: route.audience,
            recipient: route.email,
            status: "pending",
            attempts: 0,
            nextAttempt: Date.now(),
            subject: `[seQmo] ${month} 月次レポート${issued ? "（承認済み）" : "下書き（承認待ち）"}`,
            body: `${String(issued && issued.snapshot && typeof issued.snapshot === "object" ? (issued.snapshot as Record<string, unknown>).summary : report.summary)}\n${process.env.SEQMO_DASHBOARD_ORIGIN ?? ""}/?${new URLSearchParams({ org: project.org, project: pid, view: "reports" })}`,
          }),
        );
    }
  }
  if (internalMonitoringAllowed(project)) {
    await stage("collectors", () => scheduledCollectors(pid));
    await stage("cloud", () => syncCloudflare(pid));
    await stage("dependencies", () => scanDependencies(pid));
  }
}
