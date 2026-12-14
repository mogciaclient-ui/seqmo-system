"use client";
import { useState, type FormEvent, type ReactNode } from "react";
import { useRouter } from "next/navigation";
const explanations: Record<string, string> = {
  stale_policy_version:
    "別の担当者が設定を変更しました。再読み込みして確認してください。",
  stale_finding_version: "対応記録が更新されています。再読み込みしてください。",
  release_protections_before_policy_change:
    "保護操作を解除し、対象システムから解除確認を受け取ってください。",
  active_protection_requires_release:
    "適用中の保護操作を先に解除してください。",
  drain_jobs_before_mode_change:
    "処理待ちのイベント・診断を完了してから変更してください。",
  scan_permission_required: "診断許可と対象URLを先に設定してください。",
  verification_required: "対応完了には、再診断などの解消確認が必要です。",
  monitoring_feature_not_available:
    "監視方式・契約・機能設定を確認してください。",
  mogcia_maintenance_confirmation_required:
    "トータル監視にはMOGCIAによる開発・保守の確認が必要です。",
  report_version_already_issued: "この版は発行済みです。",
  ai_not_configured: "AIの接続設定が必要です。",
  scan_queue_full: "診断待ちが上限に達しています。完了後に再実行してください。",
};
export function SecurityForm({
  endpoint,
  kind = "plain",
  initial = {},
  children,
  label = "保存",
  confirm,
}: {
  endpoint: string;
  kind?:
    | "plain"
    | "technology"
    | "scan"
    | "finding"
    | "features"
    | "policy"
    | "profile"
    | "collector";
  initial?: Record<string, unknown>;
  children?: ReactNode;
  label?: string;
  confirm?: string;
}) {
  const router = useRouter(),
    [pending, setPending] = useState(false),
    [message, setMessage] = useState(""),
    [failed, setFailed] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (confirm && !window.confirm(confirm)) return;
    const data = new FormData(event.currentTarget);
    let body: Record<string, unknown> = {
      ...initial,
      ...Object.fromEntries(data),
    };
    if (kind === "collector") {
      const [provider, targetId] = String(body.connection ?? "").split("|");
      body = {
        provider,
        targetId,
        enabled: data.get("enabled") === "on",
        intervalMinutes: Number(body.intervalMinutes),
        permissionReference: body.permissionReference,
      };
    }
    if (kind === "profile") {
      body.externalServices = String(body.externalServices ?? "")
        .split(",")
        .map((value) => value.trim())
        .filter(Boolean);
      for (const key of [
        "predecessorId",
        "monitoringStartDate",
        "migrationStartedAt",
        "cutoverAt",
      ])
        body[key] = String(body[key] ?? "").trim() || null;
    }
    if (kind === "technology") {
      body.version = String(body.version ?? "").trim() || null;
      body.source = "manual";
    }
    if (kind === "policy") {
      body.expectedVersion = Number(body.expectedVersion);
      body.mogciaMaintained = data.get("mogciaMaintained") === "on";
    }
    if (kind === "scan") {
      body.allowedChecks = data.getAll("checks");
      body.allowedPaths = [
        ...(data.get("exposureGit") === "on" ? ["/.git/HEAD"] : []),
        ...(data.get("exposureEnv") === "on" ? ["/.env"] : []),
      ];
      delete body.exposureGit;
      delete body.exposureEnv;
      delete body.checks;
      body.enabled = data.get("enabled") === "on";
      body.weekly = data.get("weekly") === "on";
      body.permissionConfirmed = data.get("permissionConfirmed") === "on";
    }
    if (kind === "features")
      body = {
        settings: {
          [String(body.feature)]: {
            enabled: body.state !== "disabled",
            paused: body.state === "paused",
          },
        },
        reason: body.reason,
      };
    if (kind === "finding") {
      body.expectedVersion = Number(body.expectedVersion);
      body.evidenceIds = String(body.evidenceIds ?? "")
        .split(",")
        .map((v) => v.trim())
        .filter(Boolean);
      body.dueAt = body.dueAt
        ? new Date(String(body.dueAt) + "T23:59:59+09:00").toISOString()
        : null;
    }
    if ("expectedVersion" in body)
      body.expectedVersion = Number(body.expectedVersion);
    setPending(true);
    setMessage("");
    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const result = await response.json();
      setFailed(!response.ok);
      setMessage(
        response.ok
          ? kind === "scan" || label.includes("予約")
            ? "保存しました。診断はワーカーで実行されます。"
            : "保存しました。"
          : (explanations[result.error] ??
              "入力内容と操作権限を確認してください。"),
      );
      if (response.ok) router.refresh();
    } catch {
      setFailed(true);
      setMessage("通信できませんでした。接続を確認してください。");
    } finally {
      setPending(false);
    }
  }
  return (
    <form className="stack platform-form" onSubmit={submit}>
      {children}
      <button className="primary" type="submit" disabled={pending}>
        {pending ? "処理中…" : label}
      </button>
      {message ? <p role={failed ? "alert" : "status"}>{message}</p> : null}
    </form>
  );
}
