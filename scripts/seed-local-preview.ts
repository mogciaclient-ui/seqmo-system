import { store, createProject } from "../src/store.ts";
import { saveTechnology } from "../src/platform/technologies.ts";
import { observeFinding } from "../src/platform/findings.ts";
import type { Access } from "../src/access.ts";

// Synthetic local records only. Never connect this helper to cloud storage.
if (process.env.SEQMO_BACKEND !== "local" || process.env.K_SERVICE) {
  throw new Error("Local backend required");
}
const access: Access = { org: process.env.SEQMO_ORG_ID ?? "workspace", name: process.env.SEQMO_ORG_NAME ?? "MOGCIA", uid: "local-admin", role: "Owner", audience: "operator" };
const db = store();
const name = "【検証用】顧客ポータル";
const existing = db.prepare("SELECT id FROM projects WHERE org = ? AND name = ?").get(access.org, name) as { id: string } | undefined;
const pid = existing?.id ?? createProject(db, access.org, access.name, name, "https://example.com/", "development", "total").id;
await saveTechnology(access, pid, { id: "preview-nextjs", name: "Next.js（検証データ）", product: "next", ecosystem: "npm", category: "framework", version: "16.4.6", environment: "development", source: "manual", confidence: "confirmed", sourceReference: "ローカル画面確認用の架空構成。実システムの確認結果ではありません。" });
for (const [key, title, severity] of [
  ["preview-headers", "【検証用】セキュリティヘッダーの確認", "medium"],
  ["preview-login", "【検証用】ログイン失敗の集中", "high"],
  ["preview-tls", "【検証用】証明書更新の確認", "medium"],
]) {
  await observeFinding(pid, { key, title, category: "local_preview", severity, confidence: "confirmed", evidenceIds: [], recommendation: "架空の検知結果です。対応フローの操作確認に使用してください。実際の診断・攻撃検知ではありません。" }, true, "local-preview-initial");
}
console.log(JSON.stringify({ projectId: pid, name, synthetic: true }));
