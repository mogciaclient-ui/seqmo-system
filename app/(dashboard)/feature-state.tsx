import Link from "next/link";
import { records } from "../../src/platform/repository";
import type { Access } from "../../src/access";
export async function FeatureState({ access, project }: { access: Access; project: string }) {
  const [protections, analyses] = await Promise.all([records(access, project, "protections"), records(access, project, "analyses")]);
  const active = protections.filter(item => item.status === "applied" && Date.parse(String(item.expiresAt)) > Date.now());
  const pending = protections.filter(item => ["pending", "approved", "release_pending"].includes(String(item.status)));
  const url = (view: string) => "/?" + new URLSearchParams({ org: access.org, project, view });
  return <div className="feature-state"><p><strong>保護操作：</strong>{active.length ? `${active.length}件の適用報告あり` : "適用中と確認できる操作はありません"}{pending.length ? ` · 承認・適用・解除待ち ${pending.length}件` : ""} <Link href={url("protections")}>対象・範囲を確認</Link></p>
    <p><strong>AI分析：</strong>{analyses[0] ? `最終実行 ${new Date(analyses[0].createdAt).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })}` : "閲覧できる分析履歴なし"} <Link href={url("ai")}>分析結果・質問</Link></p>
  </div>;
}
