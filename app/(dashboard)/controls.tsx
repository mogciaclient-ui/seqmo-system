"use client";

import { isOperator, type Membership } from "../../src/access";
import { NavigationIcon, type NavigationIconName } from "../navigation-icon";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";

export function MutationForm({ endpoint, children, label, className, confirmation }: {
  endpoint: string; children?: ReactNode; label: string; className?: string; confirmation?: string;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [secret, setSecret] = useState<{ id?: string; key: string }>();
  const [saved, setSaved] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (confirmation && !window.confirm(confirmation)) return;
    const form = event.currentTarget;
    const data: Record<string, unknown> = Object.fromEntries(new FormData(form));
    if ("monitoringConfig" in data) data.enabled = data.enabled === "on";
    if ("threshold" in data) {
      data.threshold = Number(data.threshold);
      data.enabled = data.enabled === "on";
    }
    setPending(true);
    setError("");
    setSaved(false);
    setSecret(undefined);
    try {
      const response = await fetch(endpoint, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data),
      });
      const result = await response.json();
      if (!response.ok) {
        setError(result.error === "last_owner" ? "組織には Owner が少なくとも 1 人必要です。" : "操作に失敗しました。入力と権限を確認してください。");
        return;
      }
      if (typeof result.key === "string") setSecret(result);
      if (response.status === 201) form.reset();
      setSaved(true);
      router.refresh();
    } catch { setError("通信に失敗しました。"); }
    finally { setPending(false); }
  }
  return <form className={className} onSubmit={submit}>
    {children}
    <button className={children ? "primary" : ""} disabled={pending} type="submit">{pending ? "保存中…" : label}</button>
    {error && <p role="alert" className="danger">{error}</p>}
    {secret && <div className="secret" role="status">
      <strong>SDK キーはこの画面でのみ表示されます。</strong>
      {secret.id && <code>SEQMO_PROJECT_ID={secret.id}</code>}
      <code>SEQMO_INGEST_KEY={secret.key}</code>
    </div>}
    {saved && !secret && <small role="status">保存しました</small>}
  </form>;
}

const monitoring: [NavigationIconName, string][] = [
  ["overview", "ホーム"], ["issues", "問題"], ["explore", "記録をさがす"],
  ["traces", "処理の流れ"], ["alerts", "お知らせ設定"],
];
const workspace: [NavigationIconName, string][] = [["projects", "システム一覧"], ["settings", "設定"]];

export function Navigation({ memberships }: { memberships: Membership[] }) {
  const search = useSearchParams();
  const router = useRouter();
  useEffect(() => {
    const timer = setInterval(() => { if (document.visibilityState === "visible") router.refresh(); }, 60_000);
    const refresh = () => { if (document.visibilityState === "visible") router.refresh(); };
    document.addEventListener("visibilitychange", refresh);
    return () => { clearInterval(timer); document.removeEventListener("visibilitychange", refresh); };
  }, [router]);
  const selected = search.get("view") ?? "overview";
  function link([view, label]: [string, string]) {
    const target = new URLSearchParams({ view });
    for (const key of ["org", "project", "period"]) {
      const value = search.get(key);
      if (value) target.set(key, value);
    }
    return <Link key={view} href={"/?" + target} aria-current={selected === view ? "page" : undefined}>
      <span className="nav-icon"><NavigationIcon name={(({ ai:"assistant",reports:"reports",replays:"activity",monitoring:"monitor",protections:"shield",incidents:"issues",integrations:"projects",audit:"reports",preferences:"settings" } as Record<string,string>)[view] ?? (Object.hasOwn({ overview:1,issues:1,explore:1,traces:1,alerts:1,projects:1,settings:1,vulnerabilities:1 }, view) ? view : "settings")) as NavigationIconName} /></span>{label}
    </Link>;
  }
  const membership = memberships.find(item => item.org === search.get("org")) ?? (search.get("org") ? undefined : memberships[0]);
  const technical = membership && isOperator(membership);
  const customer: [string, string][] = [["overview", "ホーム"], ["systems", "利用システム"], ["security", "セキュリティ"], ["responses", "お知らせ・対応"], ["security-reports", "レポート"]];
  const operator: [string, string][] = [["overview", "全体ダッシュボード"], ["projects", "企業・システム管理"], ["technology", "セキュリティ情報"], ["scans", "スキャン管理"], ["infrastructure", "インフラ・稼働"], ["responses", "問題・対応"], ["ai", "AI分析"], ["security-reports", "レポート"], ["monitoring-settings", "監視設定"], ["system-admin", "システム管理"]];
  return <><span className="nav-section-label">{technical ? "MANAGEMENT" : "WORKSPACE"}</span><nav aria-label="ダッシュボード">{(technical ? operator : customer).map(link)}</nav>{technical ? <details className="sidebar-help"><summary>技術詳細・既存連携</summary>{[["explore", "セキュリティイベント"], ["traces", "認証・操作ログ"], ["protections", "保護ルール"], ["integrations", "既存連携"], ["members", "メンバー"]].map(item => link(item as [string, string]))}</details> : <nav aria-label="補助設定">{link(["preferences", "設定・通知先"])}</nav>}<div className="sidebar-help"><span className="nav-icon"><NavigationIcon name="assistant" /></span><strong>気になることは、AIに。</strong><p>監視記録から、状況を一緒に確認。</p>{link(["ai", "AIに相談する"])}</div><div className="sidebar-organization"><span>{membership?.name.slice(0,1) ?? "S"}</span><div><strong>{membership?.name ?? "企業を選択"}</strong><small>{technical ? "技術管理" : "管理ワークスペース"}</small></div></div></>;
}

export function SystemGrantEditor({ endpoint, uid, role, grants, projects }: {
  endpoint: string; uid: string; role: import("../../src/access").Role;
  grants?: import("../../src/access").SystemGrants; projects: { id: string; name: string }[];
}) {
  const router = useRouter();
  const [all, setAll] = useState(grants === undefined);
  const [selected, setSelected] = useState<Record<string, string>>(grants ?? {});
  const [message, setMessage] = useState(""); const [pending, setPending] = useState(false);
  async function save(event: FormEvent) {
    event.preventDefault(); setPending(true); setMessage("");
    try {
      const response = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ uid, role, systemGrants: all ? "all" : selected }) });
      setMessage(response.ok ? "担当システムの権限を保存しました" : "変更できませんでした。企業Ownerの権限と割当を確認してください。");
      if (response.ok) router.refresh();
    } catch { setMessage("通信に失敗しました。"); } finally { setPending(false); }
  }
  return <details><summary>担当システムと操作権限</summary><form className="stack" onSubmit={save}>
    <label className="checkbox"><input type="checkbox" checked={all} disabled={role === "Owner"} onChange={event => setAll(event.target.checked)} />企業全体の権限を引き継ぐ</label>
    <small>限定する場合、未選択のシステムは閲覧できません。企業ロールを超える権限は付与されません。Ownerは企業全体の管理者です。</small>
    {!all && projects.map(project => <div className="filters" key={project.id}>
      <label className="checkbox"><input type="checkbox" checked={Object.hasOwn(selected, project.id)} onChange={event => setSelected(previous => { const next = { ...previous }; if (event.target.checked) next[project.id] = "Viewer"; else delete next[project.id]; return next; })} />{project.name}</label>
      {Object.hasOwn(selected, project.id) && <label>操作範囲<select aria-label={`${project.name}の操作範囲`} value={selected[project.id]} onChange={event => setSelected(previous => ({ ...previous, [project.id]: event.target.value }))}><option value="Viewer">閲覧</option><option value="Developer">閲覧・対応更新</option><option value="Admin">閲覧・対応・設定</option></select></label>}
    </div>)}
    <button disabled={pending} className="primary">担当範囲を保存</button>{message && <p role="status">{message}</p>}
  </form></details>;
}
