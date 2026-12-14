import { Home } from "./home";
import { MonitoringSummary } from "./monitoring-summary";
import Link from "next/link";
import { canProject, type Access, type Membership } from "../../src/access";
import type { Project } from "../../src/store";
import { alertsFor, explore, issuesFor, overview, recipientFor } from "../../src/dashboard-data";
import { receiptDescriptions, receiptLabels, receiptStatus } from "../../src/monitoring-status";
import { MutationForm } from "./controls";

const issueStates: Record<string, string> = { New: "未確認", Acknowledged: "確認中", Investigating: "確認中", "In Progress": "対応中", Resolved: "解決済み", Verified: "対応不要", Ignored: "誤検知" };
const severity = (value: string) => value === "critical" ? "緊急対応が必要" : ["high", "medium"].includes(value) ? "確認が必要" : "お知らせ";
const date = (value: string) => new Date(value).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" });
const eventNames: Record<string, string> = { login_failed: "ログイン失敗", login_success: "ログイン成功", logout: "ログアウト", data_exported: "データ出力", request_error: "システムエラー", http_request: "アクセス", access_denied: "アクセス拒否", heartbeat: "接続確認", business_failed: "業務処理の失敗" };

export async function CustomerDashboard({ access, memberships, projects, project, view, since, now, period, url, query }: {
  access: Access; memberships: Membership[]; projects: Project[]; project?: Project; view: string; since: string; now: number; period: string;
  url: (values: Record<string, string>) => string; query: Record<string, string>;
}) {
  const api = (path: string) => path + "?" + new URLSearchParams({ org: access.org });
  const respond = project ? canProject(access, project.id, "respond") : false;
  const configure = project ? canProject(access, project.id, "configure") : false;
  const titles: Record<string, string> = { overview: "ホーム", explore: "アクセス・利用状況", projects: "システム監視", issues: "アラート・対応", alerts: "通知設定" };
  let content: React.ReactNode;
  if (view === "projects") {
    content = <section className="panel"><h2>登録システム</h2><p><Link href={url({ view: "availability" })}>監視・復旧履歴</Link></p>{projects.length ? projects.map(item => <div className="project-row" key={item.id}>
      <div><Link href={url({ view: "overview", project: item.id })}>{item.name}</Link><small>{item.url}</small></div>
      <MonitoringSummary project={item} now={now} />
    </div>) : <p>監視対象の登録は保守担当者へご依頼ください。</p>}</section>;
  } else if (!project) content = <section className="panel"><h2>システムを選択してください</h2><p>登録・接続については保守担当者へご相談ください。</p></section>;
  else if (view === "explore") {
    const filters = Object.fromEntries(["actor", "ip", "session", "action", "category", "result"].filter(key => query[key]).map(key => [key, query[key]]));
    const events = await explore(project, since, filters, false);
    content = <section className="panel"><form className="filters">
      <input type="hidden" name="org" value={access.org} /><input type="hidden" name="project" value={project.id} /><input type="hidden" name="view" value="explore" />
      {[["actor", "ユーザーID"], ["ip", "アクセス元IP"], ["session", "セッションID"], ["action", "操作種別"]].map(([key, label]) => <label key={key}>{label}<input name={key} maxLength={200} defaultValue={query[key]} /></label>)}
      <label>記録の種類<select name="category" defaultValue={query.category}><option value="">すべて</option><option value="authentication">ログイン</option><option value="activity">ユーザー操作</option><option value="api">アクセス</option><option value="system">システム</option><option value="business">業務処理</option></select></label>
      <button className="primary">検索</button></form><p>直近24時間・最大100件。認証に失敗した記録の入力情報は、本人確認済みの情報ではありません。</p>
      <div className="table-scroll"><table><thead><tr><th>日時（日本時間）</th><th>操作</th><th>結果</th><th>ユーザーID</th><th>アクセス元IP</th></tr></thead><tbody>{events.map(event => <tr key={event.id}>
        <td>{date(event.receivedAt)}</td><td>{eventNames[event.action] ?? "利用操作"}</td><td>{event.result === "success" ? "成功" : event.result === "blocked" ? "拒否" : event.result === "failure" ? "失敗" : "未確認"}</td>
        <td>{event.category === "authentication" && event.result === "failure" ? "本人未確認" : event.actorId ?? "—"}</td><td>{event.ip ?? "—"}</td>
      </tr>)}</tbody></table></div>{!events.length && <p>該当する記録はありません。</p>}</section>;
  } else if (view === "issues") {
    const issues = await issuesFor(project, "1970-01-01T00:00:00.000Z", "", "", "");
    content = <section className="panel"><h2>確認・対応が必要な問題</h2><p><Link href={url({ view: "incidents" })}>調査・対応の履歴</Link> · <Link href={url({ view: "protections" })}>保護操作の申請・承認</Link> · <Link href={url({ view: "alerts" })}>通知履歴</Link></p><p>確認後、顧客管理者または保守担当者が対応を判断してください。全期間の最新100件を表示しています。</p>
      {issues.map(issue => <div className="project-row" key={issue.id}><div><strong>{issue.title}</strong><Link href={url({ view: "ai", issue: issue.id })}>この警告をAIに質問</Link><small>{severity(issue.severity)} · 最終検知 {date(issue.last_seen)}</small><small>業務への影響：未確認。保守担当者に状況の確認をご依頼ください。</small><small>対応担当：{issue.assignee ?? "未設定"}</small></div>
        {respond ? <MutationForm endpoint={api(`/v1/projects/${project.id}/issues/${issue.id}`)} label="対応状況を更新" className="filters">
          <label>対応状況<select name="status" defaultValue={issue.status}>{Object.entries(issueStates).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
          <label>担当者<input name="assignee" defaultValue={issue.assignee ?? ""} maxLength={80} /></label>
        </MutationForm> : <span>{issueStates[issue.status]}</span>}</div>)}{!issues.length && <p>選択期間に検知された問題はありません。監視が正常に動作しているかも併せて確認してください。</p>}</section>;
  } else if (view === "alerts") {
    const [alerts, recipient] = await Promise.all([alertsFor(project, since), configure ? recipientFor(project) : undefined]);
    content = <>{configure && <section className="panel"><h2>通知先</h2><MutationForm className="filters" endpoint={api(`/v1/projects/${project.id}/email-settings`)} label="保存">
      <label>メールアドレス<input name="recipient" type="email" maxLength={254} defaultValue={String(recipient ?? "")} /></label></MutationForm><p>配信には保守担当者による送信サービス設定が必要です。</p></section>}
      <section className="panel"><h2>お知らせ</h2>{alerts.map(alert => <div className="project-row" key={String(alert.id)}><div><strong>{String(alert.title)}</strong><small>{date(String(alert.created))} · {severity(String(alert.severity))}</small></div>
        {alert.read_at ? <span>確認済み</span> : respond && <MutationForm endpoint={api(`/v1/projects/${project.id}/alerts/${alert.id}`)} label="確認済みにする" />}</div>)}{!alerts.length && <p>直近24時間のお知らせはありません。</p>}</section></>;
  } else {
    content = <Home access={access} project={project} projects={projects} since={since} now={now} period={period} url={url} canConfigure={configure} />;
  }
  return <main className="main"><header className="topbar"><span className="top-workspace">{access.name}</span>
    <form className="scope-form"><input type="hidden" name="view" value={view} /><label>企業<select name="org" defaultValue={access.org}>{memberships.map(item => <option key={item.org} value={item.org}>{item.name}</option>)}</select></label>
      <label>システム<select name="project" defaultValue={project?.id ?? ""}><option value="">選択してください</option>{projects.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label><button>切り替え</button></form></header>
    <div className="body"><header className="page-heading"><div><h1>{titles[view] ?? "ホーム"}</h1><p>システムの状況と必要な対応を確認できます。</p></div></header>{content}</div></main>;
}
