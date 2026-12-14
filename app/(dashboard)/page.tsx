import {
  SecurityWorkspace,
  securityViews,
  GlobalSecuritySummary,
} from "./security-workspace";
import { monitoringSnapshot, monitoringConnection } from "../../src/monitoring-snapshot";
import {
  monitoringMode,
  internalMonitoringAllowed,
} from "../../src/monitoring-policy";
import { PlatformPage, platformViews, type PlatformView } from "./platform";
import { MonitoringSummary } from "./monitoring-summary";
import { CustomerDashboard } from "./customer";
import { receiptLabels, receiptStatus } from "../../src/monitoring-status";
import { NotificationIcon } from "../notification-icon";
import { isIP } from "node:net";
import { Home, receiptTime } from "./home";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { categories, type SecurityEvent } from "@seqmo/core";
import { initialRules, statuses, type Project } from "../../src/store";
import {
  authenticate,
  currentAccess,
  userMemberships,
} from "../../src/session";
import {
  can,
  canProject,
  canOrganization,
  isOperator,
  roles,
} from "../../src/access";
import { cloudMode, serviceRole } from "../../src/cloud/config";
import { listMembers } from "../../src/cloud/organizations";
import {
  alertsFor,
  evidence,
  explore,
  filters,
  issueFor,
  issuesFor,
  projectsFor,
  recipientFor,
  rulesFor,
} from "../../src/dashboard-data";
import { MutationForm, SystemGrantEditor } from "./controls";

const views = {
  ...(Object.fromEntries(
    Object.entries(securityViews).map(([key, title]) => [
      key,
      [title, "監視と対応の実施記録"],
    ]),
  ) as Record<keyof typeof securityViews, [string, string]>),
  ...(Object.fromEntries(
    Object.entries(platformViews).map(([key, title]) => [
      key,
      [title, "監視・対応管理"],
    ]),
  ) as Record<PlatformView, [string, string]>),
  overview: ["ホーム", "セキュリティイベントと監視状態を確認"],
  issues: ["問題", "検知された問題を調査し、対応状況を管理"],
  explore: ["記録をさがす", "収集済みのセキュリティイベントを検索"],
  traces: ["処理の流れ", "トレースに紐づくイベントを時系列で確認"],
  alerts: ["お知らせ設定", "検知ルールから発行された通知を確認"],
  projects: ["システム一覧", "システムごとの監視方式と接続設定を管理"],
  settings: ["設定", "プロジェクトの検知ルールを管理"],
  members: ["メンバー", "組織のメンバーとアクセス権限を管理"],
} as const;

const periods: Record<string, number> = {
  "1h": 1,
  "24h": 24,
  "7d": 168,
  "30d": 720,
};
type Query = Record<string, string | string[] | undefined>;
const formatDate = (date: string) =>
  new Intl.DateTimeFormat("ja-JP", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "Asia/Tokyo",
  }).format(new Date(date));

function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="empty">
      <span aria-hidden="true">◇</span>
      <p>{children}</p>
    </div>
  );
}
function Status({ project }: { project: Project }) {
  if (monitoringMode(project) === "external") {
    const status = monitoringSnapshot(project).features.external;
    return (
      <span className={`status ${status.state === "monitoring" ? "live" : ""}`}>
        <i />
        {status.label}
      </span>
    );
  }
  const status = receiptStatus(project.last_seen);
  return (
    <span className={`status ${status === "receiving" ? "live" : ""}`}>
      <i />
      {receiptLabels[status]}
    </span>
  );
}
function EventTable({
  events,
  url,
  traceDetails,
}: {
  events: SecurityEvent[];
  traceDetails?: boolean;
  url: (values: Record<string, string>) => string;
}) {
  return events.length ? (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>受信日時 (JST)</th>
            <th>カテゴリ / アクション</th>
            <th>結果</th>
            <th>API / リソース</th>
            <th>IP</th>
            <th>ユーザー / セッション</th>
            {traceDetails ? (
              <>
                <th>リクエスト ID</th>
                <th>HTTP / 処理時間</th>
              </>
            ) : (
              <th>トレース</th>
            )}
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td>{formatDate(event.receivedAt)}</td>
              <td>
                <strong>{event.action}</strong>
                <small>{event.category}</small>
              </td>
              <td>
                <span className={`badge ${event.result}`}>{event.result}</span>
              </td>
              <td className="mono">{event.route ?? event.resource ?? "—"}</td>
              <td className="mono">{event.ip ?? "—"}</td>
              <td className="mono">
                {event.category === "authentication" &&
                event.result === "failure"
                  ? "本人未確認"
                  : (event.actorId ?? "—")}
                <small>
                  {event.sessionId ? (
                    <Link
                      className="accent"
                      href={url({ view: "replays", session: event.sessionId })}
                    >
                      {event.sessionId}
                    </Link>
                  ) : (
                    "—"
                  )}
                </small>
              </td>
              {traceDetails ? (
                <>
                  <td className="mono">{event.requestId ?? "—"}</td>
                  <td>
                    {event.metadata?.status == null
                      ? "—"
                      : String(event.metadata.status)}{" "}
                    ·{" "}
                    {event.metadata?.durationMs == null
                      ? "—"
                      : String(event.metadata.durationMs) + " ms"}
                  </td>
                </>
              ) : (
                <td>
                  {event.traceId ? (
                    <Link
                      href={url({ view: "traces", trace: event.traceId })}
                      className="mono accent"
                    >
                      {event.traceId.slice(0, 12)}…
                    </Link>
                  ) : (
                    "—"
                  )}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  ) : (
    <Empty>該当するイベントはありません</Empty>
  );
}

export default async function Dashboard({
  searchParams,
}: {
  searchParams: Promise<Query>;
}) {
  if (serviceRole() !== "dashboard") notFound();
  const user = await authenticate();
  if (!user) redirect("/login");
  const query = await searchParams;
  const get = (key: string) =>
    typeof query[key] === "string" ? String(query[key]).slice(0, 200) : "";
  const access = await currentAccess(get("org") || undefined);
  if (!access)
    return (
      <main className="main">
        <div className="body">
          <section className="panel">
            <Empty>
              {get("org")
                ? "この組織へのアクセス権限がありません"
                : "所属している組織がありません"}
            </Empty>
            {get("org") && <Link href="/">組織一覧に戻る</Link>}
          </section>
        </div>
      </main>
    );
  const memberships = await userMemberships(user.uid);
  const organizationConfig = canOrganization(access, "configure");
  const membershipAdmin = cloudMode() && canOrganization(access, "members");
  const view = Object.hasOwn(views, get("view"))
    ? (get("view") as keyof typeof views)
    : "overview";
  const period = Object.hasOwn(periods, get("period")) ? get("period") : "24h";
  const now = Date.now();
  const sinceMs = now - periods[period] * 3_600_000;
  const since = new Date(sinceMs).toISOString();
  const projects = await projectsFor(access);
  const project =
    projects.find((candidate) => candidate.id === get("project")) ??
    (get("project") ? undefined : projects[0]);
  const pid = project?.id ?? "";
  const config = project
    ? canProject(access, pid, "configure")
    : organizationConfig;
  const respond = project ? canProject(access, pid, "respond") : false;
  const url = (values: Record<string, string>) =>
    "/?" +
    new URLSearchParams({ org: access.org, project: pid, period, ...values });
  const api = (path: string) =>
    path + "?" + new URLSearchParams({ org: access.org });
  if (Object.hasOwn(securityViews, view))
    return (
      <SecurityWorkspace
        memberships={memberships}
        access={access}
        project={project}
        projects={projects}
        view={view as keyof typeof securityViews}
      />
    );
  if (Object.hasOwn(platformViews, view))
    return (
      <PlatformPage
        access={access}
        memberships={memberships}
        projects={projects}
        project={project}
        feature={view as PlatformView}
        session={get("session")}
        issue={get("issue")}
        month={get("month")}
      />
    );
  if (!isOperator(access)) {
    if (view === "overview")
      return (
        <SecurityWorkspace
          memberships={memberships}
          access={access}
          project={project}
          projects={projects}
          view="customer-home"
        />
      );
    if (["traces", "settings", "members"].includes(view)) notFound();
    return (
      <CustomerDashboard
        access={access}
        memberships={memberships}
        projects={projects}
        project={project}
        view={view}
        since={since}
        now={now}
        period={period}
        url={url}
        query={Object.fromEntries(
          [
            "actor",
            "ip",
            "session",
            "action",
            "category",
            "result",
            "issue",
          ].map((key) => [key, get(key)]),
        )}
      />
    );
  }
  const issue =
    view === "issues" ? await issueFor(project, get("issue")) : undefined;
  const base = "/v1/projects/" + pid;
  const orgInput = <input type="hidden" name="org" value={access.org} />;
  let content: React.ReactNode;

  if (view === "members") {
    if (!membershipAdmin) notFound();
    const members = await listMembers(access.org);
    content = (
      <div className="two-col">
        <section className="panel">
          <h2>組織メンバー</h2>
          {members.map((member) => (
            <div className="project-row" key={member.uid}>
              <div>
                <span className="mono">{member.uid}</span>
                <small>
                  {member.role}
                  {member.uid === user.uid ? " · 自分" : ""}
                </small>
              </div>
              <MutationForm
                className="filters"
                endpoint={api("/v1/members")}
                label="権限を更新"
              >
                <input type="hidden" name="uid" value={member.uid} />
                <label>
                  ロール
                  <select
                    name="role"
                    aria-label="ロール"
                    defaultValue={member.role}
                  >
                    {roles.map((role) => (
                      <option key={role}>{role}</option>
                    ))}
                  </select>
                </label>
              </MutationForm>
              <MutationForm
                endpoint={api("/v1/members")}
                label="削除"
                confirmation="このメンバーの組織アクセスを取り消しますか？"
              >
                <input type="hidden" name="uid" value={member.uid} />
                <input type="hidden" name="role" value="remove" />
              </MutationForm>
              <SystemGrantEditor
                endpoint={api("/v1/members")}
                uid={member.uid}
                role={member.role}
                grants={member.systemGrants}
                projects={projects}
              />
            </div>
          ))}
        </section>
        <section className="panel">
          <h2>メンバーを追加</h2>
          <MutationForm
            className="stack"
            endpoint={api("/v1/members")}
            label="追加"
          >
            <label>
              メールアドレス
              <input type="email" name="email" maxLength={320} required />
            </label>
            <label>
              ロール
              <select
                name="role"
                aria-label="追加するロール"
                defaultValue="Viewer"
              >
                {roles.map((role) => (
                  <option key={role}>{role}</option>
                ))}
              </select>
            </label>
          </MutationForm>
        </section>
      </div>
    );
  } else if (view === "projects")
    content = (
      <div className="two-col">
        <section className="panel">
          <h2>監視プロジェクト</h2>
          {projects.length ? (
            projects.map((item) => (
              <div className="project-row" key={item.id}>
                <div>
                  <Link
                    className="accent"
                    href={url({ view: "overview", project: item.id })}
                  >
                    {item.name}
                  </Link>
                  <small>
                    {monitoringMode(item) === "external"
                      ? "外部監視"
                      : "トータル監視"}{" "}
                    · 契約: {item.contract_status ?? "active"} ·{" "}
                    {item.environment} · {item.url}
                  </small>
                </div>
                <Status project={item} />
                {canProject(access, item.id, "configure") &&
                  internalMonitoringAllowed(item) && (
                    <div className="row-actions">
                      <MutationForm
                        endpoint={api(`/v1/projects/${item.id}/rotate-key`)}
                        label="キー再発行"
                        confirmation="現在の SDK キーは失効します。再発行しますか？"
                      />
                      <MutationForm
                        endpoint={api(`/v1/projects/${item.id}/revoke-key`)}
                        label="キー失効"
                        confirmation="SDK からのイベント受信を停止しますか？"
                      />
                    </div>
                  )}
                {monitoringMode(item) === "total" ? (
                  <MonitoringSummary project={item} now={now} />
                ) : (
                  <p>
                    公開URLを外部から監視します。SDK・内部ログ・データベース接続は不要です。
                  </p>
                )}
                {canProject(access, item.id, "configure") && (
                  <MutationForm
                    endpoint={api(`/v1/projects/${item.id}/monitoring`)}
                    label="監視設定を保存"
                    className="filters"
                  >
                    <input
                      type="hidden"
                      name="monitoringConfig"
                      value="external"
                    />
                    <label className="checkbox">
                      <input
                        type="checkbox"
                        name="enabled"
                        defaultChecked={Boolean(item.external_enabled)}
                      />
                      外部監視（5分ごと）
                    </label>
                  </MutationForm>
                )}
              </div>
            ))
          ) : (
            <Empty>監視プロジェクトはまだありません</Empty>
          )}
        </section>
        {organizationConfig && (
          <section className="panel">
            <h2>プロジェクトを作成</h2>
            <MutationForm
              className="stack"
              endpoint={api("/v1/projects")}
              label="プロジェクトを作成"
            >
              <label>
                プロジェクト名
                <input
                  name="name"
                  placeholder="例: Customer Portal"
                  maxLength={80}
                  required
                />
              </label>
              <label>
                対象 URL
                <input
                  name="url"
                  type="url"
                  placeholder="https://app.example.com"
                  maxLength={240}
                  required
                />
              </label>
              <label>
                監視方式
                <select
                  name="monitoringMode"
                  aria-label="監視方式"
                  defaultValue="external"
                >
                  <option value="external">外部監視（SDK不要）</option>
                  <option value="total">
                    トータル監視（MOGCIA開発・保守）
                  </option>
                </select>
              </label>
              <label>
                環境
                <select name="environment" aria-label="環境">
                  <option>production</option>
                  <option>staging</option>
                  <option>development</option>
                </select>
              </label>
            </MutationForm>
          </section>
        )}
      </div>
    );
  else if (view === "overview") {
    content = (
      <>
        <GlobalSecuritySummary
          access={access}
          projects={projects}
          memberships={memberships}
        />
        <Home
          project={project}
          projects={projects}
          since={since}
          now={now}
          period={period}
          url={url}
          canConfigure={config}
          access={access}
        />
      </>
    );
  } else if (!project)
    content = (
      <section className="panel">
        <Empty>
          監視を開始するにはプロジェクトを選択または作成してください
        </Empty>
        {config && (
          <Link
            className="primary button-link"
            href={url({ view: "projects" })}
          >
            プロジェクトを作成
          </Link>
        )}
      </section>
    );
  else if (view === "explore" || view === "traces") {
    const term = view === "explore" ? get("search").trim() : "";
    const inferred = term
      ? { [isIP(term) ? "ip" : term.startsWith("/") ? "route" : "actor"]: term }
      : {};
    const active = Object.fromEntries(
      filters
        .filter(
          (filter) =>
            (view === "explore" || filter.key === "trace") && get(filter.key),
        )
        .map((filter) => [filter.key, get(filter.key)]),
    );
    const eventFilters = { ...inferred, ...active };
    const events = await explore(
      project,
      since,
      eventFilters,
      view === "traces",
    );
    content = (
      <section className="panel">
        <form className="filters">
          {orgInput}
          <input type="hidden" name="project" value={pid} />
          <input type="hidden" name="view" value={view} />
          <input type="hidden" name="period" value={period} />
          {filters
            .filter((filter) => view === "explore" || filter.key === "trace")
            .map((filter) => (
              <label key={filter.key}>
                {filter.label}
                {filter.key === "category" ? (
                  <select name={filter.key} defaultValue={get(filter.key)}>
                    <option value="">すべて</option>
                    {categories.map((category) => (
                      <option key={category}>{category}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    name={filter.key}
                    defaultValue={eventFilters[filter.key] ?? ""}
                    maxLength={200}
                  />
                )}
              </label>
            ))}
          <button type="submit" className="primary">
            検索
          </button>
        </form>
        {view === "traces" && !get("trace") ? (
          <Empty>
            Trace ID を入力するか、記録の一覧からトレースを開いてください
          </Empty>
        ) : (
          <>
            <p className="muted count-label">
              {events.length} 件（最大 100 件）
            </p>
            <EventTable
              events={events}
              url={url}
              traceDetails={view === "traces"}
            />
          </>
        )}
      </section>
    );
  } else if (view === "issues") {
    if (get("issue") && !issue)
      content = (
        <section className="panel">
          <Empty>Issue が見つかりません</Empty>
        </section>
      );
    else if (issue) {
      const events = await evidence(project, issue);
      content = (
        <>
          <section className="panel">
            <Link className="accent" href={url({ view: "issues" })}>
              ← 問題一覧
            </Link>
            <header className="panel-heading issue-heading">
              <h2>{issue.title}</h2>
              <Link
                className="accent"
                href={url({ view: "ai", issue: issue.id })}
              >
                AIで調査
              </Link>
              <span className="badge high">{issue.severity}</span>
            </header>
            <dl>
              <div>
                <dt>ルール</dt>
                <dd>{issue.rule}</dd>
              </div>
              <div>
                <dt>対象</dt>
                <dd className="mono">{issue.scope}</dd>
              </div>
              <div>
                <dt>発生回数</dt>
                <dd>{issue.count}</dd>
              </div>
              <div>
                <dt>初回・最終検出 (JST)</dt>
                <dd>
                  {formatDate(issue.first_seen)} – {formatDate(issue.last_seen)}
                </dd>
              </div>
            </dl>
            {respond ? (
              <MutationForm
                className="filters"
                endpoint={api(`${base}/issues/${issue.id}`)}
                label="更新"
              >
                <label>
                  ステータス
                  <select
                    name="status"
                    aria-label="ステータス"
                    defaultValue={issue.status}
                  >
                    {statuses.map((status) => (
                      <option key={status}>{status}</option>
                    ))}
                  </select>
                </label>
                <label>
                  担当者
                  <input
                    name="assignee"
                    defaultValue={issue.assignee ?? ""}
                    maxLength={80}
                  />
                </label>
              </MutationForm>
            ) : (
              <p>
                {issue.status} · {issue.assignee ?? "担当者未設定"}
              </p>
            )}
          </section>
          <section className="panel">
            <h2>根拠イベント</h2>
            <EventTable events={events} url={url} />
          </section>
        </>
      );
    } else {
      const status = get("status");
      const severity = get("severity");
      const matches = await issuesFor(
        project,
        since,
        status,
        severity,
        get("q"),
      );
      content = (
        <section className="panel">
          <form className="filters">
            {orgInput}
            <input type="hidden" name="view" value="issues" />
            <input type="hidden" name="project" value={pid} />
            <input type="hidden" name="period" value={period} />
            <label>
              検索
              <input name="q" defaultValue={get("q")} />
            </label>
            <label>
              重要度
              <select name="severity" defaultValue={severity}>
                <option value="">すべて</option>
                <option>critical</option>
                <option>high</option>
              </select>
            </label>
            <label>
              ステータス
              <select name="status" defaultValue={status}>
                <option value="">すべて</option>
                {statuses.map((option) => (
                  <option key={option}>{option}</option>
                ))}
              </select>
            </label>
            <button className="primary">絞り込む</button>
          </form>
          {matches.length ? (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Issue</th>
                    <th>重要度</th>
                    <th>ステータス</th>
                    <th>回数</th>
                    <th>担当者</th>
                    <th>最終検出 (JST)</th>
                  </tr>
                </thead>
                <tbody>
                  {matches.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <Link
                          className="accent"
                          href={url({ view: "issues", issue: item.id })}
                        >
                          {item.title}
                        </Link>
                        <small>
                          {item.rule} · {item.scope}
                        </small>
                      </td>
                      <td>
                        <span className="badge high">{item.severity}</span>
                      </td>
                      <td>{item.status}</td>
                      <td>{item.count}</td>
                      <td>{item.assignee ?? "—"}</td>
                      <td>{formatDate(item.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>該当する Issue はありません</Empty>
          )}
        </section>
      );
    }
  } else if (view === "alerts") {
    const [alerts, recipient] = await Promise.all([
      alertsFor(project, since),
      config ? recipientFor(project) : undefined,
    ]);
    const emailLabels: Record<string, string> = {
      pending: "メール送信待ち",
      accepted: "メール送信受付済み",
      failed: "メール送信失敗",
      cancelled: "メール送信取消",
    };
    content = (
      <>
        {config && (
          <section className="panel">
            <h2>メール通知</h2>
            <MutationForm
              className="filters"
              endpoint={api(`${base}/email-settings`)}
              label="保存"
            >
              <label>
                通知先メールアドレス
                <input
                  name="recipient"
                  type="email"
                  maxLength={254}
                  defaultValue={String(recipient ?? "")}
                />
              </label>
            </MutationForm>
            <small>
              通知先を空欄にすると停止します。送信にはワーカー側のメール設定が必要です。
            </small>
          </section>
        )}
        <section className="panel">
          <h2>通知履歴</h2>
          {alerts.length ? (
            alerts.map((alert) => (
              <div className="project-row" key={String(alert.id)}>
                <div>
                  <Link
                    className="accent"
                    href={url({ view: "issues", issue: String(alert.issue) })}
                  >
                    {String(alert.title)}
                  </Link>
                  <small>
                    {formatDate(String(alert.created))} JST{" "}
                    {emailLabels[String(alert.email_status)]}
                  </small>
                </div>
                <span className="badge high">{String(alert.severity)}</span>
                {alert.read_at ? (
                  <small>確認済み</small>
                ) : (
                  respond && (
                    <MutationForm
                      endpoint={api(`${base}/alerts/${alert.id}`)}
                      label="確認済みにする"
                    />
                  )
                )}
              </div>
            ))
          ) : (
            <Empty>選択期間に通知はありません</Empty>
          )}
        </section>
      </>
    );
  } else {
    const rules = await rulesFor(project);
    content = (
      <section className="panel">
        <h2>検知ルール</h2>
        {rules.map((record) => {
          const rule = initialRules.find(
            (candidate) => candidate.id === record.id,
          );
          return (
            <div className="rule-row" key={String(record.id)}>
              <div>
                <strong>{rule?.title}</strong>
                <small>{String(record.id)} · 5 分間</small>
              </div>
              {config ? (
                <MutationForm
                  className="filters"
                  endpoint={api(`${base}/rules/${record.id}`)}
                  label="保存"
                >
                  <label className="checkbox">
                    <input
                      name="enabled"
                      type="checkbox"
                      defaultChecked={Boolean(record.enabled)}
                    />
                    有効
                  </label>
                  <label>
                    しきい値
                    <input
                      name="threshold"
                      type="number"
                      min={1}
                      max={500}
                      defaultValue={Number(record.threshold)}
                      required
                    />
                  </label>
                </MutationForm>
              ) : (
                <small>
                  {record.enabled ? "有効" : "無効"} ·{" "}
                  {String(record.threshold)} 件
                </small>
              )}
            </div>
          );
        })}
      </section>
    );
  }

  return (
    <main className="main" key={access.org}>
      <header className="topbar">
        {memberships.length > 1 && (
          <form className="scope-form">
            <label>
              <span className="sr-only">組織</span>
              <select name="org" aria-label="組織" defaultValue={access.org}>
                {memberships.map((item) => (
                  <option key={item.org} value={item.org}>
                    {item.name}
                  </option>
                ))}
              </select>
            </label>
            <button>切り替え</button>
          </form>
        )}
        {projects.length > 0 && (
          <>
            <form className="scope-form project-picker">
              {orgInput}
              <input type="hidden" name="view" value={view} />
              <input type="hidden" name="period" value={period} />
              <label>
                <span className="sr-only">プロジェクト</span>
                <select name="project" defaultValue={pid}>
                  {!project && (
                    <option value="" disabled>
                      システムを選択
                    </option>
                  )}
                  {projects.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name} / {item.environment}
                    </option>
                  ))}
                </select>
              </label>
              <button type="submit" aria-label="選択したプロジェクトを表示">
                →
              </button>
            </form>
            <nav className="time-tabs" aria-label="表示期間">
              {[
                ["24h", "24時間"],
                ["7d", "7日"],
                ["30d", "30日"],
              ].map(([key, label]) => (
                <Link
                  key={key}
                  aria-current={period === key ? "true" : undefined}
                  href={url({
                    view,
                    period: key,
                    ...(view === "issues" && issue ? { issue: issue.id } : {}),
                    ...Object.fromEntries(
                      [
                        ...filters.map((filter) => filter.key),
                        "search",
                        "status",
                        "severity",
                        "q",
                      ]
                        .filter((name) => get(name))
                        .map((name) => [name, get(name)]),
                    ),
                  })}
                >
                  {label}
                </Link>
              ))}
            </nav>
          </>
        )}
        {project ? (
          <form className="top-search">
            {orgInput}
            <input name="view" type="hidden" value="explore" />
            <input name="period" type="hidden" value={period} />
            <input name="project" type="hidden" value={pid} />
            <button type="submit" aria-label="記録を検索">
              ⌕
            </button>
            <input
              name="search"
              aria-label="IP・API・ユーザーで検索"
              placeholder="IP・API・ユーザーで検索"
              maxLength={200}
              defaultValue={get("search")}
            />
          </form>
        ) : (
          <span className="top-workspace">{access.name}</span>
        )}
        <Link
          className="top-icon"
          href={url({ view: "alerts" })}
          aria-label="お知らせ設定"
        >
          <NotificationIcon />
        </Link>
        {membershipAdmin ? (
          <Link
            className="avatar"
            href={url({ view: "members" })}
            aria-label="組織メンバーを管理"
          >
            {access.name.slice(0, 1)}
          </Link>
        ) : (
          <span className="avatar" title={access.role}>
            {access.name.slice(0, 1)}
          </span>
        )}
      </header>
      <div className={`body ${view === "overview" ? "home-body" : ""}`}>
        <header className="page-heading">
          <div>
            <h1>{views[view][0]}</h1>
            <p>
              {view === "overview" && project
                ? monitoringMode(project) === "external"
                  ? monitoringConnection(project, now).label
                  : project.last_seen
                  ? `最終受信 ${receiptTime(project.last_seen, now)} · ${receiptLabels[receiptStatus(project.last_seen, now)]}`
                  : "SDKからの受信待ち"
                : views[view][1]}
            </p>
          </div>
          {view !== "overview" && project && <Status project={project} />}
        </header>
        {content}
      </div>
    </main>
  );
}
