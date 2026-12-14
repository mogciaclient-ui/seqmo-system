import { collectorBindings } from "../../src/platform/collectors/config";
import { currentAccess } from "../../src/session";
import {
  projectsFor,
  issuesFor,
  legacyIssueTotals,
} from "../../src/dashboard-data";
import type { Membership } from "../../src/access";
import Link from "next/link";
import { notFound } from "next/navigation";
import { randomUUID } from "node:crypto";
import { isOperator, canProject, type Access } from "../../src/access";
import type { Project } from "../../src/store";
import {
  allRecords,
  records,
  record,
  type RecordData,
} from "../../src/platform/repository";
import { featureStatuses } from "../../src/platform/feature-status";
import { featureNames } from "../../src/platform/monitoring-config";
import {
  impactLabels,
  type ImpactStatus,
} from "../../src/platform/technologies";
import { responseStates } from "../../src/platform/findings";
import { scanChecks } from "../../src/platform/scans";
import {
  officialSources,
  officialSourceStates,
} from "../../src/platform/intelligence";
import { sharedRecords } from "../../src/platform/shared";
import { SecurityForm } from "./redesign-controls";
export const securityViews = {
  "customer-home": "ホーム",
  security: "セキュリティ",
  responses: "お知らせ・対応",
  technology: "セキュリティ情報",
  scans: "スキャン管理",
  infrastructure: "インフラ・稼働",
  "monitoring-settings": "監視設定",
  "system-admin": "システム管理",
  "security-reports": "レポート",
  systems: "利用システム",
} as const;
const labels: Record<string, string> = {
  external: "外部HTTPS監視",
  official: "技術・公式情報",
  scans: "セキュリティスキャン",
  internal: "内部セキュリティ",
  dependencies: "依存パッケージ",
  source: "ソースコード",
  cloud: "クラウド設定",
  backup: "バックアップ",
  protections: "緊急保護（任意）",
  replay: "障害調査用の画面記録（任意）",
};
const severity: Record<string, string> = {
  critical: "緊急確認",
  high: "優先対応",
  medium: "計画的な確認",
  low: "改善推奨",
  info: "参考情報",
  unknown: "重要度未確認",
};
const date = (value: unknown) =>
  typeof value === "string" && Number.isFinite(Date.parse(value))
    ? new Date(value).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })
    : "未確認";
function Evidence({ row }: { row: RecordData }) {
  return (
    <details>
      <summary>確認した根拠と技術詳細</summary>
      <p>
        記録ID: {row.id} · 更新: {date(row.updatedAt)}
      </p>
      {row.sourceUrl && String(row.sourceUrl).startsWith("https://") ? (
        <a href={String(row.sourceUrl)} target="_blank" rel="noreferrer">
          情報元を確認
        </a>
      ) : null}
      <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
        {JSON.stringify(
          Object.fromEntries(
            Object.entries(row).filter(
              ([key]) =>
                ![
                  "key",
                  "credential",
                  "history",
                  "recipient",
                  "body",
                  "routes",
                  "sourceReference",
                ].includes(key),
            ),
          ),
          null,
          2,
        )}
      </pre>
    </details>
  );
}
export async function GlobalSecuritySummary({
  access,
  projects,
  memberships = [],
}: {
  access: Access;
  projects: Project[];
  memberships?: Membership[];
}) {
  const scopes = await Promise.all(
    memberships
      .filter((member) => member.org !== access.org && isOperator(member))
      .map(async (member) => {
        const scope = await currentAccess(member.org);
        return scope && isOperator(scope)
          ? { scope, projects: await projectsFor(scope) }
          : null;
      }),
  );
  const targets = [
    { scope: access, projects },
    ...scopes.filter(
      (value): value is { scope: Access; projects: Project[] } => !!value,
    ),
  ].flatMap((group) =>
    group.projects.map((project) => ({ project, scope: group.scope })),
  );
  const summaries = await Promise.all(
    targets.map(async ({ project, scope }) => ({
      scope,
      project,
      states: await featureStatuses(scope, project.id),
      findings: await allRecords(scope, project.id, "findings"),
      impacts: await allRecords(scope, project.id, "impacts"),
      legacy: await legacyIssueTotals(project),
    })),
  );
  return (
    <section className="panel">
      <h2>全システムの対応状況</h2>
      <p>
        重大な問題・公式情報と、監視できていない項目をシステムごとに確認できます。
      </p>
      {summaries.map(
        ({ scope, project, states, findings, impacts, legacy }) => (
          <div className="project-row" key={project.id}>
            <div>
              <Link
                href={`/?${new URLSearchParams({ org: scope.org, project: project.id, view: "security" })}`}
              >
                {project.name}
              </Link>
              <small>
                {scope.name} ·{" "}
                {project.monitoring_mode === "external"
                  ? "外部監視"
                  : "トータル監視"}{" "}
                · 契約 {project.contract_status ?? "active"}
              </small>
              <p>
                既存イベントの未対応 {legacy.open}件（緊急確認 {legacy.critical}
                件）
              </p>
              <p>
                対応待ち{" "}
                {
                  findings.filter(
                    (f) =>
                      f.presence === "present" &&
                      !["対象外と確認", "対応完了"].includes(String(f.status)),
                  ).length
                }
                件 · 関連セキュリティ情報{" "}
                {
                  impacts.filter(
                    (i) =>
                      !["not_affected", "resolved"].includes(String(i.status)),
                  ).length
                }
                件
              </p>
            </div>
            <div>
              {Object.entries(states)
                .filter(([name]) => !["replay", "protections"].includes(name))
                .map(([name, state]) => (
                  <small key={name}>
                    {labels[name]}: {state.label}
                  </small>
                ))}
            </div>
          </div>
        ),
      )}
    </section>
  );
}
export async function SecurityWorkspace({
  access,
  project,
  projects,
  view,
  memberships = [],
}: {
  access: Access;
  project?: Project;
  projects: Project[];
  view: keyof typeof securityViews;
  memberships?: Membership[];
}) {
  const operator = isOperator(access);
  if (
    [
      "technology",
      "scans",
      "infrastructure",
      "monitoring-settings",
      "system-admin",
    ].includes(view) &&
    !operator
  )
    notFound();
  if (!project)
    return (
      <main className="main">
        <header className="topbar">
          <form className="scope-form">
            <input type="hidden" name="view" value={view} />
            <label>
              企業
              <select name="org" aria-label="企業" defaultValue={access.org}>
                {(memberships.length
                  ? memberships
                  : [{ org: access.org, name: access.name }]
                ).map((member) => (
                  <option key={member.org} value={member.org}>
                    {member.name}
                  </option>
                ))}
              </select>
            </label>
            <button>切り替え</button>
          </form>
        </header>
        <div className="body">
          <h1>{securityViews[view]}</h1>
          <section className="panel">
            <p>利用システムを登録・選択してください。</p>
            <Link href="/?view=projects">システムの登録</Link>
          </section>
        </div>
      </main>
    );
  const pid = project.id,
    configure = canProject(access, pid, "configure"),
    respond = canProject(access, pid, "respond"),
    query = new URLSearchParams({ org: access.org });
  const api = (feature: string) => `/v1/platform/${pid}/${feature}?${query}`;
  const [
    features,
    findings,
    impacts,
    technologies,
    jobs,
    results,
    checks,
    analyses,
    reports,
    editions,
  ] = await Promise.all([
    featureStatuses(access, pid),
    records(access, pid, "findings"),
    records(access, pid, "impacts"),
    records(access, pid, "technologies"),
    records(access, pid, "scan_jobs"),
    records(access, pid, "scan_results"),
    records(access, pid, "checks"),
    records(access, pid, "analyses"),
    records(access, pid, "reports"),
    records(access, pid, "report_editions"),
  ]);
  const month = new Date(Date.now() + 9 * 3600000).toISOString().slice(0, 7);
  let content: React.ReactNode;
  if (view === "customer-home")
    content = (
      <>
        <section className="panel">
          <h2>監視サービスの状態</h2>
          <p>
            利用システム {projects.length}件 · 対応が必要な問題{" "}
            {
              findings.filter(
                (row) =>
                  row.presence === "present" &&
                  !["対応完了", "対象外と確認"].includes(String(row.status)),
              ).length
            }
            件
          </p>
          <p>
            外部監視: {features.external.label} · 内部監視:{" "}
            {features.internal.label}
          </p>
          <p>監視できていない項目は「セキュリティ」で確認できます。</p>
          <Link
            href={`/?${new URLSearchParams({ org: access.org, project: pid, view: "responses" })}`}
          >
            必要な対応を確認
          </Link>
        </section>
        <section className="panel">
          <h2>直近の点検</h2>
          <p>
            {results[0]
              ? `${date(results[0].createdAt)} · ${String(results[0].status)}`
              : "点検結果はまだありません。"}
          </p>
          <h2>重要なお知らせ</h2>
          {impacts
            .filter(
              (row) =>
                ["high", "critical"].includes(String(row.severity)) &&
                row.status !== "not_affected",
            )
            .slice(0, 5)
            .map((row) => (
              <p key={row.id}>
                {String(row.title)} ·{" "}
                {impactLabels[row.status as ImpactStatus] ?? "確認が必要"}
              </p>
            ))}
        </section>
        <section className="panel">
          <h2>最新の報告書</h2>
          <p>
            {editions[0]
              ? `発行日 ${date(editions[0].issuedAt)}`
              : "発行済みの報告書はありません。"}
          </p>
          <Link
            href={`/?${new URLSearchParams({ org: access.org, project: pid, view: "security-reports" })}`}
          >
            報告書を見る
          </Link>
        </section>
      </>
    );
  else if (view === "systems")
    content = (
      <>
        {projects.map((item) => (
          <section className="panel" key={item.id}>
            <h2>
              <Link
                href={`/?${new URLSearchParams({ org: access.org, project: item.id, view: "security" })}`}
              >
                {item.name}
              </Link>
            </h2>
            <p>{item.url}</p>
            <p>
              {item.monitoring_mode === "external"
                ? "外部監視：公開情報と許可された外部診断"
                : "トータル監視：接続確認済みの内部・外部機能"}
            </p>
            <p>契約: {item.contract_status ?? "active"}</p>
          </section>
        ))}
      </>
    );
  else if (view === "security")
    content = (
      <>
        <section className="panel">
          <h2>実際の監視範囲</h2>
          <p>契約で利用可能でも、未接続の項目は監視中になりません。</p>
          <div className="two-col">
            {Object.entries(features)
              .filter(([name]) => !["replay", "protections"].includes(name))
              .map(([name, state]) => (
                <p key={name}>
                  <strong>{labels[name]}</strong>
                  <br />
                  {state.label}
                </p>
              ))}
          </div>
        </section>
        <section className="panel">
          <h2>関連するセキュリティ情報</h2>
          {impacts
            .filter((row) => row.status !== "not_affected")
            .map((row) => (
              <article className="project-row" key={row.id}>
                <div>
                  <h3>{String(row.title)}</h3>
                  <p>
                    {severity[String(row.severity)] ?? "要確認"} ·{" "}
                    {impactLabels[row.status as ImpactStatus] ??
                      String(row.status)}
                  </p>
                  <p>
                    {String(row.recommendation ?? "保守担当者が確認します。")}
                  </p>
                  <Evidence row={row} />
                </div>
              </article>
            ))}
          {!impacts.length ? (
            <p>
              関連情報はまだありません。台帳の登録と情報取得の実施状況も確認してください。
            </p>
          ) : null}
        </section>
        <section className="panel">
          <h2>直近の点検</h2>
          {results.slice(0, 3).map((row) => (
            <div key={row.id}>
              <p>
                {date(row.createdAt)} · {String(row.status)}
              </p>
              <Evidence row={row} />
            </div>
          ))}
          {!results.length ? <p>診断結果はまだありません。</p> : null}
        </section>
        <section className="panel">
          <h2>AIによる整理</h2>
          <p>
            {analyses[0]
              ? String(analyses[0].summary)
              : "分析結果は未取得です。取得済みの根拠を使って分析します。"}
          </p>
          {operator && configure ? (
            <SecurityForm
              endpoint={api("ai")}
              initial={{
                question:
                  "公式情報・診断・内部情報を関連付け、影響と必要な対応、不明事項を整理してください。",
              }}
              label="取得済み情報を分析"
            />
          ) : null}
          {operator &&
          configure &&
          analyses[0] &&
          Array.isArray(analyses[0].additionalChecks)
            ? analyses[0].additionalChecks.slice(0, 1).map((check: string) => (
                <SecurityForm
                  key={check}
                  endpoint={api("scan-followup")}
                  initial={{ analysisId: analyses[0].id, check }}
                  label="提案された追加診断を予約"
                  confirm="現在の診断許可を確認し、許可された検査を1回予約します。"
                >
                  <p>
                    追加の確認候補: {check}。実行前に許可範囲を再確認します。
                  </p>
                </SecurityForm>
              ))
            : null}
        </section>
      </>
    );
  else if (view === "responses") {
    const [deliveries, legacy] = await Promise.all([
      records(access, pid, "deliveries"),
      issuesFor(
        project,
        new Date(Date.now() - 90 * 86400000).toISOString(),
        "",
        "",
        "",
      ),
    ]);
    const oldStates: Record<string, string> = {
      New: "未確認",
      Acknowledged: "確認済み",
      Investigating: "調査中",
      "In Progress": "対応中",
      Resolved: "対応完了の報告あり",
      Verified: "確認済み（旧記録）",
      Ignored: "対象外と判断（旧記録）",
    };
    content = (
      <>
        <section className="panel">
          <h2>問題と対応</h2>
          {findings.map((row) => (
            <article className="project-row" key={row.id}>
              <div>
                <h3>{String(row.title)}</h3>
                <p>
                  {severity[String(row.severity)] ?? "要確認"} ·{" "}
                  {String(row.status)} ·{" "}
                  {row.presence === "clear" ? "解消の観測あり" : "継続中"}
                </p>
                <p>{String(row.recommendation)}</p>
                {respond ? (
                  <SecurityForm
                    endpoint={api("findings")}
                    kind="finding"
                    initial={{ id: row.id, expectedVersion: row.version }}
                    label="対応を記録"
                  >
                    <label>
                      対応状態
                      <select
                        name="status"
                        aria-label="対応状態"
                        defaultValue={String(row.status)}
                      >
                        {responseStates.map((state) => (
                          <option key={state}>{state}</option>
                        ))}
                      </select>
                    </label>
                    <label>
                      担当者
                      <input
                        name="assignee"
                        defaultValue={String(row.assignee ?? "")}
                        maxLength={100}
                      />
                    </label>
                    <label>
                      対応期限（日本時間）
                      <input name="dueAt" type="date" />
                    </label>
                    <label>
                      対応内容
                      <textarea name="note" maxLength={2000} required />
                    </label>
                    <label>
                      根拠ID（複数はカンマ区切り）
                      <input name="evidenceIds" />
                    </label>
                  </SecurityForm>
                ) : null}
                {operator && respond ? (
                  <SecurityForm
                    endpoint={api("reports")}
                    initial={{
                      type: "incident",
                      incidentId: row.id,
                      title: "インシデント対応報告書",
                      from: new Date(
                        Math.max(
                          Date.now() - 90 * 86400000,
                          Date.parse(String(row.firstDetectedAt)) ||
                            Date.now() - 86400000,
                        ),
                      ).toISOString(),
                      to: new Date().toISOString(),
                    }}
                    label="対応報告書の下書きを作成"
                  />
                ) : null}
                <Evidence row={row} />
              </div>
            </article>
          ))}
          {legacy.map((item) => (
            <article className="project-row" key={"legacy-" + item.id}>
              <div>
                <h3>{item.title}</h3>
                <p>
                  {severity[item.severity] ?? "要確認"} ·{" "}
                  {oldStates[item.status] ?? "未確認"} · 最終検知{" "}
                  {date(item.last_seen)}
                </p>
                <p>
                  以前から継続している監視記録です。解消確認の根拠は詳細記録で確認してください。
                </p>
                {respond ? (
                  <SecurityForm
                    endpoint={`/v1/projects/${pid}/issues/${item.id}?${query}`}
                    initial={{ assignee: item.assignee ?? "" }}
                    label="対応状況を記録"
                  >
                    <label>
                      対応状態
                      <select
                        name="status"
                        aria-label="既存記録の対応状態"
                        defaultValue={
                          [
                            "New",
                            "Acknowledged",
                            "Investigating",
                            "In Progress",
                          ].includes(item.status)
                            ? item.status
                            : "Acknowledged"
                        }
                      >
                        {["Acknowledged", "Investigating", "In Progress"].map(
                          (state) => (
                            <option value={state} key={state}>
                              {oldStates[state]}
                            </option>
                          ),
                        )}
                      </select>
                    </label>
                  </SecurityForm>
                ) : null}
              </div>
            </article>
          ))}
          {!findings.length && !legacy.length ? (
            <p>
              新しい問題記録はありません。従来の検知結果も下のリンクから確認できます。
            </p>
          ) : null}
          <Link
            href={`/?${new URLSearchParams({ org: access.org, project: pid, view: "issues" })}`}
          >
            従来の検知・対応記録
          </Link>
        </section>
        <section className="panel">
          <h2>通知の配送状況</h2>
          {deliveries.slice(0, 20).map((row) => (
            <p key={row.id}>
              {String(row.subject)} · {String(row.status)} ·{" "}
              {date(row.updatedAt)}
            </p>
          ))}
        </section>
      </>
    );
  } else if (view === "technology") {
    const states = await officialSourceStates();
    content = (
      <>
        <section className="panel">
          <h2>情報源の取得状態</h2>
          <p>共通情報源を一度取得し、各システムの技術台帳と照合します。</p>
          {Object.entries(officialSources).map(([id, source]) => (
            <p key={id}>
              {source.name} ·{" "}
              {String(states.find((row) => row.id === id)?.status ?? "未設定")}{" "}
              · 最終成功{" "}
              {date(states.find((row) => row.id === id)?.lastSuccessAt)}
            </p>
          ))}
        </section>
        <section className="panel">
          <h2>技術台帳</h2>
          {technologies.map((row) => (
            <div key={row.id}>
              {String(row.name)} ·{" "}
              {String(row.technologyVersion ?? "バージョン未確認")} ·{" "}
              {String(row.environment)} · {String(row.confidence)}
              <Evidence row={row} />
            </div>
          ))}
        </section>
        {configure ? (
          <section className="panel">
            <h2>使用技術を登録</h2>
            <SecurityForm
              endpoint={api("technologies")}
              kind="technology"
              initial={{
                environment: project.environment,
                confidence: "confirmed",
              }}
              label="台帳に登録"
            >
              <label>
                技術名
                <input name="name" required maxLength={100} />
              </label>
              <label>
                製品識別子
                <input
                  name="product"
                  required
                  maxLength={150}
                  placeholder="next / react / node / github"
                />
              </label>
              <label>
                エコシステム
                <select name="ecosystem" aria-label="エコシステム">
                  <option value="npm">npm</option>
                  <option value="composer">Composer</option>
                  <option value="other">その他</option>
                </select>
              </label>
              <label>
                分類
                <select name="category" aria-label="分類">
                  <option value="framework">フレームワーク</option>
                  <option value="runtime">実行環境</option>
                  <option value="language">言語</option>
                  <option value="cms">CMS</option>
                  <option value="cloud">クラウド</option>
                  <option value="api">外部API</option>
                  <option value="package">依存パッケージ</option>
                </select>
              </label>
              <label>
                バージョン（不明なら空欄）
                <input name="version" maxLength={80} />
              </label>
              <label>
                確認精度
                <select name="confidence" aria-label="確認精度">
                  <option value="confirmed">内部資料などで確認済み</option>
                  <option value="estimated">推定</option>
                  <option value="unknown">未確認</option>
                </select>
              </label>
            </SecurityForm>
          </section>
        ) : null}
      </>
    );
  } else if (view === "scans") {
    const permission = await record(access, pid, "config", "scans");
    content = (
      <>
        <section className="panel">
          <h2>診断の許可範囲</h2>
          <p>
            登録URLへの低負荷診断です。内部への侵入・認証突破・破壊的な診断は行いません。
          </p>
          {configure ? (
            <SecurityForm
              endpoint={api("scan-permissions")}
              kind="scan"
              initial={{ targetUrl: project.url }}
              label="診断許可を保存"
            >
              <p>対象: {project.url}</p>
              <label>
                <input
                  name="enabled"
                  type="checkbox"
                  defaultChecked={permission?.enabled === true}
                />
                診断を有効にする
              </label>
              <label>
                <input name="permissionConfirmed" type="checkbox" required />
                監視対象の管理権限と診断許可を確認しました
              </label>
              <label>
                許可の根拠
                <input
                  name="permissionReference"
                  required
                  maxLength={300}
                  defaultValue={String(permission?.permissionReference ?? "")}
                />
              </label>
              {scanChecks
                .filter(
                  (check) =>
                    project.monitoring_mode !== "external" ||
                    !["source_static", "semgrep", "gitleaks"].includes(check),
                )
                .map((check) => (
                  <label key={check}>
                    <input
                      type="checkbox"
                      name="checks"
                      value={check}
                      defaultChecked={(
                        (permission?.allowedChecks as string[]) ?? [
                          "https_response",
                          "security_headers",
                          "certificate",
                          "dns_change",
                        ]
                      ).includes(check)}
                    />
                    {
                      {
                        https_response: "HTTPS応答",
                        security_headers: "ヘッダー",
                        certificate: "証明書期限",
                        dns_change: "DNS変化",
                        header_values: "保護ヘッダーの値（詳細）",
                        cookie_attributes: "Cookie属性（詳細）",
                        tls_configuration: "TLS接続設定（詳細）",
                        public_exposure: "明示許可パスの公開状態（詳細）",
                        source_static: "ソース静的検査（トータル）",
                        semgrep: "Semgrep（トータル・別途導入）",
                        gitleaks: "Gitleaks（トータル・別途導入）",
                      }[check]
                    }
                  </label>
                ))}
              <label>
                <input
                  type="checkbox"
                  name="exposureGit"
                  defaultChecked={(
                    (permission?.allowedPaths as string[]) ?? []
                  ).includes("/.git/HEAD")}
                />
                /.git/HEAD の読み取りを個別に許可
              </label>
              <label>
                <input
                  type="checkbox"
                  name="exposureEnv"
                  defaultChecked={(
                    (permission?.allowedPaths as string[]) ?? []
                  ).includes("/.env")}
                />
                /.env の読み取りを個別に許可（本文・秘密値は保存しません）
              </label>
              <p>
                詳細項目は専用の診断ワーカーで実行します。外部ツール未導入の項目は未確認になります。
              </p>
              <label>
                <input
                  name="weekly"
                  type="checkbox"
                  defaultChecked={permission?.weekly !== false}
                />
                週1回の定期診断
              </label>
            </SecurityForm>
          ) : null}
        </section>
        <section className="panel">
          <h2>診断履歴</h2>
          {configure ? (
            <SecurityForm
              endpoint={api("scans")}
              initial={{ requestId: randomUUID() }}
              label="手動診断を予約"
            />
          ) : null}
          {jobs.map((row) => (
            <div className="project-row" key={row.id}>
              <div>
                <p>
                  {date(row.createdAt)} · {String(row.trigger)} ·{" "}
                  {String(row.status)}
                </p>
                <Evidence row={row} />
              </div>
            </div>
          ))}
        </section>
      </>
    );
  } else if (view === "monitoring-settings")
    content = (
      <>
        <section className="panel">
          <h2>監視方式・契約</h2>
          {configure ? (
            <SecurityForm
              endpoint={api("monitoring-policy")}
              kind="policy"
              initial={{ expectedVersion: project.policy_version ?? 0 }}
              confirm="監視方式・契約状態を変更します。適用中の保護や未処理データがある場合は変更できません。"
            >
              <label>
                監視方式
                <select
                  name="mode"
                  aria-label="監視方式の変更"
                  defaultValue={project.monitoring_mode ?? "total"}
                >
                  <option value="external">外部監視</option>
                  <option value="total">トータル監視</option>
                </select>
              </label>
              <label>
                契約状態
                <select
                  name="contract"
                  aria-label="契約状態"
                  defaultValue={project.contract_status ?? "active"}
                >
                  <option value="active">契約中</option>
                  <option value="paused">一時停止</option>
                  <option value="ended">終了</option>
                </select>
              </label>
              <label>
                <input name="mogciaMaintained" type="checkbox" />
                MOGCIAによる開発・保守対象と確認済み
              </label>
              <label>
                変更理由
                <textarea name="reason" required maxLength={500} />
              </label>
            </SecurityForm>
          ) : null}
        </section>
        <section className="panel">
          <h2>機能ごとの設定</h2>
          {Object.entries(features).map(([name, state]) => (
            <p key={name}>
              {labels[name]} · {state.label}
            </p>
          ))}
          {configure ? (
            <SecurityForm endpoint={api("monitoring-features")} kind="features">
              <label>
                機能
                <select name="feature" aria-label="監視機能">
                  {featureNames.map((name) => (
                    <option key={name} value={name}>
                      {labels[name]}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                設定
                <select name="state" aria-label="監視機能の設定">
                  <option value="enabled">利用する</option>
                  <option value="paused">一時停止</option>
                  <option value="disabled">利用しない</option>
                </select>
              </label>
              <label>
                変更理由
                <input name="reason" required maxLength={500} />
              </label>
            </SecurityForm>
          ) : null}
        </section>
      </>
    );
  else if (view === "security-reports")
    content = (
      <>
        <section className="panel">
          <h2>報告書の下書き</h2>
          {respond ? (
            <div className="report-create-options">
              <div><h3>月次監視レポート</h3><p>指定月の監視結果・問題・対応内容をまとめます。</p>
              <SecurityForm
                endpoint={api("reports")}
                initial={{ month }}
                label="月次報告書を作成"
              >
                <label>
                  対象月
                  <input
                    name="month"
                    type="month"
                    defaultValue={month}
                    required
                  />
                </label>
              </SecurityForm>
              </div><details><summary>管理実施報告書を作成</summary><p>直近30日間の点検・管理作業と問題への対応を報告します。</p>
              <SecurityForm
                endpoint={api("reports")}
                initial={{
                  type: "management",
                  title: "セキュリティ対策実施報告書",
                  from: new Date(Date.now() - 30 * 86400000).toISOString(),
                  to: new Date().toISOString(),
                }}
                label="直近30日の管理実施報告書を作成"
              /></details>
            </div>
          ) : null}
          {reports.map((row) => {
            const issued = editions.find(edition => edition.sourceReportId === row.id && edition.sourceVersion === row.version);
            const pdf = issued ? api("report-editions") + "&id=" + issued.id + "&format=pdf" : api("reports") + "&id=" + row.id + "&format=pdf";
            return <article className="report-review" key={row.id}>
              <div>
                <span className="report-state">{issued ? "発行済み" : "下書き"} · 第{row.version}版</span>
                <h3>{String(row.title ?? "月次監視レポート")}</h3>
                <p>{row.month ? `${row.month}分` : `${date(row.from)} 〜 ${date(row.to)}`}</p>
                <p>{String(row.summary)}</p>
                <a className="report-pdf-link" href={pdf} target="_blank" rel="noreferrer">{issued ? "発行済みPDFを開く" : "下書きPDFを開く"}</a>
                {Array.isArray(row.findings) ? <details><summary>問題と対応内容（{row.findings.length}件）</summary><p>{String(row.findingScope)}</p>{row.findings.map((finding: Record<string, unknown>) => <div key={String(finding.id)}><h4>{String(finding.title)}</h4><p>{String(finding.status)} · 担当：{String(finding.assignee)}</p><p>{String(finding.note)}</p></div>)}</details> : <p>この下書きには問題一覧が含まれていません。新しく報告書を作成すると反映されます。</p>}
                {respond ? (
                  <details>
                    <summary>下書きを確認・修正</summary>
                    <SecurityForm
                      endpoint={api("report-revision")}
                      initial={{ id: row.id, expectedVersion: row.version }}
                      label="下書きの確認内容を保存"
                    >
                      <label>
                        報告の概要
                        <textarea
                          name="summary"
                          required
                          maxLength={5000}
                          defaultValue={String(row.summary ?? "")}
                        />
                      </label>
                      {row.incident && typeof row.incident === "object"
                        ? ["cause", "impact", "prevention", "nextSteps"].map(
                            (field) => (
                              <label key={field}>
                                {
                                  {
                                    cause: "原因調査結果",
                                    impact: "実際の影響",
                                    prevention: "再発防止策",
                                    nextSteps: "今後の対応",
                                  }[field]
                                }
                                <textarea
                                  name={field}
                                  maxLength={2000}
                                  defaultValue={String(
                                    (row.incident as Record<string, unknown>)[
                                      field
                                    ] ?? "未確認",
                                  )}
                                />
                              </label>
                            ),
                          )
                        : null}
                      <label>
                        確認・修正の記録
                        <textarea name="note" required maxLength={1000} />
                      </label>
                    </SecurityForm>
                  </details>
                ) : null}
                {issued ? <div><p role="status">この版は発行済みです。修正を保存すると新しい下書き版になります。</p><button type="button" disabled>発行済み</button></div> : null}
                {operator && configure && !issued ? (
                  <SecurityForm
                    endpoint={api("report-approval")}
                    initial={{ id: row.id, expectedVersion: row.version }}
                    label="確認・承認して発行"
                    confirm="監視範囲・未確認事項・記載内容を確認した版を発行します。"
                  >
                    <label>
                      確認・承認の記録
                      <textarea name="note" required maxLength={1000} />
                    </label>
                  </SecurityForm>
                ) : null}
              </div>
              <aside className="report-preview"><h4>{issued ? "発行済みPDF" : "下書きPDF"}プレビュー</h4><iframe title={`${String(row.title ?? row.month)}のPDFプレビュー`} src={pdf + "&preview=1"} loading="lazy" /><p>表示されない場合は「PDFを開く」から確認できます。</p></aside>
            </article>;
          })}
        </section>
        <section className="panel">
          <h2>発行済みの報告書</h2>
          <p>発行済みの内容は後から下書きを作り直しても保持されます。</p>
          {editions.map((row) => {
            const snapshot = (row.snapshot ?? {}) as Record<string, unknown>;
            return <div className="report-edition" key={row.id}>
              <h3>{String(snapshot.title ?? "月次監視レポート")}</h3>
              <p>{snapshot.month ? `${snapshot.month}分` : `${date(snapshot.from)} 〜 ${date(snapshot.to)}`} · 第{String(row.sourceVersion)}版</p>
              <p>発行：{date(row.issuedAt)} · 確認者 {String(row.approvedBy)} ·{" "}
              <a className="report-pdf-link" target="_blank" rel="noreferrer"
                href={api("report-editions") + "&id=" + row.id + "&format=pdf"}
              >
                発行済みPDFを開く
              </a>
            </p></div>;
          })}
        </section>
      </>
    );
  else if (view === "infrastructure") {
    const integrations = await records(access, pid, "integrations");
    const targets = collectorBindings().filter(
      (binding) =>
        binding.organizationId === access.org && binding.projectId === pid,
    );
    content = (
      <>
        {" "}
        <section className="panel">
          <h2>読み取り専用のクラウド連携</h2>
          <p>
            運用側で登録した接続先だけを選択できます。認証情報はこの画面に入力・表示しません。
          </p>
          {configure && targets.length ? (
            <SecurityForm endpoint={api("collectors")} kind="collector">
              <label>
                登録済みの接続先
                <select name="connection" aria-label="登録済みクラウド接続先">
                  {targets.map((binding) => (
                    <option
                      key={binding.provider + binding.targetId}
                      value={binding.provider + "|" + binding.targetId}
                    >
                      {binding.provider}: {binding.targetId}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                間隔（分）
                <input
                  name="intervalMinutes"
                  type="number"
                  min={15}
                  max={1440}
                  defaultValue={60}
                  required
                />
              </label>
              <label>
                監視許可の根拠
                <input name="permissionReference" required maxLength={300} />
              </label>
              <label>
                <input type="checkbox" name="enabled" defaultChecked />
                収集を有効にする
              </label>
            </SecurityForm>
          ) : (
            <p>
              接続先が未登録です。運用担当者による対象範囲と読み取り権限の設定が必要です。
            </p>
          )}
          {integrations
            .filter((row) => row.collectorProvider)
            .map((row) => (
              <div className="project-row" key={row.id}>
                <div>
                  <strong>
                    {String(row.collectorProvider)}: {String(row.targetId)}
                  </strong>
                  <p>
                    {String(row.status)} · 最終成功 {date(row.lastSuccess)}
                  </p>
                  <Evidence row={row} />
                </div>
              </div>
            ))}
        </section>
        <section className="panel">
          <h2>接続確認済みの検査結果</h2>
          <p>
            CI・クラウド・バックアップの検査結果と本番構成の対応を確認します。未接続のサービスは監視中になりません。
          </p>
          {checks.map((row) => (
            <div className="project-row" key={row.id}>
              <div>
                <h3>
                  {String(row.kind)} · {String(row.engine)}
                </h3>
                <p>
                  {String(row.status)} · {date(row.observedAt)} · 本番との対応{" "}
                  {String(row.productionMapping)}
                </p>
                <Evidence row={row} />
              </div>
            </div>
          ))}
        </section>
      </>
    );
  } else {
    const management = await records(access, pid, "management");
    content = (
      <section className="panel">
        <h2>セキュリティ管理の実施記録</h2>
        {management.map((row) => (
          <p key={row.id}>
            {date(row.createdAt)} · {String(row.action)} ·{" "}
            {String(row.targetKind)}
            <details>
              <summary>記録の詳細</summary>
              <p>
                {row.id} · {String(row.contentHash)}
              </p>
            </details>
          </p>
        ))}
        <Link
          href={`/?${new URLSearchParams({ org: access.org, project: pid, view: "audit" })}`}
        >
          権限・監査ログを確認
        </Link>
      </section>
    );
  }
  if (view === "monitoring-settings" && configure) {
    const profile = await record(access, pid, "config", "system_profile");
    content = (
      <>
        {content}
        <section className="panel">
          <h2>システムの管理情報</h2>
          <SecurityForm endpoint={api("system-profile")} kind="profile">
            <label>
              システムの用途
              <textarea
                name="purpose"
                maxLength={500}
                defaultValue={String(profile?.purpose ?? "")}
              />
            </label>
            <label>
              重要度
              <select
                name="importance"
                aria-label="システムの重要度"
                defaultValue={String(profile?.importance ?? "normal")}
              >
                <option value="high">重要</option>
                <option value="normal">通常</option>
                <option value="low">低</option>
              </select>
            </label>
            <label>
              サーバー・クラウド環境
              <input
                name="cloudEnvironment"
                maxLength={300}
                defaultValue={String(profile?.cloudEnvironment ?? "")}
              />
            </label>
            <label>
              利用中の外部サービス（カンマ区切り）
              <input
                name="externalServices"
                defaultValue={
                  Array.isArray(profile?.externalServices)
                    ? profile.externalServices.join(", ")
                    : ""
                }
              />
            </label>
            <label>
              監視開始日
              <input
                name="monitoringStartDate"
                type="date"
                defaultValue={String(profile?.monitoringStartDate ?? "")}
              />
            </label>
            <label>
              担当者・連絡先
              <input
                name="contact"
                maxLength={200}
                defaultValue={String(profile?.contact ?? "")}
              />
            </label>
            <label>
              監視を許可された範囲
              <textarea
                name="permissionScope"
                maxLength={2000}
                defaultValue={String(profile?.permissionScope ?? "")}
              />
            </label>
            <label>
              契約の参照番号
              <input
                name="contractReference"
                maxLength={200}
                defaultValue={String(profile?.contractReference ?? "")}
              />
            </label>
            <label>
              移行元のシステム
              <select
                name="predecessorId"
                aria-label="移行元のシステム"
                defaultValue={String(profile?.predecessorId ?? "")}
              >
                <option value="">関連なし</option>
                {projects
                  .filter((item) => item.id !== pid)
                  .map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name}
                    </option>
                  ))}
              </select>
            </label>
            <label>
              移行開始日
              <input
                name="migrationStartedAt"
                type="date"
                defaultValue={String(profile?.migrationStartedAt ?? "")}
              />
            </label>
            <label>
              切替日
              <input
                name="cutoverAt"
                type="date"
                defaultValue={String(profile?.cutoverAt ?? "")}
              />
            </label>
            <p>
              旧システムの記録は保持し、指摘を新システムへ自動的に引き継ぎません。
            </p>
          </SecurityForm>
        </section>
      </>
    );
  }
  return (
    <main className="main">
      <header className="topbar">
        <span>{access.name}</span>
        <form className="scope-form">
          <label>
            企業
            <select name="org" aria-label="企業" defaultValue={access.org}>
              {(memberships.length
                ? memberships
                : [{ org: access.org, name: access.name }]
              ).map((member) => (
                <option key={member.org} value={member.org}>
                  {member.name}
                </option>
              ))}
            </select>
          </label>
          <input type="hidden" name="view" value={view} />
          <label>
            システム
            <select name="project" aria-label="システム" defaultValue={pid}>
              {projects.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <button>切り替え</button>
        </form>
      </header>
      <div className="body">
        <header className="page-heading">
          <div>
            <h1>{securityViews[view]}</h1>
            <p>
              {project.name} ·{" "}
              {project.monitoring_mode === "external"
                ? "外部監視"
                : "トータル監視"}
            </p>
          </div>
        </header>
        {content}
      </div>
    </main>
  );
}
