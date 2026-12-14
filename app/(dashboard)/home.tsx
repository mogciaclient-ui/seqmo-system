import Link from "next/link";
import { NavigationIcon, type NavigationIconName } from "../navigation-icon";
import { FeatureState } from "./feature-state";
import { MonitoringSummary } from "./monitoring-summary";
import { isOperator, type Access } from "../../src/access";
import type { Project } from "../../src/store";
import { overview } from "../../src/dashboard-data";
import { records } from "../../src/platform/repository";
import { receiptLabels, receiptStatus } from "../../src/monitoring-status";

const severity: Record<string, string> = {
  critical: "重大",
  high: "要確認",
  medium: "注意",
  low: "情報",
  info: "情報",
};
const states: Record<string, string> = {
  new: "未確認",
  acknowledged: "確認中",
  investigating: "調査中",
  "in progress": "対応中",
  resolved: "解決済み",
  verified: "確認済み",
  ignored: "対応不要",
};
type LinkTo = (values: Record<string, string>) => string;

export function receiptTime(value: string | null, now: number) {
  if (!value) return "受信待ち";
  if (!Number.isFinite(Date.parse(value)) || Date.parse(value) > now)
    return "日時を確認";
  const seconds = Math.max(0, Math.floor((now - Date.parse(value)) / 1000));
  if (seconds < 60) return `${seconds}秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}分前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}時間前`;
  return `${Math.floor(seconds / 86400)}日前`;
}

function Metric({
  icon,
  label,
  value,
  unit,
  note,
  tone,
}: {
  icon: NavigationIconName;
  label: string;
  value: number;
  unit: string;
  note: string;
  tone: string;
}) {
  return (
    <section className={`summary-tile tone-${tone}`}>
      <span className="summary-icon">
        <NavigationIcon name={icon} />
      </span>
      <div>
        <span className="summary-label">{label}</span>
        <strong>
          {value.toLocaleString("ja-JP")}
          <span>{unit}</span>
        </strong>
        <small>{note}</small>
      </div>
    </section>
  );
}

export async function Home({
  project,
  projects,
  since,
  now,
  period,
  url,
  canConfigure,
  access,
}: {
  project?: Project;
  projects: Project[];
  since: string;
  now: number;
  period: string;
  url: LinkTo;
  canConfigure: boolean;
  access: Access;
}) {
  const width = Math.max(1, Math.ceil((now - Date.parse(since)) / 24));
  const [data, analyses, reports] = await Promise.all([
    project
      ? overview(project, since, width)
      : Promise.resolve({
          counts: { total: 0, blocks: 0 },
          issueCounts: { open: 0, critical: 0 },
          recent: [],
          points: [],
        }),
    project ? records(access, project.id, "analyses") : Promise.resolve([]),
    project ? records(access, project.id, "reports") : Promise.resolve([]),
  ]);
  const { counts, issueCounts, recent, points } = data;
  const buckets = new Map(points.map((point) => [Number(point.bucket), point]));
  const series = Array.from({ length: 24 }, (_, index) => ({
    api: Number(buckets.get(index)?.api ?? 0),
    auth: Number(buckets.get(index)?.auth ?? 0),
  }));
  const bars = Array.from(
    { length: 12 },
    (_, index) => series[index * 2].api + series[index * 2 + 1].api,
  );
  const apiMax = Math.max(4, Math.ceil(Math.max(0, ...bars) / 4) * 4);
  const apiTotal = series.reduce((sum, point) => sum + point.api, 0);
  const authTotal = series.reduce((sum, point) => sum + point.auth, 0);
  const authMax = Math.max(1, ...series.map((point) => point.auth));
  const periodLabel =
    { "1h": "1時間", "24h": "24時間", "7d": "7日", "30d": "30日" }[period] ??
    "24時間";
  const sorted = [...recent].sort(
    (a, b) =>
      ["critical", "high", "medium", "low", "info"].indexOf(a.severity) -
      ["critical", "high", "medium", "low", "info"].indexOf(b.severity),
  );
  const connected = projects.filter(
    (item) => receiptStatus(item.last_heartbeat ?? null, now) === "receiving",
  ).length;
  const unavailable = projects.filter(
    (item) => receiptStatus(item.last_heartbeat ?? null, now) === "inactive",
  ).length;
  const analysis = analyses[0];
  const report = reports[0];
  const heartbeat = receiptStatus(project?.last_heartbeat ?? null, now);
  const heartbeatLabel = {
    waiting: "接続確認待ち",
    receiving: "接続確認あり",
    inactive: "監視不能・接続確認が途絶",
    unknown: "情報不足",
  }[heartbeat];
  const date = new Intl.DateTimeFormat("ja-JP", {
    timeZone: "Asia/Tokyo",
    month: "long",
    day: "numeric",
    weekday: "short",
  }).format(new Date(now));
  const chartTime = (index: number) =>
    new Date(
      Date.parse(since) + ((now - Date.parse(since)) * index) / 4,
    ).toLocaleString("ja-JP", {
      timeZone: "Asia/Tokyo",
      ...(period === "24h" || period === "1h"
        ? { hour: "2-digit", minute: "2-digit" }
        : { month: "numeric", day: "numeric" }),
    });
  return (
    <div className="home-workbench">
      <div className="workbench-main">
        {Number(issueCounts.critical) > 0 && (
          <Link
            className="attention-banner"
            href={url({ view: "issues", severity: "critical" })}
          >
            <NavigationIcon name="alerts" />
            <strong>
              緊急対応が必要な問題が{Number(issueCounts.critical)}件あります
            </strong>
            <span>内容を確認</span>
          </Link>
        )}
        <div className="summary-tiles">
          <Metric
            icon="activity"
            label="監視イベント"
            value={Number(counts.total)}
            unit="件"
            note={`過去${periodLabel}の記録`}
            tone="sky"
          />
          <Metric
            icon="monitor"
            label="接続確認あり"
            value={connected}
            unit={`/ ${projects.length}`}
            note="登録システムのSDK接続"
            tone="teal"
          />
          <Metric
            icon="issues"
            label="未解決の問題"
            value={Number(issueCounts.open)}
            unit="件"
            note={`うち重大 ${Number(issueCounts.critical)}件 · 全期間`}
            tone="amber"
          />
        </div>
        <div className="workbench-analytics">
          <section className="panel activity-panel">
            <header className="section-heading">
              <div>
                <h2>アクセスの動き</h2>
                <small>APIアクセス · 過去{periodLabel}</small>
              </div>
              <span className="chart-total">
                {apiTotal.toLocaleString("ja-JP")}
                <small>件</small>
              </span>
            </header>
            <div className="activity-chart">
              <div className="chart-scale">
                {[1, 0.75, 0.5, 0.25, 0].map((value) => (
                  <span key={value}>{Math.round(apiMax * value)}</span>
                ))}
              </div>
              <div className="chart-graph">
                <div
                  className="activity-bars"
                  role="img"
                  aria-label={`APIアクセスの推移。合計${apiTotal}件`}
                >
                  {bars.map((value, index) => (
                    <div className="bar-slot" key={index}>
                      <i
                        className={
                          value === Math.max(...bars) && value > 0
                            ? "bar-highlight"
                            : ""
                        }
                        style={{ height: `${(value / apiMax) * 100}%` }}
                        title={`${value}件`}
                      />
                    </div>
                  ))}
                </div>
                <div className="chart-times">
                  {Array.from({ length: 5 }, (_, index) => (
                    <span key={index}>{chartTime(index)}</span>
                  ))}
                </div>
              </div>
            </div>
            {!Number(counts.total) && (
              <p className="chart-note">
                期間内の記録はありません。接続状況をご確認ください。
              </p>
            )}
          </section>
          <section className="panel authentication-panel">
            <header className="section-heading">
              <div>
                <h2>アクセス・認証</h2>
                <small>過去{periodLabel}</small>
              </div>
            </header>
            <Link
              className="authentication-stat"
              href={url({
                view: "explore",
                category: "network",
                result: "blocked",
              })}
            >
              <span className="stat-icon">
                <NavigationIcon name="shield" />
              </span>
              <div>
                <small>アクセス拒否</small>
                <strong>
                  {Number(counts.blocks).toLocaleString("ja-JP")}
                  <span>件</span>
                </strong>
              </div>
            </Link>
            <Link
              className="authentication-stat"
              href={url({ view: "explore", action: "login_failed" })}
            >
              <span className="stat-icon violet">
                <NavigationIcon name="login" />
              </span>
              <div>
                <small>ログイン失敗</small>
                <strong>
                  {authTotal.toLocaleString("ja-JP")}
                  <span>件</span>
                </strong>
              </div>
            </Link>
            <div
              className="auth-chart"
              role="img"
              aria-label={`ログイン失敗の推移。合計${authTotal}件`}
            >
              {series.map((point, index) => (
                <i
                  key={index}
                  style={{ height: `${(point.auth / authMax) * 100}%` }}
                  title={`${point.auth}件`}
                />
              ))}
            </div>
            <Link
              className="subtle-link"
              href={url({ view: "explore", category: "authentication" })}
            >
              ログイン履歴を確認
            </Link>
          </section>
        </div>
        <section className="panel recent-card">
          <header className="section-heading">
            <div>
              <h2>最近の問題</h2>
              <small>選択したシステムで検知した内容</small>
            </div>
            <Link href={url({ view: "issues" })}>すべて見る</Link>
          </header>
          {sorted.length ? (
            <div className="table-scroll">
              <table className="home-issue-table">
                <thead>
                  <tr>
                    <th>重要度</th>
                    <th>内容</th>
                    <th>最終検知</th>
                    <th>対応状況</th>
                  </tr>
                </thead>
                <tbody>
                  {sorted.slice(0, 5).map((item) => (
                    <tr key={item.id}>
                      <td>
                        <span className={`badge ${item.severity}`}>
                          {severity[item.severity] ?? "確認"}
                        </span>
                      </td>
                      <td>
                        <Link href={url({ view: "issues", issue: item.id })}>
                          {item.title}
                        </Link>
                        <small>{item.count}件の記録</small>
                      </td>
                      <td>{receiptTime(item.last_seen, now)}</td>
                      <td>
                        <span
                          className={`issue-state ${item.status === "In Progress" ? "in-progress" : ""}`}
                        >
                          {states[item.status.toLowerCase()] ?? item.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="calm-empty">
              <NavigationIcon name="shield" />
              <div>
                <strong>この期間に検知された問題はありません</strong>
                <p>接続状況とあわせてご確認ください。</p>
              </div>
            </div>
          )}
        </section>
        <section className="panel systems-card">
          <header className="section-heading">
            <div>
              <h2>見守っているシステム</h2>
              <small>接続状況と監視範囲</small>
            </div>
            <Link href={url({ view: "projects" })}>管理する</Link>
          </header>
          <div className="system-cards">
            {projects.map((item) => (
              <details className="system-detail" key={item.id}>
                <summary>
                  <span className="system-heading">
                    <span className="system-icon">
                      <NavigationIcon name="monitor" />
                    </span>
                    <strong>{item.name}</strong>
                  </span>
                  <span
                    className={`connection-label ${receiptStatus(item.last_heartbeat ?? null, now) === "receiving" ? "connected" : "unconfirmed"}`}
                  >
                    {receiptStatus(item.last_heartbeat ?? null, now) ===
                    "receiving"
                      ? "接続確認あり"
                      : receiptStatus(item.last_heartbeat ?? null, now) ===
                          "inactive"
                        ? "監視不能"
                        : "接続確認待ち"}
                  </span>
                  <small>最終受信 {receiptTime(item.last_seen, now)}</small>
                </summary>
                <MonitoringSummary project={item} now={now} />
                <Link
                  className="subtle-link"
                  href={url({ view: "overview", project: item.id })}
                >
                  このシステムを表示
                </Link>
              </details>
            ))}
          </div>
          {!projects.length && (
            <div className="empty">
              <p>システムはまだ登録されていません。</p>
              {canConfigure && (
                <Link
                  className="primary button-link"
                  href={url({ view: "projects" })}
                >
                  システムを登録
                </Link>
              )}
            </div>
          )}
        </section>
      </div>
      <aside className="workbench-rail" aria-label="分析と監視の詳細">
        <section className="connection-overview">
          <header>
            <span>MONITORING</span>
            <time>{date}</time>
          </header>
          <h2>いまの接続状況</h2>
          <div className="connection-count">
            <strong>{connected}</strong>
            <span>
              / {projects.length}
              <small>システムの接続確認あり</small>
            </span>
            <span className="connection-emblem">
              <NavigationIcon name="monitor" />
            </span>
          </div>
          <div
            className="connection-progress"
            role="img"
            aria-label={`${projects.length}システム中${connected}システムでSDK接続確認あり`}
          >
            <span
              style={{
                width: `${projects.length ? (connected / projects.length) * 100 : 0}%`,
              }}
            />
          </div>
          <p>
            {unavailable
              ? `${unavailable}システムの接続確認が途絶えています。`
              : projects.length
                ? "各システムの監視範囲もご確認ください。"
                : "監視対象システムの登録をお待ちしています。"}
          </p>
          <small>SDKの接続確認です。稼働率とは異なります。</small>
        </section>
        <section className="panel ai-insight">
          <header className="section-heading">
            <h2>
              <span className="assistant-icon">
                <NavigationIcon name="assistant" />
              </span>
              AIアシスタント
            </h2>
          </header>
          <span className="analysis-caption">
            監視記録から、状況をわかりやすく。
          </span>
          <p className="ai-summary">
            {analysis
              ? String(analysis.summary ?? "保存された分析結果を確認できます。")
              : "システムの状況や気になる警告を、いつもの言葉で質問できます。監視記録をもとに、内容や対応方法を整理します。"}
          </p>
          <Link className="ai-question" href={url({ view: "ai" })}>
            {analysis ? "この分析について相談する" : "現在の状況をAIに質問する"}
            <NavigationIcon name="assistant" />
          </Link>
          <small className="analysis-time">
            {analysis
              ? `分析日時 ${new Date(analysis.createdAt).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" })}`
              : "まだ閲覧できる分析履歴はありません"}
          </small>
        </section>
        <Link className="report-shortcut" href={url({ view: "reports" })}>
          <span>
            <NavigationIcon name="reports" />
          </span>
          <div>
            <small>MONTHLY REPORT</small>
            <strong>レポートを確認</strong>
            <p>
              {report
                ? "保存済みの監視レポートを見る"
                : "月ごとの監視状況を振り返る"}
            </p>
          </div>
        </Link>
        <section className="panel connection-card">
          <h2>現在の監視・保護状況</h2>
          {project ? (
            <>
              <p
                className={`heartbeat-label ${heartbeat === "inactive" ? "heartbeat-unavailable" : ""}`}
              >
                監視接続：{heartbeatLabel}
              </p>
              <small className="receipt-label">
                <span>
                  {receiptLabels[receiptStatus(project.last_seen, now)]}
                </span>{" "}
                · {receiptTime(project.last_seen, now)}
              </small>
              <FeatureState access={access} project={project.id} />
              <Link
                className="subtle-link"
                href={url({
                  view: isOperator(access) ? "integrations" : "projects",
                })}
              >
                接続状況を確認
              </Link>
            </>
          ) : (
            <p>システムを選択してください。</p>
          )}
        </section>
      </aside>
      <p className="overview-footnote">
        表示範囲：{project?.name ?? "システム未選択"} ·
        接続確認は、システムの正常稼働や完全な安全性を保証するものではありません。
      </p>
    </div>
  );
}
