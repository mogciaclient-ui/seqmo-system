"use client";
import { useState } from "react";
import { Brand } from "../brand";
const menus = [
  "ホーム",
  "利用システム",
  "セキュリティ",
  "お知らせ・対応",
  "レポート",
] as const;
const systems = [
  {
    name: "予約管理システム",
    mode: "トータル監視",
    url: "https://booking.example.jp",
    external: "監視中",
    internal: "監視中",
    cloud: "未設定",
  },
  {
    name: "企業Webサイト",
    mode: "外部監視",
    url: "https://www.example.jp",
    external: "監視中",
    internal: "対象外",
    cloud: "対象外",
  },
];
export function Demo() {
  const [section, setSection] = useState<(typeof menus)[number]>("ホーム"),
    [system, setSystem] = useState(0),
    [acknowledged, setAcknowledged] = useState(false);
  const selected = systems[system];
  return (
    <div className="shell workspace-shell">
      <aside className="sidebar">
        <a className="brand" href="/demo">
          <Brand />
        </a>
        <span className="nav-section-label">DEMO WORKSPACE</span>
        <nav aria-label="デモのメニュー">
          {menus.map((menu) => (
            <button
              key={menu}
              type="button"
              className={menu === section ? "active" : ""}
              aria-current={menu === section ? "page" : undefined}
              onClick={() => setSection(menu)}
            >
              {menu}
            </button>
          ))}
        </nav>
        <p className="sidebar-help">
          デモの表示サンプルです。実際の監視結果・診断・通知は実行しません。
        </p>
      </aside>
      <main className="main">
        <header className="topbar">
          <span>サンプル株式会社</span>
          <label>
            利用システム
            <select
              aria-label="デモの利用システム"
              value={system}
              onChange={(event) => setSystem(Number(event.target.value))}
            >
              {systems.map((item, index) => (
                <option key={item.name} value={index}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
        </header>
        <div className="body">
          <header className="page-heading">
            <div>
              <h1>{section}</h1>
              <p>システムの安全性を継続的に確認し、必要な対応を記録する。</p>
            </div>
            <span>表示サンプル</span>
          </header>
          {section === "ホーム" ? (
            <>
              <section className="panel">
                <h2>監視サービスの状態</h2>
                <p>
                  利用システム 2件 · 対応が必要な問題 {acknowledged ? "0" : "1"}
                  件
                </p>
                <p>
                  {selected.name} · {selected.mode}
                </p>
                <p>
                  外部監視: {selected.external} · 内部監視: {selected.internal}
                </p>
                <p>監視できない項目を含め、実際の監視範囲を確認できます。</p>
                <button onClick={() => setSection("セキュリティ")}>
                  監視範囲を確認
                </button>
              </section>
              <section className="panel">
                <h2>最近の重要なお知らせ</h2>
                <p>利用技術に関連する更新情報を確認しています。</p>
                <button onClick={() => setSection("お知らせ・対応")}>
                  必要な対応を見る
                </button>
              </section>
              <section className="panel">
                <h2>今月の点検と最新報告書</h2>
                <p>
                  定期点検の実施記録と、担当者が承認した報告書を確認できます。
                </p>
                <button onClick={() => setSection("レポート")}>
                  報告書を見る
                </button>
              </section>
            </>
          ) : null}
          {section === "利用システム"
            ? systems.map((item) => (
                <section className="panel" key={item.name}>
                  <h2>{item.name}</h2>
                  <p>{item.url}</p>
                  <p>
                    {item.mode} · 外部監視 {item.external} · 内部監視{" "}
                    {item.internal}
                  </p>
                  <p>
                    {item.mode === "外部監視"
                      ? "公開情報と許可された外部診断。SDKや内部ログ接続は不要です。"
                      : "内部・外部情報を組み合わせ、接続確認済みの機能を監視します。"}
                  </p>
                </section>
              ))
            : null}
          {section === "セキュリティ" ? (
            <>
              <section className="panel">
                <h2>実際の監視範囲</h2>
                <p>外部HTTPS監視: {selected.external}</p>
                <p>内部セキュリティ: {selected.internal}</p>
                <p>クラウド設定: {selected.cloud}</p>
                <p>
                  契約で利用可能でも、未設定の機能を監視中とは表示しません。
                </p>
              </section>
              <section className="panel">
                <h2>AIによる整理</h2>
                <p>
                  関連する公式情報と点検結果を確認しています。影響が確定していない項目は、保守担当者による追加確認が必要です。
                </p>
                <details>
                  <summary>技術詳細と確認範囲</summary>
                  <p>
                    この画面はデモです。実際のバージョン・脆弱性該当・システムの安全性を表すものではありません。
                  </p>
                </details>
              </section>
            </>
          ) : null}
          {section === "お知らせ・対応" ? (
            <section className="panel">
              <h2>利用技術の更新について確認</h2>
              <p>重要度: 計画的な確認 · 担当: 保守担当者</p>
              <p>
                {acknowledged
                  ? "確認済み。実際の解消には再点検の根拠が必要です。"
                  : "更新の必要性と、利用中のバージョンへの影響を確認してください。"}
              </p>
              <button
                disabled={acknowledged}
                onClick={() => setAcknowledged(true)}
              >
                {acknowledged ? "確認済み" : "内容を確認しました"}
              </button>
            </section>
          ) : null}
          {section === "レポート" ? (
            <>
              <section className="panel">
                <h2>セキュリティ管理報告書</h2>
                <p>
                  月次報告書・管理実施報告書・インシデント対応報告書を保存します。
                </p>
                <p>
                  実施した点検、通知、対応と、未確認・監視対象外の範囲を記録します。
                </p>
                <p>担当者の承認後に発行し、過去の版を保持します。</p>
              </section>
              <section className="panel">
                <h2>管理実施の説明</h2>
                <p>
                  報告書は管理の実施記録であり、安全性の保証や第三者認証を意味しません。
                </p>
              </section>
            </>
          ) : null}
        </div>
      </main>
    </div>
  );
}
