"use client";
import { useState, useEffect, useRef, type FormEvent, type ReactNode } from "react";
import { useRouter } from "next/navigation";
const errors: Record<string,string> = { ai_not_configured: "AI接続設定が必要です。管理担当者へご確認ください。", audit_secret_required: "現在この操作を受け付けられません。管理担当者へご連絡ください。", ai_budget_exceeded: "今月のAI利用上限に達しました。", independent_approval_required: "申請者とは別の権限者による承認が必要です。期限と状態も確認してください。", replay_not_enabled: "監視範囲の説明とリプレイ設定を先に完了してください。", stale_command: "状態が更新されています。再読み込みしてください。" };
export function PlatformForm({ endpoint, initial, numbers = [], booleans = [], children, label = "保存", confirm }: {
  endpoint: string; initial?: Record<string, unknown>; numbers?: string[]; booleans?: string[]; children: ReactNode; label?: string; confirm?: string;
}) {
  const router = useRouter(); const [pending, setPending] = useState(false); const [message, setMessage] = useState(""); const [failed, setFailed] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (confirm && !window.confirm(confirm)) return;
    const body: Record<string, unknown> = { ...initial, ...Object.fromEntries(new FormData(event.currentTarget)) };
    for (const key of numbers) body[key] = Number(body[key]);
    for (const key of booleans) body[key] = body[key] === "on";
    if ("customerEmail" in body) body.routes = [["customer", body.customerEmail], ["operator", body.operatorEmail], ["maintainer", body.maintainerEmail]].filter(([, email]) => typeof email === "string" && email.trim()).map(([audience, email]) => ({ audience, email, minSeverity: body.minSeverity }));
    setPending(true); setMessage("");
    try {
      const response = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      const data = await response.json(); setFailed(!response.ok);
      setMessage(response.ok ? "保存しました" : errors[data.error] ?? "操作できませんでした。入力と権限を確認してください。");
      if (response.ok) router.refresh();
    } catch { setFailed(true); setMessage("通信に失敗しました。"); } finally { setPending(false); }
  }
  return <form className="stack platform-form" onSubmit={submit}>{children}<button type="submit" className="primary" disabled={pending}>{pending ? "処理中…" : label}</button>{message && <p role={failed ? "alert" : "status"}>{message}</p>}</form>;
}
export function ReplayPlayer({ endpoint, duration }: { endpoint: string; duration: number }) {
  const target = useRef<HTMLDivElement>(null); const player = useRef<import("rrweb").Replayer | null>(null);
  const [error, setError] = useState(""); const [loaded, setLoaded] = useState(false);
  async function load() {
    try {
      const response = await fetch(endpoint); if (!response.ok) throw new Error("閲覧権限・保存期限を確認してください。");
      const events = await response.json();
      const { Replayer } = await import("rrweb");
      if (!target.current) return;
      player.current?.destroy(); target.current.replaceChildren();
      player.current = new Replayer(events, { root: target.current, showWarning: false, UNSAFE_replayCanvas: false });
      player.current.play(); setLoaded(true);
    } catch (error) { setError(error instanceof Error ? error.message : "再生できません。"); }
  }
  useEffect(() => () => { player.current?.destroy(); }, []);
  return <div><button onClick={load}>監査記録を残して再生</button>{loaded && <div className="filters"><button onClick={() => player.current?.pause()}>一時停止</button><button onClick={() => player.current?.play()}>再生</button><button onClick={() => player.current?.play(Math.max(0, duration - 3000))}>エラー直前へ</button><label>位置<input aria-label="リプレイの再生位置" type="range" min={0} max={duration} onChange={event => player.current?.pause(Number(event.target.value))} /></label></div>}{error && <p role="alert">{error}</p>}<div className="replay-player" ref={target} /></div>;
}
