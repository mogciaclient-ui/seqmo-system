"use client";
import { useEffect } from "react";
import { initSeqmoBrowser } from "@seqmo/browser";
export default function Target() {
  useEffect(() => { const monitor = initSeqmoBrowser({ relayEndpoint: "/api/monitor-relay", replay: true }); return () => monitor.stop(); }, []);
  return <main><h1>テスト用業務システム</h1><label>機密情報<input defaultValue="private-customer-value" /></label><div data-seqmo-private>private-secret-region</div><button onClick={() => window.dispatchEvent(new ErrorEvent("error", { message: "private-error-message" }))}>テストエラー</button></main>;
}
