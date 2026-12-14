import type { Metadata } from "next";
import { Demo } from "./screen";

export const metadata: Metadata = {
  title: "seQmo. | ホーム",
  description:
    "監視範囲・必要な対応・管理実施報告書を確認できる、seQmo.の顧客向けダッシュボード体験。",
  robots: { index: false, follow: false },
};

export default function DemoPage() {
  return <Demo />;
}
