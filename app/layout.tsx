import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = { title: "seQmo. Security Monitoring", description: "セキュリティ監視コンソール" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="ja"><body>{children}</body></html>;
}
