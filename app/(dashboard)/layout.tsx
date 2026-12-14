import { Brand } from "../brand";
import { Suspense } from "react";
import { Navigation } from "./controls";
import Link from "next/link";
import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { authenticate, cookieName, userMemberships } from "../../src/session";

import { serviceRole } from "../../src/cloud/config";

async function logout() {
  "use server";
  (await cookies()).delete(cookieName);
  redirect("/login");
}

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  if (serviceRole() !== "dashboard") notFound();
  const user = await authenticate();
  if (!user) redirect("/login");
  const memberships = await userMemberships(user.uid);
  return <div className="shell workspace-shell">
    <aside className="sidebar">
      <Link className="brand" href="/"><Brand /></Link>
      <Suspense><Navigation memberships={memberships} /></Suspense>
      <form className="sign-out" action={logout}><button type="submit">ログアウト</button></form>
    </aside>
    {children}
  </div>;
}
