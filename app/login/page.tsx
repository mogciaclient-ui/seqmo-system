import { Brand } from "../brand";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { authenticate, cookieName, signIn } from "../../src/session";
import { cloudMode, serviceRole } from "../../src/cloud/config";
import { notFound } from "next/navigation";

export const dynamic = "force-dynamic";

async function login(form: FormData) {
  "use server";
  if (serviceRole() !== "dashboard") notFound();
  const email = form.get("email");
  const password = form.get("password");
  const result = typeof password === "string" ?
    await signIn(typeof email === "string" ? email.trim() : "", password) : null;
  if (!result) redirect("/login?error=1");
  (await cookies()).set(cookieName, result.token, {
    httpOnly: true, sameSite: "lax", secure: Boolean(process.env.K_SERVICE) || (process.env.SEQMO_DASHBOARD_ORIGIN?.startsWith("https:") ?? false),
    path: "/", maxAge: 28_800,
  });
  redirect("/");
}

export default async function Login({ searchParams }: { searchParams: Promise<{ error?: string }> }) {
  if (serviceRole() !== "dashboard") notFound();
  if (await authenticate()) redirect("/");
  const { error } = await searchParams;
  return <main className="login-shell">
    <aside className="login-art" aria-label="seQmo.">
      <span className="burst burst-yellow" aria-hidden="true" /><span className="burst burst-pink" aria-hidden="true" />
      <span className="spark spark-one" aria-hidden="true">✦</span><span className="spark spark-two" aria-hidden="true">✦</span>
      <div className="login-art-content"><Brand /><p>今日も、<br />見張っています。</p>
        <div className="mascot" aria-hidden="true"><span>おかえりなさい！</span><i /><i /></div>
      </div>
      <div className="login-ribbon" aria-hidden="true">{Array.from({ length: 4 }, (_, index) => <span key={index}>✦　気づく　✦　伝える　✦　守る　</span>)}</div>
    </aside>
    <section className="login-side"><form className="login-card" action={login}>
    <div className="mobile-brand"><Brand /></div>
    <h1>ログイン</h1><p className="login-subtitle">seQmo. の管理画面に入ります。</p>
    {cloudMode() && <label>メールアドレス<input name="email" type="email" placeholder="name@example.co.jp" maxLength={320} autoComplete="username" required /></label>}
    <label>{cloudMode() ? "パスワード" : "管理者パスワード"}<input name="password" type="password" maxLength={4096} autoComplete="current-password" required /></label>
    {error && <p className="danger" role="alert">認証に失敗しました。メールアドレスとパスワードを確認してください。</p>}
    <button className="primary login-submit" type="submit">ログイン <span aria-hidden="true">→</span></button>
  </form><footer>© MOGCIA</footer></section></main>;
}
