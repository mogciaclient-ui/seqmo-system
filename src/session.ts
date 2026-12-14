import { createHmac, createHash, timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";
import { cache } from "react";
import { cloudMode, required } from "./cloud/config.ts";
import { firebaseAuth } from "./cloud/clients.ts";
import { memberships } from "./cloud/organizations.ts";
import type { Access } from "./access.ts";

export const cookieName = "seqmo_session";
export const organization = () => process.env.SEQMO_ORG_ID ?? "workspace";
export const organizationName = () => process.env.SEQMO_ORG_NAME ?? "MOGCIA";
const digest = (value: string) => createHash("sha256").update(value).digest();

export function validPassword(password: string) {
  const expected = process.env.SEQMO_ADMIN_PASSWORD;
  return Boolean(expected && expected.length >= 16 && (process.env.SEQMO_SESSION_SECRET?.length ?? 0) >= 32 && timingSafeEqual(digest(password), digest(expected)));
}

function signature(payload: string) {
  return createHmac("sha256", process.env.SEQMO_SESSION_SECRET ?? "").update(payload).digest("base64url");
}

export function newSession() {
  const payload = String(Date.now() + 8 * 3_600_000);
  return payload + "." + signature(payload);
}

function localSession(token: string) {
  if ((process.env.SEQMO_SESSION_SECRET?.length ?? 0) < 32) return false;
  const [expires, mac, extra] = token.split(".");
  return !extra && /^\d{13}$/.test(expires) && Number(expires) > Date.now() &&
    Boolean(mac && timingSafeEqual(digest(mac), digest(signature(expires))));
}

export const authenticate = cache(async () => {
  if (process.env.NODE_ENV === "development" && !cloudMode() &&
    !process.env.K_SERVICE && process.env.VERCEL !== "1" && process.env.SEQMO_DEV_SKIP_LOGIN === "1") {
    return { uid: "local-admin" };
  }
  const token = (await cookies()).get(cookieName)?.value ?? "";
  if (!cloudMode()) return localSession(token) ? { uid: "local-admin" } : null;
  if (!token) return null;
  try {
    const decoded = await firebaseAuth().verifySessionCookie(token, true);
    return { uid: decoded.uid };
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code && ["auth/invalid-session-cookie", "auth/session-cookie-expired", "auth/session-cookie-revoked",
      "auth/user-disabled", "auth/user-not-found", "auth/argument-error", "auth/invalid-argument"].includes(code)) return null;
    throw error;
  }
});

export const userMemberships = cache(async (uid: string) => cloudMode() ? memberships(uid) :
  [{ org: organization(), name: organizationName(), role: "Owner" as const, audience: "operator" as const }]);

export async function currentAccess(org?: string): Promise<Access | null> {
  const user = await authenticate();
  if (!user) return null;
  const choices = await userMemberships(user.uid);
  const membership = org ? choices.find(choice => choice.org === org) : choices[0];
  return membership ? { ...membership, uid: user.uid } : null;
}

type SignInResult = { token: string };

export async function signIn(email: string, password: string): Promise<SignInResult | null> {
  if (!cloudMode()) return validPassword(password) ? { token: newSession() } : null;
  if (!email || email.length > 320 || !password || password.length > 4096) return null;
  const auth = firebaseAuth();
  const emulator = process.env.FIREBASE_AUTH_EMULATOR_HOST;
  const origin = emulator ? `http://${emulator}/identitytoolkit.googleapis.com` : "https://identitytoolkit.googleapis.com";
  async function accountRequest(operation: "signInWithPassword", body: Record<string, unknown>) {
    const endpoint = new URL(`${origin}/v1/accounts:${operation}`);
    endpoint.searchParams.set("key", required("SEQMO_FIREBASE_WEB_API_KEY"));
    return fetch(endpoint, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(10_000), cache: "no-store",
    });
  }

  const response = await accountRequest("signInWithPassword", { email, password, returnSecureToken: true });
  if (!response.ok) {
    await response.body?.cancel();
    return null;
  }
  const result = await response.json() as { idToken?: string };
  if (!result.idToken) return null;
  const claims = await auth.verifyIdToken(result.idToken);
  if (Date.now() / 1000 - claims.auth_time > 300) return null;
  return { token: await auth.createSessionCookie(result.idToken, { expiresIn: 28_800_000 }) };
}

export function sameOrigin(request: Request) {
  const origin = request.headers.get("origin");
  const configured = process.env.SEQMO_DASHBOARD_ORIGIN;
  if (cloudMode()) {
    const host = request.headers.get("host");
    const expected = configured ?? (host && /^[a-z0-9.-]+$/i.test(host) ? `https://${host}` : null);
    return Boolean(origin && expected && origin === expected);
  }
  return !origin || origin === (configured ?? new URL(request.url).origin);
}
