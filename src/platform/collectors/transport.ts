import { boundedJSON } from "../intelligence.ts";
export class CollectorError extends Error {
  readonly code: string;
  readonly status: number;
  readonly retryAfterMs: number;
  constructor(code: string, status = 0, retryAfterMs = 0) {
    super(code);
    this.code = code;
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}
const origins = new Set([
  "https://cloudresourcemanager.googleapis.com",
  "https://storage.googleapis.com",
  "https://run.googleapis.com",
  "https://firestore.googleapis.com",
  "https://firebaserules.googleapis.com",
  "https://identitytoolkit.googleapis.com",
  "https://api.supabase.com",
  "https://api.vercel.com",
  "https://api.github.com",
]);
export function cloudReader(
  token: string,
  fetcher: typeof fetch = fetch,
  signal = AbortSignal.timeout(90000),
  provider?: "gcp" | "supabase" | "vercel" | "github",
) {
  let requests = 0;
  return async function read(
    url: string,
    method: "GET" | "POST" = "GET",
    body?: object,
  ): Promise<unknown> {
    const parsed = new URL(url);
    if (
      !origins.has(parsed.origin) ||
      (provider &&
        (provider === "gcp"
          ? !parsed.hostname.endsWith(".googleapis.com")
          : parsed.hostname !==
            (
              {
                supabase: "api.supabase.com",
                vercel: "api.vercel.com",
                github: "api.github.com",
              } as const
            )[provider])) ||
      parsed.username ||
      parsed.password ||
      (method === "POST" &&
        !/^\/v1\/projects\/[a-z0-9-]+:getIamPolicy$/.test(parsed.pathname))
    )
      throw new CollectorError("collector_request_not_allowed");
    if (++requests > 24)
      throw new CollectorError("collector_request_budget_exceeded");
    const response = await fetcher(parsed.href, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        accept:
          parsed.hostname === "api.github.com"
            ? "application/vnd.github+json"
            : "application/json",
        "user-agent": "seQmo-ReadOnlyCollector/1.0",
        ...(body ? { "content-type": "application/json" } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(12000)]),
    });
    if (!response.ok) {
      const retry = response.headers.get("retry-after");
      const seconds =
        retry && /^\d+(?:\.\d+)?$/.test(retry.trim())
          ? Number(retry)
          : retry
            ? Math.max(0, (Date.parse(retry) - Date.now()) / 1000)
            : 0;
      throw new CollectorError(
        response.status === 401 || response.status === 403
          ? "collector_permission_denied"
          : response.status === 429
            ? "collector_rate_limited"
            : "collector_http_failed",
        response.status,
        Number.isFinite(seconds)
          ? Math.min(86400, Math.max(0, seconds)) * 1000
          : 0,
      );
    }
    return boundedJSON(response, 2_000_000);
  };
}
export type Reader = ReturnType<typeof cloudReader>;
