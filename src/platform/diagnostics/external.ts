import type { HttpEvidence, TlsEvidence } from "./network.ts";
import { safeHttpEvidence, safeTlsEvidence } from "./network.ts";
export const detailedChecks = [
  "header_values",
  "cookie_attributes",
  "tls_configuration",
  "public_exposure",
] as const;
export type DetailedCheck = (typeof detailedChecks)[number];
export type DetailedResult = {
  key: DetailedCheck;
  state: "pass" | "finding" | "unknown";
  title: string;
  severity: string;
  confidence: string;
  evidence: Record<string, unknown>;
  recommendation: string;
};
export async function runExternalDetails(
  targetUrl: string,
  checks: DetailedCheck[],
  paths: string[],
  signal: AbortSignal,
  checkpoint: (result: DetailedResult) => Promise<void>,
  probes: { http: typeof safeHttpEvidence; tls: typeof safeTlsEvidence } = {
    http: safeHttpEvidence,
    tls: safeTlsEvidence,
  },
) {
  let http: HttpEvidence | null = null;
  for (const check of checks) {
    const result: DetailedResult = {
      key: check,
      state: "unknown",
      title: {
        header_values: "保護ヘッダーの値",
        cookie_attributes: "Cookie属性",
        tls_configuration: "TLS接続設定",
        public_exposure: "許可された公開状態の確認",
      }[check],
      severity: "medium",
      confidence: "unknown",
      evidence: {},
      recommendation: "検出根拠と実際の利用条件を担当者が確認してください。",
    };
    try {
      if (signal.aborted) throw new Error("diagnostic_aborted");
      if (check === "header_values" || check === "cookie_attributes") {
        http ??= await probes.http(targetUrl, signal);
        if (http.status >= 200 && http.status < 400) {
          if (check === "header_values") {
            result.evidence = {
              checks: http.headerChecks,
              scope: "対象URLのHTTPヘッダーのみ",
            };
            result.state = Object.values(http.headerChecks).every(Boolean)
              ? "pass"
              : "finding";
            result.confidence = "confirmed";
          } else {
            result.evidence = {
              cookies: http.cookies,
              scope: "未認証の単一応答。Cookie名・値は保存しない",
            };
            if (http.cookies.count) {
              result.state =
                http.cookies.insecure ||
                http.cookies.missingHttpOnly ||
                http.cookies.missingSameSite
                  ? "finding"
                  : "pass";
              result.confidence = "estimated";
            }
          }
        }
      } else if (check === "tls_configuration") {
        const modern = await probes.tls(targetUrl, signal),
          legacy = await probes.tls(targetUrl, signal, true);
        result.evidence = {
          modern,
          legacy,
          scope:
            "TLS 1.2以上とTLS 1.0/1.1の限定プローブ。全暗号スイートは未検査",
        };
        if (legacy.state === "accepted") {
          result.state = "finding";
          result.confidence = "confirmed";
        } else if (
          modern.state === "accepted" &&
          modern.authorized &&
          legacy.state === "rejected"
        ) {
          result.state = "pass";
          result.confidence = "confirmed";
        }
      } else if (check === "public_exposure" && paths.length) {
        const observations: {
          path: string;
          status: number;
          exposure: boolean | null;
          responseHash: string;
          truncated: boolean;
        }[] = [];
        for (const path of paths) {
          if (!["/.git/HEAD", "/.env"].includes(path))
            throw new Error("unauthorized_diagnostic_path");
          const response = await probes.http(
            new URL(path, targetUrl).href,
            signal,
          );
          observations.push({
            path,
            status: response.status,
            exposure: response.exposure,
            responseHash: response.responseHash,
            truncated: response.truncated,
          });
        }
        result.evidence = {
          observations,
          scope: "明示許可された2種類のパスのみ。本文や秘密値は保存しない",
        };
        result.state = observations.some((row) => row.exposure === true)
          ? "finding"
          : observations.every((row) =>
                [401, 403, 404, 410].includes(row.status),
              )
            ? "pass"
            : "unknown";
        result.severity = "high";
        result.confidence =
          result.state === "unknown" ? "unknown" : "confirmed";
      }
    } catch {
      result.evidence = { ...result.evidence, error: "diagnostic_incomplete" };
    }
    await checkpoint(result);
  }
}
