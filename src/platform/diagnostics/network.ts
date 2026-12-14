import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { connect, checkServerIdentity, type ConnectionOptions } from "node:tls";
import { createHash } from "node:crypto";
import { externalUrl, publicAddress } from "../../external-monitor.ts";
export type HttpEvidence = {
  status: number;
  headerChecks: {
    hstsValid: boolean;
    nosniff: boolean;
    frameRestriction: boolean;
  };
  cookies: {
    count: number;
    insecure: number;
    missingHttpOnly: number;
    missingSameSite: number;
  };
  exposure: boolean | null;
  truncated: boolean;
  responseHash: string;
};
export async function publicTarget(value: string) {
  const url = externalUrl(value),
    hostname = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = await Promise.race([
    lookup(hostname, { all: true, verbatim: true }),
    new Promise<never>((_, reject) => {
      const timer = setTimeout(
        () => reject(new Error("diagnostic_dns_timeout")),
        5000,
      );
      timer.unref();
    }),
  ]);
  if (
    !addresses.length ||
    addresses.length > 32 ||
    addresses.some((item) => !publicAddress(item.address))
  )
    throw new Error("unsafe_diagnostic_destination");
  return { url, hostname, address: addresses[0] };
}
export function inspectHttp(
  status: number,
  headers: Record<string, string | string[] | undefined>,
  body: Buffer,
  path: string,
  truncated: boolean,
): HttpEvidence {
  const cookies = Array.isArray(headers["set-cookie"])
    ? headers["set-cookie"]
    : headers["set-cookie"]
      ? [headers["set-cookie"]]
      : [];
  const attributes = cookies.map((cookie) =>
    cookie
      .split(";")
      .slice(1)
      .map((part) => part.trim().toLowerCase()),
  );
  const hsts = String(headers["strict-transport-security"] ?? ""),
    csp = String(headers["content-security-policy"] ?? "");
  const text = body.toString("utf8"),
    html = /<(?:!doctype|html|head|body)\b/i.test(text.slice(0, 512));
  const exposure =
    status !== 200
      ? null
      : path === "/.git/HEAD"
        ? !html && /^ref:\s+refs\/heads\/[\w./-]+\s*$/.test(text.trim())
        : path === "/.env"
          ? !html &&
            /(?:^|\n)(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*[^\r\n]+/.test(text)
          : null;
  return {
    status,
    headerChecks: {
      hstsValid: /(?:^|;)\s*max-age\s*=\s*"?[1-9]\d*"?(?:\s*;|\s*$)/i.test(
        hsts,
      ),
      nosniff:
        String(headers["x-content-type-options"] ?? "").toLowerCase() ===
        "nosniff",
      frameRestriction:
        /(?:^|;)\s*frame-ancestors\s+/i.test(csp) ||
        /^(DENY|SAMEORIGIN)$/i.test(String(headers["x-frame-options"] ?? "")),
    },
    cookies: {
      count: cookies.length,
      insecure: attributes.filter((parts) => !parts.includes("secure")).length,
      missingHttpOnly: attributes.filter((parts) => !parts.includes("httponly"))
        .length,
      missingSameSite: attributes.filter(
        (parts) =>
          !parts.some((part) => /^samesite=(strict|lax|none)$/.test(part)),
      ).length,
    },
    exposure,
    truncated,
    responseHash: createHash("sha256").update(body).digest("hex"),
  };
}
export async function safeHttpEvidence(
  value: string,
  signal: AbortSignal,
  authorization?: string,
): Promise<HttpEvidence> {
  const target = await publicTarget(value);
  if (signal.aborted) throw new Error("diagnostic_aborted");
  return new Promise((resolve, reject) => {
    const req = request(
      target.url,
      {
        agent: false,
        maxHeaderSize: 16384,
        method: "GET",
        headers: {
          "user-agent": "seQmo-PassiveDiagnostic/1.0",
          ...(authorization ? { authorization } : {}),
        },
        signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
        lookup: (_hostname, options, callback) =>
          options.all
            ? callback(null, [target.address])
            : callback(null, target.address.address, target.address.family),
      },
      (response) => {
        const buffers: Buffer[] = [];
        let size = 0,
          done = false;
        const finish = (truncated: boolean) => {
          if (done) return;
          done = true;
          resolve(
            inspectHttp(
              response.statusCode ?? 0,
              response.headers,
              Buffer.concat(buffers),
              target.url.pathname,
              truncated,
            ),
          );
          response.destroy();
        };
        response.on("data", (part: Buffer) => {
          const remaining = 65536 - size;
          if (remaining > 0) buffers.push(part.subarray(0, remaining));
          size += part.length;
          if (size > 65536) finish(true);
        });
        response.on("end", () => finish(false));
        response.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end();
  });
}
export type TlsEvidence = {
  state: "accepted" | "rejected" | "unknown";
  protocol: string | null;
  authorized: boolean;
  reason: string | null;
};
export async function safeTlsEvidence(
  value: string,
  signal: AbortSignal,
  legacy = false,
): Promise<TlsEvidence> {
  const target = await publicTarget(value);
  if (signal.aborted) throw new Error("diagnostic_aborted");
  return new Promise((resolve) => {
    let finished = false;
    const finish = (value: TlsEvidence) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(value);
    };
    const opts: ConnectionOptions = {
      host: target.address.address,
      port: 443,
      servername: target.hostname,
      rejectUnauthorized: true,
      checkServerIdentity: (_host, certificate) =>
        checkServerIdentity(target.hostname, certificate),
      ...(legacy
        ? {
            minVersion: "TLSv1",
            maxVersion: "TLSv1.1",
            ciphers: "DEFAULT:@SECLEVEL=0",
          }
        : { minVersion: "TLSv1.2" }),
    };
    const socket = connect(opts, () =>
      finish({
        state: "accepted",
        protocol: socket.getProtocol(),
        authorized: socket.authorized,
        reason: null,
      }),
    );
    const timer = setTimeout(
      () =>
        finish({
          state: "unknown",
          protocol: null,
          authorized: false,
          reason: "timeout",
        }),
      7000,
    );
    socket.on("error", (error: Error & { code?: string }) =>
      finish({
        state: error.code?.includes("ALERT_PROTOCOL_VERSION")
          ? "rejected"
          : "unknown",
        protocol: null,
        authorized: false,
        reason:
          error.code?.match(/^[A-Z0-9_]+$/)?.[0] ?? "tls_connection_failed",
      }),
    );
    if (signal.aborted)
      finish({
        state: "unknown",
        protocol: null,
        authorized: false,
        reason: "aborted",
      });
    else
      signal.addEventListener(
        "abort",
        () =>
          finish({
            state: "unknown",
            protocol: null,
            authorized: false,
            reason: "aborted",
          }),
        { once: true },
      );
  });
}
