import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";

const blocked = new BlockList();
for (const [address, prefix] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const) blocked.addSubnet(address, prefix, "ipv4");
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
for (const [address, prefix] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]] as const) blocked.addSubnet(address, prefix, "ipv6");
export function publicAddress(address: string) {
  const family = isIP(address);
  return family === 4 ? !blocked.check(address, "ipv4") : family === 6 && globalV6.check(address, "ipv6") && !blocked.check(address, "ipv6");
}
export function externalUrl(value: string) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || url.hash || url.search || (url.port && url.port !== "443")) throw new Error("invalid_external_url");
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  if (hostname === "localhost" || hostname.endsWith(".localhost") || (isIP(hostname) && !publicAddress(hostname))) throw new Error("invalid_external_url");
  return url;
}
export type ExternalResult = {
  checkedAt: string; status: "up" | "down" | "unknown"; responseMs: number; httpStatus?: number;
  technologies?: { name: string; product: string; category: "server" | "language" | "framework" | "cms"; version: string | null }[];
  tlsExpiresAt?: string; headerFingerprint?: string; dns: string[]; headers: Record<string, boolean>; reason?: "network_error" | "unsafe_destination" | "http_error";
};
export function detectHeaderTechnologies(headers: Record<string, string | string[] | undefined>) {
  const technologies: NonNullable<ExternalResult["technologies"]> = [];
  const server = String(headers.server ?? ""), powered = String(headers["x-powered-by"] ?? "");
  for (const [name, product, category, text, pattern] of [
    ["Nginx", "nginx", "server", server, /nginx(?:\/(\d+(?:\.\d+){1,2}))?/i],
    ["Apache", "apache-http-server", "server", server, /apache(?:\/(\d+(?:\.\d+){1,2}))?/i],
    ["PHP", "php", "language", powered, /php(?:\/(\d+(?:\.\d+){1,2}))?/i],
    ["Next.js", "next", "framework", powered, /next\.js(?:[ /](\d+(?:\.\d+){1,2}))?/i],
  ] as const) { const match = text.slice(0, 1000).match(pattern); if (match) technologies.push({ name, product, category, version: match[1] ?? null }); }
  if (/https?:\/\/api\.w\.org\//i.test(String(headers.link ?? "").slice(0, 4000))) technologies.push({ name: "WordPress", product: "wordpress", category: "cms", version: null });
  return technologies;
}
const headerNames = ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options"];
export async function checkExternal(value: string): Promise<ExternalResult> {
  const start = Date.now();
  const result: ExternalResult = { checkedAt: new Date(start).toISOString(), status: "unknown", responseMs: 0, dns: [], headers: {} };
  let url: URL;
  try { url = externalUrl(value); } catch { return { ...result, reason: "unsafe_destination" }; }
  try {
    const hostname = url.hostname.replace(/^\[|\]$/g, "");
    const records = await Promise.race([
      lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) => { const timer = setTimeout(() => reject(new Error("dns_timeout")), 5000); timer.unref(); }),
    ]);
    if (!records.length || records.length > 32 || records.some(record => !publicAddress(record.address))) return { ...result, reason: "unsafe_destination" };
    result.dns = [...new Set(records.map(record => record.address))].sort();
    const target = records[0];
    return await new Promise<ExternalResult>(resolve => {
      const finish = (fields: Partial<ExternalResult>) => resolve({ ...result, ...fields, responseMs: Date.now() - start });
      // Pin the validated DNS result. No redirects, cookies, credentials, or response bodies are followed/retained.
      const req = request(url, { method: "GET", agent: false, headers: { "user-agent": "seQmo-Monitor/1.0", accept: "*/*" },
        lookup: (_hostname, options, callback) => options.all ? callback(null, [target]) : callback(null, target.address, target.family),
        signal: AbortSignal.timeout(10_000), maxHeaderSize: 16_384,
      }, response => {
        const code = response.statusCode ?? 0;
        const socket = response.socket as import("node:tls").TLSSocket;
        const expiry = Date.parse(socket.getPeerCertificate()?.valid_to ?? "");
        const headers = Object.fromEntries(headerNames.map(name => [name, Boolean(response.headers[name])]));
        const headerFingerprint = createHash("sha256").update(JSON.stringify([...headerNames, "location"].map(name => [name, String(response.headers[name] ?? "").replace(/'nonce-[^']*'/g, "'nonce-redacted'")]))).digest("hex");
        finish({ technologies: detectHeaderTechnologies(response.headers), headerFingerprint, status: code >= 200 && code < 400 ? "up" : "down", httpStatus: code, headers,
          ...(Number.isFinite(expiry) ? { tlsExpiresAt: new Date(expiry).toISOString() } : {}),
          ...(code >= 400 ? { reason: "http_error" as const } : {}),
        });
        response.destroy();
      });
      req.on("error", () => finish({ status: "down", reason: "network_error" }));
      req.end();
    });
  } catch { return { ...result, status: "down", responseMs: Date.now() - start, reason: "network_error" }; }
}
