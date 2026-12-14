import { featureEnabled } from "./technologies.ts";
import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import { googleAuth } from "../cloud/vercel-auth.ts";
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { record, updateRecord, scopedProject } from "./repository.ts";
import { cloudMode, required } from "../cloud/config.ts";
import { processEvents } from "../cloud/processing.ts";
import { store } from "../store.ts";
import type { SecurityEvent } from "@seqmo/core";
async function tokenFor(secret: string) {
  if (!cloudMode()) { if (!/^SEQMO_CLOUDFLARE_[A-Z_]{1,60}$/.test(secret)) throw new Error("invalid_secret_ref"); return process.env[secret]; }
  const project = required("GOOGLE_CLOUD_PROJECT");
  if (!/^seqmo-cloudflare-[\w-]{1,60}$/.test(secret) || !(process.env.SEQMO_CLOUDFLARE_ALLOWED_SECRETS ?? "").split(",").includes(secret)) throw new Error("invalid_secret_ref");
  const auth = await googleAuth(["https://www.googleapis.com/auth/cloud-platform"]).getClient();
  const result = await auth.request<{ payload: { data: string } }>({ url: `https://secretmanager.googleapis.com/v1/projects/${project}/secrets/${secret}/versions/latest:access` });
  return Buffer.from(result.data.payload.data, "base64").toString("utf8");
}
export async function syncCloudflare(pid: string) {
  const system = { system: true } as const;
  if (!await featureEnabled(system, pid, "cloud")) return;
  if (!internalMonitoringAllowed(await scopedProject(system, pid))) return;
  const integration = await record(system, pid, "integrations", "cloudflare");
  if (!integration?.enabled || Date.now() - Number(integration.lastAttempt ?? 0) < 300_000) return;
  const project = await scopedProject(system, pid);
  await updateRecord(system, pid, "integrations", "cloudflare", "read", true, "integration_sync_started", previous => ({ ...previous, lastAttempt: Date.now() }));
  try {
    const token = await tokenFor(String(integration.secretRef));
    if (!token) throw new Error("credential_unavailable");
    const since = new Date(Math.max(Date.now() - 3_600_000, Date.parse(String(integration.lastSuccess ?? "")) || 0)).toISOString();
    const response = await fetch("https://api.cloudflare.com/client/v4/graphql", { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, signal: AbortSignal.timeout(15_000), redirect: "error",
      body: JSON.stringify({ query: "query Events($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) { viewer { zones(filter: {zoneTag: $zoneTag}) { firewallEventsAdaptive(filter: $filter, limit: 100, orderBy: [datetime_ASC]) { action datetime clientIP clientCountryName source } } } }", variables: { zoneTag: integration.zoneId, filter: { datetime_geq: since, datetime_leq: new Date().toISOString() } } }),
    });
    const data = await response.json() as { errors?: unknown[]; data?: { viewer?: { zones?: { firewallEventsAdaptive?: { datetime: string; action: string; clientIP: string; clientCountryName: string; source: string }[] }[] } } };
    if (!response.ok || data.errors?.length || !data.data?.viewer?.zones?.[0]?.firewallEventsAdaptive) throw new Error("api_or_plan_unavailable");
    const input = data.data.viewer.zones[0].firewallEventsAdaptive;
    const now = new Date().toISOString();
    const events: SecurityEvent[] = input.filter(item => Number.isFinite(Date.parse(item.datetime))).map(item => ({
      id: createHash("sha256").update(`${pid}/${item.datetime}/${item.action}/${item.clientIP}/${item.source}`).digest("hex"),
      organizationId: project.org, projectId: pid, environment: project.environment, timestamp: new Date(item.datetime).toISOString(), receivedAt: now,
      category: "network", action: "waf_event", result: item.action === "block" ? "blocked" : "unknown", ip: isIP(item.clientIP) ? item.clientIP : undefined,
      country: /^[A-Z]{2}$/.test(item.clientCountryName) ? item.clientCountryName : undefined,
    }));
    if (cloudMode()) for (let start = 0; start < events.length; start += 50) await processEvents(events.slice(start, start + 50));
    else for (const event of events) store().prepare("INSERT OR IGNORE INTO queue(project,id,payload) SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM events WHERE project=? AND id=?)").run(pid, event.id, JSON.stringify(event), pid, event.id);
    await updateRecord(system, pid, "integrations", "cloudflare", "read", true, "integration_sync_completed", previous => ({ ...previous, status: "connected", lastSuccess: input.length === 100 ? input.at(-1)!.datetime : now, limited: input.length === 100,
      coverage: "契約とAPI権限に依存する取得範囲。サンプリングされた記録を含みます。", lastCount: events.length }));
  } catch { await updateRecord(system, pid, "integrations", "cloudflare", "read", true, "integration_sync_failed", previous => ({ ...previous, status: "unavailable", error: "接続権限・契約プラン・Secret設定を確認してください。" })); }
}
