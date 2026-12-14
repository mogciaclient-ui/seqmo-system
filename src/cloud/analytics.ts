import type { SecurityEvent } from "@seqmo/core";
import { bigQuery } from "./clients.ts";
import { required } from "./config.ts";

const identifier = (value: string) => {
  if (!/^[\w-]+$/.test(value)) throw new Error("Invalid BigQuery identifier");
  return value;
};
const dataset = () => identifier(required("SEQMO_BQ_DATASET"));
const table = () => [identifier(required("GOOGLE_CLOUD_PROJECT")), dataset(), "security_events"].join(".");
const retention = 90 * 86_400_000;

export async function insertEvents(events: SecurityEvent[], ids: string[]) {
  if (!events.length) return;
  await bigQuery().dataset(dataset()).table("security_events").insert(events.map((event, index) => ({
    insertId: ids[index],
    json: {
      organization_id: event.organizationId, project_id: event.projectId, event_id: event.id,
      received_at: event.receivedAt, event_timestamp: event.timestamp, environment: event.environment,
      category: event.category, action: event.action, result: event.result, severity: event.severity ?? "info",
      route: event.route ?? null, ip: event.ip ?? null, actor_id: event.actorId ?? null, country: event.country ?? null,
      trace_id: event.traceId ?? null, request_id: event.requestId ?? null, payload: JSON.stringify(event),
    },
  })), { raw: true });
}

export const eventColumns: Record<string, string> = {
  session: "JSON_VALUE(payload, '$.sessionId')", action: "action",
  category: "category", ip: "ip", route: "route", actor: "actor_id", country: "country", result: "result", trace: "trace_id",
};

function queryBase() {
  return `WITH events AS (SELECT * FROM \`${table()}\`
    WHERE organization_id=@org AND project_id=@project AND received_at>=TIMESTAMP(@since)
    QUALIFY ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY received_at,payload)=1)`;
}
const maxBytes = () => required("SEQMO_BQ_MAX_BYTES");
const startTime = (since: string) => new Date(Math.max(Date.now() - retention, Date.parse(since))).toISOString();

export async function findEvents(org: string, project: string, since: string, filters: Record<string, string>, options: { trace?: boolean; ids?: string[] } = {}) {
  if (options.ids && !options.ids.length) return [];
  const params: Record<string, string | string[]> = { org, project, since: startTime(since) };
  const terms = [];
  for (const [key, value] of Object.entries(filters)) {
    if (!Object.hasOwn(eventColumns, key)) continue;
    terms.push(`${eventColumns[key]}=@${key}`);
    params[key] = value;
  }
  if (filters.until) { terms.push("received_at<TIMESTAMP(@until)"); params.until = filters.until; }
  if (options.ids) {
    terms.push("event_id IN UNNEST(@ids)");
    params.ids = options.ids;
  }
  const [rows] = await bigQuery().query({
    query: queryBase() + ` SELECT payload FROM events ${terms.length ? "WHERE " + terms.join(" AND ") : ""}
      ORDER BY received_at ${options.trace ? "ASC" : "DESC"},event_id LIMIT 100`,
    params, maximumBytesBilled: maxBytes(),
  });
  return rows.map(row => JSON.parse(row.payload) as SecurityEvent);
}

export async function activity(org: string, project: string, since: string, width: number) {
  const [rows] = await bigQuery().query({
    query: queryBase() + ` SELECT DIV(UNIX_MILLIS(received_at)-UNIX_MILLIS(TIMESTAMP(@chartStart)),@width) bucket,
      COUNT(*) total, COUNTIF(category='network' AND result='blocked') blocks,
      COUNTIF(category='api') api, COUNTIF(category='authentication' AND action='login_failed' AND result='failure') auth
      FROM events GROUP BY bucket`,
    params: { org, project, since: startTime(since), chartStart: since, width }, maximumBytesBilled: maxBytes(),
  });
  return {
    counts: { total: rows.reduce((sum, row) => sum + Number(row.total), 0), blocks: rows.reduce((sum, row) => sum + Number(row.blocks), 0) },
    points: rows as { bucket: number; api: number; auth: number }[],
  };
}
