import { scopedProject, type Principal } from "./repository.ts";
import { cloudMode, required } from "../cloud/config.ts";
import { bigQuery } from "../cloud/clients.ts";
import { store } from "../store.ts";
export type Observation = { id: string; at: string; state: "up" | "down" | "unknown"; validForMs: number };
export type CoverageInterval = { from: string; to: string; state: Observation["state"] };
export function calculateCoverage(observations: Observation[], from: string, to: string, now = Date.now()) {
  const start = Date.parse(from), requestedEnd = Date.parse(to), end = Math.max(start, Math.min(requestedEnd, now));
  if (!Number.isFinite(start) || !Number.isFinite(requestedEnd) || requestedEnd <= start || requestedEnd - start > 93 * 86_400_000) throw new Error("invalid_coverage_range");
  const byTime = new Map<number, Observation>();
  const seen = new Set<string>();
  for (const observation of observations) {
    const at = Date.parse(observation.at);
    if (seen.has(observation.id) || !Number.isFinite(at) || at > now || at >= end || !Number.isFinite(observation.validForMs) || observation.validForMs <= 0) continue;
    seen.add(observation.id);
    const previous = byTime.get(at);
    // Conflicting reports at the same instant are insufficient evidence of normal operation.
    byTime.set(at, previous && previous.state !== observation.state ? { ...observation, state: "unknown" } : observation);
  }
  const ordered = [...byTime.entries()].sort(([a], [b]) => a - b);
  const intervals: CoverageInterval[] = [];
  const totals = { up: 0, down: 0, unknown: 0 };
  function add(left: number, right: number, state: Observation["state"]) {
    left = Math.max(left, start); right = Math.min(right, end);
    if (right <= left) return;
    totals[state] += right - left;
    const from = new Date(left).toISOString(), to = new Date(right).toISOString();
    const previous = intervals.at(-1);
    if (previous?.state === state && previous.to === from) previous.to = to;
    else intervals.push({ from, to, state });
  }
  let cursor = start;
  for (let index = 0; index < ordered.length; index++) {
    const [at, observation] = ordered[index];
    const next = ordered[index + 1]?.[0] ?? end;
    const validity = Math.min(600_000, observation.validForMs);
    const until = Math.min(next, at + validity, end);
    if (until <= start || at >= end) continue;
    add(cursor, Math.max(cursor, at), "unknown");
    const left = Math.max(cursor, at, start);
    add(left, until, observation.state);
    cursor = Math.max(cursor, until);
  }
  add(cursor, end, "unknown");
  const elapsedMs = end - start;
  const observedMs = totals.up + totals.down;
  const percentage = (value: number, denominator: number) => denominator ? Math.round(value / denominator * 10000) / 100 : null;
  return { from, to, elapsedTo: new Date(end).toISOString(), elapsedMs, futureMs: requestedEnd - end,
    upMs: totals.up, downMs: totals.down, unknownMs: totals.unknown,
    coverageRate: percentage(observedMs, elapsedMs), observedUptimeRate: percentage(totals.up, observedMs),
    confirmedTimeRate: percentage(totals.up, elapsedMs), intervalCount: intervals.length,
    interruptions: intervals.filter(interval => interval.state !== "up").slice(0, 100),
    lastObservationAt: ordered.length ? new Date(ordered.at(-1)![0]).toISOString() : null,
    definition: "観測結果は次の観測または有効期間までを区間化。欠損は不明として別計上し、観測範囲の稼働率の分母に含めない。連続した実稼働を保証するものではありません。" };
}
export async function coverageFor(principal: Principal, pid: string, from: string, to: string, now = Date.now()) {
  const project = await scopedProject(principal, pid);
  const lookback = new Date(Date.parse(from) - 600_000).toISOString();
  let rows: { id: string; action: string; at: string; result: string; intervalMs: number | null }[];
  if (cloudMode()) {
    const table = [required("GOOGLE_CLOUD_PROJECT"), required("SEQMO_BQ_DATASET"), "security_events"];
    if (table.some(value => !/^[\w-]+$/.test(value))) throw new Error("invalid_table");
    const [data] = await bigQuery().query({ query: `WITH e AS (SELECT * FROM \`${table.join(".")}\` WHERE organization_id=@org AND project_id=@project AND received_at>=TIMESTAMP(@lookback) AND received_at<TIMESTAMP(@to) AND action IN ('external_observation','sdk_heartbeat') QUALIFY ROW_NUMBER() OVER(PARTITION BY event_id ORDER BY received_at)=1) SELECT event_id id,action,CAST(IF(action='sdk_heartbeat',received_at,event_timestamp) AS STRING) observed_at,result,SAFE_CAST(JSON_VALUE(payload,'$.metadata.intervalMs') AS INT64) intervalMs FROM e`,
      params: { org: project.org, project: pid, lookback, to }, maximumBytesBilled: required("SEQMO_BQ_MAX_BYTES") });
    rows = data.map(row => ({ ...row, at: new Date(row.observed_at).toISOString() }));
  } else rows = store().prepare("SELECT id,action,CASE WHEN action='sdk_heartbeat' THEN received ELSE json_extract(payload,'$.timestamp') END at,result,json_extract(payload,'$.metadata.intervalMs') intervalMs FROM events WHERE project=? AND received>=? AND received<? AND action IN ('external_observation','sdk_heartbeat')").all(pid, lookback, to) as typeof rows;
  const build = (action: string) => rows.filter(row => row.action === action).map(row => ({ id: row.id, at: row.at,
    state: row.result === "success" ? "up" as const : row.result === "failure" ? "down" as const : "unknown" as const,
    validForMs: action === "external_observation" ? 300_000 : Math.min(300_000, Math.max(10_000, Number(row.intervalMs ?? 60_000))) + 15_000 }));
  return { external: calculateCoverage(build("external_observation"), from, to, now), sdk: calculateCoverage(build("sdk_heartbeat"), from, to, now) };
}
