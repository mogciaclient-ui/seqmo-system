import { cloudMode, required } from "../cloud/config.ts";
import { bigQuery } from "../cloud/clients.ts";
import { store, type Project } from "../store.ts";
export async function comparePeriods(project: Project, from: string, to: string) {
  const start = Date.parse(from), end = Date.parse(to), previous = new Date(start - (end - start)).toISOString();
  let rows: { period: string; action: string; result: string; count: number }[];
  if (cloudMode()) {
    const table = [required("GOOGLE_CLOUD_PROJECT"), required("SEQMO_BQ_DATASET"), "security_events"];
    if (table.some(part => !/^[\w-]+$/.test(part))) throw new Error("invalid_table");
    const [result] = await bigQuery().query({ query: `WITH e AS (SELECT * FROM \`${table.join(".")}\` WHERE organization_id=@org AND project_id=@project AND received_at>=TIMESTAMP(@previous) AND received_at<TIMESTAMP(@to) QUALIFY ROW_NUMBER() OVER(PARTITION BY event_id ORDER BY received_at)=1) SELECT IF(received_at>=TIMESTAMP(@from),'current','previous') period,action,result,COUNT(*) count FROM e GROUP BY period,action,result ORDER BY count DESC LIMIT 100`,
      params: { org: project.org, project: project.id, previous, from, to }, maximumBytesBilled: required("SEQMO_BQ_MAX_BYTES") });
    rows = result;
  } else rows = store().prepare("SELECT CASE WHEN received>=? THEN 'current' ELSE 'previous' END period,action,result,count(*) count FROM events WHERE project=? AND received>=? AND received<? GROUP BY period,action,result ORDER BY count DESC LIMIT 100").all(from, project.id, previous, to) as typeof rows;
  return { id: "period-comparison", current: { from, to }, previous: { from: previous, to: from }, rows,
    coverage: "保存済みイベントの同じ長さの前期間との比較。最大100集計区分。前期間が正常だったと保証するものではありません。" };
}
