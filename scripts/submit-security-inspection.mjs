import { readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
// Convert SARIF observations; raw source, snippets, request bodies and secret values are never sent.
const input = process.argv[2];
const kind = process.env.SEQMO_INSPECTION_KIND ?? "source";
if (!input || !["source", "dependencies", "cloud", "backup"].includes(kind))
  throw new Error("input_file_and_valid_kind_required");
const url = new URL(process.env.SEQMO_INGEST_URL ?? "");
if (
  url.protocol !== "https:" ||
  url.username ||
  url.password ||
  url.search ||
  url.hash
)
  throw new Error("https_ingestion_url_required");
const key = process.env.SEQMO_INGEST_KEY,
  project = process.env.SEQMO_PROJECT_ID;
if (!key?.match(/^sq_[\w-]{43}$/) || !project?.match(/^[\w-]{1,100}$/))
  throw new Error("ingestion_credentials_required");
const contents = await readFile(input);
if (contents.length > 20_000_000) throw new Error("inspection_file_too_large");
const sarif = JSON.parse(contents.toString("utf8"));
const runs = sarif.runs;
if (
  !Array.isArray(runs) ||
  !runs.length ||
  runs.some((run) => !Array.isArray(run.results))
)
  throw new Error("sarif_runs_required");
const findings = [];
const coveredRules = new Set();
const ruleId = (value) =>
  String(value ?? "")
    .replace(/[^\w./:-]/g, "_")
    .slice(0, 150);
for (const run of runs) {
  for (const result of run.results) {
    if (result.suppressions?.some((item) => item.status === "accepted"))
      continue;
    const rule = ruleId(result.ruleId);
    if (!rule) throw new Error("result_rule_required");
    coveredRules.add(rule);
    const uri =
      result.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? "";
    const path = /^[\w./-]{1,160}$/.test(uri) ? uri : "redacted-path";
    const line = Number(
      result.locations?.[0]?.physicalLocation?.region?.startLine ?? 0,
    );
    findings.push({
      rule,
      title: `静的検査 ${rule}`,
      severity:
        result.level === "error"
          ? "high"
          : result.level === "warning"
            ? "medium"
            : "low",
      confidence: "estimated",
      reference: `${path}:${Math.max(0, line)}`,
      recommendation:
        "CIの検査結果を保守担当者が確認し、実際の影響を調査してください。",
    });
  }
}
// Only explicitly attested executed rules can verify previously observed issues as clear.
for (const rule of (process.env.SEQMO_EXECUTED_RULES ?? "")
  .split(",")
  .filter(Boolean))
  coveredRules.add(ruleId(rule));
if (findings.length > 100 || coveredRules.size > 500)
  throw new Error("split_inspections_before_submit");
const engine =
  process.env.SEQMO_INSPECTION_ENGINE ??
  runs[0]?.tool?.driver?.name?.toLowerCase().replace(/[^\w.-]/g, "_");
const payload = {
  requestId: randomUUID(),
  kind,
  environment: process.env.SEQMO_ENVIRONMENT ?? "production",
  engine,
  engineVersion: String(runs[0]?.tool?.driver?.version ?? "unknown").slice(
    0,
    80,
  ),
  status: findings.length
    ? "failed"
    : process.env.SEQMO_EXECUTED_RULES
      ? "passed"
      : "unknown",
  observedAt: new Date().toISOString(),
  commit: process.env.GITHUB_SHA ?? null,
  deployment: process.env.SEQMO_DEPLOYMENT_ID ?? null,
  coveredRules: [...coveredRules],
  findings,
};
const response = await fetch(new URL("/v1/inspections", url), {
  method: "POST",
  headers: {
    authorization: `Bearer ${key}`,
    "x-seqmo-project": project,
    "content-type": "application/json",
  },
  body: JSON.stringify(payload),
  redirect: "error",
  signal: AbortSignal.timeout(15000),
});
if (!response.ok) throw new Error(`inspection_rejected_${response.status}`);
console.log(JSON.stringify({ accepted: true, id: (await response.json()).id }));
