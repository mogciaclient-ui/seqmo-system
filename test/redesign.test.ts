import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
process.env.SEQMO_BACKEND = "local";
process.env.SEQMO_DB = join(
  mkdtempSync(join(tmpdir(), "seqmo-redesign-")),
  "test.sqlite",
);
process.env.SEQMO_AUDIT_SECRET = "test-audit-secret-".repeat(4);
import { store, createProject } from "../src/store.ts";
import { changeMonitoringPolicy } from "../src/platform/monitoring-config.ts";
import { record, records, updateRecord } from "../src/platform/repository.ts";
import { saveTechnology, matchVersion } from "../src/platform/technologies.ts";
import {
  pollOfficialSource,
  saveAdvisory,
  evaluateSystemIntelligence,
  collectPackageAdvisories,
} from "../src/platform/intelligence.ts";
import { sharedRecords, sharedRecord } from "../src/platform/shared.ts";
import {
  configureScans,
  queueScan,
  runScanJob,
} from "../src/platform/scans.ts";
import { observeFinding, respondToFinding } from "../src/platform/findings.ts";
import { receiveInspection } from "../src/platform/evidence.ts";
import { managementReport, issueReport } from "../src/platform/reporting.ts";
import { featureStatuses } from "../src/platform/feature-status.ts";
import { routeNotifications } from "../src/platform/notifications.ts";
import type { Access } from "../src/access.ts";
const system = { system: true } as const;
const access: Access = {
  org: "redesign",
  name: "企業",
  uid: "operator",
  role: "Owner",
  audience: "operator",
};
function project(mode: "total" | "external" = "total") {
  return createProject(
    store(),
    access.org,
    access.name,
    randomUUID(),
    "https://example.com/",
    "production",
    mode,
  );
}
const advisory = {
  ghsa_id: "GHSA-test-1234-5678",
  cve_id: "CVE-2026-12345",
  summary: "テスト用セキュリティ情報",
  severity: "critical",
  published_at: "2026-11-28T00:00:00Z",
  updated_at: "2026-11-28T01:00:00Z",
  html_url: "https://github.com/advisories/GHSA-test-1234-5678",
  vulnerabilities: [
    {
      package: { ecosystem: "npm", name: "next" },
      vulnerable_version_range: ">=15.0.0 <15.1.1",
    },
  ],
};

test("Phase 1: policy changes require scope, optimistic version and release of active controls", async () => {
  const p = project();
  const input = {
    mode: "external",
    contract: "active",
    expectedVersion: 0,
    reason: "契約の監視範囲変更",
  };
  await assert.rejects(
    changeMonitoringPolicy({ ...access, audience: "customer" }, p.id, input),
    /forbidden/,
  );
  await updateRecord(
    system,
    p.id,
    "protections",
    randomUUID(),
    "read",
    true,
    "fixture",
    () => ({ status: "applied", desired: true }),
  );
  await assert.rejects(
    changeMonitoringPolicy(access, p.id, input),
    /release_protections/,
  );
  store()
    .prepare(
      "DELETE FROM platform_records WHERE project=? AND kind='protections'",
    )
    .run(p.id);
  const changed = await changeMonitoringPolicy(access, p.id, input);
  assert.equal(changed.policy_version, 1);
  await assert.rejects(
    changeMonitoringPolicy(access, p.id, input),
    /stale_policy_version/,
  );
  await assert.rejects(
    changeMonitoringPolicy(access, p.id, {
      ...input,
      mode: "total",
      expectedVersion: 1,
    }),
    /mogcia_maintenance/,
  );
  await changeMonitoringPolicy(access, p.id, {
    ...input,
    mode: "total",
    expectedVersion: 1,
    mogciaMaintained: true,
  });
  assert.equal(
    store()
      .prepare("SELECT count(*) n FROM platform_audit WHERE project=?")
      .get(p.id)?.n,
    3,
  );
});

test("Phase 2: technology versions remain separate from record revisions and unknown versions never match as excluded", async () => {
  const p = project("external");
  const tech = await saveTechnology(access, p.id, {
    name: "Next.js",
    product: "next",
    ecosystem: "npm",
    category: "framework",
    version: "15.1.0",
    environment: "production",
    source: "manual",
    confidence: "confirmed",
  });
  assert.equal(tech.technologyVersion, "15.1.0");
  assert.equal(tech.version, 1);
  assert.equal(matchVersion(null, "<16"), "version_unknown");
  assert.equal(matchVersion("15.1.0", ">=15 <15.1.1"), "affected");
  assert.equal(matchVersion("15.1.1", ">=15 <15.1.1"), "not_affected");
  assert.equal(matchVersion("15.1.0", "<16", "npm", true), "possible");
  assert.equal(matchVersion("15.1.0", "unparseable"), "conditions_required");
  await assert.rejects(
    saveTechnology(access, p.id, {
      name: "Next",
      product: "next",
      category: "framework",
      environment: "production",
      source: "ci",
      confidence: "confirmed",
    }),
    /internal_monitoring_not_available/,
  );
});

test("Phase 2: collectors lease globally, deduplicate IDs, record failure, and queue primary notification without AI", async () => {
  store().prepare("DELETE FROM shared_records").run();
  let calls = 0;
  const fetcher = (async () => {
    calls++;
    return Response.json([advisory]);
  }) as typeof fetch;
  const now = Date.now();
  await Promise.all([
    pollOfficialSource("github_advisories", fetcher, now),
    pollOfficialSource("github_advisories", fetcher, now),
  ]);
  assert.equal(calls, 1);
  assert.equal((await sharedRecords("advisories")).length, 1);
  await saveAdvisory(advisory);
  assert.equal((await sharedRecords("advisories")).length, 1);
  await pollOfficialSource(
    "node_lifecycle",
    (async () => new Response("error", { status: 503 })) as typeof fetch,
    now,
  );
  assert.equal(
    (await sharedRecord("sources", "node_lifecycle"))?.status,
    "connection_error",
  );
  const p = project("external");
  await saveTechnology(access, p.id, {
    name: "Next.js",
    product: "next",
    ecosystem: "npm",
    category: "framework",
    version: null,
    environment: "production",
    source: "manual",
    confidence: "confirmed",
  });
  await evaluateSystemIntelligence(p.id);
  assert.equal(
    (await records(system, p.id, "impacts"))[0].status,
    "version_unknown",
  );
  await updateRecord(
    system,
    p.id,
    "config",
    "notifications",
    "read",
    false,
    "fixture",
    () => ({
      routes: [
        {
          email: "owner@example.com",
          audience: "customer",
          minSeverity: "critical",
        },
      ],
    }),
  );
  await routeNotifications(p.id);
  assert.equal((await records(system, p.id, "deliveries")).length, 1);
  await evaluateSystemIntelligence(p.id);
  await routeNotifications(p.id);
  assert.equal((await records(system, p.id, "deliveries")).length, 1);
});

test("Phase 2: OSV package lookups share cache and aliases with official advisories", async () => {
  let calls = 0;
  const fetcher = (async () => {
    calls++;
    return Response.json({
      vulns: [
        {
          id: advisory.ghsa_id,
          aliases: [advisory.cve_id],
          summary: "summary",
          published: advisory.published_at,
          modified: advisory.updated_at,
        },
      ],
    });
  }) as typeof fetch;
  await collectPackageAdvisories("next", "15.1.0", "npm", fetcher);
  await collectPackageAdvisories("next", "15.1.0", "npm", fetcher);
  assert.equal(calls, 1);
  assert.equal((await sharedRecords("advisories")).length, 1);
});

test("Phase 3/6: asynchronous authorized scans retain partial results, resolve only with evidence, and reopen recurrence", async () => {
  const p = project("external");
  await assert.rejects(
    queueScan(access, p.id, randomUUID()),
    /scan_permission_required/,
  );
  await assert.rejects(
    configureScans(access, p.id, {
      enabled: true,
      targetUrl: "https://another.example.com/",
      permissionConfirmed: true,
      permissionReference: "許可書",
      allowedChecks: ["https_response"],
    }),
    /scan_scope/,
  );
  await configureScans(access, p.id, {
    enabled: true,
    targetUrl: "https://example.com/",
    permissionConfirmed: true,
    permissionReference: "契約書-1",
    allowedChecks: ["https_response", "dns_change"],
  });
  const job = await queueScan(access, p.id, randomUUID());
  const observation = {
    checkedAt: new Date().toISOString(),
    status: "down" as const,
    httpStatus: 503,
    responseMs: 100,
    dns: ["8.8.8.8"],
    headers: {},
  };
  await runScanJob(p.id, job.id, async () => observation);
  assert.equal(
    (await record(system, p.id, "scan_results", job.id))?.status,
    "partial",
  );
  const finding = (await records(system, p.id, "findings"))[0];
  await assert.rejects(
    respondToFinding(access, p.id, finding.id, {
      status: "対応完了",
      note: "自己申告",
      assignee: "担当",
      dueAt: null,
      evidenceIds: [],
      expectedVersion: finding.version,
    }),
    /verification_required/,
  );
  await respondToFinding(access, p.id, finding.id, {
    status: "再確認待ち",
    note: "修正報告",
    assignee: "担当",
    dueAt: null,
    evidenceIds: [],
    expectedVersion: finding.version,
  });
  const next = await queueScan(access, p.id, randomUUID());
  await runScanJob(p.id, next.id, async () => ({
    ...observation,
    status: "up",
    httpStatus: 200,
  }));
  assert.equal(
    (await record(system, p.id, "findings", finding.id))?.status,
    "対応完了",
  );
  const recurrence = await queueScan(access, p.id, randomUUID());
  await runScanJob(p.id, recurrence.id, async () => observation);
  const reopened = await record(system, p.id, "findings", finding.id);
  assert.equal(reopened?.status, "未確認");
  assert.equal(reopened?.recurrences, 1);
  const failed = await queueScan(access, p.id, randomUUID());
  await runScanJob(p.id, failed.id, async () => {
    throw new Error("timeout");
  });
  assert.equal(
    (await record(system, p.id, "scan_results", failed.id))?.status,
    "failed",
  );
  assert.ok((await records(system, p.id, "management")).length);
});

test("Phase 4: CI evidence is tenant scoped, rejects raw input and tracks unconfirmed production mapping", async () => {
  const p = project();
  const input = {
    requestId: randomUUID(),
    kind: "source",
    environment: "production",
    engine: "semgrep",
    engineVersion: "1",
    status: "passed",
    observedAt: new Date().toISOString(),
    commit: "a".repeat(40),
    coveredRules: ["auth-check"],
    findings: [],
  };
  await assert.rejects(
    receiveInspection(p.id, { ...input, sourceCode: "secret" }),
    /Unrecognized key/,
  );
  const evidence = await receiveInspection(p.id, input);
  assert.equal(evidence.productionMapping, "unconfirmed");
  await assert.rejects(
    receiveInspection(p.id, { ...input, environment: "staging" }),
    /invalid_inspection_scope/,
  );
  await assert.rejects(
    receiveInspection(project("external").id, input),
    /monitoring_feature_not_available/,
  );
  const statuses = await featureStatuses(access, p.id);
  assert.equal(statuses.cloud.state, "unconfigured");
  assert.equal(statuses.source.state, "monitoring");
});

test("Phase 7: draft reports issue immutable approved editions and reject stale approval", async () => {
  const p = project();
  const draft = await managementReport(access, p.id, {
    type: "management",
    from: new Date(Date.now() - 86400000).toISOString(),
    to: new Date().toISOString(),
    title: "管理実施報告",
  });
  assert.equal(draft.state, "draft");
  const issued = await issueReport(
    access,
    p.id,
    draft.id,
    draft.version,
    "確認・承認",
  );
  const savedHash = issued.snapshotHash;
  await assert.rejects(
    issueReport(access, p.id, draft.id, draft.version, "再発行"),
    /already_issued/,
  );
  await updateRecord(
    system,
    p.id,
    "reports",
    draft.id,
    "read",
    false,
    "fixture_rebuild",
    (previous) => ({ ...previous, summary: "更新後" }),
  );
  await assert.rejects(
    issueReport(access, p.id, draft.id, draft.version, "旧版承認"),
    /stale_report_version/,
  );
  assert.equal(
    (await record(system, p.id, "report_editions", issued.id))?.snapshotHash,
    savedHash,
  );
});

test("Phase 1: feature disable cannot strand a protection and retired contracts keep their history", async () => {
  const p = project();
  const protection = await updateRecord(
    system,
    p.id,
    "protections",
    randomUUID(),
    "read",
    true,
    "fixture",
    () => ({ status: "applied", desired: true }),
  );
  await assert.rejects(
    updateRecord(
      access,
      p.id,
      "config",
      "monitoring_features",
      "configure",
      true,
      "monitoring_features_changed",
      () => ({ settings: { protections: { enabled: false } } }),
    ),
    /active_protection_requires_release/,
  );
  await updateRecord(
    system,
    p.id,
    "protections",
    protection.id,
    "read",
    true,
    "fixture",
    (old) => ({ ...old, status: "released", desired: false }),
  );
  await changeMonitoringPolicy(access, p.id, {
    mode: "total",
    contract: "ended",
    expectedVersion: 0,
    reason: "監視契約終了",
  });
  assert.ok(await record(access, p.id, "protections", protection.id));
  const status = await featureStatuses(access, p.id);
  assert.equal(status.internal.state, "out_of_scope");
});

test("Phase 2: failed fetch keeps the last success and pagination cannot redirect to a new origin", async () => {
  store()
    .prepare(
      "DELETE FROM shared_records WHERE kind='sources' AND id='github_advisories'",
    )
    .run();
  const now = Date.now();
  await pollOfficialSource(
    "github_advisories",
    (async () => Response.json([advisory])) as typeof fetch,
    now,
  );
  const success = await sharedRecord("sources", "github_advisories");
  await pollOfficialSource(
    "github_advisories",
    (async () =>
      Response.json([advisory], {
        headers: {
          link: '<https://169.254.169.254/latest/meta-data>; rel="next"',
        },
      })) as typeof fetch,
    now + 700000,
  );
  const failed = await sharedRecord("sources", "github_advisories");
  assert.equal(failed?.status, "connection_error");
  assert.equal(failed?.lastSuccessAt, success?.lastSuccessAt);
  assert.equal(failed?.cursor, null);
});

test("Phase 3: scan claims are exclusive, cancellation is scoped, permission edits wait for jobs", async () => {
  const { cancelScan } = await import("../src/platform/scans.ts");
  const p = project("external");
  const scope = {
    enabled: true,
    targetUrl: "https://example.com/",
    permissionConfirmed: true,
    permissionReference: "契約",
    allowedChecks: ["https_response"],
    weekly: false,
  };
  await configureScans(access, p.id, scope);
  const id = randomUUID(),
    job = await queueScan(access, p.id, id);
  const retry = await queueScan(access, p.id, id);
  assert.equal(retry.version, job.version);
  await assert.rejects(
    configureScans(access, p.id, scope),
    /finish_scans_before/,
  );
  let runs = 0;
  const runner = async () => {
    runs++;
    await new Promise((resolve) => setTimeout(resolve, 10));
    return {
      checkedAt: new Date().toISOString(),
      status: "up" as const,
      httpStatus: 200,
      responseMs: 1,
      dns: ["8.8.8.8"],
      headers: {},
    };
  };
  await Promise.all([
    runScanJob(p.id, job.id, runner),
    runScanJob(p.id, job.id, runner),
  ]);
  assert.equal(runs, 1);
  const pending = await queueScan(access, p.id, randomUUID());
  await cancelScan(
    access,
    p.id,
    pending.id,
    pending.version,
    "許可範囲の見直し",
  );
  await configureScans(access, p.id, { ...scope, enabled: false });
  await assert.rejects(
    queueScan(access, p.id, randomUUID()),
    /scan_permission_required/,
  );
});

test("Phase 4/6: delayed and partial CI results never resolve a newer finding", async () => {
  const p = project(),
    now = Date.now();
  const input = {
    requestId: randomUUID(),
    kind: "source",
    environment: "production",
    engine: "semgrep",
    engineVersion: "1",
    status: "failed",
    observedAt: new Date(now).toISOString(),
    commit: "b".repeat(40),
    coveredRules: ["auth-rule"],
    findings: [
      {
        rule: "auth-rule",
        title: "認可設定の確認",
        severity: "high",
        confidence: "estimated",
        reference: "auth.ts:12",
        recommendation: "設定を確認",
      },
    ],
  };
  await receiveInspection(p.id, input);
  await receiveInspection(p.id, {
    ...input,
    requestId: randomUUID(),
    observedAt: new Date(now - 10000).toISOString(),
    status: "passed",
    findings: [],
  });
  assert.equal(
    (await records(system, p.id, "findings"))[0].presence,
    "present",
  );
  await receiveInspection(p.id, {
    ...input,
    requestId: randomUUID(),
    observedAt: new Date(now + 1).toISOString(),
    status: "partial",
    findings: [],
  });
  assert.equal(
    (await records(system, p.id, "findings"))[0].presence,
    "present",
  );
  const finding = (await records(system, p.id, "findings"))[0];
  await assert.rejects(
    respondToFinding(access, p.id, finding.id, {
      status: "対象外と確認",
      note: "確認",
      assignee: "担当",
      dueAt: null,
      evidenceIds: ["inspection:invented"],
      expectedVersion: finding.version,
    }),
    /evidence_not_found/,
  );
});

test("Phase 5: AI sees linked evidence and cannot propose unauthorized checks", async (context) => {
  const { analyze } = await import("../src/platform/ai.ts");
  const p = project();
  const technology = await saveTechnology(access, p.id, {
    name: "Node.js",
    product: "node",
    category: "runtime",
    version: null,
    environment: "production",
    source: "manual",
    confidence: "unknown",
  });
  process.env.SEQMO_AI_API_KEY = "test-not-a-key";
  process.env.SEQMO_AI_MODEL = "test-model";
  let malicious = false;
  context.mock.method(
    globalThis,
    "fetch",
    async (_url: unknown, options?: RequestInit) => {
      const request = JSON.parse(String(options?.body));
      const prompt = JSON.parse(
        request.messages.find(
          (message: { role: string }) => message.role === "user",
        ).content,
      );
      assert.ok(
        prompt.allowedEvidenceIds.includes("technology:" + technology.id),
      );
      assert.deepEqual(prompt.allowedAdditionalChecks, []);
      const output = {
        additionalChecks: malicious ? ["security_headers"] : [],
        summary: "バージョンは未確認です。",
        facts: [
          {
            description: "技術台帳にバージョン未確認のNode.jsがあります。",
            evidenceIds: ["technology:" + technology.id],
          },
        ],
        causeCandidates: [],
        recommendations: ["バージョンを確認"],
        unknowns: ["バージョン未確認"],
        normalDifferences: [],
        potentialImpact: [],
      };
      return Response.json({
        id: "response",
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model: "test-model",
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: JSON.stringify(output) },
            finish_reason: "stop",
          },
        ],
        usage: { prompt_tokens: 50, completion_tokens: 50, total_tokens: 100 },
      });
    },
  );
  try {
    const analysis = await analyze(access, p.id, "技術台帳を確認");
    assert.equal(analysis.summary, "バージョンは未確認です。");
    malicious = true;
    await assert.rejects(
      analyze(access, p.id, "診断を提案"),
      /ai_invalid_evidence/,
    );
  } finally {
    delete process.env.SEQMO_AI_API_KEY;
    delete process.env.SEQMO_AI_MODEL;
  }
});

test("external technology detection never invents versions or retains arbitrary header values", async () => {
  const { detectHeaderTechnologies } = await import(
    "../src/external-monitor.ts"
  );
  const found = detectHeaderTechnologies({
    server: "nginx",
    "x-powered-by": "PHP/8.2.1; secret=private-token",
    link: '<https://site.example/wp-json/>; rel="https://api.w.org/"',
  });
  assert.equal(found.find((row) => row.product === "nginx")?.version, null);
  assert.equal(found.find((row) => row.product === "php")?.version, "8.2.1");
  assert.equal(found.find((row) => row.product === "wordpress")?.version, null);
  assert.doesNotMatch(JSON.stringify(found), /private-token|secret/);
});

test("official Node cycles accept historical dot identifiers; auxiliary EOL never becomes a confirmed critical verdict", async () => {
  store()
    .prepare(
      "DELETE FROM shared_records WHERE kind='sources' AND id IN ('node_lifecycle','php_lifecycle')",
    )
    .run();
  await pollOfficialSource("node_lifecycle", (async () =>
    Response.json({
      "v0.8": { start: "2012-06-25", end: "2014-07-31" },
      v24: { start: "2025-05-06", end: "2028-04-30" },
    })) as typeof fetch);
  assert.equal(
    (await sharedRecord("sources", "node_lifecycle"))?.status,
    "monitoring",
  );
  await pollOfficialSource("php_lifecycle", (async () =>
    Response.json({
      result: {
        name: "php",
        releases: [
          {
            name: "7.4",
            isEol: true,
            eolFrom: "2022-11-28",
            isMaintained: false,
          },
        ],
      },
    })) as typeof fetch);
  const p = project("external");
  await saveTechnology(access, p.id, {
    name: "PHP",
    product: "php",
    category: "language",
    version: "7.4.33",
    environment: "production",
    source: "external_scan",
    confidence: "estimated",
  });
  await evaluateSystemIntelligence(p.id);
  const impact = (await records(system, p.id, "impacts"))[0];
  assert.equal(impact.status, "conditions_required");
  assert.equal(impact.severity, "medium");
  assert.equal(impact.sourceAuthority, "auxiliary");
});

test("RSS feeds reject document entities instead of treating external XML as instructions", async () => {
  store()
    .prepare(
      "DELETE FROM shared_records WHERE kind='sources' AND id='openai_status'",
    )
    .run();
  await pollOfficialSource(
    "openai_status",
    (async () =>
      new Response(
        '<!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///private/secret">]><rss/>',
      )) as typeof fetch,
  );
  assert.equal(
    (await sharedRecord("sources", "openai_status"))?.status,
    "connection_error",
  );
  assert.equal(
    (await sharedRecord("sources", "openai_status"))?.error,
    "unsupported_xml_entities",
  );
});


test("reports include findings and response notes, while issued snapshots remain fixed", async () => {
  const p = project();
  const finding = await observeFinding(p.id, { key: randomUUID(), title: "検証用の問題", category: "test", severity: "high", confidence: "confirmed", evidenceIds: [], recommendation: "設定を確認" }, true, randomUUID());
  assert.ok(finding);
  await respondToFinding(access, p.id, finding.id, { status: "調査中", note: "設定変更を調査しています", assignee: "担当者", dueAt: null, evidenceIds: [], expectedVersion: finding.version });
  const draft = await managementReport(access, p.id, { type: "management", from: new Date(Date.now() - 86400000).toISOString(), to: new Date(Date.now() + 1).toISOString(), title: "管理実施報告" });
  const stats = draft.stats as Record<string, number>;
  assert.equal(stats.findings, 1);
  assert.equal(stats.openFindings, 1);
  assert.ok(!String(draft.summary).startsWith("管理実施報告。"));
  const findings = draft.findings as Record<string, unknown>[];
  assert.equal(findings[0].status, "調査中");
  assert.equal(findings[0].note, "設定変更を調査しています");
  const issued = await issueReport(access, p.id, draft.id, draft.version, "検証用の承認");
  const snapshot = issued.snapshot as Record<string, unknown>;
  assert.deepEqual(snapshot.findings, draft.findings);
  const { buildReport } = await import("../src/platform/reports.ts");
  const month = new Date(Date.now() + 9 * 3600000).toISOString().slice(0, 7);
  const monthly = await buildReport(access, p.id, month);
  assert.equal((monthly.stats as Record<string, number>).findings, 1);
  assert.equal((monthly.findings as unknown[]).length, 1);
  assert.equal((await record(access, p.id, "report_editions", issued.id))?.snapshotHash, issued.snapshotHash);
});
