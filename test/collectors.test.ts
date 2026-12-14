import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
process.env.SEQMO_BACKEND = "local";
process.env.SEQMO_DB = join(
  mkdtempSync(join(tmpdir(), "seqmo-collectors-")),
  "test.sqlite",
);
process.env.SEQMO_AUDIT_SECRET = "test-audit-secret-".repeat(4);
import { store, createProject } from "../src/store.ts";
import {
  configureCollector,
  bindingFor,
  bindingSchema,
} from "../src/platform/collectors/config.ts";
import { runCollector } from "../src/platform/collectors/index.ts";
import { cloudReader } from "../src/platform/collectors/transport.ts";
import {
  collectGcp,
  collectSupabase,
  collectVercel,
  collectGithub,
} from "../src/platform/collectors/adapters.ts";
import { records, record, updateRecord } from "../src/platform/repository.ts";
import { featureStatuses } from "../src/platform/feature-status.ts";
import type { Access } from "../src/access.ts";
const access: Access = {
  org: "collector-tests",
  name: "企業",
  uid: "operator",
  role: "Owner",
  audience: "operator",
};
const system = { system: true } as const;
function project(mode: "total" | "external" = "total") {
  return createProject(
    store(),
    access.org,
    access.name,
    randomUUID(),
    "https://example.com",
    "production",
    mode,
  );
}
function provision(pid: string, provider = "gcp", targetId = "customer-cloud") {
  const bindings = [
    {
      organizationId: access.org,
      projectId: pid,
      provider,
      targetId,
      resources: {
        buckets: ["customer-bucket"],
        databases: ["(default)"],
        firebaseRules: true,
        backupLocation: "asia-northeast1",
      },
    },
  ];
  process.env.SEQMO_COLLECTOR_BINDINGS = JSON.stringify(bindings);
  return bindingFor(access.org, pid, provider as "gcp", targetId);
}
const config = (provider = "gcp", targetId = "customer-cloud") => ({
  provider,
  targetId,
  enabled: true,
  permissionReference: "監視契約-1",
});

test("collector configuration requires provisioned tenant scope and rejects client credentials", async () => {
  const p = project(),
    external = project("external");
  provision(p.id);
  await assert.rejects(
    configureCollector({ ...access, org: "other" }, p.id, config()),
    /not_found|forbidden/,
  );
  await assert.rejects(
    configureCollector(access, p.id, { ...config(), targetId: "unregistered" }),
    /not_provisioned/,
  );
  await assert.rejects(
    configureCollector(access, p.id, {
      ...config(),
      secretRef: "SEQMO_CONNECTOR_STOLEN",
    }),
  );
  await assert.rejects(
    configureCollector(access, external.id, config()),
    /feature_not_available/,
  );
  const saved = await configureCollector(access, p.id, config());
  assert.equal(saved.status, "waiting");
  assert.equal(saved.secretRef, undefined);
});
test("collector transport is read-only, origin confined, bounded, and never follows redirects", async () => {
  let calls = 0;
  const read = cloudReader(
    "private-token",
    (async (url, options) => {
      calls++;
      assert.equal(options?.redirect, "error");
      assert.equal(
        options?.headers &&
          (options.headers as Record<string, string>).authorization,
        "Bearer private-token",
      );
      return Response.json({ bindings: [] });
    }) as typeof fetch,
    AbortSignal.timeout(1000),
    "gcp",
  );
  await assert.rejects(read("https://api.github.com/user"), /not_allowed/);
  await assert.rejects(
    read("https://169.254.169.254/latest/meta-data"),
    /not_allowed/,
  );
  await assert.rejects(
    read(
      "https://cloudresourcemanager.googleapis.com/v1/projects/customer-cloud:setIamPolicy",
      "POST",
      {},
    ),
    /not_allowed/,
  );
  await read(
    "https://cloudresourcemanager.googleapis.com/v1/projects/customer-cloud:getIamPolicy",
    "POST",
    {},
  );
  assert.equal(calls, 1);
  const denied = cloudReader(
    "token",
    (async () =>
      new Response("secret-error-response", { status: 403 })) as typeof fetch,
  );
  await assert.rejects(
    denied("https://api.github.com/repos/a/b"),
    /permission_denied/,
  );
});
test("GCP collector keeps only minimal findings and confirmed backup observations", async () => {
  const p = project(),
    binding = provision(p.id);
  const output = await collectGcp(binding, async (url) => {
    if (url.includes("backupSchedules"))
      return { backupSchedules: [{ name: "daily" }] };
    if (url.includes("/backups"))
      return {
        backups: [
          {
            database: "projects/customer-cloud/databases/(default)",
            state: "READY",
            snapshotTime: new Date().toISOString(),
          },
        ],
      };
    if (url.includes("releases"))
      return { rulesetName: "projects/customer-cloud/rulesets/rules-1" };
    if (url.includes("rulesets"))
      return {
        source: {
          files: [
            {
              content:
                "match /{doc=**} { allow read, write: if true; } // private-source-content",
            },
          ],
        },
      };
    return {
      bindings: [
        {
          role: "roles/storage.objectViewer",
          members: ["allUsers", "user:private-user@example.com"],
        },
      ],
    };
  });
  assert.ok(output.findings.length >= 2);
  assert.equal(output.unknownRules.length, 0);
  assert.ok(output.backup?.lastSuccessfulBackupAt);
  assert.doesNotMatch(
    JSON.stringify(output),
    /private-user|private-source-content/,
  );
});
test("Supabase, Vercel, GitHub adapters distinguish missing access and do not persist secrets", async () => {
  const p = project();
  const supabase = bindingSchema.parse({
    organizationId: access.org,
    projectId: p.id,
    provider: "supabase",
    targetId: "project-ref",
  });
  const sb = await collectSupabase(supabase, async () => ({
    lints: [
      {
        name: "rls_disabled_in_public",
        level: "ERROR",
        detail: "private-row-values",
      },
    ],
  }));
  assert.equal(sb.findings.length, 1);
  assert.doesNotMatch(JSON.stringify(sb), /private-row-values/);
  const vercel = bindingSchema.parse({
    ...supabase,
    provider: "vercel",
    targetId: "prj_test",
  });
  const vc = await collectVercel(vercel, async (url) =>
    url.includes("deployments?")
      ? {
          deployments: [
            { uid: "dpl_test", projectId: "prj_test", readyState: "ERROR" },
          ],
        }
      : {
          id: "prj_test",
          ssoProtection: null,
          env: [{ value: "private-secret" }],
        },
  );
  assert.equal(vc.findings.length, 2);
  assert.doesNotMatch(JSON.stringify(vc), /private-secret/);
  const github = bindingSchema.parse({
    ...supabase,
    provider: "github",
    targetId: "owner/repo",
  });
  const gh = await collectGithub(github, async (url) => {
    if (url.includes("dependabot")) throw new Error("permission_denied");
    return [
      {
        number: 1,
        state: "open",
        secret: "ghp_PRIVATE_VALUE",
        most_recent_instance: { message: { text: "source-secret" } },
      },
    ];
  });
  assert.equal(gh.unknownRules.length, 1);
  assert.equal(gh.findings.length, 2);
  assert.doesNotMatch(JSON.stringify(gh), /PRIVATE_VALUE|source-secret/);
});
test("collector lease is exclusive, failures are visible, and successful recheck clears only covered rules", async () => {
  const p = project();
  provision(p.id, "supabase", "ref-test");
  const integration = await configureCollector(
    access,
    p.id,
    config("supabase", "ref-test"),
  );
  let calls = 0,
    findings = true;
  const options = {
    credential: async () => "TEST_ONLY_TOKEN",
    fetcher: (async () => {
      calls++;
      return Response.json({
        lints: findings ? [{ name: "rls_disabled", level: "ERROR" }] : [],
      });
    }) as typeof fetch,
  };
  await Promise.all([
    runCollector(p.id, integration.id, options),
    runCollector(p.id, integration.id, options),
  ]);
  assert.equal(calls, 1);
  assert.equal(
    (await records(system, p.id, "findings"))[0].presence,
    "present",
  );
  findings = false;
  await updateRecord(
    system,
    p.id,
    "integrations",
    integration.id,
    "read",
    true,
    "test_due",
    (old) => ({ ...old, nextAttempt: 0 }),
  );
  await runCollector(p.id, integration.id, options);
  assert.equal((await records(system, p.id, "findings"))[0].presence, "clear");
  await updateRecord(
    system,
    p.id,
    "integrations",
    integration.id,
    "read",
    true,
    "test_due",
    (old) => ({ ...old, nextAttempt: 0 }),
  );
  await runCollector(p.id, integration.id, {
    credential: options.credential,
    fetcher: (async () =>
      new Response("private-provider-error", { status: 403 })) as typeof fetch,
  });
  assert.equal(
    (await record(system, p.id, "integrations", integration.id))?.status,
    "unavailable",
  );
  assert.equal(
    (await featureStatuses(access, p.id)).cloud.state,
    "connection_error",
  );
  assert.doesNotMatch(
    JSON.stringify(await records(system, p.id, "checks")),
    /TEST_ONLY_TOKEN|private-provider-error/,
  );
});

test("provider throttling preserves Retry-After without declaring healthy coverage", async () => {
  const p = project();
  const binding = provision(p.id, "supabase", "fixture-project");
  const output = await collectSupabase(
    binding,
    cloudReader(
      "fixture",
      (async () =>
        new Response("", {
          status: 429,
          headers: { "retry-after": "7200" },
        })) as typeof fetch,
      AbortSignal.timeout(1000),
      "supabase",
    ),
  );
  assert.equal(output.coveredRules.length, 0);
  assert.equal(output.retryAfterMs, 7200000);
  assert.ok(output.unknownRules.length);
});
