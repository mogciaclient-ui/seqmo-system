import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, symlink, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  inspectHttp,
  publicTarget,
} from "../src/platform/diagnostics/network.ts";
import {
  runExternalDetails,
  type DetailedResult,
} from "../src/platform/diagnostics/external.ts";
import {
  runBuiltinSource,
  runSourceEngine,
  sourceRoot,
} from "../src/platform/diagnostics/source.ts";
const signal = () => AbortSignal.timeout(10000);
test("detailed HTTP evidence preserves checks without cookies, credentials or response bodies", async () => {
  const secret = "fixture-secret-never-persist";
  const evidence = inspectHttp(
    200,
    {
      "set-cookie": [
        "session=" + secret + "; Secure; HttpOnly; SameSite=Lax",
        "other=" + secret,
      ],
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
    },
    Buffer.from("API_SECRET=" + secret),
    "/.env",
    false,
  );
  assert.equal(evidence.exposure, true);
  assert.deepEqual(evidence.cookies, {
    count: 2,
    insecure: 1,
    missingHttpOnly: 1,
    missingSameSite: 1,
  });
  assert.ok(Object.values(evidence.headerChecks).every(Boolean));
  assert.ok(!JSON.stringify(evidence).includes(secret));
  assert.equal(
    inspectHttp(
      200,
      {},
      Buffer.from("<html>API_SECRET=" + secret + "</html>"),
      "/.env",
      false,
    ).exposure,
    false,
  );
  await assert.rejects(publicTarget("https://127.0.0.1/private"));
});
test("detailed checks checkpoint failures independently and never equate unknown legacy TLS with a pass", async () => {
  const saved: DetailedResult[] = [];
  await runExternalDetails(
    "https://example.com",
    [
      "header_values",
      "cookie_attributes",
      "tls_configuration",
      "public_exposure",
    ],
    ["/not-authorized"],
    signal(),
    async (r) => {
      saved.push(r);
    },
    {
      http: async () => inspectHttp(200, {}, Buffer.from(""), "/", false),
      tls: async (_url, _signal, legacy) =>
        legacy
          ? {
              state: "unknown",
              authorized: false,
              protocol: null,
              reason: "fixture",
            }
          : {
              state: "accepted",
              authorized: true,
              protocol: "TLSv1.3",
              reason: null,
            },
    },
  );
  assert.deepEqual(
    saved.map((r) => r.state),
    ["finding", "unknown", "unknown", "unknown"],
  );
  assert.equal(saved[3].evidence.error, "diagnostic_incomplete");
  const exposure: DetailedResult[] = [];
  await runExternalDetails(
    "https://example.com",
    ["public_exposure"],
    ["/.env"],
    signal(),
    async (r) => {
      exposure.push(r);
    },
    {
      http: async () => inspectHttp(404, {}, Buffer.from(""), "/.env", false),
      tls: async () => ({
        state: "unknown",
        authorized: false,
        protocol: null,
        reason: "fixture",
      }),
    },
  );
  assert.equal(exposure[0].state, "pass");
});
test("source diagnosis is bounded, tenant provisioned, secret free and conservative with symlinks", async () => {
  const root = await mkdtemp(join(tmpdir(), "seqmo-source-test-"));
  const secret = "ghp_" + "x".repeat(36);
  try {
    await writeFile(
      join(root, "app.ts"),
      `const token='${secret}';\neval(input);`,
    );
    process.env.SEQMO_SOURCE_BINDINGS = JSON.stringify([
      { organizationId: "org", projectId: "project", root },
    ]);
    assert.equal(
      await sourceRoot("org", "project"),
      await (await import("node:fs/promises")).realpath(root),
    );
    await assert.rejects(sourceRoot("other", "project"), /not_provisioned/);
    const result = await runBuiltinSource(root, signal());
    assert.equal(result.state, "finding");
    assert.equal(result.findings.length, 2);
    assert.ok(!JSON.stringify(result).includes(secret));
    await symlink(join(root, "app.ts"), join(root, "linked.ts"));
    assert.equal((await runBuiltinSource(root, signal())).state, "unknown");
    delete process.env.SEQMO_GITLEAKS_BIN;
    assert.equal(
      (await runSourceEngine("gitleaks", root, signal())).state,
      "unknown",
    );
  } finally {
    delete process.env.SEQMO_SOURCE_BINDINGS;
    await rm(root, { recursive: true, force: true });
  }
});
test("external tool execution validates snapshot references, strips secret fields and uses stable finding IDs", async () => {
  const root = await mkdtemp(join(tmpdir(), "seqmo-tool-test-"));
  try {
    await writeFile(join(root, "app.ts"), "eval(input);");
    const tool = join(root, "fixture-tool");
    await writeFile(
      tool,
      `#!${process.execPath}\nconst fs=require('node:fs'),path=require('node:path'); const args=process.argv.slice(2); const snapshot=args[1],output=args[args.indexOf('--report-path')+1]; fs.writeFileSync(output,JSON.stringify([{RuleID:'fixture',File:path.join(snapshot,'app.ts'),StartLine:1,Secret:'MUST-NOT-PERSIST'}])); process.exitCode=1;`,
      { mode: 0o700 },
    );
    process.env.SEQMO_GITLEAKS_BIN = tool;
    const a = await runSourceEngine("gitleaks", root, signal()),
      b = await runSourceEngine("gitleaks", root, signal());
    assert.equal(a.state, "finding");
    assert.equal(a.findings[0].rule, b.findings[0].rule);
    assert.ok(!JSON.stringify(a).includes("MUST-NOT-PERSIST"));
    await writeFile(
      tool,
      `#!${process.execPath}\nconst fs=require('node:fs');const a=process.argv;fs.writeFileSync(a[a.indexOf('--report-path')+1],JSON.stringify([{RuleID:'bad',File:'/etc/passwd',StartLine:1}]));`,
      { mode: 0o700 },
    );
    assert.equal(
      (await runSourceEngine("gitleaks", root, signal())).state,
      "unknown",
    );
  } finally {
    delete process.env.SEQMO_GITLEAKS_BIN;
    await rm(root, { recursive: true, force: true });
  }
});
