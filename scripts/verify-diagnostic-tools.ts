import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { runSourceEngine } from "../src/platform/diagnostics/source.ts";
// Only generated fixtures are scanned. No customer source or credentials are used.
const root = await mkdtemp(join(tmpdir(), "seqmo-real-tools-"));
try {
  await writeFile(
    join(root, "app.ts"),
    "eval(untrustedInput);\nconst options = {rejectUnauthorized: false};\n",
  );
  await writeFile(
    join(root, ".env"),
    "GITHUB_TOKEN=ghp_" + randomBytes(18).toString("hex") + "\n",
  );
  for (const engine of ["semgrep", "gitleaks"] as const) {
    const first = await runSourceEngine(
      engine,
      root,
      AbortSignal.timeout(30000),
    );
    const second = await runSourceEngine(
      engine,
      root,
      AbortSignal.timeout(30000),
    );
    assert.equal(
      first.state,
      "finding",
      engine + " must find the generated fixture",
    );
    assert.deepEqual(
      first.coveredRules,
      second.coveredRules,
      engine + " finding IDs must remain stable",
    );
    assert.ok(!JSON.stringify(first).includes("ghp_"));
    assert.ok(!JSON.stringify(first).includes("eval(untrustedInput)"));
    console.log(
      JSON.stringify({
        engine,
        state: first.state,
        findings: first.findings.length,
        filesInspected: first.filesInspected,
        stableIds: true,
        secretValuesPersisted: false,
      }),
    );
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
