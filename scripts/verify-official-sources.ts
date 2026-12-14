import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
// Never touch production storage or inherited credentials during this read-only probe.
process.env.SEQMO_BACKEND = "local";
process.env.SEQMO_DB = join(
  mkdtempSync(join(tmpdir(), "seqmo-source-probe-")),
  "probe.sqlite",
);
const { officialSources, pollOfficialSource } = await import(
  "../src/platform/intelligence.ts"
);
const { sharedRecord } = await import("../src/platform/shared.ts");
const requested = process.argv.slice(2);
for (const id of requested.length ? requested : Object.keys(officialSources)) {
  if (!Object.hasOwn(officialSources, id)) throw new Error("unknown_source");
  await pollOfficialSource(id as keyof typeof officialSources);
  const result = await sharedRecord("sources", id);
  console.log(
    JSON.stringify({
      source: id,
      status: result?.status,
      error: result?.error,
      httpStatus: result?.httpStatus,
      lastSuccessAt: result?.lastSuccessAt,
      nextAttempt: result?.nextAttempt,
    }),
  );
}
