import { test } from "node:test";
import assert from "node:assert/strict";
import { vercelConfigErrors } from "../config/vercel-runtime.mjs";
import { cloudMode } from "../src/cloud/config.ts";
import { vercelGoogleClient } from "../src/cloud/vercel-auth.ts";

const config = {
  SEQMO_BACKEND: "gcp", SEQMO_SERVICE_ROLE: "dashboard",
  GOOGLE_CLOUD_PROJECT: "example-project", SEQMO_FIRESTORE_DATABASE: "seqmo-monitor",
  SEQMO_FIREBASE_WEB_API_KEY: "synthetic-key", SEQMO_BQ_DATASET: "seqmo_monitor",
  SEQMO_BQ_LOCATION: "asia-northeast1", SEQMO_BQ_MAX_BYTES: "1000000000",
  SEQMO_AUDIT_SECRET: "synthetic-audit-secret-".repeat(3), SEQMO_DASHBOARD_ORIGIN: "https://seqmo.example",
  SEQMO_GCP_PROJECT_NUMBER: "123456789", SEQMO_GCP_IDENTITY_POOL: "vercel",
  SEQMO_GCP_IDENTITY_PROVIDER: "vercel", SEQMO_GCP_SERVICE_ACCOUNT: "dashboard@example-project.iam.gserviceaccount.com",
};

test("Vercel preflight rejects local auth, emulators, missing config and unsafe origins", () => {
  assert.deepEqual(vercelConfigErrors(config), []);
  for (const change of [
    { SEQMO_BACKEND: "local" }, { SEQMO_SERVICE_ROLE: "worker" },
    { SEQMO_DEV_SKIP_LOGIN: "1" }, { FIRESTORE_EMULATOR_HOST: "localhost:8080" },
    { FIREBASE_AUTH_EMULATOR_HOST: "localhost:9099" }, { PUBSUB_EMULATOR_HOST: "localhost:8085" },
    { SEQMO_AUDIT_SECRET: "short" }, { SEQMO_GCP_SERVICE_ACCOUNT: "" },
    { SEQMO_DASHBOARD_ORIGIN: "http://localhost:3000" },
    { SEQMO_DASHBOARD_ORIGIN: "https://seqmo.example/path" },
    { SEQMO_DASHBOARD_ORIGIN: "https://user:password@seqmo.example" },
    { VERCEL_ENV: "preview", VERCEL_PROJECT_PRODUCTION_URL: "seqmo.example" },
    { SEQMO_AI_MODEL: "synthetic-model" },
    { SEQMO_AI_API_KEY: "synthetic-key" },
    { SEQMO_AI_MONTHLY_TOKENS: "NaN" },
    { SEQMO_AI_MONTHLY_TOKENS: "10000001" },
  ]) assert.ok(vercelConfigErrors({ ...config, ...change }).length, JSON.stringify(Object.keys(change)));
});

test("Vercel runtime refuses SQLite and constructs scoped federation without network access", () => {
  const previous = { ...process.env };
  try {
    assert.equal(vercelGoogleClient(), undefined);
    Object.assign(process.env, config, { VERCEL: "1", SEQMO_BACKEND: "local" });
    assert.throws(() => cloudMode(), /requires the gcp backend/);
    process.env.SEQMO_BACKEND = "gcp";
    process.env.SEQMO_GCP_SERVICE_ACCOUNT = "invalid/path";
    assert.throws(() => vercelGoogleClient(), /invalid_vercel_google_identity/);
    process.env.SEQMO_GCP_SERVICE_ACCOUNT = config.SEQMO_GCP_SERVICE_ACCOUNT;
    const client = vercelGoogleClient();
    assert.ok(client);
    assert.equal(client.getServiceAccountEmail(), config.SEQMO_GCP_SERVICE_ACCOUNT);
    assert.equal(cloudMode(), true);
  } finally {
    for (const key of Object.keys(process.env)) if (!(key in previous)) delete process.env[key];
    Object.assign(process.env, previous);
  }
});
