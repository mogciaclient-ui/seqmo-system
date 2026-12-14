export const vercelRequired = [
  "GOOGLE_CLOUD_PROJECT", "SEQMO_FIRESTORE_DATABASE", "SEQMO_FIREBASE_WEB_API_KEY",
  "SEQMO_BQ_DATASET", "SEQMO_BQ_LOCATION", "SEQMO_BQ_MAX_BYTES",
  "SEQMO_AUDIT_SECRET", "SEQMO_DASHBOARD_ORIGIN", "SEQMO_GCP_PROJECT_NUMBER",
  "SEQMO_GCP_IDENTITY_POOL", "SEQMO_GCP_IDENTITY_PROVIDER", "SEQMO_GCP_SERVICE_ACCOUNT",
];

export function vercelConfigErrors(env) {
  const errors = [];
  if (env.SEQMO_BACKEND !== "gcp") errors.push("SEQMO_BACKEND must be gcp");
  if (env.SEQMO_SERVICE_ROLE !== "dashboard") errors.push("SEQMO_SERVICE_ROLE must be dashboard");
  for (const key of vercelRequired) if (!env[key]?.trim()) errors.push(`${key} is required`);
  if ((env.SEQMO_AUDIT_SECRET?.length ?? 0) < 32) errors.push("SEQMO_AUDIT_SECRET must have at least 32 characters");
  for (const key of ["FIRESTORE_EMULATOR_HOST", "FIREBASE_AUTH_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST", "GOOGLE_APPLICATION_CREDENTIALS"]) {
    if (env[key]) errors.push(`${key} must not be set on Vercel`);
  }
  if (env.SEQMO_DEV_SKIP_LOGIN === "1") errors.push("SEQMO_DEV_SKIP_LOGIN must not be enabled on Vercel");
  try {
    const origin = new URL(env.SEQMO_DASHBOARD_ORIGIN);
    if (origin.protocol !== "https:" || origin.origin !== env.SEQMO_DASHBOARD_ORIGIN || origin.username || origin.password) throw new Error();
    if (env.VERCEL_ENV === "preview" && env.VERCEL_PROJECT_PRODUCTION_URL && origin.hostname === env.VERCEL_PROJECT_PRODUCTION_URL) errors.push("Preview origin must differ from production");
  } catch { errors.push("SEQMO_DASHBOARD_ORIGIN must be an HTTPS origin without a path or trailing slash"); }
  if (env.SEQMO_BQ_MAX_BYTES && !/^[1-9]\d*$/.test(env.SEQMO_BQ_MAX_BYTES)) errors.push("SEQMO_BQ_MAX_BYTES must be a positive integer");
  if (env.SEQMO_AI_API_KEY || env.SEQMO_AI_MODEL) {
    if (!env.SEQMO_AI_API_KEY?.trim()) errors.push("SEQMO_AI_API_KEY is required when AI is configured");
    if (!env.SEQMO_AI_MODEL?.trim()) errors.push("SEQMO_AI_MODEL is required when AI is configured");
  }
  if (env.SEQMO_AI_MONTHLY_TOKENS && (!/^\d+$/.test(env.SEQMO_AI_MONTHLY_TOKENS) || Number(env.SEQMO_AI_MONTHLY_TOKENS) > 10_000_000)) {
    errors.push("SEQMO_AI_MONTHLY_TOKENS must be an integer between 0 and 10000000");
  }
  return errors;
}

export function assertVercelConfig(env = process.env) {
  if (env.VERCEL !== "1") return;
  const errors = vercelConfigErrors(env);
  if (errors.length) throw new Error(`Invalid Vercel configuration:\n${errors.join("\n")}`);
}
