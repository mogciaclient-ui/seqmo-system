import { assertVercelConfig } from "./config/vercel-runtime.mjs";
assertVercelConfig();
/** @type {import("next").NextConfig} */
const config = {
  agentRules: false,
  outputFileTracingIncludes: { "/v1/platform/*/*": ["./public/fonts/NotoSansJP-Regular.ttf"] },
  transpilePackages: ["@seqmo/core", "@seqmo/node", "@seqmo/nextjs", "@seqmo/browser"],
  serverExternalPackages: ["firebase-admin", "@google-cloud/pubsub", "@google-cloud/bigquery", "@google-cloud/firestore", "google-auth-library", "@google-cloud/storage"],
};
export default config;
