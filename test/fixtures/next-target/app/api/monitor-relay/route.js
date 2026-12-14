import { createSeqmoBrowserRelay } from "@seqmo/nextjs";
export const runtime = "nodejs";
export const POST = createSeqmoBrowserRelay({
  endpoint: process.env.SEQMO_ENDPOINT, projectId: process.env.SEQMO_PROJECT_ID, ingestKey: process.env.SEQMO_INGEST_KEY, environment: "development",
  origin: process.env.SEQMO_SAMPLE_ORIGIN,
  // Fixture-only identity. Real applications must validate their own authenticated session.
  authenticate: async () => ({ actorId: "fixture-actor" }),
});
