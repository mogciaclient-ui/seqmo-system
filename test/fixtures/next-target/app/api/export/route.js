import { createSeqmoProtectionAgent } from "@seqmo/node";
const agent = createSeqmoProtectionAgent({ endpoint: process.env.SEQMO_ENDPOINT, projectId: process.env.SEQMO_PROJECT_ID, ingestKey: process.env.SEQMO_INGEST_KEY, environment: "development", enforcedActions: ["export_disable"] });
export async function POST() {
  await agent.sync();
  return Response.json({ allowed: agent.allowed({ actorId: "fixture-actor", operation: "export", write: false }) }, { status: agent.allowed({ operation: "export" }) ? 200 : 403 });
}
