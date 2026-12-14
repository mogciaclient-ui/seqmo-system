export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { initSeQmo } = await import("@seqmo/nextjs");
    initSeQmo({
      endpoint: process.env.SEQMO_ENDPOINT,
      projectId: process.env.SEQMO_PROJECT_ID,
      ingestKey: process.env.SEQMO_INGEST_KEY,
      environment: "development",
    });
  }
}

export async function onRequestError(error, request, context) {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const sdk = await import("@seqmo/nextjs");
    sdk.onRequestError(error, request, context);
  }
}
