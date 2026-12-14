import { ExternalAccountClient, GoogleAuth, type BaseExternalAccountClient } from "google-auth-library";
import { getVercelOidcToken } from "@vercel/oidc";
import { required } from "./config.ts";

let client: BaseExternalAccountClient | undefined;
/** Cloud Run/local keep ADC; Vercel exchanges a request-scoped OIDC token. */
export function vercelGoogleClient() {
  if (process.env.VERCEL !== "1") return undefined;
  if (!client) {
    const number = required("SEQMO_GCP_PROJECT_NUMBER");
    const pool = required("SEQMO_GCP_IDENTITY_POOL");
    const provider = required("SEQMO_GCP_IDENTITY_PROVIDER");
    const account = required("SEQMO_GCP_SERVICE_ACCOUNT");
    if (!/^\d+$/.test(number) || !/^[\w-]+$/.test(pool) || !/^[\w-]+$/.test(provider) ||
      !/^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$/.test(account)) {
      throw new Error("invalid_vercel_google_identity");
    }
    const external = ExternalAccountClient.fromJSON({
      type: "external_account",
      audience: `//iam.googleapis.com/projects/${number}/locations/global/workloadIdentityPools/${pool}/providers/${provider}`,
      subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
      token_url: "https://sts.googleapis.com/v1/token",
      service_account_impersonation_url: `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${account}:generateAccessToken`,
      subject_token_supplier: { getSubjectToken: async () => getVercelOidcToken() },
    });
    if (!external) throw new Error("vercel_google_identity_unavailable");
    external.scopes = ["https://www.googleapis.com/auth/cloud-platform"];
    client = external;
  }
  return client;
}

export function googleAuth(scopes: string[]) {
  return new GoogleAuth({ projectId: process.env.GOOGLE_CLOUD_PROJECT,
    scopes, authClient: vercelGoogleClient() });
}
