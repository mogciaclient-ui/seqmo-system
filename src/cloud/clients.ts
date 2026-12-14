import { vercelGoogleClient } from "./vercel-auth.ts";
import { applicationDefault, getApps, initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { Firestore } from "@google-cloud/firestore";
import { PubSub } from "@google-cloud/pubsub";
import { BigQuery } from "@google-cloud/bigquery";
import { required } from "./config.ts";

function checkFirebaseEmulators() {
  if ((process.env.K_SERVICE || process.env.VERCEL === "1") && (process.env.FIRESTORE_EMULATOR_HOST || process.env.FIREBASE_AUTH_EMULATOR_HOST)) {
    throw new Error("Firebase emulators cannot be used on hosted runtimes");
  }
}

function firebaseCredential() {
  const auth = vercelGoogleClient();
  if (!auth) return applicationDefault();
  return { async getAccessToken() {
    const token = await auth.getAccessToken();
    if (!token.token) throw new Error("google_access_token_unavailable");
    return { access_token: token.token, expires_in: Math.max(1, Math.floor(((auth.credentials.expiry_date ?? Date.now() + 300_000) - Date.now()) / 1000)) };
  } };
}
function firebaseApp() {
  checkFirebaseEmulators();
  return getApps().find(app => app.name === "seqmo") ??
    initializeApp({ credential: firebaseCredential(), projectId: required("GOOGLE_CLOUD_PROJECT") }, "seqmo");
}

let database: Firestore | undefined;
export function firestore() {
  checkFirebaseEmulators();
  return database ??= new Firestore({
    projectId: required("GOOGLE_CLOUD_PROJECT"), databaseId: process.env.SEQMO_FIRESTORE_DATABASE ?? "seqmo-monitor",
    authClient: vercelGoogleClient(),
  });
}
export const firebaseAuth = () => getAuth(firebaseApp());
let pubsub: PubSub | undefined;
let analytics: BigQuery | undefined;
export function eventTopic() {
  if ((process.env.K_SERVICE || process.env.VERCEL === "1") && process.env.PUBSUB_EMULATOR_HOST) throw new Error("Pub/Sub emulator cannot be used on hosted runtimes");
  return (pubsub ??= new PubSub({ projectId: required("GOOGLE_CLOUD_PROJECT"), authClient: vercelGoogleClient() })).topic(required("SEQMO_EVENTS_TOPIC"));
}
export const bigQuery = () => analytics ??= new BigQuery({
  projectId: required("GOOGLE_CLOUD_PROJECT"), location: required("SEQMO_BQ_LOCATION"), authClient: vercelGoogleClient(),
});
