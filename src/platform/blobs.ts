import { vercelGoogleClient } from "../cloud/vercel-auth.ts";
import { Storage } from "@google-cloud/storage";
import { readFile, mkdir, writeFile, unlink } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { cloudMode, required } from "../cloud/config.ts";
function safeKey(key: string) { if (!/^[\w/-]+\.json$/.test(key) || key.includes("..")) throw new Error("invalid_blob_key"); return key; }
export async function putBlob(key: string, data: string, expiresAt?: string) {
  safeKey(key);
  if (cloudMode()) await new Storage({ projectId: process.env.GOOGLE_CLOUD_PROJECT, authClient: vercelGoogleClient() }).bucket(required("SEQMO_REPLAY_BUCKET")).file(key).save(data, { resumable: false, contentType: "application/json", metadata: { cacheControl: "private, no-store", ...(expiresAt ? { customTime: expiresAt } : {}) } });
  else { const path = resolve(process.env.SEQMO_BLOB_DIR ?? ".data/blobs", key); await mkdir(dirname(path), { recursive: true }); await writeFile(path, data, { mode: 0o600 }); }
}
export async function getBlob(key: string) {
  safeKey(key);
  return cloudMode() ? (await new Storage({ projectId: process.env.GOOGLE_CLOUD_PROJECT, authClient: vercelGoogleClient() }).bucket(required("SEQMO_REPLAY_BUCKET")).file(key).download())[0].toString("utf8") : readFile(resolve(process.env.SEQMO_BLOB_DIR ?? ".data/blobs", key), "utf8");
}
export async function deleteBlob(key: string) {
  safeKey(key);
  if (cloudMode()) await new Storage({ projectId: process.env.GOOGLE_CLOUD_PROJECT, authClient: vercelGoogleClient() }).bucket(required("SEQMO_REPLAY_BUCKET")).file(key).delete({ ignoreNotFound: true });
  else await unlink(resolve(process.env.SEQMO_BLOB_DIR ?? ".data/blobs", key)).catch((error: NodeJS.ErrnoException) => { if (error.code !== "ENOENT") throw error; });
}
