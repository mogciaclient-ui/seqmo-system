import { cloudMode } from "../cloud/config.ts";
import { firestore } from "../cloud/clients.ts";
import { store, transaction } from "../store.ts";
import { safeId } from "../cloud/organizations.ts";
export type Shared = { id: string; updatedAt: string; [key: string]: unknown };
export type SharedKind =
  | "sources"
  | "advisories"
  | "aliases"
  | "lifecycle"
  | "service_status";
export async function sharedRecord(
  kind: SharedKind,
  id: string,
): Promise<Shared | undefined> {
  if (!safeId(id)) throw new Error("invalid_shared_id");
  if (cloudMode())
    return (
      await firestore()
        .collection("security_" + kind)
        .doc(id)
        .get()
    ).data() as Shared | undefined;
  const row = store()
    .prepare("SELECT payload FROM shared_records WHERE kind=? AND id=?")
    .get(kind, id);
  return row ? JSON.parse(String(row.payload)) : undefined;
}
export async function sharedRecords(
  kind: SharedKind,
  limit = 500,
): Promise<Shared[]> {
  if (cloudMode())
    return (
      await firestore()
        .collection("security_" + kind)
        .orderBy("updatedAt", "desc")
        .limit(limit)
        .get()
    ).docs.map((doc) => doc.data() as Shared);
  return store()
    .prepare(
      "SELECT payload FROM shared_records WHERE kind=? ORDER BY updated DESC LIMIT ?",
    )
    .all(kind, limit)
    .map((row) => JSON.parse(String(row.payload)));
}
/** Only fixed collectors call this server module. No arbitrary URL or payload write API. */
export async function changeShared(
  kind: SharedKind,
  id: string,
  change: (previous: Shared | undefined) => Record<string, unknown>,
): Promise<Shared> {
  if (!safeId(id)) throw new Error("invalid_shared_id");
  const build = (previous: Shared | undefined): Shared => {
    const changed = change(previous);
    return changed === previous
      ? previous!
      : { ...changed, id, updatedAt: new Date().toISOString() };
  };
  if (cloudMode())
    return firestore().runTransaction(async (tx) => {
      const ref = firestore()
          .collection("security_" + kind)
          .doc(id),
        old = await tx.get(ref);
      const previous = old.data() as Shared | undefined,
        next = build(previous);
      if (next !== previous) tx.set(ref, next);
      return next;
    });
  const db = store();
  return transaction(db, () => {
    const old = db
      .prepare("SELECT payload FROM shared_records WHERE kind=? AND id=?")
      .get(kind, id);
    const previous = old
      ? (JSON.parse(String(old.payload)) as Shared)
      : undefined;
    const next = build(previous);
    if (next === previous) return next;
    db.prepare(
      "INSERT INTO shared_records(kind,id,payload,updated) VALUES (?,?,?,?) ON CONFLICT(kind,id) DO UPDATE SET payload=excluded.payload,updated=excluded.updated",
    ).run(kind, id, JSON.stringify(next), next.updatedAt);
    return next;
  });
}
