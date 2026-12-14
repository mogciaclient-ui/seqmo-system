import { createHash } from "node:crypto";
import type { Transaction } from "@google-cloud/firestore";
import { AccessError, can, canProject, canOrganization, parseSystemGrants, isOperator, roles, type Access, type Capability, type Membership, type Role, type SystemGrants } from "../access.ts";
import { firestore } from "./clients.ts";

export const docKey = (value: string) => createHash("sha256").update(value).digest("hex");
export const safeId = (value: string) => /^[\w-]{1,100}$/.test(value);
export const orgRef = (org: string) => firestore().collection("organizations").doc(org);
export const memberRef = (org: string, uid: string) => orgRef(org).collection("members").doc(docKey(uid));
const userOrgs = (uid: string) => firestore().collection("userOrganizations").doc(docKey(uid)).collection("organizations");
export const auditRef = (org: string) => orgRef(org).collection("auditLogs").doc();

export async function memberships(uid: string): Promise<Membership[]> {
  const refs = (await userOrgs(uid).get()).docs.map(doc => doc.id).filter(safeId);
  if (!refs.length) return [];
  const records = await firestore().getAll(...refs.flatMap(id => [orgRef(id), memberRef(id, uid)]));
  return refs.flatMap((org, index) => {
    const name = records[index * 2].get("name");
    const role = records[index * 2 + 1].get("role") as Role;
    const systemGrants = parseSystemGrants(records[index * 2 + 1].get("systemGrants"));
    return typeof name === "string" && roles.includes(role) ? [{ org, name, role, ...(systemGrants === undefined ? {} : { systemGrants }), audience: records[index * 2 + 1].get("audience") === "operator" ? "operator" as const : "customer" as const }] : [];
  }).sort((a, b) => a.name.localeCompare(b.name));
}

export async function authorizeTransaction(tx: Transaction, access: Access, capability: Capability, technical = false, projectId?: string) {
  const member = await tx.get(memberRef(access.org, access.uid));
  const current = { role: member.get("role") as Role, systemGrants: parseSystemGrants(member.get("systemGrants")) };
  if ((technical && !isOperator({ audience: member.get("audience") })) || !(projectId ? canProject(current, projectId, capability) : canOrganization(current, capability))) throw new AccessError(403, "forbidden");
}

export async function listMembers(org: string) {
  const snapshot = await orgRef(org).collection("members").orderBy("uid").get();
  return snapshot.docs.map(doc => ({ uid: doc.get("uid") as string, role: doc.get("role") as Role, systemGrants: parseSystemGrants(doc.get("systemGrants")) }));
}

// Also used by the operator bootstrap, which only runs via trusted Google IAM.
export async function changeMember(org: string, uid: string, role: Role | null, actor: Access | "bootstrap", options?: { name?: string; existingOnly?: boolean; audience?: "customer" | "operator"; systemGrants?: SystemGrants | "all" }) {
  if (!safeId(org) || !uid || uid.length > 128) throw new AccessError(400, "invalid_member");
  await firestore().runTransaction(async tx => {
    if (actor !== "bootstrap") {
      if (actor.org !== org) throw new AccessError(403, "forbidden");
      await authorizeTransaction(tx, actor, "members");
    }
    const organization = await tx.get(orgRef(org));
    const ref = memberRef(org, uid);
    const previous = await tx.get(ref);
    if (!organization.exists && (actor !== "bootstrap" || !options?.name || role !== "Owner")) {
      throw new AccessError(404, "organization_not_found");
    }
    if (!previous.exists && options?.existingOnly) throw new AccessError(404, "member_not_found");
    if (!role && !previous.exists) return;
    const systemGrants = options?.systemGrants === "all" ? undefined : options?.systemGrants ?? parseSystemGrants(previous.get("systemGrants"));
    if (role === "Owner" && systemGrants !== undefined) throw new AccessError(400, "owner_requires_organization_scope");
    if (systemGrants) {
      const ids = Object.keys(systemGrants);
      if (ids.length > 1000 || Object.keys(parseSystemGrants(systemGrants) ?? {}).length !== ids.length) throw new AccessError(400, "invalid_system_grants");
      if (ids.length) {
        const projects = await tx.getAll(...ids.map(id => firestore().collection("monitorProjects").doc(id)));
        if (projects.some(project => project.get("org") !== org)) throw new AccessError(400, "invalid_system_grants");
      }
    }
    const owners = Number(organization.get("ownerCount") ?? 0) + Number(role === "Owner") - Number(previous.get("role") === "Owner");
    if (owners < 1) throw new AccessError(409, "last_owner");
    tx.set(orgRef(org), { ownerCount: owners, ...(!organization.exists ? { name: options?.name } : {}) }, { merge: true });
    const index = userOrgs(uid).doc(org);
    if (role) {
      // Only a trusted IAM bootstrap may assign technical access. Tenant owners cannot self-promote.
      const audience = actor === "bootstrap" && options?.audience ? options.audience :
        previous.get("audience") === "operator" ? "operator" : "customer";
      tx.set(ref, { uid, role, audience, ...(systemGrants === undefined ? {} : { systemGrants }) });
      tx.set(index, { org });
    } else {
      tx.delete(ref);
      tx.delete(index);
    }
    tx.create(auditRef(org), {
      action: role ? "member_role_set" : "member_removed", target: uid, role, systemGrants: systemGrants ?? "all",
      actor: actor === "bootstrap" ? "bootstrap" : actor.uid, created: new Date().toISOString(),
    });
  });
}
