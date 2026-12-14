export const roles = ["Owner", "Admin", "Developer", "Viewer"] as const;
export type Role = typeof roles[number];
export type Capability = "read" | "respond" | "configure" | "members";
export type SystemRole = Exclude<Role, "Owner">;
export type SystemGrants = Record<string, SystemRole>;
export type Membership = { org: string; name: string; role: Role; audience?: "customer" | "operator"; systemGrants?: SystemGrants };
// Technical access is explicitly assigned per tenant, independently of role.
export const isOperator = (access: Pick<Membership, "audience">) => access.audience === "operator";
export type Access = Membership & { uid: string };

const minimum: Record<Capability, number> = { read: 0, respond: 1, configure: 2, members: 3 };

export function can(role: Role, capability: Capability) {
  return roles.includes(role) && (3 - roles.indexOf(role)) >= minimum[capability];
}

export class AccessError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

// Missing scope preserves existing organization-wide grants; an empty or invalid scope grants nothing.
export function parseSystemGrants(value: unknown): SystemGrants | undefined {
  if (value === undefined) return undefined;
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length > 1000) return {};
  const entries = Object.entries(value);
  if (entries.some(([id, role]) => !/^[\w-]{1,100}$/.test(id) || !["Admin", "Developer", "Viewer"].includes(String(role)))) return {};
  return Object.fromEntries(entries) as SystemGrants;
}
export function canProject(access: Pick<Membership, "role" | "systemGrants">, id: string, capability: Capability) {
  if (capability === "members" || !can(access.role, capability)) return false;
  const scope = parseSystemGrants(access.systemGrants);
  return scope === undefined || (Object.hasOwn(scope, id) && can(scope[id], capability));
}
export function canOrganization(access: Pick<Membership, "role" | "systemGrants">, capability: Capability) {
  return access.systemGrants === undefined && can(access.role, capability);
}
