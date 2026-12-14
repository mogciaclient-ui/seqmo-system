import { isIP } from "node:net";
import { AccessError, type Access } from "../access.ts";
import { newId, updateRecord, activeProtectionRecords, type Principal } from "./repository.ts";
export const protectionActions = ["ip_restrict", "account_suspend", "session_revoke", "export_disable", "operation_disable", "api_restrict", "read_only"] as const;
export type ProtectionAction = typeof protectionActions[number];
export async function requestProtection(access: Access, pid: string, input: { action: ProtectionAction; target: string; reason: string; expiresInMinutes: number }) {
  if (!protectionActions.includes(input.action) || !input.reason.trim() || input.reason.length > 500 || input.target.length > 100 || !/^[\w./:\-[\]]{1,100}$/.test(input.target) ||
    !Number.isInteger(input.expiresInMinutes) || input.expiresInMinutes < 5 || input.expiresInMinutes > 1440) throw new AccessError(400, "invalid_protection_request");
  if (["read_only", "export_disable"].includes(input.action) && input.target !== "all") throw new AccessError(400, "target_must_be_all");
  if (["account_suspend", "session_revoke"].includes(input.action) && !/^[\w.-]{1,100}$/.test(input.target)) throw new AccessError(400, "invalid_target");
  if (input.action === "api_restrict" && !input.target.startsWith("/")) throw new AccessError(400, "invalid_route");
  if (input.action === "ip_restrict" && !isIP(input.target)) throw new AccessError(400, "invalid_ip");
  return updateRecord(access, pid, "protections", newId(), "respond", false, "protection_requested", () => ({
    ...input, status: "pending", requestedBy: access.uid, expiresAt: new Date(Date.now() + input.expiresInMinutes * 60_000).toISOString(), desired: true,
  }));
}
export async function transitionProtection(access: Access, pid: string, id: string, transition: "approve" | "reject" | "release", reason: string) {
  if (!reason.trim() || reason.length > 500) throw new AccessError(400, "reason_required");
  return updateRecord(access, pid, "protections", id, "configure", false, `protection_${transition}`, previous => {
    if (!previous) throw new AccessError(404, "not_found");
    if (transition === "approve") {
      if (previous.status !== "pending" || previous.requestedBy === access.uid || Date.parse(String(previous.expiresAt)) <= Date.now()) throw new AccessError(409, "independent_approval_required");
      return { ...previous, status: "approved", approvedBy: access.uid, approvalReason: reason };
    }
    if (transition === "reject") {
      if (previous.status !== "pending") throw new AccessError(409, "invalid_transition");
      return { ...previous, status: "rejected", approvedBy: access.uid, approvalReason: reason };
    }
    if (!["approved", "applied", "failed"].includes(String(previous.status))) throw new AccessError(409, "invalid_transition");
    return { ...previous, status: "release_pending", desired: false, releaseBy: access.uid, releaseReason: reason };
  });
}
export async function controlCommands(pid: string) {
  const principal = { system: true } as const;
  const commands = await activeProtectionRecords(pid);
  for (const command of commands) if (["approved", "applied"].includes(String(command.status)) && Date.parse(String(command.expiresAt)) <= Date.now()) {
    const updated = await updateRecord(principal, pid, "protections", command.id, "read", true, "protection_expired_release_requested", previous => {
      if (!previous || !["approved", "applied"].includes(String(previous.status)) || Date.parse(String(previous.expiresAt)) > Date.now()) return { ...previous };
      return { ...previous, desired: false, status: "release_pending", releaseReason: "有効期限終了" };
    });
    Object.assign(command, updated);
  }
  return commands.filter(command => ["approved", "applied", "release_pending"].includes(String(command.status))).map(command => ({
    id: command.id, version: command.version, action: command.action, target: command.target, desired: command.desired, expiresAt: command.expiresAt,
  }));
}
export async function acknowledgeControl(pid: string, id: string, version: number, applied: boolean, before: Record<string, boolean>, after: Record<string, boolean>) {
  return updateRecord({ system: true }, pid, "protections", id, "read", true, "protection_application_reported", previous => {
    if (!previous || previous.version !== version || !["approved", "applied", "release_pending"].includes(String(previous.status))) throw new AccessError(409, "stale_command");
    const desired = previous.desired === true;
    return { ...previous, status: applied ? desired ? "applied" : "released" : "failed", before, after,
      applicationHistory: [...(Array.isArray(previous.applicationHistory) ? previous.applicationHistory : []), { desired, success: applied, before, after, at: new Date().toISOString() }].slice(-100),
      appliedAt: applied ? new Date().toISOString() : null, failure: applied ? null : "target_reported_failure" };
  });
}
