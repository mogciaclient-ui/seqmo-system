import { BlockList, isIP } from "node:net";
import { createHash } from "node:crypto";
import type { SecurityEvent } from "@seqmo/core";
export type Policy = { id: string; cidr: string; mode: "allow" | "deny"; enabled: boolean };
export type DetectionConfig = { startHour: number; endHour: number; timezone: string; exportThreshold: number; deleteThreshold: number };
export const defaultDetection: DetectionConfig = { startHour: 7, endHour: 22, timezone: "Asia/Tokyo", exportThreshold: 1000, deleteThreshold: 100 };
export function validateCidr(cidr: string) {
  const [address, prefix, extra] = cidr.split("/");
  const family = isIP(address);
  if (!family || extra || (prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > (family === 4 ? 32 : 128)))) return false;
  return true;
}
export function matches(ip: string, cidr: string) {
  if (!validateCidr(cidr) || !isIP(ip)) return false;
  const [address, prefix] = cidr.split("/");
  const family = isIP(address) === 4 ? "ipv4" : "ipv6";
  const list = new BlockList();
  if (prefix === undefined) list.addAddress(address, family); else list.addSubnet(address, Number(prefix), family);
  return list.check(ip, isIP(ip) === 4 ? "ipv4" : "ipv6");
}
export function deriveDetections(event: SecurityEvent, policies: Policy[], settings: DetectionConfig): SecurityEvent[] {
  if (event.action.startsWith("detected_")) return [];
  const findings: string[] = [];
  const active = policies.filter(policy => policy.enabled);
  if (event.ip && ["authentication", "api", "network"].includes(event.category)) {
    if (active.some(policy => policy.mode === "deny" && matches(event.ip!, policy.cidr))) findings.push("detected_denied_network");
    else if (active.some(policy => policy.mode === "allow") && !active.some(policy => policy.mode === "allow" && matches(event.ip!, policy.cidr))) findings.push("detected_unknown_network");
  }
  if (event.category === "authentication" && event.action === "login_success" && event.result === "success") {
    const hour = Number(new Intl.DateTimeFormat("en", { timeZone: settings.timezone, hour: "2-digit", hourCycle: "h23" }).format(new Date(event.timestamp)));
    const within = settings.startHour <= settings.endHour ? hour >= settings.startHour && hour < settings.endHour : hour >= settings.startHour || hour < settings.endHour;
    if (!within) findings.push("detected_after_hours_login");

  }
  if (event.category === "authentication" && event.metadata?.accountState === "disabled") findings.push("detected_disabled_account");
  const count = Number(event.metadata?.count ?? 0);
  if (["data_exported", "data_read", "csv_exported", "excel_exported"].includes(event.action) && count >= settings.exportThreshold) findings.push("detected_bulk_export");
  if (event.action === "data_deleted" && count >= settings.deleteThreshold) findings.push("detected_bulk_delete");
  return findings.map(action => ({ ...event, id: createHash("sha256").update(event.id + "/" + action).digest("hex"), category: "system", action,
    result: "failure", severity: "high", resource: event.actorId ?? event.ip ?? event.resource ?? "system", metadata: { count } }));
}
