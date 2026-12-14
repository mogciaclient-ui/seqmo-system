import { featureEnabled } from "./technologies.ts";
import { internalMonitoringAllowed } from "../monitoring-policy.ts";
import { createHash } from "node:crypto";
import { record, records, updateRecord, scopedProject } from "./repository.ts";
export async function scanDependencies(pid: string) {
  const system = { system: true } as const;
  if (!await featureEnabled(system, pid, "dependencies")) return;
  if (!internalMonitoringAllowed(await scopedProject(system, pid))) return;
  const inventory = await record(system, pid, "integrations", "dependencies");
  if (!inventory || !Array.isArray(inventory.packages) || Date.now() - Number(inventory.lastScan ?? 0) < 86_400_000) return;
  await updateRecord(system, pid, "integrations", "dependencies", "read", true, "dependency_scan_started", previous => ({ ...previous, lastScan: Date.now() }));
  try {
    const packages = inventory.packages as { name: string; version: string }[];
    const response = await fetch("https://api.osv.dev/v1/querybatch", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries: packages.map(item => ({ package: { name: item.name, ecosystem: "npm" }, version: item.version })) }), signal: AbortSignal.timeout(20_000), redirect: "error" });
    if (!response.ok) throw new Error("scan_failed");
    const data = await response.json() as { results?: { vulns?: { id: string }[] }[] };
    if (!Array.isArray(data.results) || data.results.length !== packages.length) throw new Error("invalid_scan");
    const active = new Set<string>();
    for (const [index, result] of data.results.entries()) for (const advisory of result.vulns ?? []) {
      if (!/^[\w-]{1,100}$/.test(advisory.id)) continue;
      const dependency = packages[index];
      const id = createHash("sha256").update(`${dependency.name}/${advisory.id}`).digest("hex"); active.add(id);
      await updateRecord(system, pid, "vulnerabilities", id, "read", true, "dependency_advisory_detected", previous => ({
        ...previous, advisoryId: advisory.id, package: dependency.name, installedVersion: dependency.version, status: "open", lastSeen: new Date().toISOString(),
        summary: "依存関係が公開脆弱性情報に一致しました。影響範囲と修正版を保守担当者が確認してください。", url: `https://osv.dev/vulnerability/${advisory.id}`,
      }));
    }
    for (const previous of await records(system, pid, "vulnerabilities", true)) if (previous.status === "open" && !active.has(previous.id)) await updateRecord(system, pid, "vulnerabilities", previous.id, "read", true, "dependency_advisory_not_observed", row => ({ ...row, status: "not_observed", verifiedAt: new Date().toISOString() }));
    await updateRecord(system, pid, "integrations", "dependencies", "read", true, "dependency_scan_completed", previous => ({ ...previous, status: "checked", count: active.size, checkedAt: new Date().toISOString() }));
  } catch { await updateRecord(system, pid, "integrations", "dependencies", "read", true, "dependency_scan_failed", previous => ({ ...previous, status: "unavailable" })); }
}
