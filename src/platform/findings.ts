import { AccessError } from "../access.ts";
import {
  contentHash,
  record,
  updateRecord,
  type Principal,
} from "./repository.ts";
export const responseStates = [
  "未確認",
  "確認済み",
  "調査中",
  "対応依頼済み",
  "対応中",
  "再確認待ち",
  "対応完了",
  "経過観察",
  "対象外と確認",
] as const;
export type FindingInput = {
  key: string;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  evidenceIds: string[];
  recommendation: string;
};
export async function observeFinding(
  pid: string,
  finding: FindingInput,
  present: boolean,
  observationId: string,
) {
  const system = { system: true } as const,
    id = contentHash(finding.key).slice(0, 40);
  const old = await record(system, pid, "findings", id);
  if (!old && !present) return;
  if (old?.lastObservationId === observationId) return old;
  return updateRecord(
    system,
    pid,
    "findings",
    id,
    "read",
    false,
    present ? "finding_observed" : "finding_clear_verified",
    (previous) => {
      if (previous?.lastObservationId === observationId) return previous;
      const recurrence = present && previous?.presence === "clear";
      const status = present
        ? !previous || recurrence
          ? "未確認"
          : previous.status
        : previous?.status === "再確認待ち"
          ? "対応完了"
          : (previous?.status ?? "未確認");
      return {
        ...previous,
        ...finding,
        presence: present ? "present" : "clear",
        status,
        firstDetectedAt: previous?.firstDetectedAt ?? new Date().toISOString(),
        lastDetectedAt: present
          ? new Date().toISOString()
          : previous?.lastDetectedAt,
        lastObservationId: observationId,
        occurrences: Number(previous?.occurrences ?? 0) + Number(present),
        recurrences: Number(previous?.recurrences ?? 0) + Number(recurrence),
        verification: present
          ? null
          : { observationId, verifiedAt: new Date().toISOString() },
        history: [
          ...(Array.isArray(previous?.history) ? previous.history : []),
          {
            action: present
              ? recurrence
                ? "recurred"
                : "observed"
              : "clear_verified",
            observationId,
            at: new Date().toISOString(),
          },
        ].slice(-200),
      };
    },
  );
}
export async function respondToFinding(
  principal: Principal,
  pid: string,
  id: string,
  input: {
    status: (typeof responseStates)[number];
    note: string;
    assignee: string;
    dueAt: string | null;
    evidenceIds: string[];
    expectedVersion: number;
  },
) {
  if (input.status === "対象外と確認") {
    for (const evidence of input.evidenceIds) {
      const [kind, targetId] = evidence.split(":");
      const collection = (
        {
          scan: "scan_results",
          inspection: "checks",
          impact: "impacts",
          management: "management",
        } as const
      )[kind as "scan" | "inspection" | "impact" | "management"];
      if (
        !collection ||
        !targetId ||
        !(await record(principal, pid, collection, targetId))
      )
        throw new AccessError(400, "exclusion_evidence_not_found");
    }
  }
  return updateRecord(
    principal,
    pid,
    "findings",
    id,
    "respond",
    false,
    "finding_response_recorded",
    (previous) => {
      if (!previous) throw new AccessError(404, "not_found");
      if (previous.version !== input.expectedVersion)
        throw new AccessError(409, "stale_finding_version");
      if (
        input.status === "対応完了" &&
        (!previous.verification || previous.presence !== "clear")
      )
        throw new AccessError(409, "verification_required");
      if (
        input.status === "対象外と確認" &&
        (!input.note.trim() || !input.evidenceIds.length)
      )
        throw new AccessError(400, "exclusion_evidence_required");
      return {
        ...previous,
        ...input,
        history: [
          ...(Array.isArray(previous.history) ? previous.history : []),
          {
            actor: "system" in principal ? "system" : principal.uid,
            status: input.status,
            note: input.note,
            evidenceIds: input.evidenceIds,
            at: new Date().toISOString(),
          },
        ].slice(-200),
      };
    },
  );
}
