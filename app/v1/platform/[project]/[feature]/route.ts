import { configureCollector } from "../../../../../src/platform/collectors/config";
import {
  issueReport,
  managementReport,
  reviseReport,
} from "../../../../../src/platform/reporting";
import { featureStatuses } from "../../../../../src/platform/feature-status";
import {
  saveTechnology,
  requireFeature,
} from "../../../../../src/platform/technologies";
import { sharedRecords } from "../../../../../src/platform/shared";
import {
  officialSources,
  officialSourceStates,
} from "../../../../../src/platform/intelligence";
import {
  configureScans,
  queueScan,
  cancelScan,
  scanChecks,
} from "../../../../../src/platform/scans";
import {
  respondToFinding,
  responseStates,
} from "../../../../../src/platform/findings";
import {
  changeMonitoringPolicy,
  saveSystemProfile,
  featureSettingsSchema,
} from "../../../../../src/platform/monitoring-config";
import { internalMonitoringAllowed } from "../../../../../src/monitoring-policy";
import { notificationConfigSchema } from "../../../../../src/platform/notification-config";
import { z } from "zod";
import { notFound } from "next/navigation";
import {
  authenticate,
  currentAccess,
  sameOrigin,
} from "../../../../../src/session";
import { AccessError, isOperator } from "../../../../../src/access";
import { cloudMode, serviceRole } from "../../../../../src/cloud/config";
import { readJSON, errorResponse, BodyError } from "../../../../../src/ingest";
import {
  records,
  record,
  auditTrail,
  updateRecord,
  scopedProject,
  newId,
  type RecordKind,
} from "../../../../../src/platform/repository";
import {
  validateCidr,
  defaultDetection,
} from "../../../../../src/platform/detection";
import { analyze } from "../../../../../src/platform/ai";
import { buildReport } from "../../../../../src/platform/reports";
import { reportPdf } from "../../../../../src/platform/pdf";
import { readReplay } from "../../../../../src/platform/replay";
import {
  protectionActions,
  requestProtection,
  transitionProtection,
} from "../../../../../src/platform/protection";
const kinds: Record<string, RecordKind> = {
  technologies: "technologies",
  impacts: "impacts",
  scans: "scan_jobs",
  "scan-results": "scan_results",
  findings: "findings",
  checks: "checks",
  management: "management",
  "report-editions": "report_editions",
  availability: "availability",
  vulnerabilities: "vulnerabilities",
  policies: "policies",
  config: "config",
  ai: "analyses",
  reports: "reports",
  replays: "replays",
  protections: "protections",
  integrations: "integrations",
  incidents: "incidents",
  deliveries: "deliveries",
};
const technical = new Set([
  "policies",
  "config",
  "replays",
  "integrations",
  "collectors",
  "audit",
  "vulnerabilities",
  "technologies",
  "checks",
  "sources",
  "feature-status",
  "monitoring-features",
  "monitoring-policy",
]);
type Context = { params: Promise<{ project: string; feature: string }> };
async function accessFor(request: Request) {
  if (serviceRole() !== "dashboard") throw new AccessError(404, "not_found");
  if (!(await authenticate())) throw new AccessError(401, "unauthorized");
  const access = await currentAccess(
    new URL(request.url).searchParams.get("org") ?? undefined,
  );
  if (!access) throw new AccessError(403, "forbidden");
  return access;
}
function failure(error: unknown) {
  if (error instanceof AccessError)
    return errorResponse(error.code, error.status);
  if (error instanceof BodyError)
    return errorResponse(error.message, error.status);
  if (error instanceof z.ZodError) return errorResponse("invalid_input", 400);
  console.error(
    "seQmo platform operation failed",
    error instanceof Error ? error.name : "unknown",
  );
  return errorResponse("operation_failed", 500);
}
export async function GET(request: Request, context: Context) {
  try {
    const access = await accessFor(request);
    const { project, feature } = await context.params;
    const p = await scopedProject(
      access,
      project,
      "read",
      technical.has(feature),
    );
    const url = new URL(request.url);
    const id = url.searchParams.get("id");
    if (feature === "collectors") return Response.json((await records(access, project, "integrations", true)).filter(row => row.collectorProvider), { headers: { "Cache-Control": "no-store" } });
    if (feature === "feature-status")
      return Response.json(await featureStatuses(access, project), {
        headers: { "Cache-Control": "no-store" },
      });
    if (feature === "sources")
      return Response.json(
        { catalog: officialSources, states: await officialSourceStates() },
        { headers: { "Cache-Control": "no-store" } },
      );
    if (feature === "replays" && id)
      return Response.json(await readReplay(access, project, id), {
        headers: { "Cache-Control": "no-store" },
      });
    if (
      feature === "report-editions" &&
      id &&
      url.searchParams.get("format") === "pdf"
    ) {
      const edition = await record(access, project, "report_editions", id);
      if (!edition) throw new AccessError(404, "not_found");
      const pdf = await reportPdf(
        edition.snapshot as import("../../../../../src/platform/repository").RecordData,
        p.name,
      );
      return new Response(Buffer.from(pdf), {
        headers: {
          "content-type": "application/pdf",
          "content-disposition": `${url.searchParams.get("preview") === "1" ? "inline" : "attachment"}; filename="seqmo-issued-${id}.pdf"`,
          "cache-control": "no-store",
        },
      });
    }
    if (
      feature === "reports" &&
      id &&
      url.searchParams.get("format") === "pdf"
    ) {
      const report = await record(access, project, "reports", id);
      if (!report) throw new AccessError(404, "not_found");
      const pdf = await reportPdf(report, p.name);
      if (url.searchParams.get("preview") !== "1") await updateRecord(
        access,
        project,
        "management",
        newId(),
        "read",
        false,
        "report_downloaded",
        () => ({
          reportId: id,
          sourceVersion: report.version,
          downloadedBy: access.uid,
        }),
      );
      return new Response(Buffer.from(pdf), {
        headers: {
          "content-type": "application/pdf",
          "content-disposition": `${url.searchParams.get("preview") === "1" ? "inline" : "attachment"}; filename="seqmo-${id}.pdf"`,
          "cache-control": "no-store",
        },
      });
    }
    if (feature === "audit")
      return Response.json(await auditTrail(access, project), {
        headers: { "Cache-Control": "no-store" },
      });
    if (!Object.hasOwn(kinds, feature)) throw new AccessError(404, "not_found");
    const result = await records(
      access,
      project,
      kinds[feature],
      technical.has(feature),
    );
    // Secret references and internal storage paths never leave the server.
    return Response.json(
      result.map(({ key, credential, ...row }) => row),
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (error) {
    return failure(error);
  }
}
export async function POST(request: Request, context: Context) {
  try {
    const access = await accessFor(request);
    if (!sameOrigin(request)) throw new AccessError(403, "invalid_origin");
    const { project, feature } = await context.params;
    const body = await readJSON(request, 16_384);
    const notificationOnly =
      feature === "config" &&
      !!body &&
      typeof body === "object" &&
      "section" in body &&
      body.section === "notifications";
    const policy = await scopedProject(
      access,
      project,
      "read",
      technical.has(feature) && !notificationOnly,
    );
    const section =
      body && typeof body === "object" && "section" in body
        ? body.section
        : undefined;
    if (
      (["policies", "integrations", "protections"].includes(feature) ||
        (feature === "config" &&
          ["detection", "replay"].includes(String(section)))) &&
      !internalMonitoringAllowed(policy)
    )
      throw new AccessError(403, "internal_monitoring_not_available");
    let result;
    if (feature === "collectors") { result = await configureCollector(access, project, body);
    } else if (feature === "system-profile") {
      result = await saveSystemProfile(access, project, body);
    } else if (feature === "monitoring-policy") {
      result = await changeMonitoringPolicy(access, project, body);
    } else if (feature === "monitoring-features") {
      const data = featureSettingsSchema.parse(body);
      if (
        !internalMonitoringAllowed(policy) &&
        Object.entries(data.settings).some(
          ([key, setting]) =>
            !["external", "official", "scans"].includes(key) &&
            setting?.enabled,
        )
      )
        throw new AccessError(403, "internal_monitoring_not_available");
      result = await updateRecord(
        access,
        project,
        "config",
        "monitoring_features",
        "configure",
        true,
        "monitoring_features_changed",
        (previous) => ({
          settings: {
            ...((previous?.settings as object) ?? {}),
            ...data.settings,
          },
          reason: data.reason,
        }),
      );
    } else if (feature === "technologies") {
      result = await saveTechnology(access, project, body);
    } else if (feature === "scan-permissions") {
      result = await configureScans(access, project, body);
    } else if (feature === "scans") {
      if ((body as { action?: unknown })?.action === "cancel") {
        const input = z
          .object({
            id: z.string().regex(/^[\w-]{1,100}$/),
            expectedVersion: z.number().int().positive(),
            reason: z.string().trim().min(1).max(500),
          })
          .parse(body);
        return Response.json(
          await cancelScan(
            access,
            project,
            input.id,
            input.expectedVersion,
            input.reason,
          ),
        );
      }
      const data = z
        .object({
          requestId: z.string().uuid(),
          checks: z.array(z.enum(scanChecks)).min(1).max(11).optional(),
        })
        .parse(body);
      result = await queueScan(access, project, data.requestId, data.checks);
    } else if (feature === "scan-followup") {
      const data = z
        .object({ analysisId: z.string().uuid(), check: z.enum(scanChecks) })
        .parse(body);
      const analysis = await record(
        access,
        project,
        "analyses",
        data.analysisId,
        true,
      );
      if (
        !analysis ||
        !Array.isArray(analysis.additionalChecks) ||
        !analysis.additionalChecks.includes(data.check)
      )
        throw new AccessError(403, "ai_check_not_proposed");
      result = await queueScan(
        access,
        project,
        "ai-" + data.analysisId,
        [data.check],
        "ai_followup",
      );
    } else if (feature === "findings") {
      const data = z
        .object({
          id: z.string().regex(/^[\w-]{1,100}$/),
          status: z.enum(responseStates),
          note: z.string().max(2000),
          assignee: z.string().max(100),
          dueAt: z.string().datetime().nullable().default(null),
          evidenceIds: z.array(z.string().max(150)).max(20).default([]),
          expectedVersion: z.number().int().positive(),
        })
        .parse(body);
      result = await respondToFinding(access, project, data.id, data);
    } else if (feature === "policies") {
      const data = z
        .object({
          id: z.string().uuid().optional(),
          cidr: z.string().max(100),
          mode: z.enum(["allow", "deny"]),
          enabled: z.boolean(),
          label: z.string().max(100).default(""),
        })
        .parse(body);
      if (!validateCidr(data.cidr)) throw new AccessError(400, "invalid_cidr");
      result = await updateRecord(
        access,
        project,
        "policies",
        data.id ?? newId(),
        "configure",
        true,
        "access_policy_updated",
        (previous) => ({
          ...data,
          application: "monitoring_only",
          previous: previous
            ? { cidr: previous.cidr, mode: previous.mode }
            : null,
        }),
      );
    } else if (feature === "config") {
      const input = z
        .object({
          section: z.enum(["detection", "replay", "ai", "notifications"]),
        })
        .passthrough()
        .parse(body);
      let config: Record<string, unknown>;
      if (input.section === "detection")
        config = z
          .object({
            startHour: z.number().int().min(0).max(23),
            endHour: z.number().int().min(0).max(24),
            timezone: z.string().max(60),
            exportThreshold: z.number().int().min(1).max(1e9),
            deleteThreshold: z.number().int().min(1).max(1e9),
          })
          .parse(input);
      else if (input.section === "replay")
        config = z
          .object({
            enabled: z.boolean(),
            retentionDays: z.number().int().min(1).max(30),
            explainedToCustomer: z.literal(true),
          })
          .parse(input);
      else if (input.section === "ai")
        config = z
          .object({
            enabled: z.boolean(),
            intervalHours: z.number().int().min(1).max(168),
            periodic: z.boolean().default(false),
          })
          .parse(input);
      else config = notificationConfigSchema.parse(input);
      if (input.section === "detection") {
        try {
          new Intl.DateTimeFormat("en", { timeZone: String(config.timezone) });
        } catch {
          throw new AccessError(400, "invalid_timezone");
        }
      }
      result = await updateRecord(
        access,
        project,
        "config",
        input.section,
        "configure",
        input.section !== "notifications",
        "monitoring_config_updated",
        () => config,
      );
    } else if (feature === "ai") {
      const input = z
        .object({
          question: z.string().min(1).max(1000),
          sessionId: z
            .string()
            .regex(/^[\w.-]{1,100}$/)
            .optional(),
          issueId: z
            .string()
            .regex(/^[\w.-]{1,100}$/)
            .optional(),
        })
        .parse(body);
      result = await analyze(access, project, input.question, "question", {
        sessionId: input.sessionId,
        issueId: input.issueId,
      });
    } else if (feature === "report-revision") {
      const input = z
        .object({
          id: z.string().regex(/^[\w-]{1,100}$/),
          expectedVersion: z.number().int().positive(),
          summary: z.string().trim().min(1).max(5000),
          note: z.string().trim().min(1).max(1000),
          cause: z.string().max(2000).optional(),
          impact: z.string().max(2000).optional(),
          prevention: z.string().max(2000).optional(),
          nextSteps: z.string().max(2000).optional(),
        })
        .parse(body);
      result = await reviseReport(access, project, input);
    } else if (feature === "report-approval") {
      const input = z
        .object({
          id: z.string().regex(/^[\w-]{1,100}$/),
          expectedVersion: z.number().int().positive(),
          note: z.string().trim().min(1).max(1000),
        })
        .parse(body);
      result = await issueReport(
        access,
        project,
        input.id,
        input.expectedVersion,
        input.note,
      );
    } else if (feature === "reports") {
      const input = z.object({ month: z.string() }).safeParse(body);
      if (input.success)
        result = await buildReport(access, project, input.data.month);
      else
        result = await managementReport(
          access,
          project,
          z
            .object({
              type: z.enum(["management", "incident"]),
              from: z.string().datetime(),
              to: z.string().datetime(),
              incidentId: z
                .string()
                .regex(/^[\w-]{1,100}$/)
                .optional(),
              title: z.string().trim().min(1).max(200),
            })
            .parse(body),
        );
    } else if (feature === "protections") {
      if (
        (body as { transition?: unknown })?.transition === "request" ||
        (body as { transition?: unknown })?.transition === "approve"
      )
        await requireFeature(access, project, "protections");
      const input = z
        .object({
          transition: z.enum(["request", "approve", "reject", "release"]),
          id: z.string().uuid().optional(),
          action: z.enum(protectionActions).optional(),
          target: z.string().max(100).optional(),
          reason: z.string().min(1).max(500),
          expiresInMinutes: z.number().int().min(5).max(1440).default(60),
        })
        .parse(body);
      if (input.transition === "request") {
        if (!input.action || !input.target)
          throw new AccessError(400, "invalid_request");
        result = await requestProtection(access, project, {
          action: input.action,
          target: input.target,
          reason: input.reason,
          expiresInMinutes: input.expiresInMinutes,
        });
      } else {
        if (!input.id) throw new AccessError(400, "id_required");
        result = await transitionProtection(
          access,
          project,
          input.id,
          input.transition,
          input.reason,
        );
      }
    } else if (feature === "integrations") {
      const input = z
        .object({
          zoneId: z.string().regex(/^[a-f0-9]{32}$/),
          secretRef: z
            .string()
            .regex(
              /^(seqmo-cloudflare-[\w-]{1,60}|SEQMO_CLOUDFLARE_[A-Z_]{1,60})$/,
            ),
          enabled: z.boolean(),
        })
        .parse(body);
      result = await updateRecord(
        access,
        project,
        "integrations",
        "cloudflare",
        "configure",
        true,
        "integration_configured",
        (previous) => ({ ...previous, ...input, status: "waiting" }),
      );
    } else if (feature === "incidents") {
      const input = z
        .object({
          id: z.string().uuid().optional(),
          title: z.string().min(1).max(200),
          status: z.enum([
            "未確認",
            "確認中",
            "対応中",
            "解決済み",
            "誤検知",
            "対応不要",
          ]),
          note: z.string().max(2000),
          assignee: z.string().max(100),
        })
        .parse(body);
      result = await updateRecord(
        access,
        project,
        "incidents",
        input.id ?? newId(),
        "respond",
        false,
        "incident_updated",
        (previous) => ({
          ...input,
          history: [
            ...(Array.isArray(previous?.history) ? previous.history : []),
            {
              actor: access.uid,
              status: input.status,
              note: input.note,
              at: new Date().toISOString(),
            },
          ].slice(-100),
        }),
      );
    } else throw new AccessError(404, "not_found");
    return Response.json(result, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    return failure(error);
  }
}
