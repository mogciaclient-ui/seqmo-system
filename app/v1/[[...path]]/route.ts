import { updateRecord } from "../../../src/platform/repository";
import { monitoringSnapshot } from "../../../src/monitoring-snapshot";
import { internalMonitoringAllowed } from "../../../src/monitoring-policy";
import { externalUrl } from "../../../src/external-monitor";
import { receiptStatus } from "../../../src/monitoring-status";
import { audit, createProject, hashKey, projectFields, initialRules, statuses, store, transaction, type Project } from "../../../src/store";
import { BodyError, errorResponse, ingest, readJSON } from "../../../src/ingest";
import { authenticate, currentAccess, sameOrigin } from "../../../src/session";
import { AccessError, can, canProject, canOrganization, parseSystemGrants, isOperator, roles, type Capability, type Role } from "../../../src/access";
import { cloudMode, serviceRole } from "../../../src/cloud/config";
import { changeMember } from "../../../src/cloud/organizations";
import { firebaseAuth } from "../../../src/cloud/clients";
import { addProject, changeProject, setMonitoring, getProject, newKey } from "../../../src/cloud/projects";

export const runtime = "nodejs";
type Context = { params: Promise<{ path?: string[] }> };

async function requireAccess(request: Request, capability: Capability) {
  if (!await authenticate()) throw new AccessError(401, "unauthorized");
  const org = new URL(request.url).searchParams.get("org");
  if (cloudMode() && !org) throw new AccessError(400, "organization_required");
  const access = await currentAccess(org ?? undefined);
  if (!access || !can(access.role, capability)) throw new AccessError(403, "forbidden");
  return access;
}

function onError(error: unknown) {
  if (error instanceof AccessError) return errorResponse(error.code, error.status);
  if (error instanceof BodyError) return errorResponse(error.message, error.status);
  throw error;
}

export async function GET(request: Request, { params }: Context) {
  if (serviceRole() !== "dashboard") return errorResponse("not_found", 404);
  const [resource, id, operation, ...extra] = (await params).path ?? [];
  if (extra.length || resource !== "projects" || !id || !["ingestion-status", "monitoring-status"].includes(operation)) return errorResponse("not_found", 404);
  try {
    const access = await requireAccess(request, "read");
    if (!canProject(access, id, "read")) return errorResponse("not_found", 404);
    const project = cloudMode() ? await getProject(access.org, id) :
      store().prepare(`SELECT ${projectFields} FROM projects WHERE id=? AND org=?`).get(id, access.org) as Project | undefined;
    if (!project) return errorResponse("not_found", 404);
    if (operation === "monitoring-status") {
      return Response.json({ projectId: id, ...monitoringSnapshot(project) }, { headers: { "Cache-Control": "no-store" } });
    }
    const status = receiptStatus(project.last_seen);
    return Response.json({ projectId: id, lastReceivedAt: project.last_seen, lastHeartbeatAt: project.last_heartbeat ?? null, heartbeatStatus: receiptStatus(project.last_heartbeat ?? null), status }, { headers: { "Cache-Control": "no-store" } });
  } catch (error) { return onError(error); }
}

export async function POST(request: Request, { params }: Context) {
  const path = (await params).path ?? [];
  const [resource, id, operation, target, ...extra] = path;
  if (resource === "events" && !operation && (!id || id === "batch")) {
    const enabled = cloudMode() ? serviceRole() === "ingestion" : serviceRole() === "dashboard";
    return enabled ? ingest(request, id === "batch") : errorResponse("not_found", 404);
  }
  if (serviceRole() !== "dashboard" || extra.length || !(resource === "projects" || (resource === "members" && cloudMode() && path.length === 1))) {
    return errorResponse("not_found", 404);
  }
  if (!sameOrigin(request)) return errorResponse("unauthorized", 401);
  const capability = resource === "members" ? "members" : operation === "issues" || operation === "alerts" ? "respond" : "configure";
  try {
    const access = await requireAccess(request, capability);
    if (resource === "projects" ? id ? !canProject(access, id, capability) : !canOrganization(access, capability) : !canOrganization(access, capability)) throw new AccessError(403, "forbidden");
    if ((resource === "projects" && (!id || ["rotate-key", "revoke-key", "rules", "monitoring"].includes(operation))) && !isOperator(access)) {
      throw new AccessError(403, "technical_access_required");
    }
    let body: Record<string, unknown> = {};
    if (request.body) {
      const payload = await readJSON(request, resource === "members" ? 65_536 : 4096);
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) return errorResponse("invalid_json", 400);
      body = payload as Record<string, unknown>;
    }
    if (resource === "members") {
      const { email, uid, role } = body;
      if (typeof role !== "string" || (role !== "remove" && !roles.includes(role as Role))) return errorResponse("invalid_role", 400);
      let member = typeof uid === "string" ? uid : "";
      if (!member && typeof email === "string" && email.length < 321 && role !== "remove") {
        try {
          const user = await firebaseAuth().getUserByEmail(email.trim());
          if (user.disabled) return errorResponse("invalid_member", 400);
          member = user.uid;
        } catch (error) {
          if (["auth/user-not-found", "auth/invalid-email"].includes((error as { code?: string }).code ?? "")) return errorResponse("invalid_member", 400);
          throw error;
        }
      }
      let systemGrants;
      if (Object.hasOwn(body, "systemGrants")) {
        if (body.systemGrants === "all") systemGrants = "all" as const;
        else {
          systemGrants = parseSystemGrants(body.systemGrants);
          if (!systemGrants || !body.systemGrants || typeof body.systemGrants !== "object" || Array.isArray(body.systemGrants) || Object.keys(systemGrants).length !== Object.keys(body.systemGrants).length) return errorResponse("invalid_system_grants", 400);
        }
      }
      await changeMember(access.org, member, role === "remove" ? null : role as Role, access, { existingOnly: typeof uid === "string" && Boolean(uid), systemGrants });
      return Response.json({ ok: true });
    }

    const db = cloudMode() ? null : store();
    if (!id) {
      const { name, url, environment } = body;
      const mode = body.monitoringMode ?? "external";
      if (mode !== "external" && mode !== "total") return errorResponse("invalid_monitoring_mode", 400);
      if (typeof name !== "string" || !name.trim() || name.length > 80 || typeof url !== "string" || url.length > 240 ||
          typeof environment !== "string" || !["production", "staging", "development"].includes(environment)) return errorResponse("invalid_project", 400);
      const parsed = URL.parse(url);
      if (!parsed || !["https:", "http:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) {
        return errorResponse("invalid_url", 400);
      }
      const created = db ? createProject(db, access.org, access.name, name.trim(), parsed.href, environment, mode) :
        await addProject(access, name.trim(), parsed.href, environment, mode);
      await updateRecord(access, created.id, "config", "monitoring_features", "configure", true, "optional_features_defaulted", () => ({ settings: { protections: { enabled: false, paused: false }, replay: { enabled: false, paused: false } } }));
      return Response.json(created, { status: 201, headers: { "Cache-Control": "no-store" } });
    }
    if (db && !db.prepare("SELECT 1 FROM projects WHERE id=? AND org=?").get(id, access.org)) return errorResponse("not_found", 404);

    if (operation === "monitoring" && !target) {
      if (typeof body.enabled !== "boolean") return errorResponse("invalid_monitoring_config", 400);
      const project = db ? db.prepare(`SELECT ${projectFields} FROM projects WHERE id=? AND org=?`).get(id, access.org) as Project | undefined : await getProject(access.org, id);
      if (!project) return errorResponse("not_found", 404);
      if (body.enabled) { try { externalUrl(project.url); } catch { return errorResponse("https_public_url_required", 400); } }
      if (db) transaction(db, () => {
        db.prepare("UPDATE projects SET external_enabled=? WHERE id=?").run(Number(body.enabled), id);
        audit(db, id, body.enabled ? "external_monitoring_enabled" : "external_monitoring_disabled", id);
      });
      else await setMonitoring(access, id, body.enabled);
      return Response.json({ ok: true });
    }
    if ((operation === "rotate-key" || operation === "revoke-key") && !target) {
      const project = db ? db.prepare(`SELECT ${projectFields} FROM projects WHERE id=? AND org=?`).get(id, access.org) as Project | undefined : await getProject(access.org, id);
      if (!project) return errorResponse("not_found", 404);
      if (operation === "rotate-key" && !internalMonitoringAllowed(project)) return errorResponse("internal_monitoring_not_available", 403);
      const key = operation === "rotate-key" ? newKey() : null;
      const digest = key ? hashKey(key) : null;
      if (db) transaction(db, () => {
        db.prepare("UPDATE projects SET key_hash=? WHERE id=?").run(digest, id);
        audit(db, id, operation, id);
      });
      else await changeProject(access, id, { collection: "private", target: "ingest", fields: { keyHash: digest }, action: operation, capability });
      return Response.json({ key }, { headers: { "Cache-Control": "no-store" } });
    }
    if (operation === "issues" && target) {
      const { status, assignee } = body;
      if (!statuses.some(candidate => candidate === status) ||
          (assignee != null && (typeof assignee !== "string" || assignee.length > 80))) return errorResponse("invalid_issue_update", 400);
      const fields = { status: String(status), assignee: String(assignee ?? "").trim() || null };
      if (db) {
        const changed = transaction(db, () => {
          const result = db.prepare("UPDATE issues SET status=?,assignee=? WHERE project=? AND id=?").run(fields.status, fields.assignee, id, target);
          if (result.changes) audit(db, id, "issue_updated", target);
          return result.changes;
        });
        if (!changed) return errorResponse("not_found", 404);
      } else await changeProject(access, id, { collection: "issues", target, fields, action: "issue_updated", capability });
      return Response.json({ ok: true });
    }
    if (operation === "alerts" && target) {
      const now = new Date().toISOString();
      if (db) {
        const exists = db.prepare("SELECT read_at FROM alerts WHERE project=? AND id=?").get(id, target);
        if (!exists) return errorResponse("not_found", 404);
        if (!exists.read_at) transaction(db, () => {
          const result = db.prepare("UPDATE alerts SET read_at=? WHERE project=? AND id=? AND read_at IS NULL").run(now, id, target);
          if (result.changes) audit(db, id, "alert_acknowledged", target);
        });
      } else await changeProject(access, id, { collection: "alerts", target, fields: { read_at: now },
        action: "alert_acknowledged", onlyUnread: true, capability });
      return Response.json({ ok: true });
    }
    if (operation === "email-settings" && !target) {
      const recipient = typeof body.recipient === "string" ? body.recipient.trim() : null;
      if (recipient === null || recipient.length > 254 || (recipient && !/^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$/.test(recipient))) {
        return errorResponse("invalid_recipient", 400);
      }
      if (db) transaction(db, () => {
        const existing = db.prepare("SELECT recipient FROM email_settings WHERE project=?").get(id);
        if ((existing?.recipient ?? "") === recipient) return;
        db.prepare("UPDATE email_deliveries SET status='cancelled' WHERE project=? AND status='pending'").run(id);
        if (recipient) db.prepare(`INSERT INTO email_settings VALUES (?,?) ON CONFLICT(project) DO UPDATE SET recipient=excluded.recipient`).run(id, recipient);
        else db.prepare("DELETE FROM email_settings WHERE project=?").run(id);
        audit(db, id, "email_settings_updated", id);
      });
      else await changeProject(access, id, { collection: "settings", target: "email", fields: { recipient },
        action: "email_settings_updated", create: true, capability });
      return Response.json({ ok: true });
    }
    if (operation === "rules" && target) {
      if (!initialRules.some(rule => rule.id === target)) return errorResponse("not_found", 404);
      const { enabled, threshold } = body;
      if (typeof enabled !== "boolean" || typeof threshold !== "number" || !Number.isInteger(threshold) ||
          threshold < 1 || threshold > 500) return errorResponse("invalid_rule", 400);
      if (db) {
        const changed = transaction(db, () => {
          const result = db.prepare("UPDATE rules SET enabled=?,threshold=? WHERE project=? AND id=?").run(Number(enabled), threshold, id, target);
          if (result.changes) audit(db, id, "rule_updated", target);
          return result.changes;
        });
        if (!changed) return errorResponse("not_found", 404);
      } else await changeProject(access, id, { collection: "detectionRules", target, fields: { enabled, threshold },
        action: "rule_updated", create: true, capability });
      return Response.json({ ok: true });
    }
    return errorResponse("not_found", 404);
  } catch (error) { return onError(error); }
}
