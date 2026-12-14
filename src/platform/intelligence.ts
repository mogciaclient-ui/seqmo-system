import { observeFinding } from "./findings.ts";
import { XMLParser } from "fast-xml-parser";
import { z } from "zod";
import { randomUUID } from "node:crypto";
import {
  changeShared,
  sharedRecord,
  sharedRecords,
  type Shared,
} from "./shared.ts";
import {
  contentHash,
  allRecords,
  records,
  record,
  scopedProject,
  updateRecord,
} from "./repository.ts";
import { featureEnabled, matchVersion } from "./technologies.ts";
import {
  internalMonitoringAllowed,
  contractActive,
} from "../monitoring-policy.ts";
export const officialSources = {
  github_advisories: {
    name: "GitHub Security Advisories",
    url: "https://api.github.com/advisories?per_page=100&sort=updated&direction=asc",
    intervalMs: 600_000,
    format: "github",
  },
  php_lifecycle: {
    name: "PHP サポート期限（補助情報）",
    url: "https://endoflife.date/api/v1/products/php/",
    intervalMs: 86400000,
    format: "lifecycle_aux",
  },
  wordpress_lifecycle: {
    name: "WordPress サポート期限（補助情報）",
    url: "https://endoflife.date/api/v1/products/wordpress/",
    intervalMs: 86400000,
    format: "lifecycle_aux",
  },
  nginx_lifecycle: {
    name: "Nginx サポート期限（補助情報）",
    url: "https://endoflife.date/api/v1/products/nginx/",
    intervalMs: 86400000,
    format: "lifecycle_aux",
  },
  apache_lifecycle: {
    name: "Apache サポート期限（補助情報）",
    url: "https://endoflife.date/api/v1/products/apache-http-server/",
    intervalMs: 86400000,
    format: "lifecycle_aux",
  },
  node_lifecycle: {
    name: "Node.js 公式サポート期限",
    url: "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json",
    intervalMs: 86_400_000,
    format: "node",
  },
  cloudflare_status: {
    name: "Cloudflare 障害・復旧",
    url: "https://www.cloudflarestatus.com/api/v2/incidents.json",
    intervalMs: 300_000,
    format: "status",
  },
  vercel_status: {
    name: "Vercel 障害・復旧",
    url: "https://www.vercel-status.com/api/v2/incidents.json",
    intervalMs: 300_000,
    format: "status",
  },
  supabase_status: {
    name: "Supabase 障害・復旧",
    url: "https://status.supabase.com/api/v2/incidents.json",
    intervalMs: 300_000,
    format: "status",
  },
  googlecloud_status: {
    name: "Google Cloud 障害・復旧",
    url: "https://status.cloud.google.com/incidents.json",
    intervalMs: 300_000,
    format: "google",
  },
  firebase_status: {
    name: "Firebase 障害・復旧",
    url: "https://status.firebase.google.com/incidents.json",
    intervalMs: 300_000,
    format: "google",
  },
  openai_status: {
    name: "OpenAI 障害・復旧",
    url: "https://status.openai.com/feed.rss",
    intervalMs: 300_000,
    format: "rss",
  },
  next_releases: {
    name: "Next.js 重要リリース",
    url: "https://api.github.com/repos/vercel/next.js/releases?per_page=30",
    intervalMs: 3600000,
    format: "releases",
  },
  react_releases: {
    name: "React 重要リリース",
    url: "https://api.github.com/repos/facebook/react/releases?per_page=30",
    intervalMs: 3600000,
    format: "releases",
  },
  node_releases: {
    name: "Node.js セキュリティリリース",
    url: "https://api.github.com/repos/nodejs/node/releases?per_page=30",
    intervalMs: 3600000,
    format: "releases",
  },
  typescript_releases: {
    name: "TypeScript 重要リリース",
    url: "https://api.github.com/repos/microsoft/TypeScript/releases?per_page=30",
    intervalMs: 3600000,
    format: "releases",
  },
  github_status: {
    name: "GitHub サービス障害",
    url: "https://www.githubstatus.com/api/v2/incidents.json",
    intervalMs: 300_000,
    format: "status",
  },
} as const;
export type SourceId = keyof typeof officialSources;
export async function officialSourceStates() {
  return (
    await Promise.all(
      (Object.keys(officialSources) as SourceId[]).map((id) =>
        sharedRecord("sources", id),
      ),
    )
  ).filter((value): value is Shared => !!value);
}
const advisorySchema = z.object({
  ghsa_id: z.string().regex(/^GHSA-[\w-]+$/),
  cve_id: z.string().nullable().optional(),
  summary: z.string().max(10000),
  severity: z.enum(["unknown", "low", "medium", "high", "critical"]),
  published_at: z.string().datetime(),
  updated_at: z.string().datetime(),
  withdrawn_at: z.string().nullable().optional(),
  html_url: z.string().url(),
  vulnerabilities: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string() }),
        vulnerable_version_range: z.string(),
      }),
    )
    .max(500),
});
export async function boundedText(
  response: Response,
  maxBytes = 2_000_000,
): Promise<string> {
  if (
    !response.body ||
    Number(response.headers.get("content-length")) > maxBytes
  )
    throw new Error("source_response_too_large");
  const reader = response.body.getReader();
  let bytes = 0;
  const parts: Uint8Array[] = [];
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.length;
      if (bytes > maxBytes) {
        await reader.cancel();
        throw new Error("source_response_too_large");
      }
      parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(parts).toString("utf8");
}
export async function boundedJSON(
  response: Response,
  maxBytes = 2_000_000,
): Promise<unknown> {
  return JSON.parse(await boundedText(response, maxBytes));
}
export async function saveAdvisory(
  input: unknown,
  source: SourceId = "github_advisories",
) {
  const item = advisorySchema.parse(input);
  // GHSA is stable and CVE is kept as a lookup alias, never a separate customer finding.
  const knownAlias =
    (await sharedRecord("aliases", item.ghsa_id)) ??
    (item.cve_id ? await sharedRecord("aliases", item.cve_id) : undefined);
  const id = String(knownAlias?.advisoryId ?? item.ghsa_id);
  const value = await changeShared("advisories", id, (previous) => ({
    ...previous,
    source,
    aliases: [id, ...(item.cve_id ? [item.cve_id] : [])],
    title: item.summary,
    severity: item.severity,
    publishedAt: item.published_at,
    modifiedAt: item.updated_at,
    acquiredAt: new Date().toISOString(),
    withdrawn: !!item.withdrawn_at,
    url: item.html_url,
    affected: item.vulnerabilities.map((v) => ({
      product: v.package.name,
      ecosystem: v.package.ecosystem,
      range: v.vulnerable_version_range,
    })),
    evidenceHash: contentHash(item),
  }));
  for (const alias of value.aliases as string[])
    if (/^[\w-]{1,100}$/.test(alias))
      await changeShared("aliases", alias, () => ({ advisoryId: id }));
  return value;
}
export async function pollOfficialSource(
  id: SourceId,
  fetcher: typeof fetch = fetch,
  now = Date.now(),
) {
  const source = officialSources[id],
    token = randomUUID();
  let claimed = false;
  const state = await changeShared("sources", id, (previous) => {
    claimed = false;
    if (
      previous?.enabled === false ||
      Number(previous?.leaseUntil ?? 0) > now ||
      Number(previous?.nextAttempt ?? 0) > now
    )
      return previous ?? {};
    claimed = true;
    return {
      ...previous,
      enabled: previous?.enabled ?? true,
      leaseToken: token,
      leaseUntil: now + 90_000,
      attemptedAt: new Date(now).toISOString(),
    };
  });
  if (!claimed) return;
  let nextAttempt = now + source.intervalMs;
  try {
    const url = new URL(
      typeof state.cursor === "string" ? state.cursor : source.url,
    );
    if (
      url.origin !== new URL(source.url).origin ||
      url.pathname !== new URL(source.url).pathname
    )
      throw new Error("invalid_source_cursor");
    if (source.format === "github" && !state.cursor)
      url.searchParams.set(
        "modified",
        ">=" +
          String(
            state.watermark ?? new Date(now - 30 * 86400000).toISOString(),
          ).slice(0, 10),
      );
    const response = await fetcher(url.href, {
      headers: {
        accept:
          url.hostname === "api.github.com"
            ? "application/vnd.github+json"
            : "application/json",
        ...(url.hostname === "api.github.com"
          ? { "x-github-api-version": "2026-03-10" }
          : {}),
        "user-agent": "seQmo-Monitor/2.0 (MOGCIA security monitoring)",
        ...(state.etag && !state.cursor
          ? { "if-none-match": String(state.etag) }
          : {}),
      },
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
    });
    if (response.status === 429 || response.status === 403) {
      const retry = Number(response.headers.get("retry-after"));
      const reset = Number(response.headers.get("x-ratelimit-reset")) * 1000;
      nextAttempt = Math.max(
        nextAttempt,
        now + (Number.isFinite(retry) ? Math.min(retry, 86400) * 1000 : 0),
        Number.isFinite(reset) ? reset : 0,
      );
      throw new Error("source_rate_limited");
    }
    if (response.status !== 304 && !response.ok)
      throw Object.assign(new Error("source_http_failed"), {
        status: response.status,
      });
    let cursor: string | null = null,
      watermark = String(
        state.watermark ?? new Date(now - 30 * 86400000).toISOString(),
      );
    if (response.status !== 304) {
      let body: unknown;
      if (source.format === "rss") {
        const xml = await boundedText(response);
        if (/<!DOCTYPE|<!ENTITY/i.test(xml))
          throw new Error("unsupported_xml_entities");
        body = new XMLParser({
          processEntities: false,
          ignoreAttributes: true,
          isArray: (name) => name === "item",
        }).parse(xml);
      } else body = await boundedJSON(response);
      if (source.format === "github") {
        const items = z.array(advisorySchema).max(100).parse(body);
        for (const item of items) {
          await saveAdvisory(item);
          if (item.updated_at > watermark) watermark = item.updated_at;
        }
        const next = response.headers
          .get("link")
          ?.match(/<([^>]+)>; rel="next"/)?.[1];
        if (next) {
          const parsed = new URL(next);
          if (parsed.origin !== url.origin || parsed.pathname !== url.pathname)
            throw new Error("invalid_pagination");
          cursor = parsed.href;
        }
      } else if (source.format === "node") {
        const cycles = z
          .record(
            z.string().regex(/^v\d+(?:\.\d+)?$/),
            z
              .object({ start: z.string().date(), end: z.string().date() })
              .passthrough(),
          )
          .parse(body);
        for (const [cycle, dates] of Object.entries(cycles))
          await changeShared(
            "lifecycle",
            "node-" + cycle.replaceAll(".", "-"),
            () => ({
              product: "node",
              cycle,
              supportEndsAt: dates.end,
              source: id,
              official: true,
              url: source.url,
              acquiredAt: new Date(now).toISOString(),
            }),
          );
      } else if (source.format === "lifecycle_aux") {
        const data = z
          .object({
            result: z.object({
              name: z.string(),
              releases: z
                .array(
                  z.object({
                    name: z.string(),
                    isEol: z.boolean(),
                    eolFrom: z.string().nullable().optional(),
                    isMaintained: z.boolean().nullable().optional(),
                  }),
                )
                .max(200),
            }),
          })
          .parse(body).result;
        for (const release of data.releases)
          await changeShared(
            "lifecycle",
            contentHash([data.name, release.name]).slice(0, 40),
            () => ({
              product: data.name,
              cycle: release.name,
              supportEndsAt: release.eolFrom ?? null,
              ended: release.isEol,
              official: false,
              source: id,
              url: source.url,
              acquiredAt: new Date(now).toISOString(),
            }),
          );
      } else if (source.format === "releases") {
        const entries = z
          .array(
            z.object({
              id: z.number(),
              tag_name: z.string(),
              name: z.string().nullable().optional(),
              body: z.string().nullable().optional(),
              published_at: z.string().nullable().optional(),
              html_url: z.string().url(),
              prerelease: z.boolean(),
              draft: z.boolean(),
            }),
          )
          .max(30)
          .parse(body);
        for (const entry of entries)
          if (
            !entry.prerelease &&
            !entry.draft &&
            /security|vulnerab|CVE-|GHSA-|deprecat|breaking change|end.of.life/i.test(
              (entry.body ?? "") + " " + (entry.name ?? ""),
            )
          )
            await changeShared("service_status", id + "-" + entry.id, () => ({
              source: id,
              product: id.replace("_releases", ""),
              title: entry.name ?? entry.tag_name,
              status: "important_release",
              severity: "medium",
              publishedAt: entry.published_at,
              modifiedAt: entry.published_at,
              acquiredAt: new Date(now).toISOString(),
              url: entry.html_url,
              conditions:
                "リリース情報の分類。利用構成への影響と更新内容の確認が必要です。",
            }));
      } else if (source.format === "google") {
        const entries = z
          .array(
            z.object({
              id: z.string(),
              external_desc: z.string().max(10000),
              begin: z.string(),
              modified: z.string(),
              end: z.string().nullable().optional(),
              severity: z.string().optional(),
              uri: z.string(),
            }),
          )
          .max(500)
          .parse(body);
        for (const entry of entries)
          await changeShared("service_status", id + "-" + entry.id, () => ({
            source: id,
            product: id.replace("_status", ""),
            title: entry.external_desc,
            status: entry.end ? "resolved" : "investigating",
            severity: entry.severity === "high" ? "high" : "medium",
            publishedAt: entry.begin,
            modifiedAt: entry.modified,
            acquiredAt: new Date(now).toISOString(),
            url: new URL(entry.uri, new URL(source.url).origin).href,
          }));
      } else if (source.format === "rss") {
        const entries = z
          .object({
            rss: z.object({
              channel: z.object({
                item: z
                  .array(
                    z.object({
                      title: z.string(),
                      link: z.string().url(),
                      pubDate: z.string(),
                    }),
                  )
                  .default([]),
              }),
            }),
          })
          .parse(body).rss.channel.item;
        for (const entry of entries.slice(0, 100)) {
          if (!Number.isFinite(Date.parse(entry.pubDate))) continue;
          await changeShared(
            "service_status",
            id + "-" + contentHash(entry.link).slice(0, 32),
            (previous) => ({
              ...previous,
              source: id,
              product: "openai",
              title: entry.title,
              status: "conditions_required",
              severity: "medium",
              publishedAt: new Date(entry.pubDate).toISOString(),
              modifiedAt: new Date(entry.pubDate).toISOString(),
              acquiredAt: new Date(now).toISOString(),
              url: entry.link,
              conditions:
                "障害・復旧の最新状況と自社利用機能への影響を公式ページで確認してください。",
            }),
          );
        }
      } else {
        const data = z
          .object({
            incidents: z
              .array(
                z.object({
                  id: z.string().regex(/^[\w-]+$/),
                  name: z.string().max(2000),
                  status: z.string().max(60),
                  impact: z.string().max(60),
                  created_at: z.string().datetime(),
                  updated_at: z.string().datetime(),
                  shortlink: z.string().url().optional(),
                }),
              )
              .max(100),
          })
          .parse(body);
        for (const incident of data.incidents)
          await changeShared("service_status", id + "-" + incident.id, () => ({
            source: id,
            product: id.replace("_status", ""),
            title: incident.name,
            status: incident.status,
            severity: ["critical", "major"].includes(incident.impact)
              ? "high"
              : "medium",
            publishedAt: incident.created_at,
            modifiedAt: incident.updated_at,
            acquiredAt: new Date(now).toISOString(),
            url: incident.shortlink ?? "https://www.githubstatus.com",
          }));
      }
    }
    await changeShared("sources", id, (previous) =>
      previous?.leaseToken !== token
        ? (previous ?? {})
        : {
            ...previous,
            status: cursor ? "partial" : "monitoring",
            failures: 0,
            lastSuccessAt: new Date(now).toISOString(),
            nextAttempt: cursor ? now + 60_000 : nextAttempt,
            leaseUntil: 0,
            cursor,
            watermark,
            etag:
              source.format === "github"
                ? null
                : (response.headers.get("etag") ?? state.etag ?? null),
            error: null,
          },
    );
  } catch (error) {
    await changeShared("sources", id, (previous) =>
      previous?.leaseToken !== token
        ? (previous ?? {})
        : {
            ...previous,
            status: "connection_error",
            httpStatus:
              error && typeof error === "object" && "status" in error
                ? error.status
                : null,
            failures: Number(previous.failures ?? 0) + 1,
            error:
              error instanceof Error && /^[a-z_]+$/.test(error.message)
                ? error.message
                : error instanceof TypeError
                  ? "source_network_failed"
                  : "source_invalid_response",
            nextAttempt: Math.max(
              nextAttempt,
              now +
                Math.min(
                  3600000,
                  60000 * 2 ** Math.min(6, Number(previous.failures ?? 0)),
                ),
            ),
            leaseUntil: 0,
          },
    );
  }
}
export async function collectOfficialInformation(
  fetcher: typeof fetch = fetch,
) {
  if (process.env.SEQMO_OFFICIAL_MONITORING !== "true") return;
  const ids = Object.keys(officialSources) as SourceId[];
  for (let offset = 0; offset < ids.length; offset += 3)
    await Promise.all(
      ids
        .slice(offset, offset + 3)
        .map((id) => pollOfficialSource(id, fetcher)),
    );
}
export async function evaluateSystemIntelligence(pid: string) {
  const system = { system: true } as const,
    project = await scopedProject(system, pid);
  if (
    !contractActive(project) ||
    !(await featureEnabled(system, pid, "official"))
  )
    return;
  const inventory = await record(system, pid, "integrations", "dependencies");
  if (
    internalMonitoringAllowed(project) &&
    (await featureEnabled(system, pid, "dependencies")) &&
    inventory?.status &&
    Array.isArray(inventory.packages)
  ) {
    const { saveTechnology } = await import("./technologies.ts");
    for (const dependency of (
      inventory.packages as { name: string; version: string }[]
    ).slice(0, 100)) {
      const technologyId = contentHash([
        dependency.name,
        "npm",
        project.environment,
        "sdk",
      ]).slice(0, 40);
      const previous = await record(system, pid, "technologies", technologyId);
      if (
        previous?.technologyVersion !== dependency.version ||
        previous?.retiredAt
      )
        await saveTechnology(system, pid, {
          id: technologyId,
          name: dependency.name,
          product: dependency.name,
          version: dependency.version,
          category: "package",
          ecosystem: "npm",
          environment: project.environment,
          source: "sdk",
          confidence: "confirmed",
          sourceReference: "dependency_inventory",
        });
    }
  }
  const allTechnologies = await allRecords(system, pid, "technologies");
  const technologies = allTechnologies.filter((row) => !row.retiredAt);
  if (
    internalMonitoringAllowed(project) &&
    inventory?.complete === true &&
    inventory.deployment &&
    Array.isArray(inventory.packages)
  ) {
    const current = new Set(
      (inventory.packages as { name: string }[]).map((row) => row.name),
    );
    for (const old of technologies.filter(
      (row) => row.source === "sdk" && !current.has(String(row.product)),
    )) {
      await updateRecord(
        system,
        pid,
        "technologies",
        old.id,
        "read",
        true,
        "technology_no_longer_in_inventory",
        (previous) => ({
          ...previous,
          retiredAt: new Date().toISOString(),
          retirementReason: "SDK構成の最新登録で未観測",
        }),
      );
      for (const impact of (await allRecords(system, pid, "impacts")).filter(
        (row) => row.technologyId === old.id && row.status !== "not_affected",
      )) {
        const evidence = contentHash([inventory.id, inventory.version, old.id]);
        await updateRecord(
          system,
          pid,
          "impacts",
          impact.id,
          "read",
          true,
          "impact_technology_retired",
          (previous) => ({
            ...previous,
            status: "not_affected",
            retirementEvidence: evidence,
          }),
        );
        await observeFinding(
          pid,
          {
            key: "impact:" + impact.id,
            title: String(impact.title),
            category: "vulnerability",
            severity: String(impact.severity),
            confidence: "confirmed",
            evidenceIds: [
              "inventory:" + inventory.id + ":" + inventory.version,
            ],
            recommendation:
              "対象構成からの除去と本番デプロイの対応を保守担当者が確認してください。",
          },
          false,
          evidence,
        );
      }
    }
  }
  if (process.env.SEQMO_OFFICIAL_MONITORING === "true") {
    let requests = 0;
    for (const tech of technologies)
      if (typeof tech.technologyVersion === "string" && requests < 2) {
        const id =
            "osv-" +
            contentHash([
              tech.product,
              tech.technologyVersion,
              tech.ecosystem,
            ]).slice(0, 40),
          state = await sharedRecord("sources", id);
        if (
          (!state || Number(state.nextAttempt ?? 0) <= Date.now()) &&
          ["npm", "composer"].includes(String(tech.ecosystem))
        ) {
          requests++;
          await collectPackageAdvisories(
            String(tech.product),
            tech.technologyVersion,
            String(tech.ecosystem),
          );
        }
      }
    const states = await officialSourceStates();
    const failed = states.filter((row) => row.status === "connection_error");
    await observeFinding(
      pid,
      {
        key: "official-source-connection",
        title: "公式情報を取得できない情報源があります",
        category: "monitoring",
        severity: "high",
        confidence: "confirmed",
        evidenceIds: failed.map((row) => "source:" + row.id),
        recommendation:
          "公式情報の接続状態と取得履歴を確認してください。未取得期間を正常として扱わないでください。",
      },
      failed.length > 0,
      contentHash(states.map((row) => [row.id, row.status, row.lastSuccessAt])),
    );
  }
  const [advisories, lifecycle, outages] = await Promise.all([
    sharedRecords("advisories", 10000),
    sharedRecords("lifecycle"),
    sharedRecords("service_status"),
  ]);
  const priorImpacts = await allRecords(system, pid, "impacts");
  if (advisories.length >= 10000)
    throw new Error("intelligence_capacity_exceeded");
  for (const tech of technologies.filter(
    (row) =>
      row.source !== "sdk" ||
      inventory?.complete !== true ||
      !inventory.deployment ||
      !Array.isArray(inventory?.packages) ||
      (inventory!.packages as { name: string }[]).some(
        (item) => item.name === row.product,
      ),
  )) {
    const osv =
      typeof tech.technologyVersion === "string"
        ? await sharedRecord(
            "sources",
            "osv-" +
              contentHash([
                tech.product,
                tech.technologyVersion,
                tech.ecosystem,
              ]).slice(0, 40),
          )
        : undefined;
    for (const advisory of advisories) {
      const affected = (
        advisory.affected as {
          product: string;
          ecosystem: string;
          range: string;
        }[]
      ).filter(
        (a) => a.product === tech.product && a.ecosystem === tech.ecosystem,
      );
      const osvMatch =
        Array.isArray(osv?.matches) && osv.matches.includes(advisory.id);
      const prior = priorImpacts.find(
        (row) => row.technologyId === tech.id && row.advisoryId === advisory.id,
      );
      if (!affected.length && !osvMatch && !prior) continue;
      const statuses = affected.map((a) =>
        matchVersion(
          tech.technologyVersion as string | null,
          a.range,
          a.ecosystem,
          tech.confidence !== "confirmed",
        ),
      );
      const status = advisory.withdrawn
        ? "not_affected"
        : !affected.length && !osvMatch
          ? osv?.status === "monitoring" &&
            Date.now() - Date.parse(String(osv.lastSuccessAt)) < 2 * 86400000
            ? "not_affected"
            : "conditions_required"
          : osvMatch
            ? tech.confidence === "confirmed"
              ? "affected"
              : "possible"
            : ([
                "affected",
                "possible",
                "version_unknown",
                "conditions_required",
              ].find((s) =>
                statuses.includes(s as (typeof statuses)[number]),
              ) ?? "not_affected");
      const id = contentHash([tech.id, advisory.id]).slice(0, 40);
      const previous = await record(system, pid, "impacts", id);
      const evidenceHash = contentHash([
        tech.technologyVersion,
        tech.confidence,
        advisory.evidenceHash,
        status,
      ]);
      await observeFinding(
        pid,
        {
          key: "impact:" + id,
          title: String(advisory.title),
          category: "vulnerability",
          severity: String(advisory.severity),
          confidence:
            tech.confidence === "confirmed" ? "confirmed" : "estimated",
          evidenceIds: ["impact:" + id],
          recommendation:
            "対象バージョン・公式情報の利用条件・修正版を確認してください。",
        },
        !["not_affected", "resolved"].includes(status),
        evidenceHash,
      );
      if (previous?.evidenceHash === evidenceHash) continue;
      await updateRecord(
        system,
        pid,
        "impacts",
        id,
        "read",
        true,
        "advisory_impact_evaluated",
        () => ({
          technologyId: tech.id,
          advisoryId: advisory.id,
          status,
          severity: advisory.severity,
          title: advisory.title,
          sourceUrl: advisory.url,
          publishedAt: advisory.publishedAt,
          acquiredAt: advisory.acquiredAt,
          assessedAt: new Date().toISOString(),
          evidenceHash,
          rationale:
            "登録製品・エコシステム・バージョン範囲による照合。該当は悪用可能性の実証ではありません。",
          recommendation:
            "公式情報の利用条件と修正版を保守担当者が確認してください。",
        }),
      );
    }
    if (tech.product === "node" && typeof tech.technologyVersion === "string") {
      const cycle = tech.technologyVersion.match(/^(\d+)\./)?.[1],
        entry = lifecycle.find((row) => row.cycle === "v" + cycle);
      if (entry) {
        const ended =
          Date.parse(String(entry.supportEndsAt) + "T23:59:59Z") < Date.now();
        const id = "lifecycle-" + tech.id;
        const status = ended
          ? "affected"
          : Date.parse(String(entry.supportEndsAt)) - Date.now() < 90 * 86400000
            ? "possible"
            : "not_affected";
        const old = await record(system, pid, "impacts", id);
        if (
          old?.status !== status ||
          old?.supportEndsAt !== entry.supportEndsAt
        )
          await updateRecord(
            system,
            pid,
            "impacts",
            id,
            "read",
            true,
            "lifecycle_evaluated",
            () => ({
              technologyId: tech.id,
              status,
              category: "eol",
              title: "Node.js サポート期限",
              severity: ended ? "high" : "medium",
              supportEndsAt: entry.supportEndsAt,
              sourceUrl: entry.url,
              assessedAt: new Date().toISOString(),
              recommendation:
                "サポート対象バージョンへの更新計画を確認してください。",
            }),
          );
      }
    }
    if (tech.product !== "node") {
      const cycle =
        typeof tech.technologyVersion === "string"
          ? tech.technologyVersion.match(/^(\d+\.\d+)/)?.[1]
          : null;
      const entry = lifecycle.find(
        (row) => row.product === tech.product && row.cycle === cycle,
      );
      if (
        entry &&
        (entry.ended === true ||
          (typeof entry.supportEndsAt === "string" &&
            Date.parse(entry.supportEndsAt) - Date.now() < 90 * 86400000))
      ) {
        const id = "lifecycle-" + tech.id,
          old = await record(system, pid, "impacts", id);
        if (
          old?.supportEndsAt !== entry.supportEndsAt ||
          old?.technologyVersion !== tech.technologyVersion
        )
          await updateRecord(
            system,
            pid,
            "impacts",
            id,
            "read",
            true,
            "auxiliary_lifecycle_review_needed",
            () => ({
              technologyId: tech.id,
              technologyVersion: tech.technologyVersion,
              status: "conditions_required",
              category: "eol",
              title: `${String(tech.name)} のサポート状況の確認`,
              severity: "medium",
              supportEndsAt: entry.supportEndsAt,
              sourceUrl: entry.url,
              sourceAuthority: "auxiliary",
              recommendation:
                "補助情報による候補です。製品公式の方針・提供元の延長サポート・実構成を確認して判断してください。",
            }),
          );
      }
    }
    for (const outage of outages.filter(
      (row) => row.product === tech.product,
    )) {
      const id = "service-" + contentHash(outage.id).slice(0, 32),
        old = await record(system, pid, "impacts", id),
        status = ["resolved", "postmortem"].includes(String(outage.status))
          ? "not_affected"
          : "conditions_required";
      if (old?.sourceModifiedAt !== outage.modifiedAt)
        await updateRecord(
          system,
          pid,
          "impacts",
          id,
          "read",
          true,
          "service_incident_matched",
          () => ({
            status,
            category: String(outage.source).endsWith("_releases")
              ? "maintenance"
              : "service",
            title: outage.title,
            severity: outage.severity,
            sourceUrl: outage.url,
            sourceModifiedAt: outage.modifiedAt,
            recommendation:
              "利用リージョン・機能と実際の影響を確認してください。",
          }),
        );
    }
  }
}

/** Package/version lookups are cached globally, not per customer. OSV ranges are evaluated by OSV's deterministic matcher. */
export async function collectPackageAdvisories(
  product: string,
  version: string,
  ecosystem: string,
  fetcher: typeof fetch = fetch,
  now = Date.now(),
) {
  if (!["npm", "composer"].includes(ecosystem) || !version) return;
  const id = "osv-" + contentHash([product, version, ecosystem]).slice(0, 40),
    token = randomUUID();
  let claimed = false;
  const state = await changeShared("sources", id, (previous) => {
    claimed = false;
    if (
      Number(previous?.nextAttempt ?? 0) > now ||
      Number(previous?.leaseUntil ?? 0) > now
    )
      return previous ?? {};
    claimed = true;
    return {
      ...previous,
      product,
      packageVersion: version,
      ecosystem,
      leaseToken: token,
      leaseUntil: now + 60_000,
    };
  });
  if (!claimed) return;
  try {
    const response = await fetcher("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        package: {
          name: product,
          ecosystem: ecosystem === "composer" ? "Packagist" : "npm",
        },
        version,
        ...(state.pageToken ? { page_token: state.pageToken } : {}),
      }),
      redirect: "error",
      signal: AbortSignal.timeout(20000),
    });
    if (!response.ok) throw new Error("osv_http_failed");
    const body = z
      .object({
        vulns: z
          .array(
            z.object({
              id: z.string().regex(/^[\w-]{1,100}$/),
              aliases: z.array(z.string()).default([]),
              summary: z.string().max(10000).optional(),
              published: z.string().optional(),
              modified: z.string().optional(),
              withdrawn: z.string().optional(),
              database_specific: z
                .object({ severity: z.string().optional() })
                .passthrough()
                .optional(),
            }),
          )
          .max(1000)
          .optional(),
        next_page_token: z.string().max(5000).optional(),
      })
      .parse(await boundedJSON(response));
    const matches = new Set<string>(
      Array.isArray(state.pendingMatches)
        ? (state.pendingMatches as string[])
        : [],
    );
    for (const vuln of body.vulns ?? []) {
      const aliases = [...new Set([vuln.id, ...vuln.aliases])].filter((alias) =>
        /^[\w-]{1,100}$/.test(alias),
      );
      const known = await Promise.all(
        aliases.map((alias) => sharedRecord("aliases", alias)),
      );
      const canonical = String(
        known.find((row) => row?.advisoryId)?.advisoryId ??
          aliases.find((a) => a.startsWith("GHSA-")) ??
          vuln.id,
      );
      await changeShared("advisories", canonical, (previous) => ({
        ...previous,
        title: previous?.title ?? vuln.summary ?? vuln.id,
        severity:
          previous?.severity ??
          String(vuln.database_specific?.severity ?? "unknown").toLowerCase(),
        aliases: [
          ...new Set([...((previous?.aliases as string[]) ?? []), ...aliases]),
        ],
        source: previous?.source ?? "osv",
        url: previous?.url ?? `https://osv.dev/vulnerability/${vuln.id}`,
        acquiredAt: new Date(now).toISOString(),
        publishedAt: previous?.publishedAt ?? vuln.published ?? null,
        modifiedAt: vuln.modified ?? null,
        withdrawn: !!vuln.withdrawn,
        affected: previous?.affected ?? [],
        evidenceHash: contentHash(vuln),
      }));
      for (const alias of aliases)
        await changeShared("aliases", alias, () => ({ advisoryId: canonical }));
      if (!vuln.withdrawn) matches.add(canonical);
    }
    await changeShared("sources", id, (previous) =>
      previous?.leaseToken !== token
        ? (previous ?? {})
        : {
            ...previous,
            leaseUntil: 0,
            status: body.next_page_token ? "partial" : "monitoring",
            pageToken: body.next_page_token ?? null,
            nextAttempt: now + (body.next_page_token ? 60000 : 86400000),
            lastSuccessAt: new Date(now).toISOString(),
            pendingMatches: body.next_page_token ? [...matches] : [],
            matches: body.next_page_token
              ? (previous?.matches ?? [])
              : [...matches],
            error: null,
          },
    );
  } catch {
    await changeShared("sources", id, (previous) =>
      previous?.leaseToken !== token
        ? (previous ?? {})
        : {
            ...previous,
            status: "connection_error",
            leaseUntil: 0,
            nextAttempt: now + 900000,
            error: "osv_collection_failed",
          },
    );
  }
}
