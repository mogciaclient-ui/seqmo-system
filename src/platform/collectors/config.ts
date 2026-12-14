import { z } from "zod";
import { googleAuth } from "../../cloud/vercel-auth.ts";
import { AccessError } from "../../access.ts";
import { cloudMode, required } from "../../cloud/config.ts";
import {
  scopedProject,
  updateRecord,
  contentHash,
  type Principal,
} from "../repository.ts";
import { requireFeature } from "../technologies.ts";
export const providers = ["gcp", "supabase", "vercel", "github"] as const;
export type Provider = (typeof providers)[number];
const identifier = z.string().regex(/^[\w.-]{1,100}$/);
export const bindingSchema = z
  .object({
    organizationId: identifier,
    projectId: identifier,
    provider: z.enum(providers),
    targetId: z.string().regex(/^[\w./()-]{1,160}$/),
    secretRef: z
      .string()
      .regex(/^(SEQMO_CONNECTOR_[A-Z0-9_]{1,80}|seqmo-connector-[\w-]{1,80})$/)
      .optional(),
    resources: z
      .object({
        buckets: z
          .array(z.string().regex(/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/))
          .max(10)
          .default([]),
        runServices: z
          .array(
            z
              .string()
              .regex(/^projects\/[\w-]+\/locations\/[\w-]+\/services\/[\w-]+$/),
          )
          .max(10)
          .default([]),
        databases: z
          .array(z.string().regex(/^(\(default\)|[\w-]{1,63})$/))
          .max(5)
          .default([]),
        backupLocation: z
          .string()
          .regex(/^[a-z0-9-]{1,60}$/)
          .default("-"),
        firebaseRules: z.boolean().default(false),
        teamId: identifier.optional(),
        expectedPublic: z.array(z.string().max(240)).max(20).default([]),
      })
      .default({
        buckets: [],
        runServices: [],
        databases: [],
        backupLocation: "-",
        firebaseRules: false,
        expectedPublic: [],
      }),
  })
  .strict();
export type Binding = z.infer<typeof bindingSchema>;
export function collectorBindings() {
  return z
    .array(bindingSchema)
    .max(200)
    .parse(JSON.parse(process.env.SEQMO_COLLECTOR_BINDINGS ?? "[]"));
}
export function bindingFor(
  org: string,
  pid: string,
  provider: Provider,
  targetId: string,
): Binding {
  const result = collectorBindings().filter(
    (binding) =>
      binding.organizationId === org &&
      binding.projectId === pid &&
      binding.provider === provider &&
      binding.targetId === targetId,
  );
  if (result.length !== 1)
    throw new AccessError(403, "collector_target_not_provisioned");
  const binding = result[0];
  if (
    provider === "gcp" &&
    (!/^[a-z][a-z0-9-]{4,61}[a-z0-9]$/.test(targetId) ||
      binding.resources.runServices.some(
        (name) => !name.startsWith(`projects/${targetId}/`),
      ))
  )
    throw new AccessError(400, "invalid_gcp_resource_scope");
  if (provider === "github" && !/^[\w.-]+\/[\w.-]+$/.test(targetId))
    throw new AccessError(400, "invalid_repository");
  if (
    ["supabase", "vercel"].includes(provider) &&
    !/^[\w-]{1,100}$/.test(targetId)
  )
    throw new AccessError(400, "invalid_cloud_target");
  return binding;
}
export const collectorConfigSchema = z
  .object({
    provider: z.enum(providers),
    targetId: z.string().max(160),
    enabled: z.boolean(),
    intervalMinutes: z.number().int().min(15).max(1440).default(60),
    permissionReference: z.string().trim().min(1).max(300),
  })
  .strict();
export async function configureCollector(
  principal: Principal,
  pid: string,
  input: unknown,
) {
  const data = collectorConfigSchema.parse(input),
    project = await scopedProject(principal, pid, "configure", true);
  await requireFeature(
    principal,
    pid,
    data.provider === "github" ? "source" : "cloud",
  );
  bindingFor(project.org, pid, data.provider, data.targetId);
  const id =
    "collector-" + contentHash([data.provider, data.targetId]).slice(0, 24);
  return updateRecord(
    principal,
    pid,
    "integrations",
    id,
    "configure",
    true,
    "collector_configured",
    (previous) => ({
      ...previous,
      ...data,
      collectorProvider: data.provider,
      feature: data.provider === "github" ? "source" : "cloud",
      status: data.enabled ? "waiting" : "paused",
      lastAttempt: 0,
      leaseUntil: 0,
      leaseToken: null,
    }),
  );
}
export async function collectorCredential(binding: Binding): Promise<string> {
  if (binding.provider === "gcp") {
    if (!cloudMode() && process.env.SEQMO_ALLOW_LOCAL_ADC !== "true")
      throw new AccessError(503, "local_adc_disabled");
    const auth = googleAuth(["https://www.googleapis.com/auth/cloud-platform.read-only"]);
    const token = await (await auth.getClient()).getAccessToken();
    if (!token.token)
      throw new AccessError(503, "collector_credential_unavailable");
    return token.token;
  }
  if (!binding.secretRef)
    throw new AccessError(503, "collector_credential_unavailable");
  if (!cloudMode()) {
    if (!/^SEQMO_CONNECTOR_[A-Z0-9_]+$/.test(binding.secretRef))
      throw new AccessError(503, "invalid_secret_reference");
    const token = process.env[binding.secretRef];
    if (!token) throw new AccessError(503, "collector_credential_unavailable");
    return token;
  }
  if (
    !/^seqmo-connector-[\w-]+$/.test(binding.secretRef) ||
    !(process.env.SEQMO_COLLECTOR_ALLOWED_SECRETS ?? "")
      .split(",")
      .includes(binding.secretRef)
  )
    throw new AccessError(503, "invalid_secret_reference");
  const auth = await googleAuth(["https://www.googleapis.com/auth/cloud-platform"]).getClient();
  const response = await auth.request<{ payload: { data: string } }>({
    url: `https://secretmanager.googleapis.com/v1/projects/${required("GOOGLE_CLOUD_PROJECT")}/secrets/${binding.secretRef}/versions/latest:access`,
    timeout: 10000,
  });
  return Buffer.from(response.data.payload.data, "base64").toString("utf8");
}
