import { activeScanJobs, scopedProject } from "../src/platform/repository.ts";
import { runScanJob, isDetailedJob } from "../src/platform/scans.ts";
import { cloudMode, serviceRole } from "../src/cloud/config.ts";
const ids = (process.env.SEQMO_DIAGNOSTIC_PROJECTS ?? "")
  .split(",")
  .filter(Boolean);
if (
  !ids.length ||
  ids.length > 25 ||
  ids.some((id) => !/^[\w-]{1,100}$/.test(id))
)
  throw new Error("diagnostic_project_allowlist_required");
if (cloudMode() && serviceRole() !== "worker")
  throw new Error("diagnostic_worker_role_required");
if (
  process.env.CLOUD_RUN_JOB &&
  [
    "FIRESTORE_EMULATOR_HOST",
    "FIREBASE_AUTH_EMULATOR_HOST",
    "PUBSUB_EMULATOR_HOST",
  ].some((key) => process.env[key])
)
  throw new Error("emulators_forbidden_on_cloud_run_job");
const abort = new AbortController();
for (const signal of ["SIGINT", "SIGTERM"] as const)
  process.once(signal, () => abort.abort());
const started = Date.now();
for (const pid of ids) {
  if (abort.signal.aborted || Date.now() - started > 2100000) break;
  await scopedProject({ system: true }, pid);
  const jobs = (await activeScanJobs({ system: true }, pid)).filter((job) =>
    isDetailedJob(job.requestedChecks as string[]),
  );
  for (const job of jobs.slice(0, 1)) {
    await runScanJob(pid, job.id, undefined, {
      allowDetailed: true,
      signal: abort.signal,
    });
    console.log(JSON.stringify({ project: pid, job: job.id, processed: true }));
  }
}
