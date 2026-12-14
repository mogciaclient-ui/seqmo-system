import { checkLocalHealth, checkLocalExternal, checkLocalPlatform } from "../src/health.ts";
import { deliverEmail } from "../src/email.ts";
import { expireEvents, openStore, processBatch } from "../src/store.ts";

const db = openStore();
let lastCleanup = 0;
let lastHealth = 0;
let timer: ReturnType<typeof setTimeout>;
let emailTimer: ReturnType<typeof setTimeout>;
let stopping = false;
let externalJob: Promise<void> | undefined;
let emailJob: Promise<boolean> | undefined;

async function emailCycle() {
  const key = process.env.SEQMO_RESEND_API_KEY;
  if (!key || stopping) return;
  let delay = 1500;
  try {
    emailJob = deliverEmail(db, key);
    if (await emailJob) delay = 500;
  } catch (error) {
    console.error("seQmo email queue failed", error instanceof Error ? error.name : "UnknownError");
  }
  if (!stopping) emailTimer = setTimeout(() => void emailCycle(), delay);
}
function cycle() {
  let delay = 500;
  try {
    if (Date.now() - lastHealth >= 60_000) {
      checkLocalHealth(db); lastHealth = Date.now();
      if (!externalJob) externalJob = checkLocalExternal(db).then(() => checkLocalPlatform(db)).catch(() => console.error("seQmo external monitor failed")).finally(() => { externalJob = undefined; });
    }
    if (processBatch(db) === 100) delay = 0;
    if (Date.now() - lastCleanup >= 3_600_000) {
      expireEvents(db);
      lastCleanup = Date.now();
    }
  } catch (error) {
    console.error("seQmo worker transaction failed", error instanceof Error ? error.name : "UnknownError");
    delay = 3000;
  }
  timer = setTimeout(cycle, delay);
}
for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => {
  if (stopping) return;
  stopping = true;
  clearTimeout(timer);
  clearTimeout(emailTimer);
  void Promise.allSettled([emailJob, externalJob]).then(() => db.close());
});
cycle();
void emailCycle();
