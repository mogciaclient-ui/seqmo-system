import { existsSync } from "node:fs";
import { resolve, join } from "node:path";
import { spawn, execFileSync } from "node:child_process";
const javaHome = process.env.JAVA_HOME ?? resolve(".tools/java21");
const java = existsSync(join(javaHome, "bin/java"))
  ? join(javaHome, "bin/java")
  : "java";
const version = execFileSync(java, ["-version"], {
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"],
});
const env = {
  ...process.env,
  JAVA_HOME: javaHome,
  PATH: join(javaHome, "bin") + ":" + process.env.PATH,
  CI: "true",
  FIREBASE_CLI_DISABLE_UPDATE_CHECK: "true",
  XDG_CONFIG_HOME: resolve(".tools/firebase-config"),
};
// The project is deliberately fixed to demo-seqmo; never use a production Firebase alias.
const child = spawn(
  "firebase",
  [
    "emulators:exec",
    "--project",
    "demo-seqmo",
    "--config",
    "firebase.emulators.json",
    "--only",
    "auth,firestore,pubsub",
    "npm run test:cloud",
  ],
  { stdio: "inherit", env },
);
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, () => child.kill(signal));
child.once("error", () => {
  console.error("firebase_cli_required");
  process.exitCode = 1;
});
child.once("exit", (code) => {
  process.exitCode = code ?? 1;
});
