import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";

const staging = mkdtempSync(resolve(tmpdir(), "seqmo-sdk-"));
const destination = resolve(".dist");
const packages = ["core", "node", "nextjs", "browser"];
try {
  mkdirSync(destination, { recursive: true });
  execFileSync(process.execPath, [
    "node_modules/typescript/bin/tsc", "--declaration", "--strict", "--skipLibCheck",
    "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext",
    "--rootDir", "packages", "--outDir", staging,
    ...packages.map(name => `packages/${name}/index.ts`),
  ], { stdio: "inherit" });
  for (const name of packages) {
    const manifest = JSON.parse(readFileSync(`packages/${name}/package.json`, "utf8"));
    manifest.exports = { types: "./index.d.ts", default: "./index.js" };
    manifest.files = ["index.js", "index.d.ts"];
    manifest.engines = { node: ">=24" };
    const path = resolve(staging, name);
    writeFileSync(resolve(path, "package.json"), JSON.stringify(manifest, null, 2) + "\n");
    execFileSync("npm", ["pack", "--pack-destination", destination, "--cache", staging], { cwd: path, stdio: "inherit" });
  }
} finally { rmSync(staging, { recursive: true, force: true }); }
