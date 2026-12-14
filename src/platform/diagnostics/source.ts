import { z } from "zod";
import {
  realpath,
  readdir,
  lstat,
  readFile,
  mkdtemp,
  rm,
  open,
} from "node:fs/promises";
import { resolve, relative, isAbsolute, join, extname } from "node:path";
import { tmpdir } from "node:os";
import { constants } from "node:fs";
import { spawn } from "node:child_process";
import { AccessError } from "../../access.ts";
import { contentHash } from "../repository.ts";
import type { InspectionFinding } from "../collectors/adapters.ts";
export const sourceEngines = ["source_static", "semgrep", "gitleaks"] as const;
export type SourceEngine = (typeof sourceEngines)[number];
const sourceBindingSchema = z
  .object({
    organizationId: z.string().regex(/^[\w-]{1,100}$/),
    projectId: z.string().regex(/^[\w-]{1,100}$/),
    root: z.string().min(1).max(1000),
  })
  .strict();
export async function sourceRoot(org: string, pid: string) {
  const bindings = z
    .array(sourceBindingSchema)
    .max(100)
    .parse(JSON.parse(process.env.SEQMO_SOURCE_BINDINGS ?? "[]"));
  const matches = bindings.filter(
    (row) => row.organizationId === org && row.projectId === pid,
  );
  if (matches.length !== 1 || !isAbsolute(matches[0].root))
    throw new AccessError(403, "source_root_not_provisioned");
  const root = await realpath(matches[0].root);
  if (
    root === "/" ||
    root === process.env.HOME ||
    root.length < 8 ||
    (await lstat(root)).isSymbolicLink()
  )
    throw new AccessError(400, "unsafe_source_root");
  return root;
}
export type SourceResult = {
  engine: SourceEngine;
  state: "pass" | "finding" | "unknown";
  findings: InspectionFinding[];
  coveredRules: string[];
  unknownItems: string[];
  filesInspected: number;
  snapshotHash: string | null;
};
const skipped = new Set([
  "node_modules",
  ".git",
  ".next",
  ".data",
  ".tools",
  "output",
  ".integrations",
  "vendor",
  ".venv",
]);
const extensions = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".json",
  ".tf",
  ".rules",
  ".yml",
  ".yaml",
  ".sql",
]);
const patterns = [
  {
    id: "private-key",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    title: "秘密鍵の混入候補があります",
    severity: "high" as const,
  },
  {
    id: "provider-token",
    pattern:
      /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16}|sk_live_[A-Za-z0-9]{24,})\b/,
    title: "認証トークンの混入候補があります",
    severity: "high" as const,
  },
  {
    id: "dynamic-eval",
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\()/,
    title: "動的コード実行の確認候補があります",
    severity: "medium" as const,
  },
  {
    id: "tls-disabled",
    pattern:
      /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']0["'])/,
    title: "TLS証明書検証を無効にする記述があります",
    severity: "high" as const,
  },
  {
    id: "firestore-open-rule",
    pattern: /allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true\s*;/,
    title: "Firestoreの無条件許可の記述候補があります",
    severity: "high" as const,
  },
];
function safePath(path: string) {
  return path.replace(/[^\w./-]/g, "_").slice(0, 160);
}
async function filesWithin(root: string, signal: AbortSignal) {
  root = await realpath(root);
  const files: { path: string; relative: string; contents: Buffer }[] = [];
  let bytes = 0;
  let incomplete = false;
  async function walk(directory: string, depth: number) {
    if (depth > 15 || signal.aborted) {
      incomplete = true;
      return;
    }
    for (const name of (await readdir(directory)).sort()) {
      if (skipped.has(name)) continue;
      if (signal.aborted || files.length >= 300 || bytes >= 5_000_000) {
        incomplete = true;
        return;
      }
      const path = join(directory, name),
        info = await lstat(path);
      if (info.isSymbolicLink()) {
        incomplete = true;
        continue;
      }
      const canonical = await realpath(path),
        rel = relative(root, canonical);
      if (rel.startsWith("..") || isAbsolute(rel))
        throw new Error("source_path_escape");
      if (info.isDirectory()) {
        await walk(canonical, depth + 1);
        continue;
      }
      if (
        !info.isFile() ||
        (!extensions.has(extname(name)) && !/^\.env(?:\.|$)/.test(name))
      )
        continue;
      if (info.size > 262144) {
        incomplete = true;
        continue;
      }
      const handle = await open(
        canonical,
        constants.O_RDONLY | constants.O_NOFOLLOW,
      );
      let contents: Buffer;
      try {
        const current = await handle.stat();
        if (
          !current.isFile() ||
          current.ino !== info.ino ||
          current.dev !== info.dev ||
          current.size > 262144
        ) {
          incomplete = true;
          continue;
        }
        const buffer = Buffer.alloc(262145);
        const read = await handle.read(buffer, 0, buffer.length, 0);
        if (read.bytesRead > 262144) {
          incomplete = true;
          continue;
        }
        contents = buffer.subarray(0, read.bytesRead);
      } finally {
        await handle.close();
      }
      bytes += contents.length;
      if (bytes > 5_000_000) {
        incomplete = true;
        return;
      }
      files.push({ path: canonical, relative: rel, contents });
    }
  }
  await walk(root, 0);
  return { files, incomplete };
}
export async function runBuiltinSource(
  root: string,
  signal: AbortSignal,
): Promise<SourceResult> {
  const { files, incomplete } = await filesWithin(root, signal),
    findings: InspectionFinding[] = [];
  for (const file of files) {
    const text = file.contents.toString("utf8");
    for (const rule of patterns) {
      const match = rule.pattern.exec(text);
      if (!match) continue;
      const line = text.slice(0, match.index).split("\n").length;
      findings.push({
        rule:
          "source:" + rule.id + ":" + contentHash(file.relative).slice(0, 16),
        title: rule.title,
        severity: rule.severity,
        confidence: "estimated",
        reference: `${safePath(file.relative)}:${line}`,
        recommendation:
          "該当箇所をCIまたは開発環境で確認してください。検出した文字列・秘密値・コード本文は保存していません。",
      });
    }
  }
  return {
    engine: "source_static",
    state:
      !files.length || incomplete || findings.length > 100
        ? "unknown"
        : findings.length
          ? "finding"
          : "pass",
    findings: findings.slice(0, 100),
    coveredRules: [...new Set(findings.slice(0, 100).map((row) => row.rule))],
    unknownItems: [
      "認可ロジックの網羅的な検証",
      "実行時の悪用可能性",
      ...(incomplete
        ? ["ファイル数・容量・シンボリックリンク・時間による未検査あり"]
        : []),
    ],
    filesInspected: files.length,
    snapshotHash: contentHash(
      files.map((file) => [
        file.relative,
        contentHash(file.contents.toString("base64")),
      ]),
    ),
  };
}
async function runTool(
  binary: string,
  args: string[],
  signal: AbortSignal,
  temporary: string,
) {
  if (!isAbsolute(binary)) throw new Error("tool_binary_not_provisioned");
  return new Promise<number>((resolve, reject) => {
    const child = spawn(binary, args, {
      shell: false,
      cwd: temporary,
      detached: process.platform !== "win32",
      env: {
        NODE_ENV: "production",
        PATH: "/usr/bin:/bin",
        LANG: "C.UTF-8",
        SEMGREP_SEND_METRICS: "off",
        SEMGREP_ENABLE_VERSION_CHECK: "0",
        XDG_CONFIG_HOME: temporary,
        SEMGREP_SETTINGS_FILE: join(temporary, "semgrep-settings.yml"),
        SEMGREP_LOG_FILE: join(temporary, "semgrep.log"),
        SEMGREP_VERSION_CACHE_PATH: join(temporary, "semgrep-version"),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let bytes = 0;
    let stopped = false;
    const stop = () => {
      stopped = true;
      try {
        if (process.platform !== "win32" && child.pid)
          process.kill(-child.pid, "SIGKILL");
        else child.kill("SIGKILL");
      } catch {
        /* Already stopped. */
      }
    };
    child.stdout.on("data", (buffer) => {
      bytes += buffer.length;
      if (bytes > 2_000_000) stop();
    });
    child.stderr.on("data", (buffer) => {
      bytes += buffer.length;
      if (bytes > 2_000_000) stop();
    });
    const timer = setTimeout(stop, 20000);
    signal.addEventListener("abort", stop, { once: true });
    if (signal.aborted) stop();
    child.once("error", () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", stop);
      reject(new Error("tool_unavailable"));
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      signal.removeEventListener("abort", stop);
      if (stopped) reject(new Error("tool_budget_exceeded"));
      else resolve(code ?? -1);
    });
  });
}
export async function runSourceEngine(
  engine: SourceEngine,
  root: string,
  signal: AbortSignal,
): Promise<SourceResult> {
  if (engine === "source_static") return runBuiltinSource(root, signal);
  const result: SourceResult = {
    engine,
    state: "unknown",
    findings: [],
    coveredRules: [],
    unknownItems: [],
    filesInspected: 0,
    snapshotHash: null,
  };
  const temporary = await mkdtemp(join(tmpdir(), "seqmo-detail-")),
    output = join(temporary, "result.json");
  try {
    // Copy only bounded, regular source files into an isolated snapshot. Tools never see .git, credentials directories, or symlinks.
    const { files, incomplete } = await filesWithin(root, signal);
    if (
      incomplete ||
      !files.length ||
      (engine === "semgrep" &&
        !files.some((file) => /\.[cm]?[jt]sx?$/.test(file.relative)))
    )
      throw new Error("source_snapshot_incomplete");
    const { mkdir, writeFile } = await import("node:fs/promises");
    let snapshot = join(temporary, "source");
    await mkdir(snapshot);
    snapshot = await realpath(snapshot);
    for (const file of files) {
      const path = join(snapshot, file.relative);
      await mkdir(resolve(path, ".."), { recursive: true });
      await writeFile(path, file.contents, { mode: 0o600 });
    }
    result.filesInspected = files.length;
    result.snapshotHash = contentHash(
      files.map((file) => [
        file.relative,
        contentHash(file.contents.toString("base64")),
      ]),
    );
    const reference = (path: string, line: number) => {
      const relativePath = relative(
        snapshot,
        isAbsolute(path) ? resolve(path) : resolve(snapshot, path),
      );
      if (
        relativePath.startsWith("..") ||
        isAbsolute(relativePath) ||
        !files.some((file) => file.relative === relativePath)
      )
        throw new Error("tool_reference_outside_snapshot");
      return `${safePath(relativePath)}:${line}`;
    };
    const code =
      engine === "semgrep"
        ? await runTool(
            process.env.SEQMO_SEMGREP_BIN ?? "",
            [
              "scan",
              "--config",
              resolve("config/semgrep-security.yml"),
              "--json-output",
              output,
              "--metrics=off",
              "--disable-version-check",
              "--quiet",
              snapshot,
            ],
            signal,
            temporary,
          )
        : await runTool(
            process.env.SEQMO_GITLEAKS_BIN ?? "",
            [
              "dir",
              snapshot,
              "--report-format",
              "json",
              "--report-path",
              output,
              "--redact",
              "--no-banner",
            ],
            signal,
            temporary,
          );
    if (![0, 1].includes(code)) throw new Error("tool_execution_failed");
    if ((await lstat(output)).size > 2_000_000)
      throw new Error("tool_result_too_large");
    const data: unknown = JSON.parse(await readFile(output, "utf8"));
    if (engine === "semgrep") {
      const parsed = z
        .object({
          results: z
            .array(
              z.object({
                check_id: z.string(),
                path: z.string(),
                start: z.object({ line: z.number().int().nonnegative() }),
              }),
            )
            .max(100),
          errors: z.array(z.unknown()).default([]),
        })
        .parse(data);
      if (parsed.errors.length) throw new Error("tool_partial_result");
      result.findings = parsed.results.map((row) => ({
        rule:
          "semgrep:" +
          contentHash([row.check_id, reference(row.path, 0)]).slice(0, 32),
        title: "Semgrepの静的解析に確認候補があります",
        severity: "high",
        confidence: "estimated",
        reference: reference(row.path, row.start.line),
        recommendation:
          "元のCI出力を開発環境で確認してください。コード本文はseQmoに保存していません。",
      }));
    } else {
      const parsed = z
        .array(
          z.object({
            RuleID: z.string(),
            File: z.string(),
            StartLine: z.number().int().nonnegative(),
          }),
        )
        .max(100)
        .parse(data);
      result.findings = parsed.map((row) => ({
        rule:
          "gitleaks:" +
          contentHash([row.RuleID, reference(row.File, 0)]).slice(0, 32),
        title: "Gitleaksで秘密情報の混入候補があります",
        severity: "high",
        confidence: "estimated",
        reference: reference(row.File, row.StartLine),
        recommendation:
          "検出内容を安全な開発環境で確認し、必要なら認証情報を更新してください。秘密値は保存していません。",
      }));
    }
    result.coveredRules = [...new Set(result.findings.map((row) => row.rule))];
    result.state = result.findings.length ? "finding" : "pass";
  } catch {
    result.state = "unknown";
    result.unknownItems.push("検査ツールの未導入・失敗・制限超過のため未確認");
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
  return result;
}
