// 読み取りの確認コマンドを、許可リストに当ててから流す実行役。
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { decideOperation } from "./allowlist.ts";
import { run } from "./exec.ts";
import { redact } from "./redact.ts";

export interface Check {
  id: string;
  lead?: string;
  purpose?: string;
  service: string;
  operation: string;
  args?: string[];
  region?: string;
  /** この文字列がエラーに含まれていれば「設定なし」として記録し、止めない */
  expectAbsent?: string[];
  /** Logs Insights の対象期間（日）。operation が start-query のときだけ使う */
  lookbackDays?: number;
}

export interface RunOptions {
  prefix: string[];
  outDir: string;
  forbiddenAccountIds: string[];
  dryRun?: boolean;
}

export interface CheckOutcome {
  id: string;
  status: "ok" | "absent" | "rejected" | "failed" | "planned";
  file?: string;
  detail?: string;
}

const COMMON_ABSENT = ["NoSuchLifecycleConfiguration", "WAFNonexistentItemException", "NoSuchBucketPolicy", "ResourceNotFoundException", "NoSuchEntity", "ReplicationConfigurationNotFoundError", "ServerSideEncryptionConfigurationNotFoundError"];

/** 全件を事前に許可リストへ当て、1 件でも外れていれば何も流さずに返す。 */
export function validateChecks(checks: Check[]): CheckOutcome[] {
  const ids = new Set<string>();
  const rejected: CheckOutcome[] = [];
  for (const check of checks) {
    if (!/^[A-Za-z0-9._-]+$/.test(check.id)) rejected.push({ id: check.id, status: "rejected", detail: "id は英数字と . _ - だけにする" });
    if (ids.has(check.id)) rejected.push({ id: check.id, status: "rejected", detail: "id が重複している" });
    ids.add(check.id);
    const decision = decideOperation(check.service, check.operation, check.args ?? []);
    if (!decision.allowed) rejected.push({ id: check.id, status: "rejected", detail: decision.reason });
  }
  return rejected;
}

export function runChecks(checks: Check[], options: RunOptions): CheckOutcome[] {
  const rejected = validateChecks(checks);
  if (rejected.length) return rejected;
  if (!options.dryRun) mkdirSync(options.outDir, { recursive: true });
  const outcomes: CheckOutcome[] = [];
  for (const check of checks) {
    const outcome = options.dryRun ? plan(check) : execute(check, options);
    outcomes.push(outcome);
    console.log(`${outcome.status.padEnd(7)} ${check.id}${outcome.detail && outcome.status !== "ok" ? `  ${outcome.detail.split("\n")[0]}` : ""}`);
    if (outcome.status === "failed") break;
  }
  return outcomes;
}

function plan(check: Check): CheckOutcome {
  return { id: check.id, status: "planned", detail: ["aws", check.service, check.operation, ...(check.args ?? []), ...(check.region ? ["--region", check.region] : [])].join(" ") };
}

function execute(check: Check, options: RunOptions): CheckOutcome {
  const file = join(options.outDir, `${check.id}.json`);
  const base = [...options.prefix, "aws", check.service];
  const region = check.region ? ["--region", check.region] : [];
  if (check.service === "logs" && check.operation === "start-query") return runInsights(check, options, file, base, region);

  const result = run([...base, check.operation, ...(check.args ?? []), ...region, "--output", "json"]);
  if (result.status === 0) {
    writeRedacted(file, result.stdout || "null", options.forbiddenAccountIds);
    return { id: check.id, status: "ok", file };
  }
  const absentMarkers = [...COMMON_ABSENT, ...(check.expectAbsent ?? [])];
  if (absentMarkers.some((marker) => result.stderr.includes(marker))) {
    writeRedacted(file, JSON.stringify({ _absent: result.stderr.trim() }), options.forbiddenAccountIds);
    return { id: check.id, status: "absent", file, detail: result.stderr.trim() };
  }
  return { id: check.id, status: "failed", detail: result.stderr.trim() };
}

function runInsights(check: Check, options: RunOptions, file: string, base: string[], region: string[]): CheckOutcome {
  const days = check.lookbackDays ?? 30;
  const end = Math.floor(Date.now() / 1000);
  const start = end - days * 86400;
  const started = run([...base, "start-query", ...(check.args ?? []), "--start-time", String(start), "--end-time", String(end), ...region, "--query", "queryId", "--output", "text"]);
  if (started.status !== 0) {
    if ((check.expectAbsent ?? []).concat(COMMON_ABSENT).some((marker) => started.stderr.includes(marker))) {
      writeRedacted(file, JSON.stringify({ _absent: started.stderr.trim() }), options.forbiddenAccountIds);
      return { id: check.id, status: "absent", file, detail: started.stderr.trim() };
    }
    return { id: check.id, status: "failed", detail: started.stderr.trim() };
  }
  const queryId = started.stdout.trim();
  for (let attempt = 0; attempt < 60; attempt++) {
    const polled = run([...base, "get-query-results", "--query-id", queryId, ...region, "--output", "json"]);
    if (polled.status !== 0) return { id: check.id, status: "failed", detail: polled.stderr.trim() };
    const body = JSON.parse(polled.stdout);
    if (body.status === "Complete") {
      writeRedacted(file, JSON.stringify({ lookbackDays: days, results: body.results, statistics: body.statistics }, null, 2), options.forbiddenAccountIds);
      return { id: check.id, status: "ok", file };
    }
    if (["Failed", "Cancelled", "Timeout"].includes(body.status)) return { id: check.id, status: "failed", detail: `Logs Insights: ${body.status}` };
    run(["sleep", "2"]);
  }
  return { id: check.id, status: "failed", detail: "Logs Insights が 2 分で終わらなかった" };
}

function writeRedacted(file: string, text: string, forbiddenAccountIds: string[]): void {
  writeFileSync(file, redact(text, forbiddenAccountIds).text);
}
