// 各道具の出力を findings.jsonl にまとめる。秘密らしい値は伏せ、禁止アカウントが出た指摘は捨てて数だけ残す。
// 使い方: node scripts/normalize.ts --targets targets.json [--date YYYY-MM-DD]
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadTargets, parseArgs, today } from "./lib/config.ts";
import { type Finding, fromCheckov, fromClaudeSecurity, fromProwler, fromTrivy, parseDelimited } from "./lib/findings.ts";
import { containsForbidden, redact } from "./lib/redact.ts";

const { options } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();
const runDir = join(targets.outputDir, date);
const forbidden = targets.guard.forbiddenAccountIds;

const collected: Finding[] = [];
const sources: Array<{ target: string; source: string; file: string; count: number }> = [];

function add(target: string, source: string, file: string, findings: Finding[]): void {
  collected.push(...findings);
  sources.push({ target, source, file, count: findings.length });
}

for (const account of targets.accounts) {
  const prowlerCsv = newest(join(runDir, "prowler", account.name), (name) => name.endsWith(".csv"));
  if (prowlerCsv) add(account.name, "prowler", prowlerCsv, fromProwler(parseDelimited(readFileSync(prowlerCsv, "utf8")), account.name));
  const trivyDir = join(runDir, "trivy", account.name);
  for (const file of listFiles(trivyDir, (name) => name.endsWith(".json"))) {
    add(account.name, "trivy", file, fromTrivy(JSON.parse(readFileSync(file, "utf8")), account.name));
  }
}
for (const repo of targets.repos) {
  const checkovJson = join(runDir, "checkov", repo.name, "results_json.json");
  if (existsSync(checkovJson)) add(repo.name, "checkov", checkovJson, fromCheckov(JSON.parse(readFileSync(checkovJson, "utf8")), repo.name, repo.path));
  if (repo.claudeSecurityResults && existsSync(repo.claudeSecurityResults)) {
    add(repo.name, "claude-security", repo.claudeSecurityResults, fromClaudeSecurity(readFileSync(repo.claudeSecurityResults, "utf8"), repo.name));
  }
}

let droppedForbidden = 0;
let maskedSecrets = 0;
const lines: string[] = [];
for (const finding of collected) {
  const serialized = JSON.stringify(finding);
  if (containsForbidden(serialized, forbidden)) {
    droppedForbidden++;
    continue;
  }
  const result = redact(serialized, forbidden);
  maskedSecrets += result.maskedSecrets;
  lines.push(result.text);
}

writeFileSync(join(runDir, "findings.jsonl"), lines.join("\n") + (lines.length ? "\n" : ""));
const summary = { date, total: lines.length, droppedForbidden, maskedSecrets, sources };
writeFileSync(join(runDir, "normalize-summary.json"), JSON.stringify(summary, null, 2));
for (const source of sources) console.log(`${source.source.padEnd(15)} ${source.target.padEnd(20)} ${String(source.count).padStart(5)}  ${source.file}`);
console.log(`合計 ${lines.length} 件 → ${join(runDir, "findings.jsonl")}`);
if (droppedForbidden) console.log(`禁止アカウント ID を含むため捨てた指摘: ${droppedForbidden} 件（中身は記録していません）`);
if (maskedSecrets) console.log(`秘密らしい値を伏せた箇所: ${maskedSecrets}`);
if (!sources.length) {
  console.error(`${runDir} に道具の出力が見つかりません。--date を確かめてください。`);
  process.exit(1);
}

function listFiles(dir: string, accept: (name: string) => boolean): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter(accept).map((name) => join(dir, name));
}

function newest(dir: string, accept: (name: string) => boolean): string | undefined {
  return listFiles(dir, accept).sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs)[0];
}
