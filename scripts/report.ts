// findings.jsonl と verdicts.json（Claude の判定）から RESULTS.md と results.sarif を作る。
// 使い方: node scripts/report.ts --targets targets.json [--date YYYY-MM-DD] [--verdicts <path>]
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadTargets, parseArgs, today } from "./lib/config.ts";
import { type Finding, SEVERITY_ORDER, type Severity } from "./lib/findings.ts";
import { containsForbidden } from "./lib/redact.ts";

/** Claude の判定。final は最終判定の項目、findings は個別の指摘への判定。 */
interface Verdicts {
  final?: FinalItem[];
  findings?: Record<string, FindingVerdict>;
  humanChecks?: string[];
  coverage?: string[];
}

interface FinalItem {
  id: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  title: string;
  targets: string[];
  summary: string;
  evidence?: string[];
  fix?: string;
  related?: string[];
}

interface FindingVerdict {
  severity: Severity;
  note?: string;
}

const { options } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();
const runDir = join(targets.outputDir, date);
const findingsPath = join(runDir, "findings.jsonl");
const verdictsPath = options.verdicts ?? join(runDir, "verdicts.json");

if (!existsSync(findingsPath)) {
  console.error(`${findingsPath} がありません。先に normalize.ts を流してください。`);
  process.exit(1);
}
const findings: Finding[] = readFileSync(findingsPath, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
const verdicts: Verdicts = existsSync(verdictsPath) ? JSON.parse(readFileSync(verdictsPath, "utf8")) : {};

function verdictFor(finding: Finding): FindingVerdict | undefined {
  const table = verdicts.findings ?? {};
  return table[finding.id] ?? table[`${finding.source}:${finding.target}:${finding.ruleId}`] ?? table[`${finding.source}:${finding.ruleId}`];
}

const SEVERITY_LABEL: Record<Severity, string> = { CRITICAL: "CRITICAL", HIGH: "HIGH", MEDIUM: "MEDIUM", LOW: "LOW", INFO: "INFO", UNRATED: "重大度なし" };
const CONFIDENCE_LABEL = { high: "確度 高", medium: "確度 中", low: "確度 低" };
const cell = (value: unknown) => String(value ?? "").replaceAll("|", "\\|").replaceAll("\n", " ");
const rank = (severity: Severity) => SEVERITY_ORDER.indexOf(severity);

const out: string[] = [];
out.push(`# AWS 構成と IaC の診断結果（${targets.project}・${date}）`, "");
out.push("## 対象と方法", "");
out.push("| 種類 | 名前 | 詳細 |", "|---|---|---|");
for (const account of targets.accounts) out.push(`| AWS | ${account.name} | ${account.accountId} / ${account.environment} / ${account.regions.join(", ")} / ${account.tools.join(", ")} |`);
for (const repo of targets.repos) out.push(`| リポジトリ | ${repo.name} | ${repo.iacPaths.join(", ")}${repo.claudeSecurityResults ? " / Claude Security の結果あり" : ""} |`);
out.push("", "AWS は読み取りだけで見ています。重大度の列は 2 つあります。「道具」は各道具が付けた値、「Claude」は悪用のしやすさと影響の大きさから Claude が付け直した値です（CVSS v4.0 の 5 段階の呼び方に合わせています）。", "");

const finals = [...(verdicts.final ?? [])].sort((a, b) => rank(a.severity) - rank(b.severity));
out.push("## Claude の最終判定", "");
if (!finals.length) out.push("（verdicts.json がまだありません。トリアージの後にもう一度 report.ts を流してください）", "");
else {
  out.push("| # | Claude | 確度 | 内容 | 対象 |", "|---|---|---|---|---|");
  for (const item of finals) out.push(`| ${item.id} | ${SEVERITY_LABEL[item.severity]} | ${CONFIDENCE_LABEL[item.confidence]} | ${cell(item.title)} | ${cell(item.targets.join(", "))} |`);
  out.push("");
  for (const item of finals) {
    out.push(`### ${item.id} [${SEVERITY_LABEL[item.severity]}・${CONFIDENCE_LABEL[item.confidence]}] ${item.title}`, "");
    out.push(item.summary, "");
    if (item.evidence?.length) out.push("根拠", "", ...item.evidence.map((line) => `- ${line}`), "");
    if (item.fix) out.push(`直し方: ${item.fix}`, "");
    if (item.related?.length) out.push(`関係する道具の指摘: ${item.related.join(", ")}`, "");
  }
}

if (verdicts.humanChecks?.length) out.push("## 人に確認してほしいこと", "", ...verdicts.humanChecks.map((line, index) => `${index + 1}. ${line}`), "");
if (verdicts.coverage?.length) out.push("## 見ていない範囲", "", ...verdicts.coverage.map((line) => `- ${line}`), "");

out.push("## 件数", "", "道具が付けた重大度ごとの件数です。", "");
const severities = SEVERITY_ORDER.filter((severity) => findings.some((finding) => finding.toolSeverity === severity));
out.push(`| 道具 | 対象 | ${severities.map((severity) => SEVERITY_LABEL[severity]).join(" | ")} | 計 |`, `|---|---|${severities.map(() => "---:").join("|")}|---:|`);
const groups = new Map<string, Finding[]>();
for (const finding of findings) {
  const key = `${finding.source}\u0000${finding.target}`;
  groups.set(key, [...(groups.get(key) ?? []), finding]);
}
for (const [key, group] of groups) {
  const [source, target] = key.split("\u0000");
  out.push(`| ${source} | ${target} | ${severities.map((severity) => group.filter((finding) => finding.toolSeverity === severity).length).join(" | ")} | ${group.length} |`);
}
const judged = findings.filter((finding) => verdictFor(finding));
out.push("", `Claude が個別に判定した指摘: ${judged.length} / ${findings.length} 件`, "");
if (judged.length) {
  out.push("| Claude | 件数 |", "|---|---:|");
  for (const severity of SEVERITY_ORDER) {
    const count = judged.filter((finding) => verdictFor(finding)?.severity === severity).length;
    if (count) out.push(`| ${SEVERITY_LABEL[severity]} | ${count} |`);
  }
  out.push("");
}

out.push("## 道具の指摘（ルールごと）", "", "同じ対象・同じルールの指摘は 1 行にまとめ、リソースは 5 件まで載せています。全件は findings.jsonl にあります。", "");
const byRule = new Map<string, Finding[]>();
for (const finding of findings) {
  const key = `${finding.target}\u0000${finding.source}\u0000${finding.ruleId}`;
  byRule.set(key, [...(byRule.get(key) ?? []), finding]);
}
const ruleRows = [...byRule.values()]
  .map((group) => {
    const verdict = verdictFor(group[0]);
    const toolSeverity = group.map((finding) => finding.toolSeverity).sort((a, b) => rank(a) - rank(b))[0];
    return { group, verdict, toolSeverity, sortKey: rank(verdict?.severity ?? toolSeverity) };
  })
  .sort((a, b) => a.sortKey - b.sortKey || rank(a.toolSeverity) - rank(b.toolSeverity));
for (const target of [...targets.accounts.map((account) => account.name), ...targets.repos.map((repo) => repo.name)]) {
  const rows = ruleRows.filter((row) => row.group[0].target === target);
  if (!rows.length) continue;
  out.push(`### ${target}`, "", "| 道具 | 道具の重大度 | Claude | ルール | 内容 | 件数 | リソース（例） | 注記（Claude） |", "|---|---|---|---|---|---:|---|---|");
  for (const { group, verdict, toolSeverity } of rows) {
    const first = group[0];
    const resources = group.slice(0, 5).map((finding) => (finding.file ? `${finding.file}${finding.line ? `:${finding.line}` : ""}` : finding.resource)).join("<br>");
    out.push(`| ${first.source} | ${SEVERITY_LABEL[toolSeverity]} | ${verdict ? SEVERITY_LABEL[verdict.severity] : "未判定"} | ${cell(first.ruleId)} | ${cell(first.title)} | ${group.length} | ${cell(resources)} | ${cell(verdict?.note)} |`);
  }
  out.push("");
}

const markdown = out.join("\n");
const sarif = JSON.stringify(toSarif(findings), null, 2);
const forbidden = targets.guard.forbiddenAccountIds;
if (containsForbidden(markdown, forbidden) || containsForbidden(sarif, forbidden) || containsForbidden(JSON.stringify(verdicts), forbidden)) {
  console.error("出力に禁止アカウント ID が入っています。書き出さずに止めます。verdicts.json を確かめてください。");
  process.exit(1);
}
writeFileSync(join(runDir, "RESULTS.md"), markdown);
writeFileSync(join(runDir, "results.sarif"), sarif);
console.log(`RESULTS.md と results.sarif を書きました: ${runDir}`);
console.log(`指摘 ${findings.length} 件 / 最終判定 ${finals.length} 項目 / 個別判定 ${judged.length} 件`);

function toSarif(all: Finding[]) {
  const level = (severity: Severity) => (rank(severity) <= 1 ? "error" : severity === "MEDIUM" ? "warning" : "note");
  const bySource = new Map<string, Finding[]>();
  for (const finding of all) bySource.set(finding.source, [...(bySource.get(finding.source) ?? []), finding]);
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [...bySource].map(([source, group]) => {
      const rules = new Map<string, Finding>();
      for (const finding of group) if (!rules.has(finding.ruleId)) rules.set(finding.ruleId, finding);
      return {
        tool: {
          driver: {
            name: source,
            rules: [...rules.values()].map((finding) => ({ id: finding.ruleId, shortDescription: { text: finding.title }, helpUri: finding.url })),
          },
        },
        results: group.map((finding) => {
          const verdict = verdictFor(finding);
          const severity = verdict?.severity ?? finding.toolSeverity;
          return {
            ruleId: finding.ruleId,
            level: level(severity),
            message: { text: `${finding.title}\n${finding.detail}${verdict?.note ? `\nClaude: ${verdict.note}` : ""}` },
            locations: [
              finding.file
                ? { physicalLocation: { artifactLocation: { uri: finding.file.replace(/^\//, "") }, region: finding.line ? { startLine: finding.line } : undefined } }
                : { logicalLocations: [{ fullyQualifiedName: finding.resource, kind: "resource" }] },
            ],
            partialFingerprints: { findingId: finding.id },
            properties: { target: finding.target, region: finding.region, toolSeverity: finding.toolSeverity, claudeSeverity: verdict?.severity ?? null },
          };
        }),
      };
    }),
  };
}
