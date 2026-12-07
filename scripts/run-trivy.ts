// Trivy で AMI の脆弱性を見る（読み取りのみ。EBS direct API でスナップショットを読む）。
// 使い方: node scripts/run-trivy.ts --targets targets.json [--accounts sandbox-b] [--date YYYY-MM-DD]
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { credentialPrefix, loadTargets, parseArgs, selectAccounts, today } from "./lib/config.ts";
import { assertAccount, run, which } from "./lib/exec.ts";

const { options, lists } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();
const accounts = selectAccounts(targets, lists.accounts).filter((account) => account.tools.includes("trivy") && account.amis?.length);

if (!which("trivy")) {
  console.error("trivy がありません。`node scripts/preflight.ts` の案内どおりに入れてください。");
  process.exit(1);
}

for (const account of accounts) {
  const prefix = credentialPrefix(targets, account);
  console.log(`== ${account.name}（${account.accountId}）`);
  assertAccount(prefix, account.accountId);
  const outDir = join(targets.outputDir, date, "trivy", account.name);
  mkdirSync(outDir, { recursive: true });

  for (const ami of account.amis ?? []) {
    const amiId = ami.amiId ?? resolveLaunchTemplateAmi(prefix, ami.region, ami.launchTemplateName);
    console.log(`   ${ami.description}: ${amiId}`);
    const result = run([
      ...prefix,
      "trivy",
      "vm",
      "--scanners",
      "vuln",
      "--aws-region",
      ami.region,
      "--format",
      "json",
      "--output",
      join(outDir, `${amiId}.json`),
      `ami:${amiId}`,
    ]);
    if (result.status !== 0) {
      console.error(result.stderr.slice(-2000));
      console.error("trivy が失敗しました。ebs:ListSnapshotBlocks / GetSnapshotBlock や KMS の権限不足の可能性があります。ここで止めます。");
      process.exit(result.status);
    }
  }
}

function resolveLaunchTemplateAmi(prefix: string[], region: string, name?: string): string {
  if (!name) throw new Error("amis[] には amiId か launchTemplateName が必要です");
  const result = run([
    ...prefix,
    "aws",
    "ec2",
    "describe-launch-template-versions",
    "--region",
    region,
    "--launch-template-name",
    name,
    "--versions",
    "$Default",
    "--query",
    "LaunchTemplateVersions[0].LaunchTemplateData.ImageId",
    "--output",
    "text",
  ]);
  if (result.status !== 0) throw new Error(`起動テンプレート ${name} を読めませんでした: ${result.stderr.trim()}`);
  return result.stdout.trim();
}
