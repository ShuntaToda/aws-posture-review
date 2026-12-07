// エージェントが作った確認コマンド（checks.json）を、許可リストに当ててから流す。
// 使い方:
//   node scripts/verify.ts --targets targets.json --account sandbox-a --checks checks/sandbox-a.json --dry-run
//   node scripts/verify.ts --targets targets.json --account sandbox-a --checks checks/sandbox-a.json
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { credentialPrefix, loadTargets, parseArgs, selectAccounts, today } from "./lib/config.ts";
import { assertAccount } from "./lib/exec.ts";
import { type Check, runChecks } from "./lib/runner.ts";

const { options, flags } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();
const [account] = selectAccounts(targets, [requireOption("account")]);
const checks: Check[] = JSON.parse(readFileSync(requireOption("checks"), "utf8")).checks;
const dryRun = flags.has("dry-run");
const outDir = join(targets.outputDir, date, "verify", account.name);
const prefix = credentialPrefix(targets, account);

if (!dryRun) assertAccount(prefix, account.accountId);
console.log(`${dryRun ? "[dry-run] " : ""}${account.name}（${account.accountId}）: ${checks.length} 件`);
const outcomes = runChecks(checks, { prefix, outDir, forbiddenAccountIds: targets.guard.forbiddenAccountIds, dryRun });
if (!dryRun) writeFileSync(join(outDir, "_outcomes.json"), JSON.stringify(outcomes, null, 2));

const rejected = outcomes.filter((outcome) => outcome.status === "rejected");
const failed = outcomes.filter((outcome) => outcome.status === "failed");
if (rejected.length) {
  console.error(`許可リストに合わない確認が ${rejected.length} 件あるため、何も流していません。`);
  for (const outcome of rejected) console.error(`  ${outcome.id}: ${outcome.detail}`);
  process.exit(2);
}
if (failed.length) {
  console.error(`想定外のエラーで止めました: ${failed[0].id}\n${failed[0].detail}`);
  process.exit(1);
}
console.log(`完了。${dryRun ? "（何も流していません）" : `出力: ${outDir}`}`);

function requireOption(name: string): string {
  const value = options[name];
  if (!value) {
    console.error(`--${name} を指定してください`);
    process.exit(2);
  }
  return value;
}
