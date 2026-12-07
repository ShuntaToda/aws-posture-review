// Prowler をアカウントごとに流す（読み取りのみ）。
// 使い方: node scripts/run-prowler.ts --targets targets.json [--accounts sandbox-a,sandbox-b] [--date YYYY-MM-DD]
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { credentialPrefix, loadTargets, parseArgs, selectAccounts, today } from "./lib/config.ts";
import { assertAccount, run, which } from "./lib/exec.ts";

const { options, lists } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();
const accounts = selectAccounts(targets, lists.accounts).filter((account) => account.tools.includes("prowler"));

if (!which("prowler")) {
  console.error("prowler がありません。`node scripts/preflight.ts` の案内どおりに入れてください。");
  process.exit(1);
}

for (const account of accounts) {
  const prefix = credentialPrefix(targets, account);
  console.log(`== ${account.name}（${account.accountId}）`);
  assertAccount(prefix, account.accountId);

  const outDir = join(targets.outputDir, date, "prowler", account.name);
  const logDir = join(targets.outputDir, date, "logs");
  mkdirSync(outDir, { recursive: true });
  mkdirSync(logDir, { recursive: true });

  const started = Date.now();
  const result = run(
    [
      ...prefix,
      "prowler",
      "aws",
      "--region",
      ...account.regions,
      "--output-formats",
      "csv",
      "json-ocsf",
      "html",
      "--output-directory",
      outDir,
      "--no-banner",
      // 権限不足などのエラーを取りこぼさないようにログへ出す
      "--log-level",
      "ERROR",
      "--log-file",
      join(logDir, `prowler-${account.name}.errors.log`),
    ],
    { inherit: true },
  );
  const minutes = ((Date.now() - started) / 60000).toFixed(1);
  // Prowler は FAIL があると 3 で終わる。0 と 3 を正常とする
  if (result.status !== 0 && result.status !== 3) {
    console.error(`prowler が終了コード ${result.status} で止まりました（${account.name}）。ここで止めます。`);
    process.exit(result.status);
  }
  writeFileSync(
    join(logDir, `prowler-${account.name}.summary.json`),
    JSON.stringify({ account: account.name, accountId: account.accountId, regions: account.regions, exitCode: result.status, minutes }, null, 2),
  );
  console.log(`   終了コード ${result.status}（${minutes} 分）。出力: ${outDir}`);
}
