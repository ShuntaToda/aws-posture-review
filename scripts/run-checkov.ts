// Checkov をリポジトリごとに流す（AWS には触れない）。
// 使い方: node scripts/run-checkov.ts --targets targets.json [--repos api,infra] [--date YYYY-MM-DD]
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { loadTargets, parseArgs, selectRepos, today } from "./lib/config.ts";
import { run, which } from "./lib/exec.ts";

const { options, lists } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const date = options.date ?? today();

if (!which("checkov")) {
  console.error("checkov がありません。`node scripts/preflight.ts` の案内どおりに入れてください。");
  process.exit(1);
}

for (const repo of selectRepos(targets, lists.repos)) {
  const directories = repo.iacPaths.map((path) => join(repo.path, path));
  const missing = directories.filter((path) => !existsSync(path));
  if (missing.length) {
    console.error(`${repo.name}: 見つからないフォルダがあります: ${missing.join(", ")}`);
    process.exit(1);
  }
  const outDir = join(targets.outputDir, date, "checkov", repo.name);
  mkdirSync(outDir, { recursive: true });

  const args = ["checkov", ...directories.flatMap((path) => ["-d", path]), "--skip-download", "-o", "json", "-o", "cli", "--output-file-path", outDir];
  // secrets フレームワークは値を出力に載せうるので、指定がなければ使わない
  const frameworks = repo.checkovFrameworks ?? ["terraform", "cloudformation", "dockerfile", "github_actions", "kubernetes", "serverless"];
  args.push("--framework", ...frameworks);
  for (const pattern of repo.exclude ?? []) args.push("--skip-path", pattern);

  console.log(`== ${repo.name}`);
  const result = run(args, { inherit: false });
  // Checkov は FAIL があると 1 で終わる
  if (result.status !== 0 && result.status !== 1) {
    console.error(result.stderr.slice(-2000));
    console.error(`checkov が終了コード ${result.status} で止まりました（${repo.name}）。ここで止めます。`);
    process.exit(result.status);
  }
  console.log(`   終了コード ${result.status}。出力: ${outDir}`);
}
