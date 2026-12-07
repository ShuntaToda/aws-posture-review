// 診断中の目印を付け外しする。付いている間だけ hooks/guard.ts が AWS 呼び出しを止める。
// 使い方: node scripts/session.ts start --targets targets.json / node scripts/session.ts stop / node scripts/session.ts status
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { loadTargets, parseArgs } from "./lib/config.ts";

const [action, ...rest] = process.argv.slice(2);
const dir = join(homedir(), ".aws-posture-review");
const marker = join(dir, "active");

if (action === "start") {
  const { options } = parseArgs(rest);
  const targets = loadTargets(options.targets ?? "targets.json");
  const allowed = targets.accounts.filter((account) => targets.guard.allowedEnvironments.includes(account.environment));
  mkdirSync(dir, { recursive: true });
  writeFileSync(marker, JSON.stringify({ project: targets.project, startedAt: new Date().toISOString(), forbiddenAccountIds: targets.guard.forbiddenAccountIds, allowedProfiles: allowed.map((account) => account.profile) }, null, 2));
  console.log(`診断中にしました（${targets.project}）。使えるプロファイル: ${allowed.map((account) => account.profile).join(", ")}`);
} else if (action === "stop") {
  rmSync(marker, { force: true });
  console.log("診断中の目印を外しました。");
} else if (action === "status") {
  console.log(existsSync(marker) ? readFileSync(marker, "utf8") : "診断中ではありません。");
} else {
  console.error("start / stop / status のどれかを指定してください");
  process.exit(2);
}
