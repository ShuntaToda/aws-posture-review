// 道具が揃っているかを確かめ、足りないものの入れ方を表示する（自分では入れない）。
// 使い方: node scripts/preflight.ts --targets targets.json
import { existsSync } from "node:fs";
import { loadTargets, parseArgs } from "./lib/config.ts";
import { run, which } from "./lib/exec.ts";

const { options } = parseArgs(process.argv.slice(2));
const targets = loadTargets(options.targets ?? "targets.json");
const needed = new Set(targets.accounts.flatMap((account) => account.tools));
if (targets.repos.length) needed.add("checkov");

const install: Record<string, string> = {
  // Prowler 5 と Checkov は Python 3.13 以降に未対応のため 3.12 を明示する
  prowler: "uv tool install --python 3.12 prowler",
  checkov: "uv tool install --python 3.12 checkov",
  trivy: "brew install trivy",
};

let missing = 0;
for (const tool of ["aws", targets.guard.credentialCommand[0], ...needed]) {
  const path = which(tool);
  if (path) {
    const version = tool === "aws" || tool === "aws-vault" ? "" : run([tool, "--version"]).stdout.split("\n").find(Boolean) ?? "";
    console.log(`ok      ${tool} ${version.trim()}`);
  } else {
    missing++;
    console.log(`missing ${tool}${install[tool] ? `  → ${install[tool]}` : ""}`);
  }
}
for (const repo of targets.repos) {
  console.log(`${existsSync(repo.path) ? "ok     " : "missing"} repo ${repo.name}: ${repo.path}`);
  if (repo.claudeSecurityResults && !existsSync(repo.claudeSecurityResults)) {
    console.log(`missing claude-security results for ${repo.name}: ${repo.claudeSecurityResults}`);
  }
}
process.exit(missing ? 1 : 0);
