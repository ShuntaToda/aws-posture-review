// PreToolUse フック: 診断中だけ、Bash の AWS 呼び出しを許可リストに当てて止める。
// 診断中かどうかは ~/.aws-posture-review/active（scripts/session.ts start が作る）で決める。無ければ何もしない。
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { type ActiveSession, checkCommand } from "../scripts/lib/guard-rules.ts";

const marker = join(homedir(), ".aws-posture-review", "active");
if (!existsSync(marker)) process.exit(0);

const input = JSON.parse(readFileSync(0, "utf8"));
if (input.tool_name !== "Bash") process.exit(0);
const session: ActiveSession = JSON.parse(readFileSync(marker, "utf8"));
const problems = checkCommand(input.tool_input?.command ?? "", session);
if (problems.length) {
  console.error(`aws-posture-review のガードが止めました（診断中は読み取りだけ）:\n- ${problems.join("\n- ")}`);
  process.exit(2);
}
