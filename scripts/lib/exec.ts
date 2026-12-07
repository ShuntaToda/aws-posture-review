// 外部コマンドの実行。標準出力・標準エラーをそのまま返す。
import { spawnSync } from "node:child_process";

export interface ExecResult {
  status: number;
  stdout: string;
  stderr: string;
}

export function run(command: string[], options: { env?: NodeJS.ProcessEnv; cwd?: string; inherit?: boolean } = {}): ExecResult {
  const [file, ...args] = command;
  const result = spawnSync(file, args, {
    env: { ...process.env, AWS_PAGER: "", ...options.env },
    cwd: options.cwd,
    encoding: "utf8",
    maxBuffer: 1024 * 1024 * 512,
    stdio: options.inherit ? ["inherit", "inherit", "inherit"] : ["ignore", "pipe", "pipe"],
  });
  if (result.error) throw result.error;
  return { status: result.status ?? 1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

export function which(binary: string): string | undefined {
  const result = spawnSync("which", [binary], { encoding: "utf8" });
  return result.status === 0 ? result.stdout.trim() : undefined;
}

/** 資格情報コマンド越しに sts get-caller-identity を呼び、想定のアカウントか確かめる。 */
export function assertAccount(prefix: string[], expectedAccountId: string): void {
  const result = run([...prefix, "aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"]);
  if (result.status !== 0) {
    throw new Error(`sts get-caller-identity に失敗しました: ${result.stderr.trim()}`);
  }
  const actual = result.stdout.trim();
  if (actual !== expectedAccountId) {
    throw new Error(`想定外のアカウントです。想定 ${expectedAccountId} / 実際 ${actual}`);
  }
}
