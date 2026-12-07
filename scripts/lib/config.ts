// targets.json の読み込みと検証。複数アカウント・複数リポジトリを 1 つのファイルで扱う。
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export type Environment = "dev" | "stg" | "prod" | "other";
export type Tool = "prowler" | "checkov" | "trivy";

export interface AccountTarget {
  name: string;
  accountId: string;
  profile: string;
  environment: Environment;
  regions: string[];
  tools: Tool[];
  amis?: AmiTarget[];
}

export interface AmiTarget {
  description: string;
  region: string;
  amiId?: string;
  launchTemplateName?: string;
}

export interface RepoTarget {
  name: string;
  path: string;
  iacPaths: string[];
  checkovFrameworks?: string[];
  exclude?: string[];
  claudeSecurityResults?: string;
}

export interface Relation {
  from: string;
  to: string;
  description: string;
}

export interface Guard {
  forbiddenAccountIds: string[];
  allowedEnvironments: Environment[];
  credentialCommand: string[];
}

export interface Targets {
  project: string;
  outputDir: string;
  accounts: AccountTarget[];
  repos: RepoTarget[];
  relations: Relation[];
  guard: Guard;
  baseDir: string;
}

const ACCOUNT_ID = /^\d{12}$/;

// 設定の誤りはスタックトレースではなく、理由だけを出して止める
process.on("uncaughtException", (error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});

export function loadTargets(path: string): Targets {
  const absolute = resolve(path);
  const raw = JSON.parse(readFileSync(absolute, "utf8"));
  const baseDir = dirname(absolute);
  const targets: Targets = {
    project: requireString(raw.project, "project"),
    outputDir: resolve(baseDir, requireString(raw.outputDir, "outputDir")),
    accounts: (raw.accounts ?? []).map(validateAccount),
    repos: (raw.repos ?? []).map((repo: RepoTarget) => ({
      ...repo,
      path: resolve(baseDir, requireString(repo.path, "repos[].path")),
      claudeSecurityResults: repo.claudeSecurityResults ? resolve(baseDir, repo.claudeSecurityResults) : undefined,
    })),
    relations: raw.relations ?? [],
    guard: {
      forbiddenAccountIds: raw.guard?.forbiddenAccountIds ?? [],
      allowedEnvironments: raw.guard?.allowedEnvironments ?? ["dev"],
      credentialCommand: raw.guard?.credentialCommand ?? ["aws-vault", "exec", "{profile}", "--"],
    },
    baseDir,
  };
  for (const id of targets.guard.forbiddenAccountIds) {
    if (!ACCOUNT_ID.test(id)) throw new Error(`guard.forbiddenAccountIds に 12 桁でない値があります: ${id}`);
  }
  for (const account of targets.accounts) {
    if (targets.guard.forbiddenAccountIds.includes(account.accountId)) {
      throw new Error(`accounts.${account.name} は guard.forbiddenAccountIds に入っています`);
    }
  }
  return targets;
}

/** 実行してよいアカウントだけを返す。名前の指定があればそれに絞る。 */
export function selectAccounts(targets: Targets, names?: string[]): AccountTarget[] {
  const selected = targets.accounts.filter((account) => !names?.length || names.includes(account.name));
  if (names?.length && selected.length !== names.length) {
    const known = targets.accounts.map((account) => account.name).join(", ");
    throw new Error(`知らないアカウント名があります。指定: ${names.join(", ")} / 定義: ${known}`);
  }
  for (const account of selected) {
    if (!targets.guard.allowedEnvironments.includes(account.environment)) {
      throw new Error(
        `${account.name} は環境 ${account.environment} です。guard.allowedEnvironments（${targets.guard.allowedEnvironments.join(", ")}）に入れてから実行してください`,
      );
    }
  }
  return selected;
}

export function selectRepos(targets: Targets, names?: string[]): RepoTarget[] {
  return targets.repos.filter((repo) => !names?.length || names.includes(repo.name));
}

/** aws-vault などの資格情報コマンドの前置きを作る。 */
export function credentialPrefix(targets: Targets, account: AccountTarget): string[] {
  return targets.guard.credentialCommand.map((part) => part.replaceAll("{profile}", account.profile));
}

function validateAccount(account: AccountTarget): AccountTarget {
  requireString(account.name, "accounts[].name");
  requireString(account.profile, "accounts[].profile");
  if (!ACCOUNT_ID.test(account.accountId ?? "")) {
    throw new Error(`accounts.${account.name}.accountId は 12 桁の数字にしてください`);
  }
  if (!Array.isArray(account.regions) || account.regions.length === 0) {
    throw new Error(`accounts.${account.name}.regions を 1 つ以上指定してください`);
  }
  return { ...account, tools: account.tools ?? ["prowler"] };
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`${field} がありません`);
  return value;
}

/** コマンドライン引数の簡易パーサー（--key value / --flag）。 */
export function parseArgs(argv: string[]): { options: Record<string, string>; flags: Set<string>; lists: Record<string, string[]> } {
  const options: Record<string, string> = {};
  const lists: Record<string, string[]> = {};
  const flags = new Set<string>();
  for (let index = 0; index < argv.length; index++) {
    const current = argv[index];
    if (!current.startsWith("--")) continue;
    const key = current.slice(2);
    const next = argv[index + 1];
    if (next === undefined || next.startsWith("--")) {
      flags.add(key);
      continue;
    }
    options[key] = next;
    lists[key] = next.split(",").map((value) => value.trim()).filter(Boolean);
    index++;
  }
  return { options, flags, lists };
}

export function today(): string {
  return new Date().toISOString().slice(0, 10);
}
