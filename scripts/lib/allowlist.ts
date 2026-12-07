// 読み取り専用の AWS CLI 呼び出しだけを通す許可リスト。
// 実行役（verify.ts / inventory.ts）とフック（hooks/guard.ts）の両方がこれを使う。

/** 値や中身を持ってくる・書き込む・資格情報を出すなど、読み取りに見えても通さない呼び出し。 */
const DENIED_OPERATIONS = new Set<string>([
  "secretsmanager get-secret-value",
  "secretsmanager batch-get-secret-value",
  "ssm get-parameter",
  "ssm get-parameters",
  "ssm get-parameters-by-path",
  "s3api get-object",
  "s3api get-object-torrent",
  "s3api select-object-content",
  "logs get-log-events",
  "logs filter-log-events",
  "logs get-log-record",
  "lambda get-function",
  "lambda get-layer-version",
  "lambda get-layer-version-by-arn",
  "codecommit get-file",
  "codecommit get-blob",
  "codecommit get-differences",
  "codecommit batch-get-commits",
  "ecr get-authorization-token",
  "ecr get-download-url-for-layer",
  "ecr batch-get-image",
  "kms decrypt",
  "kms generate-data-key",
  "sts get-session-token",
  "sts assume-role",
  "sts get-federation-token",
  "iam get-credential-report",
  "iam generate-credential-report",
  "cognito-idp admin-get-user",
  "dynamodb scan",
  "dynamodb query",
  "dynamodb get-item",
  "dynamodb batch-get-item",
  "rds download-db-log-file-portion",
  "ec2 get-password-data",
  "ec2 get-console-output",
  "ec2 get-console-screenshot",
  "cloudformation get-template",
  "codebuild batch-get-builds",
  "cloudtrail lookup-events",
  // 名前は get-/describe- でも値を返すもの
  "ssm get-parameter-history",
  "lambda get-function-configuration",
  "glue get-connection",
  "glue get-connections",
  "kinesis get-records",
  "athena get-query-results",
  "apigateway get-api-keys",
  "apigateway get-api-key",
]);

/** 読み取りの動詞のうち、許可リスト外でも通すもの（中身ではなく設定・メタ情報を返すもの）。 */
const READ_PREFIXES = ["describe-", "get-", "list-", "batch-get-"];

/** 動詞では判断できないが、読み取りとして扱ってよい呼び出し。 */
const EXTRA_ALLOWED = new Set<string>([
  "iam simulate-principal-policy",
  "iam simulate-custom-policy",
  "iam generate-service-last-accessed-details",
  "logs start-query",
  "sts get-caller-identity",
  "s3api head-bucket",
]);

/** s3 の高水準コマンドはすべて止める（cp / sync / mv / rm / presign など）。 */
const DENIED_SERVICES = new Set<string>(["s3"]);

export interface Decision {
  allowed: boolean;
  reason: string;
}

export function decideOperation(service: string, operation: string, args: string[] = []): Decision {
  const key = `${service} ${operation}`;
  if (DENIED_SERVICES.has(service)) return { allowed: false, reason: `${service} の高水準コマンドは使わない（s3api の読み取りを使う）` };
  if (DENIED_OPERATIONS.has(key)) return { allowed: false, reason: `${key} は値や中身を取り出すので許可しない` };
  if (args.some((arg) => arg === "--with-decryption")) return { allowed: false, reason: "--with-decryption は許可しない" };
  if (key === "logs start-query") return decideLogsQuery(args);
  if (EXTRA_ALLOWED.has(key)) return { allowed: true, reason: "読み取りとして扱う呼び出し" };
  if (READ_PREFIXES.some((prefix) => operation.startsWith(prefix))) return { allowed: true, reason: "読み取りの動詞" };
  return { allowed: false, reason: `${key} は読み取りの動詞ではない` };
}

/** Logs Insights は件数を数えるクエリだけ通す（本文を返させない）。 */
function decideLogsQuery(args: string[]): Decision {
  const index = args.indexOf("--query-string");
  const query = index >= 0 ? args[index + 1] ?? "" : "";
  const lastStage = query.split("|").map((stage) => stage.trim()).filter(Boolean).at(-1) ?? "";
  if (!/^stats\s+count\(\*?\)(\s+as\s+\w+)?(\s+by\s+[\w@(),.\s]+)?$/i.test(lastStage)) {
    return { allowed: false, reason: "Logs Insights は最後が `stats count() [by ...]` のクエリだけ許可する" };
  }
  if (/\bby\b[^|]*@message/i.test(lastStage)) {
    return { allowed: false, reason: "@message でのグループ化は本文が出るので許可しない" };
  }
  return { allowed: true, reason: "件数だけを返すクエリ" };
}

/** `aws ...` を含むシェルのコマンド文字列から、サービスと操作を取り出す（フック用）。 */
export function extractAwsCalls(command: string): Array<{ service: string; operation: string; args: string[] }> {
  const calls: Array<{ service: string; operation: string; args: string[] }> = [];
  const tokens = tokenize(command);
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (token !== "aws" && !token.endsWith("/aws")) continue;
    // 先頭のグローバルオプション（--region x、--profile x、--output x など）を飛ばす
    let cursor = index + 1;
    while (cursor < tokens.length && tokens[cursor].startsWith("--")) cursor += tokens[cursor].includes("=") ? 1 : 2;
    const service = tokens[cursor];
    const operation = tokens[cursor + 1];
    if (!service || !operation || service.startsWith("-")) continue;
    const args: string[] = [];
    for (let rest = cursor + 2; rest < tokens.length && !["|", "&&", "||", ";"].includes(tokens[rest]); rest++) args.push(tokens[rest]);
    calls.push({ service, operation, args });
  }
  return calls;
}

function tokenize(command: string): string[] {
  const tokens: string[] = [];
  const pattern = /'([^']*)'|"((?:\\.|[^"\\])*)"|(\|\||&&|[|;])|([^\s'"|;&]+)/g;
  for (const match of command.matchAll(pattern)) tokens.push(match[1] ?? match[2] ?? match[3] ?? match[4]);
  return tokens;
}
