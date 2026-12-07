// 出力に秘密らしい値や、扱ってはいけないアカウント ID を残さないための処理。

interface SecretRule {
  name: string;
  pattern: RegExp;
  // キー名など、残してよい前置きを含む置き換え文字列
  replacement: string;
}

const SECRET_RULES: SecretRule[] = [
  { name: "aws-access-key", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: "[REDACTED]" },
  {
    name: "aws-secret-key",
    pattern: /((?:aws_secret_access_key|SecretAccessKey)"?\s*[:=]\s*"?)[A-Za-z0-9/+=]{40}/gi,
    replacement: "$1[REDACTED]",
  },
  {
    name: "session-token",
    pattern: /((?:SessionToken|aws_session_token)"?\s*[:=]\s*"?)[A-Za-z0-9/+=]{100,}/gi,
    replacement: "$1[REDACTED]",
  },
  {
    name: "private-key",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED PRIVATE KEY]",
  },
  { name: "bearer", pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g, replacement: "Bearer [REDACTED]" },
  {
    name: "password-assignment",
    pattern: /((?:password|passwd|secret|api[_-]?key|token)"?\s*[:=]\s*")[^"\s]{6,}(")/gi,
    replacement: "$1[REDACTED]$2",
  },
  { name: "presigned-signature", pattern: /(X-Amz-Signature=)[0-9a-f]{64}/gi, replacement: "$1[REDACTED]" },
];

export interface RedactionResult {
  text: string;
  maskedForbiddenIds: number;
  maskedSecrets: number;
}

export function redact(text: string, forbiddenAccountIds: string[]): RedactionResult {
  let maskedForbiddenIds = 0;
  let maskedSecrets = 0;
  let output = text;
  for (const id of forbiddenAccountIds) {
    const parts = output.split(id);
    maskedForbiddenIds += parts.length - 1;
    output = parts.join("[FORBIDDEN-ACCOUNT]");
  }
  for (const rule of SECRET_RULES) {
    output = output.replace(rule.pattern, (...args: unknown[]) => {
      maskedSecrets++;
      const match = args[0] as string;
      return match.replace(new RegExp(rule.pattern.source, rule.pattern.flags.replace("g", "")), rule.replacement);
    });
  }
  return { text: output, maskedForbiddenIds, maskedSecrets };
}

export function containsForbidden(text: string, forbiddenAccountIds: string[]): boolean {
  return forbiddenAccountIds.some((id) => text.includes(id));
}
