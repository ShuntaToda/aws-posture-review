// フック（hooks/guard.ts）が使う判定。テストしやすいように分けている。
import { decideOperation, extractAwsCalls } from "./allowlist.ts";

export interface ActiveSession {
  forbiddenAccountIds: string[];
  allowedProfiles: string[];
}

export function checkCommand(text: string, active: ActiveSession): string[] {
  const found: string[] = [];
  for (const id of active.forbiddenAccountIds) if (text.includes(id)) found.push("扱ってはいけないアカウント ID が含まれている");
  const profiles = [
    ...[...text.matchAll(/aws-vault\s+exec\s+(?:--\S+\s+)*([\w.@-]+)/g)].map((match) => match[1]),
    ...[...text.matchAll(/--profile[\s=]+([\w.@-]+)/g)].map((match) => match[1]),
    ...[...text.matchAll(/AWS_PROFILE=([\w.@-]+)/g)].map((match) => match[1]),
  ];
  for (const profile of profiles) if (!active.allowedProfiles.includes(profile)) found.push(`プロファイル ${profile} は targets.json の対象外`);
  for (const call of extractAwsCalls(text)) {
    const decision = decideOperation(call.service, call.operation, call.args);
    if (!decision.allowed) found.push(`aws ${call.service} ${call.operation}: ${decision.reason}`);
  }
  return found;
}
