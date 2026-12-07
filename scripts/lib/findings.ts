// 道具ごとの出力を 1 つの形（Finding）にそろえる。
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { relative } from "node:path";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | "UNRATED";
export type Source = "prowler" | "checkov" | "trivy" | "claude-security";

export const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNRATED"];

export interface Finding {
  id: string;
  source: Source;
  target: string;
  targetKind: "account" | "repo";
  ruleId: string;
  title: string;
  toolSeverity: Severity;
  resource: string;
  region?: string;
  file?: string;
  line?: number;
  detail: string;
  remediation?: string;
  url?: string;
}

export function findingId(parts: string[]): string {
  return createHash("sha1").update(parts.join("\u0000")).digest("hex").slice(0, 12);
}

export function toSeverity(value: unknown): Severity {
  const upper = String(value ?? "").toUpperCase();
  if (upper === "INFORMATIONAL") return "INFO";
  return (SEVERITY_ORDER as string[]).includes(upper) ? (upper as Severity) : "UNRATED";
}

/** 区切り文字つき・引用符つき CSV の読み取り（Prowler の CSV は ; 区切りで、値に改行や ; を含む）。 */
export function parseDelimited(text: string, delimiter = ";"): Record<string, string>[] {
  const rows: string[][] = [];
  let field = "";
  let row: string[] = [];
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') {
        field += '"';
        index++;
      } else if (char === '"') {
        quoted = false;
      } else {
        field += char;
      }
      continue;
    }
    if (char === '"') quoted = true;
    else if (char === delimiter) {
      row.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[index + 1] === "\n") index++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += char;
  }
  if (field.length || row.length) {
    row.push(field);
    rows.push(row);
  }
  const [header, ...body] = rows.filter((cells) => cells.some((cell) => cell.length));
  return body.map((cells) => Object.fromEntries(header.map((name, index) => [name, cells[index] ?? ""])));
}

export function fromProwler(rows: Record<string, string>[], target: string): Finding[] {
  return rows
    // MANUAL は Prowler が自動で判定できず、人の確認が要るもの
    .filter((row) => (row.STATUS === "FAIL" || row.STATUS === "MANUAL") && row.MUTED !== "True")
    .map((row) => ({
      id: findingId(["prowler", target, row.CHECK_ID, row.RESOURCE_UID, row.REGION]),
      source: "prowler" as const,
      target,
      targetKind: "account" as const,
      ruleId: row.CHECK_ID,
      title: row.STATUS === "MANUAL" ? `（要手動確認）${row.CHECK_TITLE}` : row.CHECK_TITLE,
      toolSeverity: toSeverity(row.SEVERITY),
      resource: row.RESOURCE_UID || row.RESOURCE_NAME,
      region: row.REGION,
      detail: row.STATUS_EXTENDED,
      remediation: row.REMEDIATION_RECOMMENDATION_TEXT || undefined,
      url: row.REMEDIATION_RECOMMENDATION_URL || row.RELATED_URL || undefined,
    }));
}

interface CheckovFailed {
  check_id: string;
  check_name: string;
  file_path: string;
  file_abs_path?: string;
  file_line_range?: number[];
  resource: string;
  severity?: string | null;
  guideline?: string | null;
}

/**
 * Checkov に -d を複数渡すと、あるフォルダのファイルを別のフォルダの下にあるように重ねて報告することがある
 * （例: -d a -d b のとき、a/x/Dockerfile が b/x/Dockerfile としても出る）。
 * repoPath があれば、実在しないパスの指摘を捨て、パスをリポジトリからの相対にする。
 */
export function fromCheckov(report: unknown, target: string, repoPath?: string): Finding[] {
  const reports = (Array.isArray(report) ? report : [report]) as Array<{ check_type?: string; results?: { failed_checks?: CheckovFailed[] } }>;
  const seen = new Set<string>();
  return reports.flatMap((entry) =>
    (entry.results?.failed_checks ?? [])
      .filter((check) => !repoPath || !check.file_abs_path || existsSync(check.file_abs_path))
      .map((check) => ({ ...check, file_path: repoPath && check.file_abs_path ? `/${relative(repoPath, check.file_abs_path)}` : check.file_path }))
      .filter((check) => {
        const key = `${check.check_id}\u0000${check.file_path}\u0000${check.file_line_range?.[0] ?? ""}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .map((check) => ({
      id: findingId(["checkov", target, check.check_id, check.file_path, check.resource]),
      source: "checkov" as const,
      target,
      targetKind: "repo" as const,
      ruleId: check.check_id,
      title: check.check_name,
      toolSeverity: toSeverity(check.severity),
      resource: check.resource,
      file: check.file_path,
      line: check.file_line_range?.[0],
      detail: `${entry.check_type ?? ""}: ${check.check_name}`,
      url: check.guideline ?? undefined,
    })),
  );
}

interface TrivyVulnerability {
  VulnerabilityID: string;
  PkgName: string;
  InstalledVersion: string;
  FixedVersion?: string;
  Severity: string;
  Title?: string;
  PrimaryURL?: string;
}

export function fromTrivy(report: { ArtifactName?: string; Results?: Array<{ Target: string; Vulnerabilities?: TrivyVulnerability[] }> }, target: string): Finding[] {
  const artifact = report.ArtifactName ?? "";
  return (report.Results ?? []).flatMap((result) =>
    (result.Vulnerabilities ?? []).map((vulnerability) => ({
      id: findingId(["trivy", target, artifact, vulnerability.VulnerabilityID, vulnerability.PkgName, vulnerability.InstalledVersion]),
      source: "trivy" as const,
      target,
      targetKind: "account" as const,
      ruleId: vulnerability.VulnerabilityID,
      title: vulnerability.Title ?? vulnerability.VulnerabilityID,
      toolSeverity: toSeverity(vulnerability.Severity),
      resource: `${artifact} ${result.Target} ${vulnerability.PkgName}@${vulnerability.InstalledVersion}`,
      detail: vulnerability.FixedVersion ? `修正版: ${vulnerability.FixedVersion}` : "修正版なし",
      url: vulnerability.PrimaryURL,
    })),
  );
}

/** Claude Security の結果（JSONL / JSON 配列 / SARIF）を緩く読む。 */
export function fromClaudeSecurity(text: string, target: string): Finding[] {
  const trimmed = text.trim();
  let items: Array<Record<string, unknown>>;
  if (trimmed.startsWith("{") && trimmed.includes('"runs"')) return fromSarif(JSON.parse(trimmed), target);
  if (trimmed.startsWith("[")) items = JSON.parse(trimmed);
  else items = trimmed.split("\n").filter(Boolean).map((line) => JSON.parse(line));
  return items.map((item) => {
    const ruleId = String(item.id ?? item.rule_id ?? item.category ?? "claude-security");
    const file = (item.file ?? item.path ?? item.location) as string | undefined;
    return {
      id: findingId(["claude-security", target, ruleId, String(file ?? ""), String(item.title ?? "")]),
      source: "claude-security" as const,
      target,
      targetKind: "repo" as const,
      ruleId,
      title: String(item.title ?? item.summary ?? ruleId),
      toolSeverity: toSeverity(item.severity),
      resource: String(file ?? ""),
      file,
      line: typeof item.line === "number" ? item.line : undefined,
      detail: String(item.description ?? item.summary ?? ""),
      remediation: item.recommendation ? String(item.recommendation) : undefined,
    };
  });
}

function fromSarif(sarif: { runs: Array<{ results?: Array<Record<string, any>> }> }, target: string): Finding[] {
  const levelToSeverity: Record<string, Severity> = { error: "HIGH", warning: "MEDIUM", note: "LOW", none: "INFO" };
  return sarif.runs.flatMap((sarifRun) =>
    (sarifRun.results ?? []).map((result) => {
      const location = result.locations?.[0]?.physicalLocation;
      const file = location?.artifactLocation?.uri as string | undefined;
      const ruleId = String(result.ruleId ?? "claude-security");
      const severity = result.properties?.severity ? toSeverity(result.properties.severity) : levelToSeverity[result.level ?? "warning"];
      return {
        id: findingId(["claude-security", target, ruleId, String(file ?? ""), String(result.message?.text ?? "")]),
        source: "claude-security" as const,
        target,
        targetKind: "repo" as const,
        ruleId,
        title: String(result.message?.text ?? ruleId).split("\n")[0],
        toolSeverity: severity,
        resource: String(file ?? ""),
        file,
        line: location?.region?.startLine,
        detail: String(result.message?.text ?? ""),
      };
    }),
  );
}
