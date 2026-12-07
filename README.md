# aws-posture-review

複数の AWS アカウントと複数のリポジトリを読み取りだけで診断し、Claude Security と同じ CRITICAL / HIGH / MEDIUM / LOW の一覧を作る Claude Code プラグインです。

- 道具: Prowler（AWS の設定）、Checkov（IaC・Dockerfile・GitHub Actions）、Trivy（AMI）
- Claude: エージェントで当たりを挙げ、読み取りの確認コマンドで確かめ、2 方向から検証して最終判定を付ける
- 出力: `RESULTS.md`（道具の重大度と Claude の重大度を並べた一覧）、`results.sarif`、`findings.jsonl`

## 必要なもの

- Node.js 22.6 以降（TypeScript を型を外して直接動かす。npm の依存はなし）
- AWS CLI、aws-vault（`guard.credentialCommand` で変えられる）
- Prowler / Checkov: `uv tool install --python 3.12 prowler`、`uv tool install --python 3.12 checkov`
- Trivy: `brew install trivy`

`node scripts/preflight.ts --targets targets.json` で揃っているかを確かめられます。

## 使い方

1. `examples/targets.example.json` を写して `targets.json` を作る（置き場はリポジトリの外がよい）。
2. Claude Code でこのプラグインを読み込む。

   ```bash
   claude --plugin-dir /path/to/aws-posture-review
   ```

3. 「targets.json で AWS とリポジトリを診断して」と頼む。スキル `aws-posture-review` が手順に番号を振り、1 つずつ OK を取りながら進めます。

スクリプトだけを手で流すこともできます。

```bash
node scripts/run-prowler.ts --targets targets.json --accounts sandbox-a
```

```bash
node scripts/run-checkov.ts --targets targets.json
```

```bash
node scripts/normalize.ts --targets targets.json
```

```bash
node scripts/report.ts --targets targets.json
```

## targets.json

| 項目 | 内容 |
|---|---|
| `project` | 報告の見出しに使う名前 |
| `outputDir` | 出力の置き場（targets.json からの相対パス）。日付ごとのフォルダができる |
| `accounts[]` | `name`、`accountId`、`profile`、`environment`（dev / stg / prod / other）、`regions`、`tools`、`amis`（Trivy 用。`amiId` か `launchTemplateName`） |
| `repos[]` | `name`、`path`、`iacPaths`、`checkovFrameworks`、`exclude`、`claudeSecurityResults`（JSONL / JSON / SARIF） |
| `relations[]` | アカウントとリポジトリのつながり。cross-account エージェントが辿る |
| `guard.forbiddenAccountIds` | 出てきたら止めるアカウント ID。出力からは伏せ、指摘ごと捨てる |
| `guard.allowedEnvironments` | 流してよい環境。既定は `["dev"]` |
| `guard.credentialCommand` | 資格情報の前置き。`{profile}` が置き換わる |

## 読み取りだけにするための仕組み

- `scripts/lib/allowlist.ts`: 通す AWS 呼び出しの許可リスト。`describe-` / `get-` / `list-` / `batch-get-` と一部の読み取り（simulate など）だけを通し、値や中身を返すもの（`get-secret-value`、`s3api get-object`、`logs get-log-events`、`lambda get-function`、`lambda get-function-configuration` など）は止める。Logs Insights は最後が `stats count()` のクエリだけ。
- `scripts/verify.ts` と `scripts/inventory.ts`: 流す前に全件を許可リストへ当て、1 件でも外れていれば何も流さない。
- `hooks/guard.ts`: `node scripts/session.ts start` で診断中の目印を付けている間だけ、Bash の AWS 呼び出し・対象外のプロファイル・禁止アカウント ID を止める。目印が無いときは何もしない。
- `scripts/lib/redact.ts`: 出力に残る鍵・トークン・パスワードらしい値を伏せ、禁止アカウント ID を `[FORBIDDEN-ACCOUNT]` に置き換える。

`ecs describe-task-definition` のように、設定を読む呼び出しでも環境変数の値が含まれるものがあります。確認コマンドでは `--query` で必要な項目だけに絞ってください。

## 構成

```
.claude-plugin/plugin.json
skills/aws-posture-review/SKILL.md   手順（番号つき・1 つずつ OK）
agents/                              当たりを挙げる 5 つと、検証する 2 つ
hooks/                               診断中だけ効くガード
scripts/                             道具の実行・棚卸し・確認・正規化・報告
examples/                            targets / checks / verdicts の例
```

## ライセンス

MIT
