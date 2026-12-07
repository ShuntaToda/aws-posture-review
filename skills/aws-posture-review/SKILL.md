---
name: aws-posture-review
description: 複数の AWS アカウントと複数のリポジトリを読み取りだけで診断し、Claude Security と同じ CRITICAL/HIGH/MEDIUM/LOW の一覧（RESULTS.md と SARIF）を作る。Prowler・Checkov・Trivy を流し、エージェントで深掘りと検証をして最終判定を出す。「AWS の設定を診断して」「Prowler を流して」「AWS とリポジトリをまとめて脆弱性診断して」と言われたときに使う。
---

# aws-posture-review

スクリプトはこのプラグインの `scripts/` にあります。以下 `$P` はプラグインのフォルダ（`${CLAUDE_PLUGIN_ROOT}`）、`T` は targets.json のパスです。Node 22.6 以降で、`node $P/scripts/xxx.ts` のように型を外して直接動かします。

## いつも守ること

- AWS は読み取りだけ。書き込み・権限の引き上げ・管理者プロファイルは使わない。
- 手順に番号を振り、1 つずつ人の OK を取ってから流す。OK は「手順 N OK」の形で受け取る。番号の無い OK や、どの手順か曖昧な OK には、どの手順かを聞き返してから流す。待っている OK は常に 1 つだけにする。
- 失敗したら止めて報告する。勝手に別の方法で続けない。
- 秘密の値を表示・記録しない。読み取ったファイルに値があっても、種類と場所だけ書く。
- targets.json の `guard.forbiddenAccountIds` が出力や読んだファイルに出たら、その場で止め、ID を書かずに報告する。
- `guard.allowedEnvironments` に無い環境（既定では dev 以外）は流さない。広げるかどうかは人が決める。
- 出力は targets.json の `outputDir` の下だけ。リポジトリや共有ドライブには置かない。

## 手順

各手順で、流すコマンドと、何を読む・何を書くかを人に示し、OK を待つ。

### 準備

1. `node $P/scripts/preflight.ts --targets T`（道具の有無を見るだけ。足りなければ入れ方を示して止まる）
2. `node $P/scripts/session.ts start --targets T`（診断中の目印。付いている間、フックが許可リスト外の AWS 呼び出しを止める）

### 道具を流す

アカウントごとに番号を分ける。aws-vault の MFA はポップアップで出る。

3. `node $P/scripts/run-prowler.ts --targets T --accounts <name>`（1 アカウント 30〜60 分。バックグラウンドで流す）
4. `node $P/scripts/run-checkov.ts --targets T --repos <name>`
5. `node $P/scripts/run-trivy.ts --targets T --accounts <name>`（amis があるアカウントだけ）
6. `node $P/scripts/inventory.ts --targets T --accounts <name>`（先に `--dry-run` で流す呼び出しを見せる）
7. `node $P/scripts/normalize.ts --targets T`（findings.jsonl を作る。AWS は呼ばない）

### 深掘り（AWS は呼ばない）

8. 次のエージェントを並べて呼ぶ。渡すのは targets.json のパス、出力フォルダ、findings.jsonl、inventory/ のパス。
   - `aws-posture-review:lead-iam`
   - `aws-posture-review:lead-network-data`
   - `aws-posture-review:lead-secrets-cicd`
   - `aws-posture-review:lead-code-cloud`
   - `aws-posture-review:cross-account`（アカウントかリポジトリが 2 つ以上のとき）
9. 返ってきた leads を重ねてまとめ、`<outputDir>/<date>/INVESTIGATION.md` に書く。checks はアカウントごとに `<outputDir>/<date>/checks/<account>.json`（`{"checks": [...]}`）にまとめる。

### 確かめる

10. `node $P/scripts/verify.ts --targets T --account <name> --checks <file> --dry-run` を流して呼び出し一覧を見せる。許可リストに合わないものがあれば直す。
11. OK の後に `--dry-run` を外して流す。想定外のエラーで止まったら報告する。
12. `aws-posture-review:verify-real` と `aws-posture-review:verify-mitigated` を並べて呼ぶ。渡すのは leads の主張（推論は渡さない）と verify/ のパス。

### 判定と報告

13. 2 つの検証結果と道具の指摘から、`<outputDir>/<date>/verdicts.json` を書く（形は `$P/examples/verdicts.example.json`）。
    - 重大度は Claude Security と同じ考え方で決める: 悪用のしやすさ（誰が、どこから、前提がいくつ要るか）× 影響（何が読める・変えられるか）。呼び方は CVSS v4.0 の CRITICAL / HIGH / MEDIUM / LOW。
    - 確度は verify-real の前提がどこまで確認できたかで決める。未確認の前提が残るものは「確度 低」にし、`humanChecks` に回す。
    - verify-mitigated が「緩和あり」としたものは、止まる段を書いて重大度を下げる。
    - 道具の指摘には `findings` で個別の重大度と注記を付ける。キーは指摘の id、`source:target:ruleId`、`source:ruleId` のどれでもよい。
14. `node $P/scripts/report.ts --targets T` で RESULTS.md と results.sarif を作る。
15. `node $P/scripts/session.ts stop` で目印を外す。

報告では、最終判定の一覧（重大度・確度・1 行の内容）、人に確認してほしいこと、見ていない範囲、出力の場所を伝える。
