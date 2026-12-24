# 会議進行のオフライン試作（WORK-COUNCIL-20261224）

手動Work。信頼された議長が合成の参照IDを登録するローカルCLI。サーバー・通知・ACK・モデル呼出し・採決・配備なし。既存サービスと無接続。

## 独立検証の入口

Python 3.11以上、リポジトリ直下で実行。先に各自で境界事例と期待値を固定し、他席の結果は後で比較する。

```sh
python3 -m agentinfra.council --demo
python3 -Werror -m unittest discover -s tests -p 'test_council.py' -v
```

demoは一時DBで3席を順に模擬する。別プロセスで再開する例は以下。専用の空ディレクトリを使い、既存DBを絶対に指定しない。

```sh
umask 077
d=$(mktemp -d) || exit 1
run_council_step() { python3 -m agentinfra.council --db "$d/rehearsal.db" "$1"; }
run_council_step '{"meeting":"m1","packet":"v1","seats":["a","b"],"seconds":900}'
run_council_step '{"meeting":"m1","packet":"v1","phase":"initial","seat":"a","ref":"a1"}'
run_council_step '{"meeting":"m1"}'
run_council_step '{"meeting":"m1","packet":"v1","phase":"initial","seat":"b","ref":"b1"}'
run_council_step '{"meeting":"m1","packet":"v1","phase":"challenge","seat":"a","reply_to":"b","ref":"a2"}'
run_council_step '{"meeting":"m1","packet":"v1","phase":"challenge","seat":"b","reply_to":"a","ref":"b2"}'
run_council_step '{"meeting":"m1","packet":"v1","phase":"final","seat":"a","decision":"revise","ref":"a3"}'
run_council_step '{"meeting":"m1","packet":"v1","phase":"final","seat":"b","decision":"defer","ref":"b3"}'
```

- 入力版 packet と各回答 ref は議長が原典と対応づける不変ID。本文、資格情報、URLは渡さない。参照先の実在・版・アクセス権は未検証。
- 2〜5席、最大1800秒、3段階各席1件。発言数の上限でありトークン予算は別。challenge は別席の初回回答への応答。異論なしも記録可。final は維持・修正・撤回・保留。closed は記録完了のみ。
- 各段階の全件が揃うまで published にはその段階を出さない。DBを直接読める人や共有原典には秘匿性なし。初回回答を共通Issueに先出ししない。
- 同一枠の同内容再入力は冪等、上書き禁止。期限は次の操作時に判定し、期限以降の入力は拒否。expired は中断段階と未回答席を保持し、再開には別IDで新たな判断が必要。異常終了後は同じDBで状態照会。

## VPSへ進める前に

1. Antigravityは仕様から独立に反例を作り、開示順序、欠席、異論保持、通信回数と効果測定の妥当性を確認。Claudeは実装の並行更新・停止復帰・時計・権限境界を確認。各自対象SHA、手順、実測、未確認、判定をPRに返す。
2. 両者の確認後、承認された版だけを隔離作業場所に置き、一般権限、専用一時DB、合成IDで上記を単発実行。既存DB、サービス、ポート、cron、鍵、合図には触れない。異常時は終了し既存系に接続しない。常駐化は対象外。
3. 実席接続は別PR。認証済み送信元と席の一致、原典の版検査、非公開の個別提出先、重複起動抑止、予算、期限、停止、監査を先に検証。既存の通知深度・宛先上限を迂回しない。CLIをHTTPや未検証のシェル入力へ直結しない。
