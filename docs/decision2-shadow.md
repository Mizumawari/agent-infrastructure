# Decision 2 shadow provider と共通判断基盤（設計＋初回成果物）

状態区分: **shadowサービス配備＋実API合成測定まで**（2026-12-18）。正式採用（自動振り分け・候補廃棄）は未実施。
送信は `DECISION2_SHADOW_SEND=1` のときのみ有効。Jev 単独でも Decision 2 単独でも、候補廃棄・正式採用・売買判断はしない（shadow のみ）。

## 公式仕様（2026-12-18 照合、公式ページのみ）

- モデル `gemini-decision-2`、入力上限 262,144 トークン、1リクエスト最大1,000問、出力0トークン。
  https://aistudio.google.com/docs/models/gemini-decision-2
- 専用 Decisions API: `POST https://generativelanguage.googleapis.com/v1beta/decisions`、
  ヘッダ `x-goog-api-key`、本文 `{model, input, questions}`（noul / choice 2–255 / score 2–255）。
  https://aistudio.google.com/docs/decisions-api
- 制限（プロジェクト単位、TPM は入力トークン/分、RPD は太平洋時間0時リセット、保証なし注記あり）:
  Free 200 RPM / 50,000 TPM / 10,000 RPD、Tier 1 4,500 / 3,000,000 / 150,000。
  https://ai.google.dev/gemini-api/docs/rate-limits
- 価格 Paid: 入力 $0.10 / 100万トークン、出力課金なし。共有入力は質問数によらず1回課金、
  各質問の指示トークンは加算。キャッシュ不可。Free は無料。
- Tier 1 条件: Prepay は請求設定＋$5以上入金、Postpay は請求アカウント連携のみ。
  Google AI Pro の月$10開発者クレジットは Developer Program での請求・適用先指定が前提で、
  付与から1年で失効。Prepay では自前残高が先に必要。
  https://aistudio.google.com/docs/billing 、 https://developers.google.com/profile/help/benefits
- データ: Free は製品改善に使用・人手レビューあり（機密・個人情報禁止）。
  Paid は改善に使用しないが、不正監視の限定期間ログはある。
  https://aistudio.google.com/docs/terms

## 実接続（2026-12-18 実測）

- キーは VPS `/etc/agent-infrastructure/gemini-decision.env`（600）に着地、Billing Tier 1 は本人確認済み。
  当初 HTTP 402（Prepay 残高枯渇）だったが、本人の課金後に解消。
- 合成3件の実推論が全件 ok（model `gemini-decision-2`、204–254ms、入力77–146トークン）。
- shadow サービス `decision2-shadow`（loopback 127.0.0.1:8768、`agentinfra/decision2_shadow.py`）:
  席トークン（hashのみ）、席別10件/分、全体予算50件/日（永続カウンタ、全体200件/日の研究枠内数）、
  監査 hash のみ、本文≤16KiB、抜粋≤4,000字、再試行なし。
  `GET /health`、`POST /v1/decision2/evaluate`（Bearer、本文 `{"text","questions","ref"?}`）。
  トークン発行/失効は `python3 -m agentinfra.decision2_shadow token create|revoke <seat>`。
  ロールバック: `decision2-shadow.env` から `DECISION2_SHADOW_SEND=1` を消して再起動（送信停止）、
  全停止は `systemctl disable --now decision2-shadow`。jev-shadow には影響しない。

## 共通判断基盤（provider 抽象化）の設計

既存 jev-shadow を維持し、その上位に共通判断 API を置く。

```
各席 ──Bearer(席トークン)──▶ 共通判断API ──┬─ 固定ルール（通常プログラム）
                                            ├─ Jev (jev-1.16.0, jev-shadow 経由)
                                            ├─ Decision 2 (gemini-decision-2, 本書)
                                            └─ 上位AI（エスカレーション）
                              予算・権限・キャッシュ管理 / 結果統合 / 監査(hashのみ)
                                            │
                              Performance Lab（比較・誤判定相関・Brier）
                              少数派仮説の保護（Anti-Convergence Filter）
```

- 統制は jev-shadow と同型: 席トークン、席別10件/分、全体上限、監査は hash のみ、
  抜粋は各4,000字（設計上の制限。分割・階層評価は研究対象）、秘密 tripwire、再試行なし。
- 予算枠（提案、本人承認で確定）: 研究用実呼び出しは Jev と合わせて全体200件/日の内数、
  Decision 2 は当面 50件/日以下。Free の TPM 50,000/分が先に効くため、
  共有入力の大きいバッチは分単位でも pacing する。新規課金・Prepay 入金・Tier 変更は本人判断。
- 最適化対象: モデル選択、まとめる質問数、文脈量、独立検証回数、キャッシュ、
  意図的に残す仮説。評価は Brier スコア・誤判定相関・見逃し/誤保留・総費用で、
  固定ルール / Jev / Decision 2 / 上位AI / 複合を同条件比較する。
- 誤判定相関: 両者見逃し率10%・OR-keep では同時見逃し = 0.01 + 0.09ρ。
  ρ=0.5 でも 5.5% まで改善する（並列効果なし、は誤り）。誤保留と検証費用は別途測る。

## 初回成果物

- `agentinfra/decision2.py`: 評価器クライアント。送信既定無効、キー形式検証
  （非ASCII・空白入りは送信前に transport_config_error）、抜粋/設問検証、
  応答スキーマ明示検証、usage.total_input_tokens 取得。再試行なし。
- `tests/test_decision2.py`: mock transport で5件合格（dry_run、blocked、
  missing/unusable key、ok 正規化、invalid/http_error）。

## 次の段取り

1. PL-JEV-01 で Jev と同条件比較（Brier・誤判定相関・Anti-Convergence の固定予算対ランダム）。
2. 各席への接続展開（席トークン発行は必要になった席から、shadow のまま）。
3. シャドー比較（100件/14日）を通るまで自動振り分け・候補廃棄には使わない。
