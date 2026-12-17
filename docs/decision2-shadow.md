# Decision 2 shadow provider と共通判断基盤（設計＋初回成果物）

状態区分: **設計＋評価器クライアント実装＋単体テストまで**。サービス配備・実API測定・正式採用は未実施。
前提が揃うまで送信は無効（dry_run 既定）。Jev 単独でも Decision 2 単独でも、候補廃棄・正式採用・売買判断はしない（shadow のみ）。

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

## 現在の詰まり（2026-12-18 00:55 実測）

- VPS `/etc/agent-infrastructure/gemini-decision.env`（600、root、98バイト、1行、
  `GEMINI_API_KEY=` 形式）は存在するが、値は非ASCII文字と空白を含み API キー形式ではない
  （プレースホルダ等の誤配置とみられる。値は未読・未記録）。
- このため実接続試験は未実施。Tier（Free / Tier 1）も未確定。
- 本人の次の一手: AI Studio で発行したキーを同ファイルへ
  `GEMINI_API_KEY=<キー本体のみ、空白・引用符なし>` の1行で置き直し、600 を維持。
  あわせて https://aistudio.google.com/projects の Billing Tier 列で
  プロジェクト名と Tier 表示だけ共有（キー本体は共有しない）。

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

1. 本人が Prepay 残高を補充するか Postpay 連携へ切り替えるか判断（課金ゲート）。
2. 合成≤5件の実接続試験（status / latency / tokens）。
3. shadow サービス化（jev-shadow 同型の席トークン・上限・監査、送信は合成のみから）。
4. PL-JEV-01 で Jev と同条件比較（Brier・誤判定相関・Anti-Convergence の固定予算対ランダム）。
