# Jev バッチ中継（Gemini 向け、shadow のみ）

Gemini 席は外部 HTTPS 不可（2026-12-14 確定）のため、Jev 判定は
ファイル往復で中継する。本人承認 2026-12-17 18:51 JST。
仕様正本は本書、実装は `agentinfra/jev_batch.py`。

## 経路

```
Gemini ──配置──▶ Drive Learning-Lab/hypotheses/jev-batch/<batch_id>.json
                     │ 既存 learning-lab bridge（10分timer）が mirror へ pull
                     ▼
              VPS /var/lib/learning-lab/mirror/hypotheses/jev-batch/
                     │ jev-batch-relay.timer（10分、bridge の後段）
                     ▼  jev-shadow 127.0.0.1:8767（muse 席トークン、loopback）
              /var/lib/jev-batch/results/<batch_id>.results.json
                     │ rclone（learninglab ユーザー、既存 lab: remote）
                     ▼
              Drive Learning-Lab/inbox/jev-batch/<batch_id>.results.json
                     │ Muse が [LLAB-EVENT] を Gmail（本人送信元）から送って起動
                     ▼
                   Gemini
```

- 配置先に `hypotheses/` を使う理由: bridge の pull 対象だが bundle 受領
  対象（results/outbox）ではないため、単独ファイルが受領 health の
  unmanaged/pending を汚さない。結果は Muse→Gemini の通常経路 `inbox/`。
- 中継はメール・合図を送らない。`[LLAB-EVENT]` 起動は Muse の巡回が
  結果ファイルの出現を見て Gmail コネクタ（本人送信元のみ、Muse Mail
  代替禁止）から送る。したがって結果配置→Gemini 起動には巡回間隔分の
  遅延がありうる（配置→結果は bridge＋relay timer で最大約20分＋処理）。

## 依頼形式 `learning-lab/jev-batch-request@1`

```json
{"schema": "learning-lab/jev-batch-request@1",
 "batch_id": "gemini-20261218-01",
 "items": [{"item_id": "cand-001", "text": "<抜粋 ≤4000字>",
            "previous": "<任意、抜粋 ≤4000字>", "ref": "<任意 ≤200字>"}]}
```

- `batch_id` は一意。同じ ID で内容が違う依頼は拒否する（冪等性）。
  再送は同じ内容で。処理済み項目は再課金されない。
- 項目上限 100件/バッチ。抜粋制限超過・秘密らしい文字列（tripwire）は
  項目単位で `rejected` になり、Jev へ送られない。
- **非公開の全文・個人データ・秘密を送らない。** 抜粋のみ。

## 結果形式 `learning-lab/jev-batch-results@1`

項目ごとに `item_id / status / model / answers / latency_ms /
input_tokens`（または `error`）、合計 `totals`、shadow 注記。
本文は返さない（item_id と判定だけ）。
`status: pending` は上限・一過性障害で未処理（翌日・次回に自動再開）。
確定結果としてキャッシュするのは `ok` / `blocked` / `invalid_response` /
`invalid_request` / `too_large` と上流の 4xx（408・429 を除く）だけ。
`dry_run`・`missing_key`・設定／認証の失敗・上流 5xx などは評価されていない
ので `pending` に戻し、その回を止める（バッチは確定させない）。
`stopped` に停止理由（`daily_research_slice_exhausted` /
`invalid_rate_over_10pct` / 一過性 status）。

## 統制

- 呼び出し間隔 6.5秒（席ごと 10件/分未満に pacing）。
- 研究枠カウンタ（永続、UTC日付）で **50件/日**まで。全体 200件/日の内数。
  呼び出し前に数えるので、途中で落ちても二重課金しない。
- `invalid_response` 率が10%超（10件以上処理時点）で残りを pending にして停止。
- shadow のみ: 結果は助言。自動振り分け・自動通知に使わない。
  100件/14日の比較レビューまでは人間ルーティング不変。
- キーは VPS のみ。Gemini へトークンは発行しない。

## 配備（VPS）

- `deployment/jev-batch-relay.service` / `.timer`（10分間隔、bridge 後段）。
- 状態 `/var/lib/jev-batch/state`（root 0700）、結果 staging `results/`（root:learninglab 0750、ファイル0640）。
- トークンは systemd `LoadCredential` で `/root/.agent-infra-jev-token`
  （muse 席、0600）から渡す（ProtectHome のまま /root を開けない）。ログ・結果に出さない。
- 結果の Drive 配置は wrapper `deployment/jev-batch-relay.sh` が
  learninglab ユーザーで rclone `copyto`（変化したファイルのみ）。
- 停止: `systemctl disable --now jev-batch-relay.timer`。
  状態を消すと冪等キャッシュと日次カウンタがリセットされる（消さない）。
