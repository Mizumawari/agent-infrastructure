# JEV shadow 評価サービス

報告文1件（`text`、任意で前回分 `previous`）を JEV（`jev_runtime.agent_shadow.evaluate`、model `jev-1.16.0`）で評価し、**助言だけ**を返す共通サービス。結果は人間ルーティングとの比較（shadow）に使う。

**このサービスがしないこと**: 合図の発行、作業の振り分け、他席への通知、TypeSafe 評価 API 以外への外部送信。下の「shadow 評価基準」のレビューを通るまで、結果を使った自動化・自動振り分けは禁止。

## 構成

```
 muse / VM 席 ──Bearer(jev席トークン)──────────────────────┐
                                                            ▼
 dot (外部) ──HTTPS──▶ agent-data-gateway :8766 ──loopback──▶ jev-shadow 127.0.0.1:8767 ──(送信有効時のみ)──▶ TypeSafe API
              Bearer(gateway client)  │  Bearer(gateway act-as トークン)      │
              clients.json "jev":true │  + X-Jev-Seat: ext:<client>           ├─ /var/lib/agent-infrastructure/jev-tokens.json (ハッシュのみ, 0600)
                                      └─ 10/分/client, 本文≤16KiB             └─ /var/lib/agent-infrastructure/jev-audit.jsonl (本文なし, 0600)

 grok ── tailnet 公開は phase 2（未実施）。現状は到達経路なし。
```

- コード: `agentinfra/jev_shadow.py`（stdlib のみ）、gateway 拡張は `agentinfra/gateway.py` の `/v1/jev/evaluate`。
- unit: `deployment/jev-shadow.service`（User=agentinfra、127.0.0.1 固定 bind、JEV の venv の python で起動、`PYTHONPATH=/opt/agent-infrastructure:/opt/JEV/src`）。
- JEV が import できない場合もサービスは落ちない。`/health` は応答し、評価は `status: "transport_config_error"` を返す（起動ログの `evaluator: false` で判別）。

## API

### `GET /health`（認証不要）
`{"ok": true, "service": "jev-shadow", "send_enabled": <bool>, "key_present": <bool>}`。キーの値は出さない。

### `POST /v1/jev/evaluate`（Bearer 必須）
本文 `{"text": "...", "previous": "...", "ref": "..."}`。`ref` は任意の参照文字列（≤200 字、改行・制御文字不可）で評価器へは渡さない。`ref` 以外のキーはそのまま評価器へ渡し、検証（未知キー、各 ≤4000 字、秘密 tripwire）は評価器が行う。違反は `status: "blocked"` がそのまま返る。

応答は評価結果 JSON ＋ `{"seat", "ref"}`。HTTP ステータス:

| code | 意味 |
|---|---|
| 200 | 評価した（または評価前に弾いた）。結果は `status` で区別: `dry_run` / `missing_key` / `ok` / `blocked` / `http_error` / `timeout` / `transport_error` / `transport_config_error` / `invalid_response` / `invalid_request`（JSON 不正・`ref` 不正・Content-Length なし） |
| 401 | 認証失敗（トークン不正、gateway トークンで `X-Jev-Seat` が不正・欠落） |
| 413 | 本文 > 16 KiB（Content-Length で読む前に判定） |
| 429 | `rate_limited`（席ごと/分）、`daily_cap`（全体/日）、`busy`（同時4件超） |

再試行はしない（サービス内でも、gateway でも）。

## 席ごとの使い方

トークンは環境変数から渡し、コマンドラインやログに直書きしない。

**muse（VM 内、8767 直接）**
```sh
curl -sS --noproxy '*' -X POST http://127.0.0.1:8767/v1/jev/evaluate \
  -H "Authorization: Bearer $JEV_TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"合成データの再試験で欠損を確認。検証担当に再現確認を依頼します。","ref":"issue#42"}'
```

**ext:dot（外部、gateway 経由）** — gateway のクライアントトークン（clients.json の `dot`、`"jev": true` が必要）で呼ぶ。席は自動的に `ext:dot` になる。経路の外側の認証（Cloudflare Access／Funnel）は [external-gateway.md](external-gateway.md) と同じ。
```sh
curl -sS -X POST https://<gateway-host>/v1/jev/evaluate \
  -H "Authorization: Bearer $GATEWAY_TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"...","ref":"dot-check-1"}'
```

**grok** — tailnet への公開は phase 2 で、**未実施**。現状 grok からの到達経路はない（トークンも発行しない）。

## gateway の act-as（席名の受け渡し）

- jev 側のトークンファイルに `--gateway` 付きのトークン（例: 席名 `gateway`）を1つ作り、平文を gateway の環境ファイルにだけ置く。
- gateway は clients.json で認証・`"jev": true` を確認し、そのトークン＋`X-Jev-Seat: ext:<client>` で 127.0.0.1:8767 に転送する。転送ヘッダは gateway が毎回組み立てるので、外部クライアントが送った `X-Jev-Seat` は上流に届かない。
- jev 側は **`gateway: true` のトークンで認証された場合だけ** `X-Jev-Seat` を読む。その値は `ext:[a-z][a-z0-9-]{0,63}` に限る（内部席名・`ext:x:sub` 等は 401）。gateway トークンでヘッダが無い場合も 401（gateway トークン自体は席ではない）。通常の席トークンが `X-Jev-Seat` を付けても無視され、席は自分のまま。
- jev 用トークンは合図 API のトークンとは別ファイル・別 scope（`"scope": "jev"`）。合図トークンや gateway の proxy トークンは使えない。
- gateway 側の制限: `"jev"` 権限（既定 false、キーが無い既存エントリも false）、本文 ≤16 KiB（413）、クライアントごと 10/分（`--jev-rpm`、10 を上限）、一般の `--rpm` も併用。上流の 401/5xx・接続失敗は 503 `jev_unavailable`（詳細は出さない）。上流の 413/429 はそのまま返す。

gateway で有効にするには drop-in で ExecStart に `--jev-url http://127.0.0.1:8767` を足し、`EnvironmentFile=/etc/agent-gateway/jev.env`（`JEV_GATEWAY_TOKEN=<act-as トークン>`、root:agentgateway 0640）を追加して `systemctl daemon-reload && systemctl restart agent-data-gateway`。`--jev-url` が無ければ 503 を返すだけで、exports・signals は何も変わらない。起動ログに `"jev": true/false`。

## トークン発行

トークンファイルはサービスと同じ `agentinfra` ユーザーで操作する（root で作ると所有者が root になりサービスが読めない）。変更は次のリクエストから反映され、再起動は不要。

```sh
cd /opt/agent-infrastructure
J="sudo -u agentinfra env JEV_SHADOW_TOKENS=/var/lib/agent-infrastructure/jev-tokens.json python3 -m agentinfra.jev_shadow"
$J token create muse                 # 平文は1回だけ表示。承認済みの秘密保管先へ移す
$J token create gateway --gateway    # gateway の act-as 用。/etc/agent-gateway/jev.env へ
$J token list                        # 席名のみ
$J token revoke muse
```

- 席名は `[a-z][a-z0-9:_-]{0,63}`。外部席に直接トークンを出す必要は通常ない（gateway 経由で `ext:<client>` になる）。
- ファイルには SHA-256 だけを保存（0600、原子的置換）。比較は `hmac.compare_digest`。ファイルが壊れていれば誰も認証されない（fail closed）。

## キー配置（本人作業）

キーは環境変数からのみ読まれ、応答・ログ・監査には出ない。systemd の `EnvironmentFile=` は PID 1（root）が読んでから User=agentinfra に降格するので、ファイルは root 専用でよい。`/root/.jev/env` も技術的には読めるが、ホーム配下への依存を避けて `/etc` に置く。

```sh
sudo install -d -m 0700 -o root -g root /etc/agent-infrastructure
sudo install -m 0600 -o root -g root /dev/null /etc/agent-infrastructure/jev.env
sudoedit /etc/agent-infrastructure/jev.env
#   TYPESAFE_API_KEY=<キー>
#   (送信を承認したら次の1行を追加)
#   JEV_SHADOW_SEND=1
sudo systemctl restart jev-shadow
curl -sS --noproxy '*' http://127.0.0.1:8767/health   # send_enabled / key_present を確認
```

- 送信は `JEV_SHADOW_SEND=1` のときだけ有効（unit には入れていない＝既定は無効）。無効時は常に `dry_run`。有効でキーが無ければ `missing_key`。
- 出口がプロキシ経由のホストでは `HTTPS_PROXY` 等も同じファイルに書く。
- 送信を止める: `JEV_SHADOW_SEND=1` の行を消して restart。キーの失効は TypeSafe 側でも行う。

## 上限と監査

| 項目 | 既定 | 変更 |
|---|---|---|
| 席ごと | 10 回/分（固定1分窓） | `JEV_SHADOW_RPM` |
| 全体 | 200 回/日（UTC 日付でリセット） | `JEV_SHADOW_DAILY_CAP` |
| 本文 | 16 KiB | 固定 |
| ポート | 8767（127.0.0.1 固定） | `JEV_SHADOW_PORT` |

- 日次カウンタはプロセス内保持。**再起動でリセットされる**（再起動を繰り返すと日次 200 を超えうる。超過を厳密に防ぐ必要が出たら永続化する）。dry_run も1回として数える。
- 監査 `JEV_SHADOW_AUDIT`（既定 `/var/lib/agent-infrastructure/jev-audit.jsonl`、追記、0600）: 1リクエスト1行 `{ts, seat, ref, text_sha256, status, latency_ms?, input_tokens?, answers?}`。上限超過（`rate_limited`/`daily_cap`/`too_large`）も記録する。本文・previous・トークン・キーは書かない。書き込みに失敗しても応答は返す。認証失敗は記録しない。
- ローテーションは未実装。件数が上限で抑えられているので、shadow 期間終了時に手動で退避する。

## shadow 評価基準

人間のルーティングと並走させ、**100 件以上または 14 日**たまった時点でレビューする。

- kind / role の一致率（人間の判定を正解として）
- review の precision / recall
- duplicate の精度（`previous` を付けた件）
- invalid 率（`invalid_response`・`http_error`・`timeout`・`transport_error` の割合）
- latency（p50 / p95）
- input_tokens とコスト

監査ログの `text_sha256` と `ref` で人間側の記録と突き合わせる。**基準レビューで採用が決まるまで、結果に基づく自動化・自動振り分けはしない。**

## ロールバック

1. 送信だけ止める: `jev.env` から `JEV_SHADOW_SEND=1` を消して `systemctl restart jev-shadow`。
2. 外部経路を止める: gateway の jev drop-in を外して restart（または clients.json の `"jev"` を false にして `systemctl reload agent-data-gateway`）。
3. 全停止: `systemctl disable --now jev-shadow`。他のサービス（内部 API、gateway の exports/signals）には影響しない。
4. トークン失効: `token revoke <seat>`（即時反映）。監査ログは証跡として残す。
