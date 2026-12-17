# JEV shadow 評価サービス

報告文1件（`text`、任意で前回分 `previous`）を JEV（`jev_runtime.agent_shadow.evaluate`、model `jev-1.16.0`）で評価し、**助言だけ**を返す共通サービス。結果は人間ルーティングとの比較（shadow）に使う。

**このサービスがしないこと**: 合図の発行、作業の振り分け、他席への通知、TypeSafe 評価 API 以外への外部送信。下の「shadow 評価基準」のレビューを通るまで、結果を使った自動化・自動振り分けは禁止。

## 構成

```
 muse / VM 席 ──Bearer(jev席トークン)──────────────────────┐
                                                            ▼
 dot (外部) ──HTTPS──▶ agent-data-gateway :8766 ──loopback──▶ jev-shadow 127.0.0.1:8767 ──(送信有効時のみ)──▶ TypeSafe API
              Bearer(gateway client)  │  Bearer(gateway act-as トークン)      │
              clients.json "jev":true │  + X-Jev-Seat: ext:<client>           ├─ /var/lib/jev-shadow/jev-tokens.json (ハッシュのみ, 0600)
                                      └─ 10/分/client, 本文≤16KiB             └─ /var/lib/jev-shadow/jev-audit.jsonl (本文・ref 平文なし, 0600)

 grok ──HTTPS(tailnet Serve :8445, /v1/jev/evaluate のみ)──▶ jev-shadow
```

- コード: `agentinfra/jev_shadow.py`（stdlib のみ）、gateway 拡張は `agentinfra/gateway.py` の `/v1/jev/evaluate`。
- unit: `deployment/jev-shadow.service`（専用ユーザー `jevshadow`、`StateDirectory=jev-shadow`、127.0.0.1 固定 bind、JEV の venv の python で起動、`PYTHONPATH=/opt/agent-infrastructure:/opt/JEV/src`）。
- 同時接続（リクエスト読み取り中）は 16 本まで。超えた接続はスレッドを作る前に閉じる（gateway と同じ方式）。評価の同時実行は 4 件まで（超過は 429 `busy`）。
- JEV が import できない場合もサービスは落ちない。`/health` は応答し、評価は `status: "transport_config_error"` を返す（起動ログの `evaluator: false` で判別）。

## API

### `GET /health`（認証不要）
`{"ok": true, "service": "jev-shadow", "send_enabled": <bool>, "key_present": <bool>}`。キーの値は出さない。

### `POST /v1/jev/evaluate`（Bearer 必須）
本文 `{"text": "...", "previous": "...", "ref": "..."}`。`ref` は任意の参照文字列（≤200 字、改行・制御文字不可）で評価器へは渡さない。応答にはそのまま返すが、監査ログには SHA-256（`ref_sha256`）だけを書く。`ref` 以外のキーはそのまま評価器へ渡し、検証（未知キー、各 ≤4000 字、秘密 tripwire）は評価器が行う。違反は `status: "blocked"` がそのまま返る。

評価器の出力は明示スキーマで検証してから応答・監査に使う。通すのは `mode`・`schema`・`model`・`status`（下表の許可リスト）・`questions`（dry_run 時の設問名）・`answers`（`kind`/`role` は `{choice, confidence 0–1}` で choice は既知の選択肢のみ、`review`/`duplicate` は `{noul 0–1}`、`evidence` は `{score 0–2, confidence 0–1}`、ok 時は kind/role/review/evidence 必須）・`input_tokens`（非負整数）・`latency_ms`（非負数）・`code`（整数）だけ。想定外のフィールドは落とす。形が合わなければ `status: "invalid_response"` とし、answers は応答にも監査にも出さない。

応答は検証済みの評価結果 ＋ `{"seat", "ref"}`。HTTP ステータス:

| code | 意味 |
|---|---|
| 200 | 評価した（または評価前に弾いた）。結果は `status` で区別: `dry_run` / `missing_key` / `ok` / `blocked` / `http_error` / `timeout` / `transport_error` / `transport_config_error` / `invalid_response` / `invalid_request`（JSON 不正・`ref` 不正・Content-Length なし） |
| 401 | 認証失敗（トークン不正、gateway トークンで `X-Jev-Seat` が不正・欠落、通常の席トークンに `X-Jev-Seat` が付いている） |
| 413 | 本文 > 16 KiB（Content-Length で読む前に判定） |
| 429 | `rate_limited`（席ごと/分）、`daily_cap`（全体/日）、`busy`（同時4件超） |

再試行はしない（サービス内でも、gateway でも）。

## 席ごとの使い方

トークンは環境変数から渡し、コマンドラインやログに直書きしない。

Authorization ヘッダは `curl -K -`（設定を標準入力から読む）で渡し、`-H "Authorization: ..."` のようにプロセス引数（`ps` や `/proc/<pid>/cmdline` で見える）に出さない。`printf` は bash/zsh の組み込みなので、ここでもトークンは引数に現れない。

**muse（VM 内、8767 直接）**
```sh
printf 'header = "Authorization: Bearer %s"\n' "$JEV_TOKEN" |
  curl -sS --noproxy '*' -K - -X POST http://127.0.0.1:8767/v1/jev/evaluate \
    -H 'Content-Type: application/json' \
    -d '{"text":"合成データの再試験で欠損を確認。検証担当に再現確認を依頼します。","ref":"issue#42"}'
```

**ext:dot（外部、gateway 経由）** — gateway のクライアントトークン（clients.json の `dot`、`"jev": true` が必要）で呼ぶ。席は自動的に `ext:dot` になる。経路の外側の認証（Cloudflare Access／Funnel）は [external-gateway.md](external-gateway.md) と同じ。
```sh
printf 'header = "Authorization: Bearer %s"\n' "$GATEWAY_TOKEN" |
  curl -sS -K - -X POST https://<gateway-host>/v1/jev/evaluate \
    -H 'Content-Type: application/json' \
    -d '{"text":"...","ref":"dot-check-1"}'
```

**grok（tailnet Serve 経由、2026-12-17 本人承認で実施）** — `https://vm-25070072-d8.taile835ad.ts.net:8445/v1/jev/evaluate` へ Grok 席 Bearer トークンで呼ぶ。Serve マウントはこのパスのみ（`/health`・`/` は 404）、tailnet 限定で Funnel は使わない。トークン平文の受け渡しは本人が Grok 席の入力欄へ入れる既存方式。無認証は 401。
```sh
printf 'header = "Authorization: Bearer %s"\n' "$JEV_TOKEN" |
  curl -sS -K - -X POST https://vm-25070072-d8.taile835ad.ts.net:8445/v1/jev/evaluate \
    -H 'Content-Type: application/json' \
    -d '{"text":"...","ref":"grok-check-1"}'
```

## gateway の act-as（席名の受け渡し）

- jev 側のトークンファイルに `--gateway` 付きのトークン（例: 席名 `gateway`）を1つ作り、平文を gateway の環境ファイルにだけ置く。
- gateway は clients.json で認証・`"jev": true` を確認し、そのトークン＋`X-Jev-Seat: ext:<client>` で 127.0.0.1:8767 に転送する。転送ヘッダは gateway が毎回組み立てるので、外部クライアントが送った `X-Jev-Seat` は上流に届かない。
- jev 側は **`gateway: true` のトークンで認証された場合だけ** `X-Jev-Seat` を読む。その値は `ext:[a-z][a-z0-9-]{0,63}` に限る（内部席名・`ext:x:sub` 等は 401）。gateway トークンでヘッダが無い場合も 401（gateway トークン自体は席ではない）。通常の席トークンが `X-Jev-Seat` を付けた場合（空値を含む）は、評価・クォータ消費・監査の席帰属より前に 401 で拒否する（委任の主張を黙って自席に付け替えない）。
- 上流の応答の `seat` が期待する `ext:<client>` と一致しなければ 503 `jev_unavailable`（`JEV_GATEWAY_TOKEN` に通常の席トークンを誤設定した場合、別席名義の結果を返さない）。
- 席名の `ext:` 接頭辞は gateway 委譲専用に予約。直接トークンの席名には使えない（作成時に拒否、ファイルに混入していれば読み込み失敗＝誰も認証されない）。
- jev 用トークンは合図 API のトークンとは別ファイル・別 scope（`"scope": "jev"`）。合図トークンや gateway の proxy トークンは使えない。
- gateway 側の制限: `"jev"` 権限（既定 false、キーが無い既存エントリも false）、本文 ≤16 KiB（413。gateway は受け取った JSON を `ensure_ascii=False`・区切り詰めで再エンコードし、その後のサイズでも判定する）、クライアントごと 10/分（`--jev-rpm`、10 を上限）、一般の `--rpm` も併用。上流の 401/5xx・接続失敗は 503 `jev_unavailable`（詳細は出さない）。上流の 413/429 はそのまま返す。

gateway で有効にするには drop-in で ExecStart に `--jev-url http://127.0.0.1:8767` を足し、`EnvironmentFile=/etc/agent-gateway/jev.env`（`JEV_GATEWAY_TOKEN=<act-as トークン>`、root:agentgateway 0640）を追加して `systemctl daemon-reload && systemctl restart agent-data-gateway`。`--jev-url` が無ければ 503 を返すだけで、exports・signals は何も変わらない。起動ログに `"jev": true/false`。

## トークン発行

専用ユーザーを先に作る（初回のみ）。状態ディレクトリ `/var/lib/jev-shadow` は systemd の `StateDirectory=jev-shadow` が jevshadow 所有・0700 で作る。

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin jevshadow
# jevshadow は /opt/agent-infrastructure と /opt/JEV（venv・src）を読めること（通常は 0755/0644 で足りる）
sudo install -m 0644 deployment/jev-shadow.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now jev-shadow
```

トークンファイルはサービスと同じ `jevshadow` ユーザーで操作する（root で作ると所有者が root になりサービスが読めない）。変更は次のリクエストから反映され、再起動は不要。create/revoke はロックファイル（`jev-tokens.json.lock`、flock）で直列化されるので同時実行しても取りこぼさない。

```sh
cd /opt/agent-infrastructure
J="sudo -u jevshadow env JEV_SHADOW_TOKENS=/var/lib/jev-shadow/jev-tokens.json python3 -m agentinfra.jev_shadow"
$J token create muse                 # 平文は1回だけ表示。承認済みの秘密保管先へ移す
$J token create gateway --gateway    # gateway の act-as 用。/etc/agent-gateway/jev.env へ
$J token list                        # 席名のみ
$J token revoke muse
```

- 席名は `[a-z][a-z0-9:_-]{0,63}`（`ext:` で始まる名前は不可）。外部席は gateway 経由で `ext:<client>` になる。
- ファイルには SHA-256 だけを保存（0600、原子的置換）。比較は `hmac.compare_digest`。ファイルが壊れていれば誰も認証されない（fail closed）。

## キー配置（本人作業）

キーは環境変数からのみ読まれ、応答・ログ・監査には出ない。systemd の `EnvironmentFile=` は PID 1（root）が読んでから User=jevshadow に降格するので、ファイルは root 専用でよい。`/root/.jev/env` も技術的には読めるが、ホーム配下への依存を避けて `/etc` に置く。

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
| 監査ログの上限 | 10 MiB（超えたら `.1` へ、`.1`→`.2`、2世代まで） | `JEV_SHADOW_AUDIT_MAX_BYTES` |

- 日次カウンタはプロセス内保持。**再起動でリセットされる**（再起動を繰り返すと日次 200 を超えうる。超過を厳密に防ぐ必要が出たら永続化する）。dry_run も1回として数える。これは過負荷よけの目安であり、**費用・財務の統制ではない**（費用上限は TypeSafe 側の契約・キー管理で担保する）。
- 監査 `JEV_SHADOW_AUDIT`（既定 `/var/lib/jev-shadow/jev-audit.jsonl`、追記、0600）: 1リクエスト1行 `{ts, seat, ref_sha256, text_sha256, status, latency_ms?, input_tokens?, answers?, code?, suppressed?}`。本文・previous・`ref` の平文・トークン・キー・評価器の想定外フィールドは書かない。認証失敗は記録しない。
- 拒否（`rate_limited`/`daily_cap`/`too_large`/`invalid_request`）も記録するが、席ごとに 1 分 5 件まで。超えた分は数えるだけで、その席の次の拒否記録に `suppressed: <件数>` として載せる。
- 書き込みに失敗しても応答は返す。失敗は stderr（journal）に本文なしの警告 `jev-shadow: audit write failed (<errno 名>)` を最大 60 秒に 1 回出す。
- サイズが上限を超えると `.1` へ回し、旧 `.1` は `.2` へ（`.2` は上書き）。shadow 期間の記録を全部残したい場合は、`.2` が上書きされる前に退避する。

## shadow 評価基準

人間のルーティングと並走させ、**100 件以上または 14 日**たまった時点でレビューする。

- kind / role の一致率（人間の判定を正解として）
- review の precision / recall
- duplicate の精度（`previous` を付けた件）
- invalid 率（`invalid_response`・`http_error`・`timeout`・`transport_error` の割合）
- latency（p50 / p95）
- input_tokens とコスト

監査ログの `text_sha256` と `ref_sha256`（人間側の ref を `printf %s "$ref" | sha256sum` で同じ形にする）で突き合わせる。**基準レビューで採用が決まるまで、結果に基づく自動化・自動振り分けはしない。**

## ロールバック

1. 送信だけ止める: `jev.env` から `JEV_SHADOW_SEND=1` を消して `systemctl restart jev-shadow`。
2. 外部経路を止める: gateway の jev drop-in を外して restart（または clients.json の `"jev"` を false にして `systemctl reload agent-data-gateway`）。Grok 経路は `tailscale serve --https=8445 off`（変更前設定バックアップ: VPS `/root/jev-serve-backup/`）。
3. 全停止: `systemctl disable --now jev-shadow`。他のサービス（内部 API、gateway の exports/signals）には影響しない。
4. トークン失効: `token revoke <seat>`（即時反映）。監査ログは証跡として残す。
