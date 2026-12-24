# 会議進行のオフライン試作（WORK-COUNCIL-20261224）

手動Work。信頼された議長だけが呼ぶローカルCLI／ライブラリ。サーバー・通知・ACK・モデル呼出し・採決・配備なし。既存サービスと無接続。合図は**組み立てと検証だけ**で、送信はしない。

- `agentinfra/council.py` — 状態機械（1会議＝DB 1行の JSON）＋追記型監査表＋議長ロック
- `agentinfra/council_signal.py` — 合図アダプタ（純関数）＋議長専用保存領域 `SealedStore`＋取り込み `ingest`

## 独立検証の入口

Python 3.11以上、リポジトリ直下で実行。先に各自で境界事例と期待値を固定し、他席の結果は後で比較する。

```sh
python3 -m agentinfra.council --demo          # 従来の3段階（ゲートなし＝暗黙 escalate）
python3 -m agentinfra.council --demo-staged   # 2段階: initial→議長ゲート→async_close（予算つき）
python3 -Werror -m unittest tests.test_council tests.test_council_4cond -v
```

別プロセスで再開する例（専用の空ディレクトリを使い、既存DBを絶対に指定しない。DBは umask に関係なく 0600 で作られる）:

```sh
d=$(mktemp -d) || exit 1
c() { python3 -m agentinfra.council --db "$d/rehearsal.db" "$1"; }
c '{"meeting":"m1","packet":"v1","seats":["a","b","c"],"seconds":900,"gate":true,"required":["a"],
    "budget":{"max_calls":9,"max_input_tokens":60000,"max_output_tokens":8000}}'
c '{"meeting":"m1","reserve":{"seat":"a","phase":"initial","input_tokens":4000,"output_tokens":600}}'
# ↑ 返る view の budget.open[].reservation（例 "rsv-1"）を精算・解放に使う
c '{"meeting":"m1","settle":{"seat":"a","phase":"initial","input_tokens":3712,"output_tokens":540,"reservation":"rsv-1"}}'
c '{"meeting":"m1","packet":"v1","phase":"initial","seat":"a","ref":"a1","digest":"<sha256>"}'
# … b, c も同様。全員そろうと phase=gate
c '{"meeting":"m1","verdict":"async_close","reason":"agree-no-counterexample"}'
```

## コマンド一覧（すべて議長が発行。キーの集合で種類を判別、余計なキーは拒否）

| 種類 | 形 | 備考 |
|---|---|---|
| 作成 | `{meeting, packet, seats, seconds, [gate], [required], [budget], [anonymize], [aliases], [require_evidence], [source]}` | 2〜5席、1〜1800秒。`chair` は席名に使えない。席名・仮名は53字以内（生成される ref `<名前>-<段階>-<16桁>` を常に80字以内に収めるため。作成時に受理した名前から作った ref は必ず使える）。`anonymize: true`（または明示 `aliases`）で参加者ビューの席名・ref を仮名化。`require_evidence: true` で `final` の `revise`/`withdraw` に根拠 `evidence_ref` を必須化。同一内容の再作成も拒否（従来どおり） |
| 提出 | `{meeting, packet, phase, seat, ref, [digest], [source], reply_to｜no_objection｜decision, [evidence_ref]}` | challenge は `reply_to`（initial 提出済みの他席）か `no_objection: true` のどちらか。final は任意で公開済み `initial`/`challenge` の `evidence_ref` を記録可能 |
| ゲート判定 | `{meeting, verdict: escalate｜async_close, reason, [source]}` | `phase=gate` のときだけ。議長自身の未精算 `gate` 予約が残っている間は拒否。1回限り、同一内容の再送は冪等、内容違いは拒否 |
| 離脱 | `{meeting, seat, leave: absent｜declined, [phase], [source]}` | absent は議長確定、declined は席自身（合図経由で来る）。`phase` は declined では必須・absent では指定不可。declined は直接 API でも合図経由でも、現在の段階かつその席が未回答のときだけ受理（phase 省略・古い段階・gate 中・提出済み席の辞退は拒否）。提出済み席の離脱は議長確定の absent で扱う |
| 終了 | `{meeting, command: abort｜close, [reason], [source]}` | abort→`aborted`、close→`closed`（`ended=chair_close`） |
| 予約 | `{meeting, reserve: {seat, phase, input_tokens, output_tokens}}` | `seat` は席名か `chair`。現在の段階かつ未回答の席のみ。会議内で一意の予約ID（`rsv-<連番>`、再発行なし）を発行し、view の `budget.open[].reservation` と監査表の `ref` 列に出す |
| 精算 | `{meeting, settle: {seat, phase, input_tokens, output_tokens, reservation}}` | 実消費を記録。予約IDで照合（席・段階も一致必須）。終端後も可（実行中だった呼出しの記録用）。同じIDで同じ消費量の再送は冪等、消費量違い・解放済みIDは拒否 |
| 予約解放 | `{meeting, release: {seat, phase, reservation}}` | 未実行の予約を `used.calls` を増やさず解放（`settled` にも積まないため提出根拠には使えない）。予約IDで照合するので、古い解放の遅延再送が同じ（席・段階）の新しい予約を消すことはない（解放済みIDの再送は冪等、精算済みIDは拒否）。終端後も可。監査表に `release` を記録 |
| 照会 | `{meeting}` | 期限判定もここで行う（遅延評価） |

`source` は元になった合図の event_id（`[A-Za-z0-9_.:-]{1,100}`）。監査表に残る。

## 状態遷移

```
initial ──全員提出──► gate ──verdict=async_close──► async_closed（initial を published、challenge/final なし）
   │  (gate:true)        └─verdict=escalate────► challenge ──initial提出済み全席が no_objection──► closed (ended=no_objection, 暗黙keep)
   │                                                └──それ以外（challenge中離脱含む）──► final ──全員──► closed (ended=complete)
   └─(gate 省略＝従来)──► challenge …
どの進行中段階からでも: 期限→expired / abort→aborted / close→closed /
  必須席の離脱・残り1席以下→async_fallback / 精算で実消費が上限超過→halted_budget
```

「全員」は**残っている席**（離脱していない席）全員。任意席が離脱しても2席以上残れば進行する。ただし、`initial` を提出した席が `challenge` 中に離脱した場合は、残り席がすべて `no_objection` でも自動終了せず `final` へ進めて明示判断を求める（少数意見の暗黙消失を防ぐ）。

## 4条件

### 1. 秘匿提出
- 回答本文は `SealedStore(root)` に置く。ディレクトリ 0700、ファイル 0600、所有者以外・グループ/他者権限つきの既存ディレクトリは拒否。ファイルは O_EXCL で1回だけ書き、同じ ref に別内容を書こうとすると拒否。読むたびに sha256 を再照合し、提出後の書き換えを検知する。
- council 側の提出エントリは `{ref, digest}`。同じ枠への digest 違いの再提出、既使用 ref の再利用は拒否。
- `published` は完了した段階だけ。進行中の段階の ref・digest・席の有無は view にもエラー文にも出さない（`pending` は未提出席の名前のみ）。
- 匿名化（`anonymize: true` または明示 `aliases`）を有効にした場合、`participant_view(state)` は会議終了まで公開済み段階の席名・`reply_to` を会議固有の仮名へ置換し、`ref` を**会議固有の不透明参照ID**（`<仮名>-<段階>-<HMAC-SHA256(会議鍵, 段階‖議長ref) 先頭16桁>`）に置き換え、`digest` は出さない（終了後は監査用に実席名・digest・対応表を開示）。会議鍵 `mask_key` は作成時に乱数で作り DB 行だけに置く（view・参加者ビューには出さない。議長 view には変換表 `masked_refs` だけを載せる）。既知の本文の sha256 を計算しても仮名・ref と照合できない。
- 匿名化の残存リスク（仕様として許容、完全には消せない）: (1) **2席会議では自分の仮名が分かれば相手の仮名は消去法で確定する**（仮名の数が2つしかないため。対応する本文の中身から誰かを推測することも防げない）。(2) 本文そのもの（文体・内容）、`reply_to` の向き、提出順やタイミングを議長経由で知り得る場合はそこから推測できる。(3) 終了後は設計どおり全開示する。(4) DB・`SealedStore` を読める者には匿名性なし。強い匿名性が要るなら3席以上で使い、本文の配布時も ref は参加者ビューの不透明IDだけを使うこと。

### 2. 発信元認証（`council_signal.py`）
- 依頼: `request_event_id(meeting, phase, seat)` = `council:<meeting>:<phase>:<seat>`（決め打ちなので再送はサーバー側で重複扱い。100字以内）。`request_signal` は `review.requested`、`to=<seat>`、`ref=<packet>`、root（caused_by なし）。`requests_for(view)` は現在の段階の未提出席の分だけ作る。
- 回答（席→議長）: `job.done`、`to=<議長>` のみ、`caused_by=<自分宛ての依頼>`、`sha256` 必須、`ref` は議長専用の受け口内の不透明な置き場キー、`summary="council/v1 packet=<p> [reply_to=<席>|no_objection|decision=<d> [evidence_ref=<ref>]|declined]"`。
- `verify_reply` の検査: 種類、sender∈seats、`to` が議長だけ（`all`・topic・複数宛先は拒否）、caused_by がこの会議の**その sender 宛て**依頼かつ議長が発行済みの依頼（`issued` は必須引数。省略・`None` は拒否）、packet 一致、sha256 形式、置き場キーの形（パス・URL不可）、段階ごとの必須項目、未知トークン拒否。
- 席は合図の `from`（サーバーがトークンから付ける）から取る。本文や summary に書かれた席名は使わない。
- **council の ref は議長が発行**: `issue_ref(seat, phase, sha256, seats)` = `<seat>-<phase>-<sha256先頭16桁>`（80字を超える旧行の長い席名だけ下記「旧行の長い名前」の短縮名）。合図の `ref` は置き場キーにしか使わず、状態機械に届く ref は外部から指定できない。これで旧版の「receipt already used」による ref 推測オラクルは合図経路では成立しない（席名が ref に入るので、同じ本文でも席ごとに別 ref）。
- 段階の照合: 辞退も回答も依頼の段階を保ったまま `council.step` へ渡し、現在の段階・未回答席と照合する。非活性段階の提出は内容（`reply_to` など）より先に拒否し、エラー文で他席の提出有無が分からないようにする。
- 取り込み `ingest(db, store, signal, fetch, chair=, meeting=, issued=)`（`issued` 必須）: 検証→`to_council_event`（匿名化時は仮名・仮名refを解決。終端後も解決するので、匿名会議の中止・終了後の同一回答の冪等再送も成功する）→`council.check` による読取専用事前検証（明らかに拒否される回答は `fetch` もしない）→`fetch(置き場キー)` で本文取得→sha256 照合→**DBごとの排他ロック（`<db>.ingest.lock`、待機型 flock）の中で** `SealedStore` 保存→`council.step`。`check` と `step` の間に状態が変わった場合（期限到来・競合提出・`fetch` 内からの別の取り込みなど）は `step` が拒否し、**この呼出しが新規に作った本文ファイル（と空になった会議ディレクトリ）を回収する**。`council.step` は返す view をコミット前に作る（view 生成の失敗はトランザクションごと巻き戻る）。さらに `step` が例外を返したときは、DB を読み直して（`council.recorded`）この回答が**登録されていないと確認できた場合だけ**本文を消す（登録済み、または確認できないときは残す。本文消失より孤立の方を許す）。保証の範囲: `ingest` 経由で拒否された回答の本文は残らない。登録済み回答の本文は消さない。以前から保存済みの本文（既登録回答・過去の異常終了の残り）は消さない。保存後・`step` 確定前にプロセスが異常終了した場合は、保存済みで未登録の本文が残る可能性はある（その場合も DB 側は未登録のまま）。ack は処理完了後に呼び出し側が行う。

### 3. 離脱
- `left[seat] = {status, phase}`。status は `absent`（議長確定）・`declined`（席自身）・`interrupted`（期限切れ時に未回答だった席を議長が自動記録）。
- 作成時の `required` に入った席が absent/declined → `async_fallback`（`ended=required_left`）。任意席なら残り2席以上で続行、1席以下なら `async_fallback`（`quorum_lost`）。
- challenge の `reply_to` は initial を提出済みの席に限る（欠席席を指せない）。
- 終端状態では `partial` に「提出済みだが未公開の段階」を出す。進行中は常に `null`。

### 4. 予算
- 作成時 `budget={max_calls, max_input_tokens, max_output_tokens}`（3つとも必須、正の整数）。
- 呼出し前に `reserve`（見積り）。**未精算の予約も上限に算入**し、予約込みで1軸でも超えるなら拒否。同じ（席・段階）の未精算予約が既にあれば拒否（精算後の再試行は新しい予約＝もう1呼出し）。
- `reserve` は予約ID（`rsv-<連番>`）を発行する。`settle`/`release` は予約IDで照合し、ID・席・段階のどれかが合わなければ拒否（世代の取り違え防止）。
- 呼出し後に `settle`（実消費）。対応する予約がない・他席・他段階の精算は拒否。実消費で上限を超えたら `halted_budget`（`budget.over=true`）。呼出し実行前に辞退・中止となった未実行予約は `release` で `used.calls` を消費せず解放できる（ただし `settled` には入らない）。
- 予算つき会議では、提出に「その（席・段階）の未使用の精算済み呼出し」を1件消費させ、同じ（席・段階）に未精算の予約が残っていれば拒否（再予約→精算前の提出や、過去の精算の使い回しを防ぐ）。回答済みの席への予約も拒否。議長ゲート判定も未精算の `chair`/`gate` 予約が残っていれば拒否する。
- 枠不足時は延期・縮小。有料APIへの自動フォールバックはこのモジュールには存在しない（呼出し自体をしない）。

## 2段階化と後方互換（ゲート既定の判断）

- `gate: true` で作成すると、initial 完了後に `phase=gate` で止まり、議長の判定まで challenge を受け付けない。`async_close` なら他席を再起動せず終了し、initial を通常の非同期集約へ渡す。`escalate` のときだけ合同協議（challenge→final）に進む。
- **既定（`gate` 省略）は従来どおり「暗黙 escalate」**（`gate.mode="implicit"`、initial 完了で直接 challenge）。理由: 既存の 12 テスト・`--demo`・リハーサル手順が initial→challenge の直結を前提にしており、既定を変えると黙って挙動が変わるため。破壊的変更を避け、2段階は明示指定にした。
- **推奨は常に `gate: true`**。実席接続の議長コードは必ず明示する（ゲートを通さない会議は、全席を2回以上起こす前提の旧方式）。将来既定を切り替える場合は、作成コマンドの省略形を拒否する版を挟んでから行う。
- 旧版 DB の行は読み込み時に補完（`left={}`・`gate=implicit`・`budget=null`・`aliases={}`・`require_evidence=false` など）。監査表は新規作成されるが、旧版の判定（`council_shadow_v1` 以外の表があれば拒否）は `council_shadow_log` だけを追加で許可する。

## 監査・多重起動

- `council_shadow_log(at, meeting, phase, seat, ref, kind, source_event_id)`。状態が変わったコマンドごとに行を追記（冪等な再送は記録しない）。UPDATE/DELETE はトリガで拒否。`INSERT OR REPLACE`／`REPLACE` は DELETE トリガを発火させないため、既存 rowid（正の値）への INSERT もトリガで拒否。BEFORE INSERT では自動採番の rowid が -1 と見えるため、rowid ≤ 0 の行は挿入後トリガで拒否する（明示 `rowid=-1` 等を置いて後続の通常追記を止めることはできない。旧トリガ `council_shadow_log_no_replace` は起動時に `_no_replace_v2`／`_no_nonpositive` へ置換）。`audit_log(db, meeting)` で議長が読む。
- `chair_lock(db)`: `<db>.lock`（0600）に非ブロッキング flock。常駐の議長ループを将来作る場合はこれで多重起動を止める。単発 CLI は SQLite の BEGIN IMMEDIATE で直列化されるのでロック不要。

## 残る制限

- 置き場（席が本文を書く議長専用の受け口）の実体は未実装。`fetch` は呼び出し側が渡す。DB と `SealedStore` を直接読める人に対しては秘匿性なし。席が議長と同じ OS ユーザーで保存領域を共有する場合、0700/0600 だけでは秘匿を保証できない（実席校正の前に議長専用受け口と席間のアクセス分離を確認する）。
- 外部席（`ext:<client>`）は `:` を含むため席名に使えない。Gemini 等は初回試験の対象外か議長の手入力。
- 期限は会議全体で1つ（段階別期限なし）、判定は遅延評価で、照会しないと発火しない。秒は整数切り捨て。
- 精算・予約解放は予約IDつきなら再送しても冪等（同じ消費量の精算・解放済みの解放）。異常終了後は view の `budget.open` を見てから再試行する。
- **予約IDの移行（後方互換）**: 予約IDの導入前に作られた DB 行は、読み込み時に未精算の予約へ新しいIDを振り（`budget.seq`・`budget.released` も補完し、次の `step` で保存）、旧精算記録はIDなしのまま提出根拠として使える。旧形式（`reservation` なし）の `settle`/`release` は**拒否する**（受け入れると古い解放の再送で新しい予約を消せる問題が残るため）。移行手順: 旧版で予約中の会議は、照会 `{meeting}` で `budget.open[].reservation` を読み、そのIDを付けて精算・解放し直す。
- **旧匿名会議の移行（参加者 ref の互換）**: 会議鍵 `mask_key` が無い旧匿名化行は、読み込み時に鍵を作り `legacy_refs: true` を付けて保存する（議長 view にも `legacy_refs` を出す）。移行後の参加者ビューは新形式（HMAC）の ref だけを出し、旧形式の digest 由来 ref（`<仮名>-<段階>-<digest先頭16桁>`、digest なしは `<仮名>-<段階>`）は**再公開しない**。ただし旧版で配布済みの旧形式 ref は、`legacy_refs` の会議に限り公開済み `initial`/`challenge` から逆変換で解決する（会議中も終端後も）。これで会議途中の移行でも旧 ref を `evidence_ref` に使った提出が通り、abort/終了後の同一回答の冪等再送も一致する。新形式で作られた会議は旧形式 ref を受け付けない（`unknown participant ref`）。運用: 旧版で進行中の匿名会議は新版の照会で移行され、以後の配布は新形式 ref に切り替える（旧 ref を持つ席はそのまま使ってよい）。
- **旧行の長い名前**: 53字制限の導入前に作られた行の席名・仮名が53字を超える場合でも、`<名前>-<round>-<16桁>` が80字以内に収まる ref は従来どおりそのまま発行する（旧版で登録済みの回答の冪等再送・終端後再送が一致する）。80字を超える場合だけ、名前部分を `council.ref_name(名前, 会議の席名または仮名の一覧)`（先頭36字＋`.`＋sha256 先頭16桁、計53字）に置き換える。この短縮名は会議内の他の名前・他の短縮名と重ならないよう決まり（重なる場合は sha256 の入力に番号を足して取り直す）、席名・仮名の一覧は会議作成後に変わらないので、毎回同じ値になる。生成 ref は常に80字以内で、同じ会議の別の席（仮名）は別の ref になる。53字以内の名前は従来どおりそのまま使う（新規会議の ref は変わらない）。
- トークン数は呼び出し側の申告。実測の正しさはこのモジュールでは保証しない。
- 段階別トークン上限、複数対象への `reply_to`、再招集回数上限（`parent_meeting`/`generation`）は未対応。

## 将来目標との整合（会議自律化）

将来は「各席が独立研究→食い違い検知→必要席だけ招集→検証方法生成→解散→再招集」を目指す。本設計はその部品として矛盾しない: ブラインド initial とゲートが「食い違い検知」の受け口（議長＝Python が判定材料をそろえ、LLM は難所の判定だけ）、`async_close` が「招集しない」既定経路、`requests_for` は未提出席だけに依頼を作るので「必要席だけ招集」に拡張でき、`required`／離脱／`async_fallback` と終端後の `partial` が「解散して非同期へ戻す」を、別 meeting ID での新規作成が「再招集」を担う。予算の予約・精算は自律化しても上限を外さない前提で、常駐化・自動起動はこの版の範囲外。

## VPSへ進める前に

1. 独立検証: Antigravity は仕様から独立に反例（開示順序・離脱・ゲート・予算）を、Codex は静的レビューを、各自対象SHA・手順・実測・判定つきで返す。
2. 承認された版だけを隔離作業場所に置き、一般権限・専用一時DB・合成IDで単発実行。既存DB、サービス、ポート、cron、鍵、合図には触れない。常駐化は対象外。
3. 実席接続は別PR。置き場の実装、`issued` 集合の永続化、合図送信（既存の通知深度・宛先上限を迂回しない）、ack 連携を先に検証する。CLI を HTTP や未検証のシェル入力へ直結しない。
