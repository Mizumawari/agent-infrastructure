# API v1
All requests need `Authorization: Bearer <token>`. JSON bodies (≤32 KiB). Single trusted operator group; per-agent tokens narrow permissions but are not a multi-tenant boundary.

## Tokens and scopes
- Admin token: `INFRA_ADMIN_TOKEN` env of the server (all scopes). The legacy name `INFRA_TOKEN` is still read when `INFRA_ADMIN_TOKEN` is unset, with a warning; clients read `INFRA_TOKEN`, so keeping the admin token under that name lets an agent started from the server's environment act as admin.
- Agent tokens: `infra.py token create NAME --scopes read,work [--kinds research,backtest]`. Shown once; only a SHA-256 is stored. `token list`, `token revoke NAME`.
- Scopes: `read` (status, jobs, events), `heartbeat`, `submit` (submit, cancel own jobs), `work` (claim, renew, finish), `signal` (publish signals), `subscribe` (read signals, ack cursor), `lock` (work locks), `proxy` (gateway delegation only, see below), `admin`. Publishing and subscribing are separate scopes so a seat can be receive-only; `read` is not reused because it exposes status/jobs a subscriber has no need to see. Token names `topic`, `topic:*`, `ext` and `ext:*` are reserved (`ext:` is the external-seat namespace below).
- Identity binding: a non-admin token named `muse` may only heartbeat/claim as `muse` or `muse:<suffix>` (e.g. `muse:w1`). `--kinds` limits which job kinds it may submit/claim.

| Code | Meaning |
|---|---|
| 400 | invalid request | 
| 401 | unknown/revoked token |
| 403 | scope, identity or kind not allowed |
| 404 | unknown route or job |
| 413 | signal larger than 2 KiB |
| 429 | per-seat signal rate limit |
| 409 | conflict (idempotency, lease invalid/expired, already terminal, identity mismatch, capacity) |
| 503 | database unavailable or server busy (concurrency limit) |

## Liveness
- `GET /health` — process liveness, uptime.
- `GET /ready` — database reachable, schema version.
- `GET /v1/status` — services (first 1000, with `fresh`), registry-wide `service_count` and `stale_count`, `leases_overdue`, `last_event_seq`, server response counters.

## Services
- `POST /v1/heartbeat` `{id, host, kind, ttl=180, metrics={}}` — server receive time is authoritative. Metrics are reporter observations, not proof. Prefer service probes (`client.py heartbeat --probe-file/--probe-url`) over host heartbeat alone.

## Desired state (admin)
- `POST /v1/desired` `{id, state: active|paused|retired, max_silence=300, host?, kind?, note?}` — declare what should exist. `active`: a service that has never heartbeated within `max_silence` of being declared raises `service.missing`. `paused`: intentional stop; the service goes stale silently (no `service.stale`/`recovered`). `retired`: heartbeats are rejected (409) and the id can never be made active again — use a new id. If `host`/`kind` are set, heartbeats with other values are rejected.
- `GET /v1/desired` (read) — each entry with `condition`: ok, stale, pending (declared, not yet due), missing, paused, retired. `/v1/status` includes counts per condition.
- CLI: `infra.py desired set ID [--state] [--max-silence] [--host] [--kind] [--note] --db PATH`, `infra.py desired list --db PATH`.

## Jobs (at-least-once, leased)
- `POST /v1/jobs` `{id, kind, ref, priority=0, max_attempts=3}` — `id` is the idempotency key; identical resubmission returns `duplicate: true`, different fields → 409. Submission does not authorize execution.
- `POST /v1/claim` `{worker, kind, seconds=300, id?}` → `{job: {id, kind, ref, lease, expires, attempt, max_attempts}}` or `{job: null}`. With `id`, only that job is leased, and only if it is queued and of `kind`; otherwise `{job: null}`. Use it when a worker can run only a specific job (for example, it holds that job's input): an untargeted claim may lease another job, and returning it with `retry` costs that job an attempt.
- `POST /v1/renew` `{id, worker, lease, seconds=300}` — extend a live lease (from now). Expired leases cannot be renewed.
- `POST /v1/finish` `{id, worker, lease, status: done|retry|failed, result}` — `retry` requeues until `max_attempts`, then fails.
- `POST /v1/cancel` `{id, reason}` — submitter or admin; works on queued or leased jobs (the lease becomes invalid).
- `GET /v1/jobs?status=&kind=&limit=100` — newest first, no lease tokens.
- `GET /v1/jobs/{id}` — state, result, current worker/expiry, submitter.
- `GET /v1/jobs/{id}/events` — durable transition history: submitted, leased, renewed, finished, lease_expired, cancelled.

Workers must use idempotent operations and re-check authorization of `ref`. No executable commands in the queue. Formal approval stays outside this service (GitHub).

## Event feed
`GET /v1/events?after=<seq>&limit=100` → `{events: [...], next_after}`. Consumers persist `next_after` and poll.

```json
{"schema": 1, "seq": 12, "at": 1765500000.1, "type": "service.stale", "subject": "mdf:hyperliquid",
 "dedup_key": "service.stale:mdf:hyperliquid:1765499800.0", "data": {"host": "vps1", "kind": "collector", "last_seen": 1765499800.0, "ttl": 180}}
```

Types: `service.registered`, `service.stale`, `service.recovered` (`gap_s`), `service.missing`, `service.active` / `service.paused` / `service.retired` (desired-state changes), `job.failed` (terminal). Every stale is followed by at most one recovered; `dedup_key` is unique, so replays are safe. A stale service is not proof of downtime.

## Work locks (single issuer)
Atomic duplicate-delegation guard for seat-to-seat work handoffs. One
canonical key (`target`+`action`+`scope`, aliases normalised in
`agentinfra/locks.py`) has exactly one holder; acquire is decided in one
`BEGIN IMMEDIATE` transaction, never check-then-acquire. This is a
mechanical guard only: it does not prove seat identity beyond the
authenticated token/client, nor that the work is correct, and it is not
for owner-gate exclusivity (funds/LIVE). Relay trial restart is a separate
owner decision; deploying this does not restart it.

- `POST /v1/locks/acquire` (scope `lock`) `{target, action, scope?, repo?, worker?, ttl_s=10800, request_id?}`
  → `{acquired, holder, worker, fencing, attempt_id?, expires_at, ...}`.
  `acquired:false` means another seat holds it: stop before starting.
  Keys are closed under canonicalisation: repo targets collapse owner
  presence, GitHub pull/issue URLs, whitespace and `.git` to `repo#123`
  (`PR85`/`#85` need an explicit repo), actions are a fixed vocabulary
  with a synonym table, and scopes follow a fixed grammar; anything
  outside is 400, never a silently distinct key.
  `request_id` is the response-loss idempotency key, bound to
  holder+key+worker+ttl (any difference is 409): the same attempt is
  returned (`duplicate:true`) only within 300 s of acquiring and before
  expiry; later retries go through the normal acquire decision, and a
  retry after release/reclaim is 409 rather than resurrecting the work.
  `worker` names the real worker when the issuer holds
  the lock for an issuer-mediated seat (holder stays the issuer until
  receipt is confirmed; one `attempt_id` joins acquire→launch→receipt→release).
- `POST /v1/locks/heartbeat` `{target, action, scope?, repo?, attempt_id, fencing, state?: running|waiting}`
  extends expiry. Approval waits and long runs heartbeat with
  `state:"waiting"` (observable as `wait_state` in check responses).
  Reclaim is never TTL-only and grace is server-fixed (3600 s, not client
  input): a lock is reclaimable only after `expires_at + grace` with no
  heartbeat since expiry, and a heartbeat past `expires_at + grace` is
  refused instead of reviving a dead attempt. `attempt_id` (32 hex) and
  `fencing` (positive int) are strictly typed at the store boundary.
- `POST /v1/locks/release` `{target, action, scope?, repo?, attempt_id, fencing}`
  — holder + attempt + fencing must all match; other seats and stale
  holders get 409. Fencing increases monotonically per key and survives
  release, so an old holder's completion cannot close a new attempt.
- `POST /v1/locks/check` → holder/fencing/expiry/wait_state and
  `forgotten_release_candidate` only once reclaimable (past expiry+grace
  with no heartbeat since expiry); never exposes
  `attempt_id`, and a check never grants the right to start.
- `POST /v1/locks/events` → append-only acquire/rejected/reclaimed/
  heartbeat/released log for the key (countable after the fact).
- Issuance routes (audit M4): every handoff route must either acquire
  through here first — connection assignment, signals, cron, PR comments,
  bundle re-posts — or stay outside the relay scope. An optional lock that
  a route can bypass is not a single issuer.
- Direct handoff seats are only those that can authenticate here, check
  before starting and stop, heartbeat, and release under a unique name.
  The built-in registry (`agentinfra/locks.py` `DIRECT_SEATS`) holds only
  measured seats (currently `muse`); an external seat is registered one
  at a time in deployment configuration (`AGENT_INFRA_LOCK_DIRECT_SEATS`
  on the internal API, `--lock-direct-seat` on the gateway) for its
  measurement round-trip and kept only if that passes. Acquire by an
  unregistered seat is 403 (no admin bypass), and a gateway client with
  `"locks": true` but no registry entry is a startup error. Everyone
  else stays issuer-mediated; quarantine seats are never included and
  receive none of this.

## Signals (notification layer)
A signal says "something changed, look here". It carries a reference and a hash, never the artefact, data or secrets. Delivery is at least once; `seq` gives a total order, causal order is not guaranteed (verify the referenced artefact by `sha256`). The job queue and event feed are unchanged; signals are an additional table and cannot stop them.

- `POST /v1/signals` (scope `signal`) `{event_id, type, ref, to?, sha256?, summary?, caused_by?, ttl_s?, from?, requested_action?, context_ref?, deadline?}` → `{event_id, seq, duplicate, expires_at}`.
  - `event_id` is the idempotency key: same id + same content → `duplicate: true` with the existing `seq`; same id + different content → 409.
  - `from` defaults to the token name; a non-admin token may only use its own name or `name:suffix`, otherwise 403. `created_at` is server receive time.
  - `type` must be in the allow-list, otherwise 400: `bundle.accepted`, `bundle.rejected`, `bundle.conflict`, `bundle.pending`, `bundle.stale`, `bundle.quarantine`, `dataset.registered`, `review.requested`, `job.done`, `note.posted`. `bundle.accepted` and `dataset.registered` require a 64-hex `sha256`.
  - `to` chooses who is addressed: one seat (`"muse"`, a plain string as before), several seats and/or `topic:<name>` (array, 1–5 entries, duplicates collapse, stored and returned sorted), or `"all"` (every subscriber). `"all"` stands alone (not inside an array with others). Omitting `to` is accepted and means `"all"`: it is held to the `"all"` rules below (type allow-list, 5/hour), so leaving it out is no way around them; name the audience anyway. Bad shapes (empty/oversized array, non-strings, `all` mixed with others) → 400. The returned `to` is a string for one target, an array for several.
  - `"all"` design (abuse control): it interrupts every seat, so (1) only types that change what a reader must decide are allowed: `bundle.accepted|rejected|conflict|quarantine`, `dataset.registered`; `note.posted`, `job.done`, `review.requested` (aimed at someone), `bundle.pending|stale` → 400 (`all_type_not_allowed`); (2) a separate cap of 5 `all`-addressed publishes per seat per hour on top of the 30/60 s limit → 429 (`all_rate_limit`; duplicates do not count); (3) the type allow-list, secret tripwire, size cap and `caused_by` depth apply unchanged. An omitted `to` counts as `"all"` for (1) and (2) and shares the same hourly budget (formerly a known gap).
  - Context fields (one line each, never the artefact; all count toward the 2 KiB cap and the tripwire, and are part of the idempotency content): `requested_action` (what the reader should do, ≤ 140 chars, single line) is **required** for `review.requested`, `bundle.rejected`, `bundle.conflict`, `bundle.quarantine` (400 otherwise) and optional elsewhere; `context_ref` (reference to the context, ≤ 200 chars, optional); `deadline` (ISO 8601 with a timezone, e.g. `2026-12-15T09:00:00+09:00` or `...Z`, ≤ 40 chars, optional; naive or unparsable → 400). The deadline is advice for the reader; the server does not act on it and it does not change `ttl_s`.
  - `caused_by` names an existing `event_id`; chain depth (root = 0) above 3 is refused (400), as is an unknown parent. A response signal should always set it.
  - Limits: serialized request ≤ 2048 bytes (413), `summary` ≤ 280 chars, 30 publishes per seat per 60 s (429; duplicates do not count), `ttl_s` 60 s–7 d (default 1–3 days by type).
  - Secret tripwire: private keys, `ait_` tokens, bearer values, AWS/GitHub/Slack tokens, JWTs and `password|secret|api_key|...=value` in any text field are refused (400). The reason is recorded, the text is not.
- Signal schema version: every signal returned by `GET /v1/signals` carries `"schema": 1` (`signals.SCHEMA`). Additive fields keep the version; a breaking change bumps it, so consumers should ignore unknown fields and check `schema`.
  - Each returned signal also carries `depth` (its `caused_by` chain depth, root = 0; additive, schema stays 1). Payloads fetched before this field existed lack it; the inbox journal ignores it when comparing a re-fetched id. Client-side chaining (one judgment signal to one next seat, with a local budget): [signal-chain.md](signal-chain.md).
- Module boundary: `agentinfra/signals.py` is the single definition of the signal protocol (schema version, types, field list, limits, addressing and tripwire rules). `store.py` applies it; the gateway adds only stricter transport caps. This keeps the layer separable later without a refactor now.
- Tenancy and surfaces: a seat is the tenant. Identity comes from the token (or, for the gateway, the proxy-delegated client name), `from` is bound to it, and visibility is per seat (own name, exact `name:suffix`, `all`, explicit `topic`). Admin sees everything. This API (8765) is internal-only (loopback/tailnet, plain HTTP); external seats reach signals only through the gateway's stricter `/v1/signals` + `/v1/signals/ack` ([external-gateway.md](external-gateway.md)), never by being handed an internal token.
- `GET /v1/signals?after=<seq>&wait=<s>&limit=100&topic=&consumer=` (scope `subscribe`) → `{signals: [...], next_after}`. `wait` 0–30 s: the call returns as soon as a visible signal exists, or empty after `wait` s. Long-poll waiters are capped at max_concurrency/4; beyond that the call answers immediately. Without `after`, the server-side cursor for `consumer` (default: token name) is used.
  - Visibility: a seat sees `all`/omitted-`to` signals and those whose `to` contains its name or `name:suffix`; `topic:<t>` signals only with `topic=t`. Admin sees all. Expired signals are not returned.
  - `next_after` also advances past signals the seat may not see, so persist it and pass it back.
  - Known properties of a shared, single-table signal store (mitigated where noted, not eliminated): (a) `seq` is global, so gaps in the `seq` values a seat receives, and `next_after` when nothing is visible, reveal that other signals exist and roughly how many; their content, addressing and ids stay hidden. (b) `event_id` is globally unique: publishing an id already used by *another* publisher is refused with a uniform 409 `event_id unavailable` (same answer whatever the content, no seq, no duplicate flag), so only the fact that the id is taken is learnable. (c) `caused_by` must name a signal the publisher can read or published itself; an unreadable parent, and an expired one (even before pruning), get the same 400 `unknown caused_by` as a missing one. (d) Any seat with `subscribe` may read any `topic:<t>` by passing `topic=t`: topics are public channels, not private ones, so never address anything non-public to a topic.
- `POST /v1/signals/ack` `{seq, consumer?}` (scope `subscribe`) stores the cursor server-side (never moves backwards, and clamps to the last issued `seq` so an oversized ack cannot skip future signals) and returns `{consumer, seq}`. There is no redelivery queue: re-read from the cursor. Operating convention: ack means *processed* (triaged at minimum), not merely received; receipt is the consumer's own persisted `next_after`/pending state. A consumer that never acks is indistinguishable from one that never read, so acking decision-type signals is mandatory for seats that subscribe.
- `GET /v1/signals/cursors` (scope `subscribe`, internal API only) → `{last_seq, cursors: [{consumer, seq, updated}]}` for every consumer that has ever acked; a seat absent from the list has never acked. This is coordination metadata only (no signal content or addressing), for patrol/backlog checks: un-acked backlog for a seat is a decision-type signal addressed to it with `seq` above its cursor (comparing against `last_seq` alone overstates it, since most signals are addressed elsewhere). The gateway does not route this endpoint and act-as delegation is refused here, so external seats cannot read it; note a path-prefix proxy mount of `/v1/signals` (e.g. Tailscale Serve) also forwards `/v1/signals/cursors` unless mounted more narrowly.
- Idempotency: each published `event_id` leaves a small record (`signal_ids`: id, content hash, seq, publisher) that outlives the signal row by 30 days after expiry (`prune` removes signals first, ids 30 days later). A resend inside that window is `duplicate: true` and creates no new delivery row, so a consumer that already handled it is not triggered twice. After the id record is gone a resend is a new signal; consumers should still dedupe by `event_id`.
- `GET /v1/status` gains `signals: {published, live, blocked: {reason: count}, last_seq}`. Blocked reasons: `forbidden:from`, `too_large`, `type_not_allowed`, `all_type_not_allowed`, `secret:<pattern>`, `unknown_cause`, `depth`, `rate_limit`, `all_rate_limit`.
- `prune` removes signals expired for longer than the retention window and old blocked records.
- CLI: `client.py signal --event-id E --type T --ref R [--to X (repeat for several; all alone) --sha256 --summary --caused-by --ttl --requested-action --context-ref --deadline]`; `client.py signals --cursor-file F [--wait 25]` (one round, prints new signals as JSON lines, no output when idle); `client.py ack --seq N [--consumer C]`; `client.py cursors`. Library: `Client.publish/signals/ack/cursors`, `consume_signals(client, handle, cursor_file)` persists the cursor and handled `event_id`s after every signal (a failing `handle` repeats only the one in flight). Runs sharing a cursor file are mutually exclusive via a non-blocking lock on `<cursor_file>.lock` (`fcntl.flock`, `msvcrt` on Windows; released if the process dies): a run that finds it held returns 0 immediately, without waiting, so cron ticks do not pile up behind a long `handle` and no signal is handled twice. The cursor is written through a pid-specific `.tmp`. `Client.signals(wait=w)` raises its socket timeout to `max(timeout, w+10)`, so a long poll no longer outlives the default 10 s timeout.

### External access (via Gateway)
External seats reach `POST/GET /v1/signals` and `POST /v1/signals/ack` only through the HTTPS gateway (8766; [external-gateway.md](external-gateway.md)). It authenticates the client, applies tighter limits (body 1 KiB, 10 publishes/min, `wait` ≤ 10 s, `limit` ≤ 100, no `consumer`) and forwards with a token whose scopes are exactly `proxy`, plus `X-Infra-Act-As: ext:<client>` and `X-Infra-Act-Scopes: signal,subscribe` (subset). The internal API accepts these headers only from such a token, only on `/v1/signals`, `/v1/signals/ack` and `/v1/locks/*`, delegating only `signal`/`subscribe`/`lock` to an external seat `ext:<client>` (lowercase name; any other seat name, bare or internal, is 403); anything else is 403 (400 for an undelegable scope). `proxy` cannot be combined with other scopes, and an unheaded proxy token has no rights. `from` spoofing remains 403. Internal seats and gateway clients cannot collide: an external client `dot` is the seat `ext:dot`, internal tokens cannot be named `ext` or `ext:*`, and visibility matches the seat prefix exactly (case-sensitive; `Muse:x` is not `muse:x`).

Seat reachability (confirmed): dot = Gateway HTTPS direct; Grok = tailnet direct; VM seats (Muse, Claude, Codex) = direct; **Gemini = via the mail adapter only**. Gemini cannot use the signal API directly: measured on the VM, external traffic is blocked, DNS fails, there is no secret storage, POST is impossible and long-polling is impossible. So signals addressed to Gemini reach it only through the mail adapter, and no per-seat token is issued to Gemini. Measured via that route (evt-20261214-dot-001): the mail arrived and the seat started in about 10 s and delivered in about 64 s.

Operating rules: publish only the types above; never greet or acknowledge-only (no such type exists); set `caused_by` on replies; the repo, hub shelf, bridge ledger remain the source of truth. If the signal layer is down, the existing paths (repo, hub, bridge, patrol) are unaffected.
