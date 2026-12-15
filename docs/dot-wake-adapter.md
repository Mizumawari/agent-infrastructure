# dot wake adapter

ext:dot (the external seat reached through the gateway) does not subscribe, so a signal addressed to it wakes nobody. The wake path is split in two so the VPS holds no external credential:

1. **VPS (this repo)** — `agentinfra/dot_wake.py`, run every 30 s by `agent-dot-wake.timer`. It finds new decision signals for ext:dot and publishes **one** `review.requested` to `muse`.
2. **Operator host** — the operator's hook reacts to that signal and dispatches one wake notification according to private operator config (`DOT_WAKE_ACTION` env var or `--action`).

## What one run does

One run = one round, then exit (no resident loop, at most one publish). A run takes an exclusive `flock` on `<state>.lock`; if another run holds it, the new run exits 0 (`locked`) without reading or writing anything.

- **Reads** the internal SQLite DB read-only (`file:...?mode=ro`): `signals` + `signal_targets`, in one snapshot.
- **Targets**: `seq > cursor`, not expired, type in `review.requested`, `bundle.accepted`, `bundle.rejected`, `bundle.conflict`, `bundle.quarantine`, `dataset.registered`, `job.done`; addressed to `ext:dot`, `ext:dot:*`, `all`, or no recipient (legacy broadcast); sender is not `ext:dot` / `ext:dot:*` (dot's own signals) and not `dot-wake-adapter` (no self-loop). `ext:dotty` etc. do not match (exact seat prefix, same rule as the API).
- **Bundles** all targets of the round into one signal to `muse`:

  | field | value |
  |---|---|
  | `event_id` | `dot-wake-<first_seq>-<last_seq>` (idempotent; a resend is `duplicate` = success) |
  | `type` / `to` | `review.requested` / `muse` |
  | `ref` | fixed `dot-wake` (a target's `ref` may be up to 2000 chars and would overflow the 2048-byte cap) |
  | `caused_by` | first target's `event_id` — see note below |
  | `summary` | count + `event_id#seq` list, clipped to 280 |
  | `requested_action` | generic default, overridden via `DOT_WAKE_ACTION` or `--action` (≤140) |
  | `context_ref` | target `event_id`s, space separated, clipped to 200 |

  Size: the API refuses a body over 2048 bytes as serialized by `json.dumps` (non-ASCII escaped, 6 bytes per Japanese char) with 413. With the fixed `ref` and the clips above the worst case (ids of 100 chars, any number of targets) is ~1 KB. `build_wake` still measures the body the same way and, above 1920 bytes, shrinks `context_ref`/`summary`, then drops them and `caused_by`.

  Note on `caused_by`: the adapter's seat cannot read signals addressed to ext:dot, so the API answers `400 unknown caused_by` (same for an expired parent or a chain deeper than 3). The adapter then resends once **without** `caused_by`; the target ids are still in `context_ref`. In practice `caused_by` is set only when the first target was `all`/broadcast.
- **Pending batch**: before publishing, the body (with its seq range and count) is saved as `pending` in the state file. While `pending` is set, a run does not scan for new targets: it resends exactly that body (same `event_id`, same content → `duplicate` if it already landed) and only then advances the cursor. So a publish that succeeded but whose answer was lost, or whose state write failed, cannot be followed by a second wake with a different `event_id` when targets were added or expired in between. A pending resend is not counted against the rate limit again (it was admitted when created) but does wait for daytime.
- **Posts to** `POST http://127.0.0.1:8765/v1/signals` (internal API, loopback) as seat `dot-wake-adapter` with `DOT_WAKE_TOKEN`.

## Limits and timing

| condition | behaviour | cursor |
|---|---|---|
| first run (no state file) | set cursor to current max seq, no wake (no backlog wake) | → max seq |
| outside 06:30–21:30 JST | do nothing; the morning's first run sends one wake for the night | unchanged |
| another run holds the lock | exit 0 (`locked`), nothing read or written | unchanged |
| ≥6 accepted wakes in the last hour (state history), no pending | do nothing; retried next run, then bundled | unchanged |
| no targets, no pending | nothing to send | → current max seq (non-targets never pile up) |
| new targets | save `pending`, then publish | (see below) |
| publish OK (incl. `duplicate`, or 409 "reused" = this range already sent) | record history (event_id, time, seq range; last 100), clear `pending` | → last target seq |
| publish failed: network, 401/403, 429, 5xx | exit 1, logged to the journal; `pending` kept | unchanged (resent in 30 s, same body) |
| publish refused for good: 400 / 413 (content), 409 `event_id unavailable` (the id is held by another publisher) | exit 1 (`rejected`), history entry with `rejected: <error>`, clear `pending`; no wake for that batch | → last target seq (later targets are not blocked) |
| DB not readable (`sqlite3.Error`) | exit 1 (`db_unavailable`) | unchanged |
| `DOT_WAKE_TOKEN` missing (state exists) | exit 2 | unchanged |

A 400 for `caused_by` is not a refusal: the adapter resends once without it (above). Any other 400/413, and a 409 `event_id unavailable` (another seat already published `dot-wake-<a>-<b>`; the API tells only that the id is taken), means the same body can never pass, so resending it every 30 s would hold back every later target; skipping it loses one wake, which the journal line and the `rejected` history entry make visible. The size fit above is meant to make this path unreachable.

**Targets that expire while waiting.** Only unexpired signals are targets (`expires_at > now`), so a signal whose TTL runs out while the adapter waits (night, rate limit, API down) is dropped without a wake. Decision-type TTLs are 1–3 days and the night wait is at most 9 h (21:30–06:30), so in normal operation they are still there in the morning; only a signal published with a short explicit `ttl_s` can be lost this way. A batch already saved as `pending` is resent as it is even if its targets expire meanwhile.

Upper bound: 6 wake signals (→ 6 mails) in any rolling hour, 0 at night. The window counts each wake at the time the API accepted it (`at` = after the publish call returned, so a slow or retried call is not backdated), not when its `pending` batch was created; `rejected` entries sent nothing and are not counted. A new batch is admitted only when fewer than 6 accepted wakes lie in the hour before it, and no other batch can be sent while one is pending, so a pending batch that is resent later still keeps every rolling hour at ≤6. The API's own per-seat limit (30/min) is never approached.

State file (`/var/lib/agent-dot-wake/state.json`, atomic tmp+rename; lock file `state.json.lock` next to it): `{cursor, last_wake_at, pending: null | {body, first_seq, last_seq, count, created_at}, history: [{event_id, at, first_seq, last_seq, count, duplicate | rejected}]}`; `at` and `last_wake_at` are the time the publish call returned.

## CLI

```sh
python3 -m agentinfra.dot_wake --db DB --state STATE [--api-url http://127.0.0.1:8765] [--dry-run] [--init-cursor]
```

- `--dry-run`: print cursor, `pending_batch`, targets and the wake body that would be sent (JSON); no publish, no state change, no lock.
- `--init-cursor`: set the cursor to the current max seq, drop any `pending` batch, and exit (skip everything waiting).
- `DOT_WAKE_NOW=<epoch>` overrides the clock (tests / rehearsal).
- Output: one JSON line (`action`: `init`, `locked`, `idle`, `night`, `rate_limited`, `woke`, `publish_failed`, `rejected`, `db_unavailable`, `dry_run`). `woke`/`publish_failed`/`night` carry `resend: true` when the round was about a pending batch.

## Deploy (VPS)

Code is the reviewed tree at `/opt/agent-infrastructure`, as for the other units.

```sh
# 1. seat token: signal scope only (prints the token once; do not paste it anywhere else)
sudo -u agentinfra python3 /opt/agent-infrastructure/infra.py token create dot-wake-adapter \
  --db /var/lib/agent-infrastructure/infra.db --scopes signal
# 2. env file, root-only
sudo install -d -m 0755 /etc/agent-infrastructure
sudo install -m 0600 /dev/null /etc/agent-infrastructure/dot-wake.env
sudoedit /etc/agent-infrastructure/dot-wake.env        # DOT_WAKE_TOKEN=<token from step 1>
# 3. state directory (the unit's StateDirectory= creates it too; create it now for the manual runs below)
sudo install -d -o agentinfra -g agentinfra -m 0700 /var/lib/agent-dot-wake
# 4. initialise the cursor (no backlog wake) and rehearse
sudo -u agentinfra sh -c 'cd /opt/agent-infrastructure && python3 -m agentinfra.dot_wake \
  --db /var/lib/agent-infrastructure/infra.db --state /var/lib/agent-dot-wake/state.json --init-cursor'
sudo -u agentinfra sh -c 'cd /opt/agent-infrastructure && python3 -m agentinfra.dot_wake \
  --db /var/lib/agent-infrastructure/infra.db --state /var/lib/agent-dot-wake/state.json --dry-run'
# 5. units
sudo cp /opt/agent-infrastructure/deployment/agent-dot-wake.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now agent-dot-wake.timer
journalctl -u agent-dot-wake.service -n 20
```

Steps 3–4 are optional: the first timer run creates the directory and initialises the cursor the same way. If an earlier build already ran with `/var/lib/agent-infrastructure/dot-wake-state.json`, stop the timer, `mv` that file to `/var/lib/agent-dot-wake/state.json` (owner agentinfra), then start the timer; otherwise the new path starts fresh (cursor = current max seq, no backlog wake).

Unit write scope (`ProtectSystem=strict`): `/var/lib/agent-dot-wake` (state + lock), and the DB directory `/var/lib/agent-infrastructure` **except** `infra.db` and `backup/` (`ReadOnlyPaths`). The mount does not limit the DB directory to the sidecars: the unit can create, write and delete any other file there, including the existing `infra.db-wal`/`-shm` (corrupting the WAL would damage the DB). It is opened writable only so SQLite can create those sidecars; that the adapter touches nothing else rests on the code (`mode=ro` connection, no other file access in that directory), not on systemd. The whole DB directory cannot be read-only: the store opens one connection per transaction, so between requests the sidecars do not exist, and SQLite cannot open a WAL database `mode=ro` in a read-only directory without them ("unable to open database file"; measured 2026-12-14 with SQLite 3.45 — the same reader worked with the directory writable and `infra.db` read-only, with and without live sidecars, and a write to `infra.db` was refused).

## Rollback

```sh
sudo systemctl disable --now agent-dot-wake.timer       # stops all wakes; nothing else depends on it
sudo -u agentinfra python3 /opt/agent-infrastructure/infra.py token revoke dot-wake-adapter --db /var/lib/agent-infrastructure/infra.db   # optional
```

The state file can stay; on re-enable, run `--init-cursor` first if the pause was long and a backlog wake is not wanted. The signal layer, gateway and job queue are untouched by the adapter.

## Security boundary

- No external credential on the VPS: no mail, no GitHub. The only secret is `DOT_WAKE_TOKEN` (env file 0600, never in the repo, logs or state).
- The token has scope `signal` only: it can publish as `dot-wake-adapter`, cannot read signals, jobs or status, cannot act as another seat.
- DB access is read-only by the code (`mode=ro`) and `infra.db` and `backup/` are mounted read-only. The unit can write its own `/var/lib/agent-dot-wake` and, at the systemd level, the rest of `/var/lib/agent-infrastructure` (needed for SQLite's sidecars; see Deploy), and reach only localhost.
- The published signal carries only event ids, seqs and refs already in the DB (and goes through the API's tripwire).
