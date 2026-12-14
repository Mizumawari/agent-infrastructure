# dot wake adapter

ext:dot (the external seat reached through the gateway) does not subscribe, so a signal addressed to it wakes nobody. The wake path is split in two so the VPS holds no external credential:

1. **VPS (this repo)** — `agentinfra/dot_wake.py`, run every 30 s by `agent-dot-wake.timer`. It finds new decision signals for ext:dot and publishes **one** `review.requested` to `muse`.
2. **Muse VM** — Muse's hook reacts to that signal and sends one `[DOT-WAKE]` mail (Gmail trigger). Procedure: `docs/DOT-WAKE-ADAPTER-2026-12-14.md` in bot-workspace.

## What one run does

One run = one round, then exit (no resident loop, at most one publish).

- **Reads** the internal SQLite DB read-only (`file:...?mode=ro`): `signals` + `signal_targets`, in one snapshot.
- **Targets**: `seq > cursor`, not expired, type in `review.requested`, `bundle.accepted`, `bundle.rejected`, `bundle.conflict`, `bundle.quarantine`, `dataset.registered`, `job.done`; addressed to `ext:dot`, `ext:dot:*`, `all`, or no recipient (legacy broadcast); sender is not `ext:dot` / `ext:dot:*` (dot's own signals) and not `dot-wake-adapter` (no self-loop). `ext:dotty` etc. do not match (exact seat prefix, same rule as the API).
- **Bundles** all targets of the round into one signal to `muse`:

  | field | value |
  |---|---|
  | `event_id` | `dot-wake-<first_seq>-<last_seq>` (idempotent; a resend is `duplicate` = success) |
  | `type` / `to` | `review.requested` / `muse` |
  | `ref` | first target's `ref` (else `dot-wake`) |
  | `caused_by` | first target's `event_id` — see note below |
  | `summary` | count + `event_id#seq` list, clipped to 280 |
  | `requested_action` | `dot起動変換: [DOT-WAKE]メールを1通送る。…` (≤140) |
  | `context_ref` | target `event_id`s, space separated, clipped to 200 |

  Note on `caused_by`: the adapter's seat cannot read signals addressed to ext:dot, so the API answers `400 unknown caused_by` (same for an expired parent or a chain deeper than 3). The adapter then resends once **without** `caused_by`; the target ids are still in `context_ref`. In practice `caused_by` is set only when the first target was `all`/broadcast.
- **Posts to** `POST http://127.0.0.1:8765/v1/signals` (internal API, loopback) as seat `dot-wake-adapter` with `DOT_WAKE_TOKEN`.

## Limits and timing

| condition | behaviour | cursor |
|---|---|---|
| first run (no state file) | set cursor to current max seq, no wake (no backlog wake) | → max seq |
| outside 06:30–21:30 JST | do nothing; the morning's first run sends one wake for the night | unchanged |
| ≥6 wakes in the last hour (state history) | do nothing; retried next run, then bundled | unchanged |
| no targets | nothing to send | → current max seq (non-targets never pile up) |
| publish OK (incl. `duplicate`, or 409 "reused" = this range already sent) | record history (event_id, time, seq range; last 100) | → last target seq |
| publish failed (HTTP error, API down) | exit 1, logged to the journal | unchanged (retried in 30 s, same event_id) |
| `DOT_WAKE_TOKEN` missing (state exists) | exit 2 | unchanged |

Upper bound: 6 wake signals (→ 6 mails) per hour, 0 at night. The API's own per-seat limit (30/min) is never approached.

State file (`/var/lib/agent-infrastructure/dot-wake-state.json`, atomic tmp+rename): `{cursor, last_wake_at, history: [{event_id, at, first_seq, last_seq, count, duplicate}]}`.

## CLI

```sh
python3 -m agentinfra.dot_wake --db DB --state STATE [--api-url http://127.0.0.1:8765] [--dry-run] [--init-cursor]
```

- `--dry-run`: print cursor, targets and the wake body that would be sent (JSON); no publish, no state change.
- `--init-cursor`: set the cursor to the current max seq and exit (skip everything pending).
- `DOT_WAKE_NOW=<epoch>` overrides the clock (tests / rehearsal).
- Output: one JSON line (`action`: `init`, `idle`, `night`, `rate_limited`, `woke`, `publish_failed`, `dry_run`).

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
# 3. initialise the cursor (no backlog wake) and rehearse
sudo -u agentinfra sh -c 'cd /opt/agent-infrastructure && python3 -m agentinfra.dot_wake \
  --db /var/lib/agent-infrastructure/infra.db --state /var/lib/agent-infrastructure/dot-wake-state.json --init-cursor'
sudo -u agentinfra sh -c 'cd /opt/agent-infrastructure && python3 -m agentinfra.dot_wake \
  --db /var/lib/agent-infrastructure/infra.db --state /var/lib/agent-infrastructure/dot-wake-state.json --dry-run'
# 4. units
sudo cp /opt/agent-infrastructure/deployment/agent-dot-wake.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now agent-dot-wake.timer
journalctl -u agent-dot-wake.service -n 20
```

Step 3 is optional: the first timer run initialises the cursor the same way.

## Rollback

```sh
sudo systemctl disable --now agent-dot-wake.timer       # stops all wakes; nothing else depends on it
sudo -u agentinfra python3 /opt/agent-infrastructure/infra.py token revoke dot-wake-adapter --db /var/lib/agent-infrastructure/infra.db   # optional
```

The state file can stay; on re-enable, run `--init-cursor` first if the pause was long and a backlog wake is not wanted. The signal layer, gateway and job queue are untouched by the adapter.

## Security boundary

- No external credential on the VPS: no mail, no GitHub. The only secret is `DOT_WAKE_TOKEN` (env file 0600, never in the repo, logs or state).
- The token has scope `signal` only: it can publish as `dot-wake-adapter`, cannot read signals, jobs or status, cannot act as another seat.
- DB access is read-only (`mode=ro`); the unit can write only `/var/lib/agent-infrastructure` (WAL sidecars + state file) and reach only localhost.
- The published signal carries only event ids, seqs and refs already in the DB (and goes through the API's tripwire).
