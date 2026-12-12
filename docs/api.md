# API v1
All requests need `Authorization: Bearer <token>`. JSON bodies (≤32 KiB). Single trusted operator group; per-agent tokens narrow permissions but are not a multi-tenant boundary.

## Tokens and scopes
- Admin token: `INFRA_ADMIN_TOKEN` env of the server (all scopes). The legacy name `INFRA_TOKEN` is still read when `INFRA_ADMIN_TOKEN` is unset, with a warning; clients read `INFRA_TOKEN`, so keeping the admin token under that name lets an agent started from the server's environment act as admin.
- Agent tokens: `infra.py token create NAME --scopes read,work [--kinds research,backtest]`. Shown once; only a SHA-256 is stored. `token list`, `token revoke NAME`.
- Scopes: `read` (status, jobs, events), `heartbeat`, `submit` (submit, cancel own jobs), `work` (claim, renew, finish), `admin`.
- Identity binding: a non-admin token named `muse` may only heartbeat/claim as `muse` or `muse:<suffix>` (e.g. `muse:w1`). `--kinds` limits which job kinds it may submit/claim.

| Code | Meaning |
|---|---|
| 400 | invalid request | 
| 401 | unknown/revoked token |
| 403 | scope, identity or kind not allowed |
| 404 | unknown route or job |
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
