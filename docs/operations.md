# Deployment and boundaries
Public repo: generic code only. Keep host names, credentials, internal URLs, real operational data in private deployment config. Do not copy internal hub code into this public repo without owner review.

## Install
- Run unit tests on Linux, then a local HTTP smoke test with a generated token. Install under /opt/agent-infrastructure with dedicated unprivileged user/group agentinfra.
- Create /etc/agent-infrastructure.env mode 0600 with `INFRA_ADMIN_TOKEN` (≥32 chars, random). This is the admin token; do not hand it to agents. An existing file that sets `INFRA_TOKEN` keeps working (a warning is logged); rename the variable at the next maintenance window.
- Install `agent-infrastructure.service`, daemon-reload, enable --now only after tests. Binds 127.0.0.1; use SSH tunnel or authenticated TLS proxy. No public firewall opening. A private-network bind needs `--allow-non-loopback` and is still plain HTTP.
- Existing databases are migrated in place on start (schema v2 adds `services.state`, `jobs.submitter`, job_events, events, tokens). Take a backup first.

## Agents
- One token per agent: `sudo -u agentinfra python3 infra.py token create muse --db /var/lib/agent-infrastructure/infra.db --scopes read,submit,work --kinds research`. Workers then claim as `muse:<worker>`.
- Heartbeats: `agent-heartbeat@.service` (one instance per monitored service). Prefer probes of the real service: e.g. a collector's `--probe-file /var/lib/collector/health/<source>.json --probe-field last_success --probe-max-age 180` so the heartbeat stops when the collector stops succeeding. Without `--probe-field` only the file mtime is checked, and collectors may rewrite their health files on failures too. Health files must be readable by the heartbeat user.
- Workers in Python: `agentinfra.client.run_worker(client, "muse:w1", "research", handle)` renews leases in the background; raise `Retry`/`Fail` to control outcome.

## Desired state
- Declare every service that must be running: `infra.py desired set collector:source-a --host vps1 --kind collector --max-silence 300`. Without this, a service that never starts is invisible (nothing heartbeats, nothing goes stale).
- Before planned maintenance, `--state paused`; afterwards `--state active`. Decommission with `--state retired` so a stray old process cannot re-register under the same id.
- Schema v3 adds the `desired` table; migration is automatic on start.

## Existing systems
- Keep existing hub-api/hub-sync/fast lane intact. Inventory its routes, auth, inbox/outbox, retry and dedup semantics; map adapters, run parallel read-only checks, then choose migration with rollback. No automatic dual writes.
- External monitor must check the VPS from a different failure domain. No remote restart or shell execution implemented.
- Noogenesis device runtime stays independent; its adapter consumes `/v1/events` (schema 1, `dedup_key`, `seq` cursor) with a read-only token and maps stale/recovered transitions to its own events; respect sensitivity and host egress policy. No cognitive logic here.
- External collectors retain raw data, archive and quality authority; private workspaces retain research/strategy; knowledge bases retain durable knowledge; bootstrap repos handle initial host setup only. GitHub remains approval/audit authority.

## Storage
- SQLite WAL, `synchronous=FULL`, one write transaction at a time (`BEGIN IMMEDIATE`). Backups: `infra.py backup` (SQLite backup API + integrity check), never copy the live file; `agent-infrastructure-backup.timer` keeps 7 rotating copies — ship them off-host.
- Retention: `infra.py prune --days N` or server `--retention-days N` (hourly) deletes terminal jobs with their history, events and services stale for N days. Off by default until a retention/export policy is agreed. Queue cap 100k rows, registry cap 10k.
- Sweeper (every 15 s) marks stale services and expires leases even without traffic.

## Limits and measurement
- 128 MiB / 25% CPU are provisional systemd limits. Threaded server with a concurrency cap (default 16, excess → 503). Measure RSS, latency, disk/WAL growth, concurrent clients and 24h reliability alongside collectors before scaling.
- Access log: one JSON line per request to journald with route template, status, latency, token name — never raw paths, query strings or credentials.

## Acceptance (automated in tests/, re-verify on the VPS before cutover)
auth rejection, scope/identity/kind enforcement, duplicate submission, competing claims, expired lease, old lease rejected, lease renewal, cancel, restart persistence, stale/recovered events without duplicates, v1→v2 migration, backup restore. Manually: external heartbeat loss from another failure domain, forced reboot.
