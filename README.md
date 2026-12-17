# Agent Infrastructure
Shared operational environment for independent agents: service registry with freshness, leased job queue, event feed, per-agent tokens. Not a cognitive engine, knowledge base, or trading system. Python 3.11+ / SQLite / standard library. Designed for a small VPS. Deployed and in real use since 2026-12-12 (Gateway surface measured; internal queue exercised with one synthetic job the same day — see docs/findings-2026-12-12.md).

## Quick start (local)
```sh
export INFRA_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 infra.py --db ./state/infra.db            # serve (admin token = INFRA_ADMIN_TOKEN)
# another terminal; the client reads INFRA_TOKEN:
export INFRA_TOKEN="$INFRA_ADMIN_TOKEN"
python3 client.py heartbeat --id demo
python3 client.py status
MUSE=$(python3 infra.py token create muse --db ./state/infra.db --scopes read,submit,work --kinds research)
INFRA_TOKEN=$MUSE python3 client.py submit --id r1 --kind research --ref issue:42
INFRA_TOKEN=$MUSE python3 client.py claim --worker muse:w1 --kind research
python3 client.py events --follow
python3 -m unittest discover -s tests -v
```

| Path | Role |
|---|---|
| `agentinfra/store.py` | SQLite state, validation, authorization, migrations |
| `agentinfra/server.py` | HTTP API, sweeper, access log |
| `agentinfra/client.py` | Client library, `run_worker`, heartbeat probes |
| `agentinfra/chain.py` | Opt-in next-seat chain guard ([docs/signal-chain.md](docs/signal-chain.md)) |
| `agentinfra/jev_shadow.py` | Loopback JEV shadow evaluation service, advisory only ([docs/jev-shadow.md](docs/jev-shadow.md)) |
| `infra.py` | `serve` (default), `token`, `backup`, `prune`, `sweep` |
| `client.py` | CLI for every API call |

API defaults to 127.0.0.1:8765. All calls require a bearer token. Use SSH tunnel or authenticated TLS proxy on a private network. Never expose plain HTTP publicly. One trusted operator group; per-agent tokens restrict scopes, identities and job kinds but are not a security boundary between hostile tenants. Only store non-secret references, not credentials or sensitive payloads.

See docs/api.md, docs/operations.md, docs/efficiency-and-hardening.md, and docs/findings-2026-12-12.md (current findings). Existing hubs remain authoritative until migration is tested. No remote command execution, automatic restart of remote hosts, model calls, or orders.

## Worker decisions when a dependency is pending

On startup, completion or a wait, check stop instructions, allowed job kinds, available inputs and remaining budget. Pause the dependent step. Choose another authorized, ready job only if it can produce useful evidence within the available resources. Reserve capacity for required operations and never infer spare capacity from missing usage data.

- Separate API reachability, authenticated application health and completed work. An HTTP 401 confirms a response but leaves workload health unknown. Use the existing authorized health signal and check last successful processing separately from heartbeat. Count probe traffic separately from worker failures.
- For a claimed job, reconcile attempts, lease losses and terminal results by job ID. A successful synthetic run demonstrates the queue path only. Report real workload completions and observation time separately. Treat missing observations as unknown.
- Check for duplicate work before submitting. Reuse a stable job ID for the same inputs and keep results idempotent across lease expiry.
- If only one job is runnable, [claim that ID](docs/api.md). Do not claim unrelated work and return it for retry while waiting for approval. Stop processing if the lease is lost.
- Record the blocked step, missing prerequisite, resume trigger and any independent progress in the existing task record. If nothing useful is ready, wait for the next scheduled check or input change. Avoid busy polling.

These are operator and worker instructions. They do not change server scheduling, token scopes or retry limits.
