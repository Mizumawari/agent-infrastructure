# Agent Infrastructure
Shared operational environment for independent agents. Not a cognitive engine, knowledge base, or trading system. Python 3.11+ / SQLite / standard library. Designed for small VPS, not yet benchmarked.

## Quick start (local)
```sh
export INFRA_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 infra.py --db ./state/infra.db
# in another terminal with the same token:
python3 client.py heartbeat --id demo
python3 client.py status
python3 -m unittest discover -s tests -v
```
API defaults to 127.0.0.1:8765. All calls require bearer token. Use SSH tunnel or authenticated TLS proxy on a private network. Never expose plain HTTP publicly. Initial trust model is one trusted administrative group; no per-agent isolation yet. Only store non-secret references, not credentials or sensitive payloads.

See docs/operations.md and docs/api.md. Existing hubs remain authoritative until migration is tested. No remote command execution, automatic restart of remote hosts, model calls, or orders.
