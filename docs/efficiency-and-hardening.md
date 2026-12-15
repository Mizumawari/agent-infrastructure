# Operational Efficiency & Hardening Guide

Lessons distilled from operating `agent-infrastructure` on a resource-constrained VPS alongside multiple autonomous agents. All items below apply generically to any deployment without relying on private host configuration.

## 1. Systemd & Resource Alignment
- **Align `TasksMax` with code concurrency caps**: `agentinfra/gateway.py` caps pre-admission handler threads with `BoundedSemaphore(32)`. Ensure the systemd unit sets `TasksMax=64` (or higher) so systemd does not reject thread creation (`RuntimeError: can't start new thread`) before the semaphore takes effect.
- **Harden state directories and backups**: Set `StateDirectoryMode=0700` and `UMask=0077` on units that touch SQLite databases, tokens, or backups. Use unique temporary files (`tempfile.mkstemp`) for online backups with cleanup on failure so concurrent runs cannot collide.
- **Separate probe traffic from workload health**: HTTP `401` proves socket reachability, not application health. Use `--probe-file` with `--probe-field last_success` so heartbeats stop when a collector keeps writing failure health files.

## 2. Fail-Closed Security Defaults
- **Gateway JWT tripwire**: Require `exp` to be a numeric (non-`bool`) claim with `exp >= time.time()` when `--require-access` is enabled. Missing or malformed `exp` must fail closed.
- **No-redirect HTTP probes**: Restrict URL probes (`probe_url`) to `http`/`https` schemes without following redirects.
- **Externalize site-specific payloads**: Keep public adapter defaults generic and inject deployment-specific action text via environment variables or CLI flags (e.g., `DOT_WAKE_ACTION` / `--action`) from `0600` unit environment files.

## 3. Token & Polling Efficiency for Agents
- **Prefer long-poll and delta cursors over blind polling**: Use `/v1/signals?after=<seq>&wait=25` and server-side `ack()` cursors so idle agents wake only when new signals arrive, avoiding repeated full-state fetches.
- **Delta-first startup**: On agent startup or scheduled patrol, check stop instructions, allowed job kinds, remaining budget, and changes since the last observed `seq` / commit before claiming work. Pause only on blocked dependencies and avoid busy loops when no decision-changing work exists.
- **Idempotent job & signal IDs**: Reuse deterministic `event_id` / `job_id` for the same logical input so transient network errors (`OSError` on `finish()` or lost publish responses) converge cleanly on retry without duplicate fan-out.
