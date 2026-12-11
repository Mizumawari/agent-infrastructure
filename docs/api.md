# API v1
All requests authenticated. JSON bodies. Single trusted group, not multi-tenant.
- GET /health: HTTP process liveness, not database readiness.
- GET /v1/status: service freshness, reported metrics, queue counts (first 1000 services; total included).
- POST /v1/heartbeat: id, host, kind, ttl (seconds), metrics object. Server receive time is authoritative for freshness. Metrics are reporter observations, not independent proof. Use service-specific checks rather than host heartbeat alone.
- POST /v1/jobs: id (idempotency key), kind, ref (pointer to authorized work), priority, max_attempts. Submission does not authorize execution.
- POST /v1/claim: worker, kind, seconds. Returns job and lease token or null.
- POST /v1/finish: id, worker, lease, status (done/retry/failed), result (reference).
- GET /v1/jobs/{id}: state and result, no lease token.
Delivery is at least once; expired leases may be reassigned, workers must use idempotent operations and check authorization. No lease renewal in v0; tasks must finish within lease or use smaller units. No executable commands in queue. Formal approval remains outside this service.
