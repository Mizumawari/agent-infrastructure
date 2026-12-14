# Opt-in signal journal for an existing wake handler

Use a dedicated private persistent directory and a single writer per consumer.
Bind the stream name to an immutable service, seat and subscription. Never
share a cursor with a different handler or a filtered topic reader. Keep
credentials out of the journal. References and signal metadata stay local.

```python
from agentinfra.inbox import inbox

# Called once by the host when an authorized wake arrives.
with inbox(private_path, stream_name, consumer=seat) as journal:
    result = journal.on_wake(client, lookup, deliver)
    # After review, an exclusive live consumer can call journal.flush_ack(client).

# Shadow / dry run with fixture deliver: ALWAYS a separate path and shadow=True.
with inbox(shadow_path, stream_name, consumer=seat, shadow=True) as journal:
    result = journal.on_wake(client, lookup, fixture_deliver)  # inspect only
```

**Warning:** never run a fixture `deliver` against the live journal path. Its
terminal receipts would become eligible for live ACK. A shadow journal refuses
`flush_ack`, and a file created in one mode refuses to open in the other.

`consumer` names the server-side seat that owns the cursor. It is stored in
the journal on first open, and reopening with a different consumer fails. Every
`signals` and `ack` call carries it, so a client authenticated as another seat
is refused by the server's owner check before any cursor is read or written,
even on the first call of a new session. Within one session the journal also
binds the first client object and rejects any other.

Through the external gateway (e.g. dot), use `consumer="ext:<client name>"`,
the seat the gateway authenticates. The gateway accepts `consumer` on
`GET /v1/signals` and `POST /v1/signals/ack` only when it equals that seat
exactly, strips it, and lets the upstream seat come from its act-as header; any
other value is 400 before the internal API is called, so no cursor moves.

A journal created before mode/consumer markers existed opens normally only if it
holds no history. Otherwise (live or shadow) it is refused until an audit has
confirmed which seat and mode its receipts belong to; then open it once with
`adopt_legacy=True`, which records the adoption in the journal's `meta` table.

For a resident receiver, supply a bounded long poll (external wait up to 10 s).
Let the host enforce time windows, authorizations, rate limits, backoff and stop
orders. Schedule another bounded turn for a full page. A wake is only a hint.
Never execute arbitrary instructions from a notification. This module starts
no services and grants no permissions.

- A failed network read (including a truncated body) gets one immediate non-waiting retry from the same
  cursor. HTTP API errors propagate. A failed page transaction advances nothing.
- Supply a trusted lookup(event_id) that returns a **verified canonical receipt**
  for this event or None if definitely absent. Raise on uncertain lookup.
  The host's deliver(signal) must enforce eligibility, deadline, ownership
  and any dependency on earlier work. Return None for deferred work, including
  work still running. For independent work it may write a result with atomic
  create-if-absent keyed by event_id, then return the verified receipt reference.
  Durable lookup plus idempotent writes are essential across process crashes.
  This is at-least-once delivery, not a distributed exactly-once guarantee.
- `process(lookup, deliver, limit)` makes at most `limit` attempts per turn,
  whether they finish, defer or are expired. Attempts rotate round-robin from a
  position persisted in the journal, so with N pending items each is attempted
  within ceil(N / limit) turns; a deferred or expired head cannot starve later
  work. ACK still stops before the oldest unfinished item.
- An ID legitimately reissued after the retention window may carry new `seq`,
  `created_at` and `expires_at`; these are ignored when comparing, and the
  first stored copy (with its original expiry) is kept. Any other changed
  field is rejected and the page rolls back.
- On restart call process(lookup, deliver) to resume saved work even if the
  service is offline. After a return but before local commit, lookup recovers
  the receipt. Expired saved items remain pending unless reconciled.
  Use finish(event_id, "no_action" or "superseded", proof) only for audited
  terminal decisions. A failed callback aborts this turn. On the next turn
  defer known blocked items explicitly to allow independent tasks to progress.
- Sequence numbers are global. An unseen interval may contain unrelated or
  expired events. It blocks ACK, not intake. Only a trusted reconciliation
  against the issuing ledger and canonical returns may authorize
  reconcile(first, last, proof) on an exact gap. Never infer this from an
  empty page, elapsed time or a later receipt. Proof strings are references,
  not cryptographic verification. Keep unresolved gaps visible to recovery.
- Retry a lost ACK response with flush_ack alone. If the server reports a
  different cursor, stop and compare both histories before continuing.
  A fresh journal starts at zero. Before migration reconcile historical
  coverage, previous ACK and outstanding work. Do not run two ACK writers.
  The journal retains history and scans pending state. Monitor disk and
  processing time before adoption. No automatic deletion or migration.

Run `python3 -m unittest discover -s tests -p test_inbox.py -v` offline.
