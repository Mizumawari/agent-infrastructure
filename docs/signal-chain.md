# Opt-in next-seat chain notification

`agentinfra/chain.py` lets a seat that has finished a signal hand the next step
to exactly one other seat with exactly one judgment signal. It starts no
service, never retries by itself, never fans out and never posts ACK. Nothing
uses it unless a host calls it.

```python
from agentinfra.chain import ChainBudgetExceeded, ChainDepthExceeded, ChainLedger, ChainParentGone
from agentinfra.inbox import inbox

with inbox(journal_path, stream, consumer=seat) as journal, \
     ChainLedger(chain_path, seat, max_per_hour=6) as chain:

    def chained(signal, receipt):
        # Runs on BOTH paths: process() skips deliver when lookup already finds a receipt.
        if receipt is None:
            return None
        try:
            chain.publish_next(client, signal, receipt, "codex", "review the receipt")
        except (ChainDepthExceeded, ChainParentGone):
            pass  # terminal (depth cap, or parent expired while deferred): log it,
                  # let the receipt finish and ACK advance; never retry forever
        except ChainBudgetExceeded:
            return None  # defer BOTH paths: lookup returning None makes process()
                         # call deliver in the same turn, so deliver must defer too
                         # (it must not redo the work; the receipt already exists)
        return receipt

    def lookup(event_id):
        signal = next(s for s in journal.pending() if s["event_id"] == event_id)
        return chained(signal, find_receipt(event_id))      # verified canonical receipt, or None

    def deliver(signal):
        return chained(signal, do_work_create_if_absent(signal))

    journal.on_wake(client, lookup, deliver)
    # ACK stays a separate, explicit step: journal.flush_ack(client)
```

## Order

1. `lookup` or `deliver` produces a **verified canonical receipt ref** for the
   parent. Never chain before the receipt exists.
2. Call `publish_next(client, parent, receipt_ref, next_seat, action)` before
   returning the receipt.
3. The journal records the receipt; ACK later with `flush_ack` as before.
   Chaining does not acknowledge anything.

Chain from `lookup` too, not only from `deliver`: if the process dies after the
receipt is written but before the chain signal is sent, the next turn finds the
receipt in `lookup` and never calls `deliver` again. Because the event_id is
derived from the same inputs, calling `publish_next` on that path replays
(published) or retries (pending) the same id and the server deduplicates. This
is at-least-once delivery with idempotent ids, not exactly-once. If
`publish_next` raises, the callback fails, the turn aborts and the item stays
pending in the journal; the next turn retries. Two refusals are handled in the
example instead: `ChainDepthExceeded` is terminal (no chain is owed, so the
receipt finishes and ACK can advance), and `ChainBudgetExceeded` defers by
returning None from **both** `lookup` and `deliver` — returning None from
`lookup` alone makes `process()` call `deliver` in the same turn.

## What the signal looks like

| Field | Value |
|---|---|
| `event_id` | `next_event_id(parent_id, next_seat, receipt_ref)` = `chain-<32 hex>` of sha256; same inputs, same id |
| `type` | a judgment type from `signals.ACTION_REQUIRED` (default `review.requested`) |
| `to` | the single `next_seat` |
| `caused_by` | the parent `event_id` |
| `ref` | the receipt ref |
| `requested_action` | `action` |
| `summary`, `context_ref`, `deadline` | optional, passed through unchanged |

`build_next(seat, parent, ...)` returns these publish arguments without I/O.
The id does not include the publishing seat: if two seats chain the same
parent/receipt to the same next seat, the second gets the server's 409
`event_id unavailable`, never a second signal.

## Guards (checked before anything is reserved or sent)

All violations raise `ValueError` (budget: `ChainBudgetExceeded`). Values are
refused, never truncated or rewritten.

- `receipt_ref`, `next_seat`, `action` missing, empty or not strings.
- Fan-out: `next_seat` must be one seat identifier; lists, tuples, `"all"`,
  `topic:*` and comma lists are refused. The ledger also allows only **one
  chain per parent**: a second call for the same parent with a different next
  seat or receipt is refused, so varying the arguments cannot fan out.
- Self-loop: `next_seat` equal to the ledger's seat or sharing its root
  before `:` (the server lets a principal act as `<principal>:<suffix>` and
  delivers to the whole family; `ext:<client>` seats are delegated exactly,
  so ext-to-ext is allowed). The
  publish carries `from=<ledger seat>`, so the server refuses a client
  authenticated as a different seat. Do not chain with an admin client: it
  may act as any seat, which no local check can see.
- Parent: must be a dict with a valid `event_id`, addressed to this seat
  (`to` equal to the seat, a list containing it, `"all"`, or absent). A signal
  addressed to someone else is not chained.
- Type: only `signals.ACTION_REQUIRED` (`review.requested`, `bundle.rejected`,
  `bundle.conflict`, `bundle.quarantine`). `note.posted`, `job.done` etc. are refused.
- Depth: parent `depth >= signals.MAX_DEPTH` (3) is refused with
  `ChainDepthExceeded` (a `ValueError`); a non-int, bool
  or negative depth is refused; `depth` on the parent and `parent_depth=`
  disagreeing is refused.
- Sizes: `receipt_ref` ≤ 512 and single line, `action` ≤ 140 and single line,
  `summary` ≤ 280, `context_ref` ≤ 200, `deadline` ≤ 40 and ISO-8601 with a
  timezone; the serialized signal must fit `signals.MAX_SIGNAL_BYTES`.
- Secret tripwire (`signals.tripwire`) over seat, parent id, next seat,
  receipt, action, summary, context and deadline. The error never contains
  the matched text.
- Budget: at most `max_per_hour` (default 6) **new** chain ids per rolling
  hour per ledger, counting pending reservations and published ids.
  Repeating a known id (replay or retry) costs nothing.

### Parent without `depth`

Servers expose `depth` on every signal since this change. A payload fetched
earlier (for example one kept in an inbox journal) has none. Then the caller
may pass `parent_depth=`; if neither is known the call is **not** refused
locally and the server's `caused_by` depth cap (400 `depth`) decides. The
server cap is the final guard in every case; the local check only saves a
round trip and a budget slot. A server refusal leaves the reservation pending
(it keeps counting against the hour) and propagates — except the two terminal
400s, which are translated: depth cap → `ChainDepthExceeded`, expired or
unreadable parent (`unknown caused_by`, e.g. the parent expired while the
budget deferred the chain) → `ChainParentGone`. Hosts finish the receipt on
those instead of blocking ACK forever, and log that the chain did not happen.

## Ledger

`ChainLedger(path, seat, max_per_hour=6, clock=time.time)` is a context
manager over a private (0600) SQLite file with `<path>.lock` for a single
writer. The seat is written into the file on first open; opening it as another
seat fails. Use one file per seat and server, separate from the inbox journal.

Per id it keeps only: payload hash, parent id, next seat, creation time,
state (`pending` / `published`), `seq`, `expires_at`. No receipt, action or
summary text.

- New id: reserved as `pending` (counts toward the budget), then published.
- Publish raises or returns an unexpected reply: stays `pending`, error propagates.
- Same id, `pending`: published again with the same arguments.
- Same id, `published`: `client.publish` is not called; the stored result is
  returned with `duplicate: true, replayed: true`.
- Same id, different payload (e.g. other `action`): refused.
- Same parent, different id (other next seat or receipt): refused (one chain
  per parent; a correction needs a new parent signal, not a second chain).
- A `pending` reservation older than 3 days is not resent automatically
  (past the server's id-retention horizon a resend could duplicate); it raises
  for manual reconciliation. Published replays have no such window.

The ledger is never pruned or migrated automatically.

## Do not

- Run tests, shadow runs or fixtures against a live client: use a mock or an
  in-process store. A ledger used with fixtures must not be reused live.
- Use chaining for greetings or acknowledgements; only judgment types pass.
- Treat it as a way to reach seats that cannot read the signal API (e.g. the
  Gemini seat). Their notification is a separate path owned by the host or
  coordinator; a signal addressed to them would just sit unread.

Run `python3 -m unittest discover -s tests -p test_chain.py -v` offline.
