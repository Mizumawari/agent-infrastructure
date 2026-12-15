"""dot wake adapter: turn new decision signals for ext:dot into one signal for Muse.

The external seat ext:dot does not subscribe, so nothing wakes it when a signal
addressed to it arrives. This adapter is the VPS half of the wake path: one run
(from a systemd timer) reads the internal database read-only, finds decision
signals visible to ext:dot that arrived after its cursor, and publishes a single
`review.requested` to `muse` through the internal API. Muse's hook then sends the
[DOT-WAKE] mail. No external credential (mail, GitHub) lives on the VPS.

One run = one round. Never a loop, never more than one publish per run.
A run holds an exclusive lock next to the state file; a concurrent run exits quietly.
The wake body is saved as `pending` before it is published and resent unchanged
until the API answers, so a lost answer or a failed state write after a successful
publish cannot change the event_id (no second wake for the same targets).
See docs/dot-wake-adapter.md.
"""
import argparse
import fcntl
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .signals import MAX_SIGNAL_BYTES

SEAT = "dot-wake-adapter"
DOT = "ext:dot"
TYPES = ("review.requested", "bundle.accepted", "bundle.rejected", "bundle.conflict",
         "bundle.quarantine", "dataset.registered", "job.done")
JST = timezone(timedelta(hours=9))
DAY_START, DAY_END = (6, 30), (21, 30)     # JST, [start, end)
RATE = (6, 3600)                           # at most 6 wakes per rolling hour (by time the API accepted them)
HISTORY_KEEP = 100
DEFAULT_API = "http://127.0.0.1:8765"
DEFAULT_ACTION = "dot-wake: dispatch wake notification for target seat"
ACTION = DEFAULT_ACTION
MAX_SUMMARY, MAX_ACTION, MAX_CONTEXT = 280, 140, 200
WAKE_REF = "dot-wake"                      # fixed: a target's ref may be up to 2000 chars
BODY_BUDGET = MAX_SIGNAL_BYTES - 128       # serialized body cap, kept under the API's 413 limit
# Refusals that resending the same body can never get past: content (400/413), and 409 for an
# event_id held by another publisher ("event_id unavailable"; our own "reused" 409 is a duplicate).
PERMANENT = (400, 409, 413)


class PublishError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status

    @property
    def permanent(self):
        return self.status in PERMANENT


def now_epoch():
    v = os.environ.get("DOT_WAKE_NOW")
    return float(v) if v else time.time()


def daytime(now):
    t = datetime.fromtimestamp(now, JST)
    return DAY_START <= (t.hour, t.minute) < DAY_END


def _clip(text, n):
    return text if len(text) <= n else text[:n - 1] + "…"


# -- database (read-only) --

_WANTED = f"""
SELECT s.seq, s.event_id, s.type, s.sender, s.ref FROM signals s
WHERE s.seq > ? AND s.seq <= ? AND s.expires_at > ?
  AND s.type IN ({",".join("?" * len(TYPES))})
  AND s.sender <> ? AND s.sender <> ? AND substr(s.sender, 1, ?) <> ?
  AND (s.recipient IS NULL OR EXISTS(
        SELECT 1 FROM signal_targets t WHERE t.seq = s.seq
        AND (t.target IN ('all', ?) OR substr(t.target, 1, ?) = ?)))
ORDER BY s.seq
"""


def scan(db_path, cursor, now):
    """(top, targets): the current max seq and the wanted signals in (cursor, top], one snapshot."""
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute("BEGIN")
        top = db.execute("SELECT COALESCE(MAX(seq), 0) FROM signals").fetchone()[0]
        prefix = DOT + ":"
        rows = db.execute(_WANTED, (cursor, top, now, *TYPES, DOT, SEAT, len(prefix), prefix,
                                    DOT, len(prefix), prefix)).fetchall()
        db.execute("COMMIT")
    finally:
        db.close()
    return top, [dict(r) for r in rows]


# -- state file --

def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def save_state(path, state):
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def new_state(cursor):
    return {"cursor": cursor, "last_wake_at": None, "history": [], "pending": None}


def try_lock(state_path):
    """Exclusive non-blocking flock on `<state>.lock`; the open fd, or None if another run holds it."""
    fd = os.open(f"{state_path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


# -- wake signal --

def body_size(body):
    """Size as the API measures it (json.dumps defaults, i.e. ASCII-escaped)."""
    return len(json.dumps(body, allow_nan=False))


def build_wake(targets, action=None):
    first, last = targets[0], targets[-1]
    listing = ", ".join(f"{t['event_id']}#{t['seq']}" for t in targets)
    head = f"ext:dot宛て判断系合図 {len(targets)}件"
    req_action = action if action is not None else (os.environ.get("DOT_WAKE_ACTION") or ACTION)
    body = {
        "event_id": f"dot-wake-{first['seq']}-{last['seq']}",
        "type": "review.requested",
        "to": "muse",
        "ref": WAKE_REF,
        "caused_by": first["event_id"],
        "summary": _clip(f"{head}: {listing}", MAX_SUMMARY),
        "requested_action": _clip(req_action, MAX_ACTION),
        "context_ref": _clip(" ".join(t["event_id"] for t in targets), MAX_CONTEXT),
    }
    # Normally far below the cap; shrink the variable parts if it is ever not.
    n = MAX_CONTEXT
    while body_size(body) > BODY_BUDGET and n > 20:
        n //= 2
        body["context_ref"] = _clip(body["context_ref"], n)
        body["summary"] = _clip(body["summary"], max(len(head), n))
    if body_size(body) > BODY_BUDGET:
        body.pop("caused_by")
        body["summary"] = head
        body.pop("context_ref")
    return body


def api_publisher(url, token):
    """publish(body) -> response dict; raises PublishError (with .status). Retries once without
    caused_by when the parent is not readable by this seat (signals for ext:dot are not), expired or too deep."""
    from .client import APIError, Client

    client = Client(url, token)

    def publish(body):
        try:
            try:
                return client.call("/v1/signals", body)
            except APIError as e:
                if e.status == 400 and "caused_by" in str(e) and "caused_by" in body:
                    return client.call("/v1/signals", {k: v for k, v in body.items() if k != "caused_by"})
                raise
        except APIError as e:
            # Our own id already used with other content: a wake for this exact range already went out.
            if e.status == 409 and "reused" in str(e):
                return {"event_id": body["event_id"], "duplicate": True}
            raise PublishError(str(e), e.status) from None
        except OSError as e:
            raise PublishError(f"{type(e).__name__}: {e}") from None

    return publish


# -- one round --

def run(db, state_path, publish=None, now=None, dry_run=False, init_cursor=False, action=None):
    """One round. Returns (exit_code, report dict). `publish(body)` is injected for tests."""
    now = now_epoch() if now is None else now
    if dry_run:
        return _round(db, state_path, publish, now, True, init_cursor, action)
    fd = try_lock(state_path)
    if fd is None:
        return 0, {"action": "locked"}
    try:
        return _round(db, state_path, publish, now, False, init_cursor, action)
    finally:
        os.close(fd)  # releases the flock


def _round(db, state_path, publish, now, dry_run, init_cursor, action=None):
    state = load_state(state_path)

    if init_cursor or state is None:
        top, _ = scan(db, 0, now)
        if dry_run:
            return 0, {"action": "would_init", "cursor": top}
        save_state(state_path, new_state(top) if state is None else {**state, "cursor": top, "pending": None})
        return 0, {"action": "init", "cursor": top}

    cursor = int(state.get("cursor", 0))
    pending = state.get("pending")

    if dry_run:
        top, targets = scan(db, cursor, now)
        return 0, {"action": "dry_run", "cursor": cursor, "top": top, "daytime": daytime(now),
                   "pending_batch": pending, "targets": targets,
                   "wake": build_wake(targets, action=action) if targets else None}

    if not daytime(now):
        _, targets = scan(db, cursor, now)
        return 0, {"action": "night", "cursor": cursor, "pending": len(targets), "resend": bool(pending)}

    if publish is None:
        return 2, {"action": "error", "error": "no publisher"}

    if pending is None:
        top, targets = scan(db, cursor, now)
        if not targets:
            if top > cursor:
                state["cursor"] = top
                save_state(state_path, state)
            return 0, {"action": "idle", "cursor": state["cursor"]}
        if len(recent_wakes(state, now)) >= RATE[0]:
            return 0, {"action": "rate_limited", "cursor": cursor, "pending": len(targets)}
        # Commit to this exact body before sending: if the publish lands but its answer or the
        # state write below is lost, the next run resends this body, not a rebuilt one.
        pending = {"body": build_wake(targets, action=action), "first_seq": targets[0]["seq"],
                   "last_seq": targets[-1]["seq"], "count": len(targets), "created_at": now}
        state["pending"] = pending
        save_state(state_path, state)
        resend = False
    else:
        resend = True  # already admitted by the rate limit when it was created

    body = pending["body"]
    entry = {"event_id": body["event_id"], "first_seq": pending["first_seq"],
             "last_seq": pending["last_seq"], "count": pending["count"]}
    t0 = time.monotonic()
    try:
        res = publish(body)
    except PublishError as e:
        if not e.permanent:
            return 1, {"action": "publish_failed", "cursor": cursor, "event_id": body["event_id"],
                       "resend": resend, "error": str(e)}
        # The API refuses this content for good; resending every 30 s would block every later
        # target. Record it, skip past it (exit 1 so the journal shows it).
        _finish(state_path, state, pending, {**entry, "at": now + (time.monotonic() - t0),
                                             "rejected": str(e)[:200]}, wake_at=None)
        return 1, {"action": "rejected", "cursor": pending["last_seq"], "event_id": body["event_id"],
                   "error": str(e)}

    # The rate window counts a wake from the moment the API accepted it, i.e. after publish returned
    # (a slow or retried call must not backdate it), not from when the pending batch was created.
    sent_at = now + (time.monotonic() - t0)
    dup = bool(res.get("duplicate"))
    _finish(state_path, state, pending, {**entry, "at": sent_at, "duplicate": dup}, wake_at=sent_at)
    return 0, {"action": "woke", "cursor": pending["last_seq"], "event_id": body["event_id"],
               "count": pending["count"], "duplicate": dup, "resend": resend}


def recent_wakes(state, now):
    """Wakes the API accepted within the last hour. Rejected batches sent nothing and do not count."""
    return [h for h in state.get("history", [])
            if "rejected" not in h and h.get("at", 0) > now - RATE[1]]


def _finish(state_path, state, pending, entry, wake_at):
    state["cursor"] = max(int(state.get("cursor", 0)), pending["last_seq"])
    if wake_at is not None:
        state["last_wake_at"] = wake_at
    state["history"] = (state.get("history", []) + [entry])[-HISTORY_KEEP:]
    state["pending"] = None
    save_state(state_path, state)


def main(argv=None):
    p = argparse.ArgumentParser(prog="agentinfra.dot_wake", description=__doc__.splitlines()[0])
    p.add_argument("--db", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--api-url", default=DEFAULT_API)
    p.add_argument("--action", default=None,
                   help="requested_action text (defaults to DOT_WAKE_ACTION env or generic default)")
    p.add_argument("--dry-run", action="store_true", help="print the targets; no publish, no state change")
    p.add_argument("--init-cursor", action="store_true",
                   help="set the cursor to the current max seq, drop any pending wake, and exit")
    a = p.parse_args(argv)
    publish = None
    if not (a.dry_run or a.init_cursor):
        token = os.environ.get("DOT_WAKE_TOKEN", "")
        if token:
            publish = api_publisher(a.api_url, token)
        elif load_state(a.state) is not None:
            print(json.dumps({"action": "error", "error": "DOT_WAKE_TOKEN not set"}), file=sys.stderr)
            return 2
    try:
        code, report = run(a.db, a.state, publish, dry_run=a.dry_run, init_cursor=a.init_cursor, action=a.action)
    except sqlite3.Error as e:
        # e.g. the API is stopped and its WAL sidecars are gone: the read-only mount cannot recreate them.
        code, report = 1, {"action": "db_unavailable", "error": f"{type(e).__name__}: {e}"}
    print(json.dumps(report, ensure_ascii=False), file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":
    sys.exit(main())
