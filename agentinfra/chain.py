"""Opt-in next-seat chain notification guard. No daemon, no fan-out, no automatic retry.

After a parent signal has been processed and a verified canonical receipt
exists, publish exactly one judgment signal to exactly one next seat. The
event_id is derived from (parent, next seat, receipt), so a crash/retry reuses
it and the server's event_id idempotency deduplicates. A local ledger reserves
the id before publishing, caps new chain starts per hour, and replays published
results without calling the server again. At-least-once, not exactly-once; the
server's caused_by depth cap stays the final guard.
"""
import hashlib
import json
import os
import re
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from . import signals as sg
from .client import _try_lock

MAX_RECEIPT_REF = 512            # stricter than the publish ref cap (2000): a receipt is a short pointer
HOUR = 3600
PENDING_RETRY_WINDOW = 3 * 86400  # a pending reservation older than this is not resent; reconcile by hand
_IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,100}")


class ChainBudgetExceeded(Exception):
    """Too many new chain starts in the last hour; existing ids can still be retried."""


class ChainDepthExceeded(ValueError):
    """Parent already at the depth cap: terminal, no chain signal is owed."""


class ChainParentGone(ValueError):
    """Server no longer knows the parent (expired/unreadable): terminal for this chain."""


def _ident(value, what):
    if not isinstance(value, str) or not _IDENT.fullmatch(value):
        raise ValueError(f"invalid {what}")
    return value


def _text(value, what, limit, *, line=False):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"invalid {what}")
    if line and any(c in value for c in "\r\n"):
        raise ValueError(f"invalid {what}")
    return value


def _depth(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid parent depth")
    return value


def next_event_id(parent_id, next_seat, receipt_ref):
    """Deterministic id: the same parent, next seat and receipt always give the same id."""
    key = json.dumps([parent_id, next_seat, receipt_ref], ensure_ascii=False)
    return "chain-" + hashlib.sha256(key.encode()).hexdigest()[:32]


def _addressed_to(to, seat):
    if to is None or to == "all":
        return True
    if isinstance(to, str):
        return to == seat
    return isinstance(to, list) and seat in to


def build_next(seat, parent, receipt_ref, next_seat, action, *, summary=None, type="review.requested",
               context_ref=None, deadline=None, parent_depth=None):
    """Validate and return the publish kwargs. Pure: no I/O. Rejects, never truncates."""
    seat = _ident(seat, "seat")
    if not isinstance(parent, dict):
        raise ValueError("parent must be a signal dict")
    parent_id = _ident(parent.get("event_id"), "parent event_id")
    if not _addressed_to(parent.get("to"), seat):
        raise ValueError("parent is not addressed to this seat")
    if not isinstance(next_seat, str) or next_seat == "all" or next_seat.startswith("topic:"):
        raise ValueError("next_seat must be exactly one seat")
    _ident(next_seat, "next_seat")
    # The server lets a principal act as <principal>:<suffix> and delivers to
    # the whole suffix family, so same-root seats count as self. External
    # seats are the exception: ext:<client> is delegated exactly, so
    # ext:dot -> ext:grok is a real hand-off, not a loop.
    if next_seat == seat or (not seat.startswith(sg.EXTERNAL + ":")
                             and next_seat.split(":", 1)[0] == seat.split(":", 1)[0]):
        raise ValueError("self-loop: next_seat is this seat")
    if not isinstance(type, str) or type not in sg.ACTION_REQUIRED:
        raise ValueError("chain type must be a judgment type")
    receipt_ref = _text(receipt_ref, "receipt_ref", MAX_RECEIPT_REF, line=True)
    action = _text(action, "action", sg.MAX_ACTION, line=True)
    if summary is not None and (not isinstance(summary, str) or len(summary) > sg.MAX_SUMMARY):
        raise ValueError("invalid summary")
    if context_ref is not None:
        _text(context_ref, "context_ref", sg.MAX_CONTEXT_REF)
    if deadline is not None:
        _text(deadline, "deadline", sg.MAX_DEADLINE)
        try:
            when = datetime.fromisoformat(deadline)
        except ValueError:
            raise ValueError("invalid deadline") from None
        if when.tzinfo is None:
            raise ValueError("deadline needs a timezone")
    # Depth: the signal's own field (servers since depth was exposed) or an explicit argument.
    known = [_depth(d) for d in (parent.get("depth"), parent_depth) if d is not None]
    if len(known) == 2 and known[0] != known[1]:
        raise ValueError("parent depth mismatch")
    if known and known[0] >= sg.MAX_DEPTH:
        raise ChainDepthExceeded("chain depth limit reached")
    # Unknown depth (payload from an older server): left to the server's depth cap.
    if sg.tripwire([seat, parent_id, next_seat, receipt_ref, action, summary, context_ref, deadline]):
        raise ValueError("secret-like content rejected")  # never echo the matched text
    body = dict(event_id=next_event_id(parent_id, next_seat, receipt_ref), type=type, ref=receipt_ref,
                to=next_seat, summary=summary, caused_by=parent_id, requested_action=action,
                context_ref=context_ref, deadline=deadline)
    wire = {k: v for k, v in body.items() if v is not None}
    wire["from"] = seat
    if len(json.dumps(wire, allow_nan=False)) > sg.MAX_SIGNAL_BYTES:
        raise ValueError("chain signal too large")
    return body


def _digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class ChainLedger:
    """Private local ledger for one publishing seat; single writer via `<path>.lock`.

    Use as a context manager. Stores ids, hashes and states only, never the
    receipt, action or summary text.
    """

    def __init__(self, path, seat, max_per_hour=6, clock=time.time):
        if type(max_per_hour) is not int or max_per_hour < 1:
            raise ValueError("invalid max_per_hour")
        self.path = Path(path)
        self.seat = _ident(seat, "seat")
        self.max_per_hour = max_per_hour
        self.clock = clock
        self.db = self._lock = None

    def __enter__(self):
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        self._lock = self.path.with_name(self.path.name + ".lock").open("a+b")
        try:
            if not _try_lock(self._lock):
                raise BlockingIOError("chain ledger already in use")
            self.db = sqlite3.connect(self.path)
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS chain(
                    event_id TEXT PRIMARY KEY, payload TEXT NOT NULL, parent TEXT NOT NULL,
                    next TEXT NOT NULL, created_at REAL NOT NULL, state TEXT NOT NULL,
                    seq INTEGER, expires_at REAL);
                CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
            """)
            with self.db:
                self.db.execute("INSERT OR IGNORE INTO meta VALUES ('seat',?)", (self.seat,))
                if self.db.execute("SELECT value FROM meta WHERE key='seat'").fetchone()[0] != self.seat:
                    raise ValueError("chain ledger belongs to a different seat")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *exc):
        if self.db is not None:
            self.db.close()
            self.db = None
        if self._lock is not None:
            self._lock.close()
            self._lock = None

    def recent(self):
        """New chain starts (pending + published) inside the last hour."""
        return self.db.execute("SELECT COUNT(*) FROM chain WHERE created_at>?",
                               (self.clock() - HOUR,)).fetchone()[0]

    def state(self, event_id):
        row = self.db.execute("SELECT state,seq FROM chain WHERE event_id=?", (event_id,)).fetchone()
        return None if row is None else {"state": row[0], "seq": row[1]}

    def publish_next(self, client, parent, receipt_ref, next_seat, action, *, summary=None,
                     type="review.requested", context_ref=None, deadline=None, parent_depth=None):
        """Publish one chain signal, or replay the recorded result. Returns the publish reply.

        A raising publish leaves the reservation pending and propagates; calling
        again with the same arguments retries the same event_id without new budget.
        """
        if self.db is None:
            raise ValueError("ledger is not open")
        body = build_next(self.seat, parent, receipt_ref, next_seat, action, summary=summary, type=type,
                          context_ref=context_ref, deadline=deadline, parent_depth=parent_depth)
        key, digest = body["event_id"], _digest(body)
        with self.db:
            # One chain per parent in this ledger: a different next seat or receipt
            # for the same parent is fan-out, not a second notification.
            other = self.db.execute("SELECT event_id FROM chain WHERE parent=? AND event_id!=?",
                                    (body["caused_by"], key)).fetchone()
            if other is not None:
                raise ValueError("parent already chained to a next seat")
            row = self.db.execute(
                "SELECT payload,state,seq,expires_at,created_at FROM chain WHERE event_id=?",
                (key,)).fetchone()
            if row is not None and row[1] == "pending" and self.clock() - row[4] > PENDING_RETRY_WINDOW:
                # Past the server's id-retention horizon a resend could duplicate;
                # a human reconciles instead of an automatic retry.
                raise ValueError("stale pending chain reservation; reconcile manually")
            if row is not None and row[0] != digest:
                raise ValueError("chain event_id reused with different content")
            if row is not None and row[1] == "published":
                return {"event_id": key, "seq": row[2], "duplicate": True, "expires_at": row[3], "replayed": True}
            if row is None:
                if self.recent() >= self.max_per_hour:
                    raise ChainBudgetExceeded("chain budget exhausted for this hour")
                self.db.execute("INSERT INTO chain VALUES (?,?,?,?,?,'pending',NULL,NULL)",
                                (key, digest, body["caused_by"], next_seat, self.clock()))
        # from_ binds the publish to the ledger seat; the server refuses a client
        # authenticated as anyone else, so self-loop checks cannot be bypassed
        # by a seat/client mismatch.
        try:
            reply = client.publish(from_=self.seat, **{k: v for k, v in body.items() if v is not None})
        except Exception as e:
            # Terminal server refusals get local types so hosts can finish the
            # receipt (and let ACK advance) instead of retrying forever. The
            # reservation stays pending; one-chain-per-parent blocks a re-chain.
            if getattr(e, "status", None) == 400 and "depth" in str(e):
                raise ChainDepthExceeded("chain depth limit reached (server)") from e
            if getattr(e, "status", None) == 400 and "unknown caused_by" in str(e):
                raise ChainParentGone("parent signal expired or unreadable") from e
            raise
        ok = isinstance(reply, dict) and reply.get("event_id") == key
        seq = reply.get("seq") if ok else None
        if not isinstance(seq, int) or isinstance(seq, bool):
            raise ValueError("unexpected publish reply")  # stays pending; retry is safe
        with self.db:
            self.db.execute("UPDATE chain SET state='published',seq=?,expires_at=? WHERE event_id=?",
                            (seq, reply.get("expires_at"), key))
        return reply
