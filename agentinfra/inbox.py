"""Opt-in single-consumer journal. No polling daemon or automatic ACK."""
import json
import math
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import URLError

from .client import _try_lock


def _seq(n):
    if type(n) is not int or not 0 <= n <= 2**62:
        raise ValueError("invalid sequence")
    return n


def _ref(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ValueError("expected a short nonempty reference")
    return value


@contextmanager
def inbox(path, stream):
    """Use one private, persistent file per (server, seat, subscription)."""
    path = Path(path)
    with path.with_name(path.name + ".lock").open("a+b") as lock:
        if not _try_lock(lock):
            raise BlockingIOError("consumer already running")
        db = sqlite3.connect(path)
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS cursor(
                    id INTEGER PRIMARY KEY CHECK(id=1), stream TEXT, received INTEGER, acked INTEGER);
                CREATE TABLE IF NOT EXISTS spans(
                    first INTEGER PRIMARY KEY, last INTEGER, event TEXT, proof TEXT);
                CREATE TABLE IF NOT EXISTS events(
                    id TEXT PRIMARY KEY, payload TEXT, disposition TEXT, proof TEXT);
            """)
            with db:
                db.execute("INSERT OR IGNORE INTO cursor VALUES (1,?,0,0)", (_ref(stream),))
                if db.execute("SELECT stream FROM cursor").fetchone()[0] != stream:
                    raise ValueError("wrong stream")
            yield Journal(db)
        finally:
            db.close()


class Journal:
    def __init__(self, db):
        self.db = db

    def positions(self):
        return self.db.execute("SELECT received,acked FROM cursor").fetchone()

    def receive(self, client, wait=0, *, retry_read=False):
        """One long poll. Commit the entire page and receipt cursor together."""
        after, _ = self.positions()
        try:
            page = client.signals(after=after, wait=wait, limit=100)
        except (URLError, TimeoutError, ConnectionError):
            if not retry_read:
                raise
            page = client.signals(after=after, wait=0, limit=100)
        end = _seq(page["next_after"])
        items = page["signals"]
        if end < after or not isinstance(items, list):
            raise ValueError("invalid page")
        with self.db:
            prev = after
            for item in items:
                n = _seq(item["seq"])
                key = _ref(item["event_id"])
                expires = item["expires_at"]
                if not prev < n <= end or type(expires) not in (int, float) or not math.isfinite(expires):
                    raise ValueError("invalid signal")
                if n > prev + 1:
                    self._gap(prev + 1, n - 1)
                body = json.dumps(item, sort_keys=True, allow_nan=False)
                old = self.db.execute("SELECT payload FROM events WHERE id=?", (key,)).fetchone()
                if old:
                    # Never silently merge a reissued ID with changed semantics.
                    prior = json.loads(old[0])
                    if {**prior, "seq": n} != item:
                        raise ValueError("event ID reused with changed data")
                else:
                    self.db.execute("INSERT INTO events VALUES (?,?,NULL,NULL)", (key, body))
                self.db.execute("INSERT INTO spans VALUES (?,?,?,NULL)", (n, n, key))
                prev = n
            if end > prev:
                self._gap(prev + 1, end)
            self.db.execute("UPDATE cursor SET received=?", (end,))
        return len(items)

    def _gap(self, first, last):
        self.db.execute("INSERT INTO spans VALUES (?,?,NULL,NULL)", (first, last))

    def gaps(self):
        return self.db.execute(
            "SELECT first,last FROM spans WHERE event IS NULL AND proof IS NULL ORDER BY first"
        ).fetchall()

    def reconcile(self, first, last, proof):
        """Only after a trusted source accounts for the entire missing range."""
        with self.db:
            changed = self.db.execute(
                "UPDATE spans SET proof=? WHERE first=? AND last=? AND event IS NULL AND proof IS NULL",
                (_ref(proof), _seq(first), _seq(last)))
            if changed.rowcount != 1:
                raise ValueError("not an unresolved range")

    def pending(self):
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT payload FROM events WHERE disposition IS NULL ORDER BY rowid")]

    def finish(self, key, disposition, proof):
        if disposition not in ("returned", "no_action", "superseded"):
            raise ValueError("not terminal")
        with self.db:
            row = self.db.execute("SELECT disposition,proof FROM events WHERE id=?", (_ref(key),)).fetchone()
            if row is None or row[0] and row != (disposition, proof):
                raise ValueError("unknown event or conflicting receipt")
            self.db.execute("UPDATE events SET disposition=?,proof=? WHERE id=?",
                            (disposition, _ref(proof), key))

    def process(self, lookup, deliver, limit=100):
        """Reconcile before work, including after a crash during external delivery.

        lookup and deliver return an immutable receipt reference, or None to defer.
        deliver must implement put-if-absent keyed by event_id at the destination.
        """
        if type(limit) is not int or limit < 1:
            raise ValueError("invalid limit")
        count = 0
        for item in self.pending():
            key = item["event_id"]
            proof = lookup(key)
            if proof is None and item["expires_at"] > time.time():
                proof = deliver(item)
            if proof is not None:
                self.finish(key, "returned", proof)
                count += 1
                if count >= limit:
                    break
        return count

    def on_wake(self, client, lookup, deliver, *, wait=0, limit=100):
        """One host-triggered turn. Never sends mail, dispatches a model or posts ACK."""
        received = self.receive(client, wait, retry_read=True)
        finished = self.process(lookup, deliver, limit)
        return {"received": received, "finished": finished,
                "pending": len(self.pending()), "gaps": self.gaps(),
                "ack_target": self.ack_target()}

    def ack_target(self):
        received, acked = self.positions()
        first = self.db.execute("""
            SELECT MIN(s.first) FROM spans s LEFT JOIN events e ON e.id=s.event
            WHERE s.first>? AND s.proof IS NULL AND e.proof IS NULL
        """, (acked,)).fetchone()[0]
        return received if first is None else first - 1

    def flush_ack(self, client):
        """Explicit, retryable final step. No work dispatch on ACK retry."""
        target = self.ack_target()
        if target == self.positions()[1]:
            return target
        if _seq(client.ack(target)["seq"]) != target:
            raise ValueError("cursor mismatch; reconcile before continuing")
        with self.db:
            self.db.execute("UPDATE cursor SET acked=?", (target,))
        return target
