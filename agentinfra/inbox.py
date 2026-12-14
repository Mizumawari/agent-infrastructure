"""Opt-in single-consumer journal. No polling daemon or automatic ACK."""
import http.client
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


# Fields the server regenerates when an ID is legitimately reissued after its retention window,
# plus "depth", which is server-derived and absent from payloads stored before it was exposed.
_SERVER_FIELDS = ("seq", "created_at", "expires_at", "depth")
_READ_ERRORS = (URLError, TimeoutError, ConnectionError, http.client.IncompleteRead)


@contextmanager
def inbox(path, stream, *, consumer, shadow=False, adopt_legacy=False):
    """Use one private, persistent file per (server, seat, subscription).

    consumer is the server-side seat that owns this cursor. It is persisted in
    the journal and sent with every signals/ack call, so the server's owner
    check refuses a token for another seat before any cursor write, and a
    journal reopened with a different consumer is rejected.

    shadow=True marks the file as a dry-run journal: it can never post ACK, and a
    file created in one mode refuses to open in the other, so fixture receipts
    cannot leak into a live cursor.

    A journal written before mode/consumer markers existed is opened only if it
    holds no history, or with adopt_legacy=True after an audit confirmed that
    its history belongs to this consumer and mode (recorded in meta).
    """
    mode = "shadow" if shadow else "live"
    consumer = _ref(consumer)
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
                CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
            """)
            with db:
                db.execute("INSERT OR IGNORE INTO cursor VALUES (1,?,0,0)", (_ref(stream),))
                if db.execute("SELECT stream FROM cursor").fetchone()[0] != stream:
                    raise ValueError("wrong stream")
                meta = dict(db.execute("SELECT key,value FROM meta WHERE key IN ('mode','consumer')"))
                if len(meta) < 2 and _has_history(db):
                    # Unmarked history may be shadow receipts or another seat's cursor.
                    if not adopt_legacy:
                        raise ValueError("legacy journal with history; audit it, then pass adopt_legacy=True")
                    db.execute("INSERT OR IGNORE INTO meta VALUES ('adopted_legacy',?)",
                               (json.dumps(dict(mode=mode, consumer=consumer, at=time.time())),))
                db.execute("INSERT OR IGNORE INTO meta VALUES ('mode',?)", (mode,))
                db.execute("INSERT OR IGNORE INTO meta VALUES ('consumer',?)", (consumer,))
                meta = dict(db.execute("SELECT key,value FROM meta WHERE key IN ('mode','consumer')"))
                if meta["mode"] != mode:
                    raise ValueError("journal mode mismatch; use a separate path for shadow runs")
                if meta["consumer"] != consumer:
                    raise ValueError("journal belongs to a different consumer")
            yield Journal(db, shadow, consumer)
        finally:
            db.close()


def _has_history(db):
    if db.execute("SELECT received OR acked FROM cursor").fetchone()[0]:
        return True
    return any(db.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone() for t in ("events", "spans"))


class Journal:
    def __init__(self, db, shadow, consumer):
        self.db = db
        self.shadow = shadow
        self.consumer = consumer
        self._client = None

    def _bind(self, client):
        """One client object per journal session: the cursor belongs to one seat."""
        if self._client is None:
            self._client = client
        elif client is not self._client:
            raise ValueError("journal is bound to a different client in this session")

    def positions(self):
        return self.db.execute("SELECT received,acked FROM cursor").fetchone()

    def receive(self, client, wait=0, *, retry_read=False):
        """One long poll. Commit the entire page and receipt cursor together."""
        self._bind(client)
        after, _ = self.positions()
        try:
            page = client.signals(after=after, wait=wait, limit=100, consumer=self.consumer)
        except _READ_ERRORS:
            if not retry_read:
                raise
            page = client.signals(after=after, wait=0, limit=100, consumer=self.consumer)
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
                    # Server-regenerated fields are ignored; the first stored copy is kept.
                    prior = json.loads(old[0])
                    strip = lambda d: {k: v for k, v in d.items() if k not in _SERVER_FIELDS}
                    if strip(prior) != strip(item):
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

    def _pending_rows(self):
        return self.db.execute(
            "SELECT rowid,payload FROM events WHERE disposition IS NULL ORDER BY rowid").fetchall()

    def pending(self):
        return [json.loads(r[1]) for r in self._pending_rows()]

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
        limit bounds attempts (each calls lookup and maybe deliver), not
        completions, so deferred or expired items cannot make a turn unbounded.
        Attempts rotate round-robin from a persisted position, so with N pending
        every item is attempted within ceil(N / limit) turns even if the oldest
        stay deferred. ACK order is unaffected. Returns the number finished.
        """
        if type(limit) is not int or limit < 1:
            raise ValueError("invalid limit")
        rows = self._pending_rows()
        row = self.db.execute("SELECT value FROM meta WHERE key='rr'").fetchone()
        last = int(row[0]) if row else 0
        split = next((i for i, r in enumerate(rows) if r[0] > last), len(rows))
        count = 0
        for rowid, body in (rows[split:] + rows[:split])[:limit]:
            item = json.loads(body)
            # Advance before the attempt so a raising callback cannot pin the rotation.
            with self.db:
                self.db.execute("INSERT OR REPLACE INTO meta VALUES ('rr',?)", (str(rowid),))
            key = item["event_id"]
            proof = lookup(key)
            if proof is None and item["expires_at"] > time.time():
                proof = deliver(item)
            if proof is not None:
                self.finish(key, "returned", proof)
                count += 1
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
        if self.shadow:
            raise PermissionError("shadow journal never posts ACK")
        self._bind(client)
        target = self.ack_target()
        if target == self.positions()[1]:
            return target
        reply = client.ack(target, consumer=self.consumer)
        if reply.get("consumer", self.consumer) != self.consumer or _seq(reply["seq"]) != target:
            raise ValueError("cursor mismatch; reconcile before continuing")
        with self.db:
            self.db.execute("UPDATE cursor SET acked=?", (target,))
        return target
