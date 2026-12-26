"""SQLite state: service registry, leased job queue, event feed, API tokens.

Single trusted operator group; per-agent tokens narrow what each agent may do
but are not a multi-tenant security boundary. Store references, not secrets.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
from collections import namedtuple
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from . import locks as lk
from . import signals as sg

SCHEMA_VERSION = 3
DESIRED_STATES = ("active", "paused", "retired")
MAX_SERVICES = 10_000
MAX_JOBS = 100_000
TERMINAL = ("done", "failed", "cancelled")
JOB_STATES = ("queued", "leased") + TERMINAL
SCOPES = ("read", "heartbeat", "submit", "work", "signal", "subscribe", "lock", "proxy", "admin")
DELEGABLE = frozenset({"signal", "subscribe", "lock"})  # the only scopes a proxy token may lend to a seat

SCHEMA = """
CREATE TABLE IF NOT EXISTS services(
 id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL,
 ttl INTEGER NOT NULL, seen REAL NOT NULL, metrics TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs(
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, ref TEXT NOT NULL,
 priority INTEGER NOT NULL, status TEXT NOT NULL, attempts INTEGER DEFAULT 0,
 max_attempts INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
 worker TEXT, lease TEXT, expires REAL, result TEXT);
CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(status,kind,priority,created);
CREATE TABLE IF NOT EXISTS job_events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL, at REAL NOT NULL,
 event TEXT NOT NULL, actor TEXT, attempt INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS job_events_job ON job_events(job_id,seq);
CREATE TABLE IF NOT EXISTS events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, type TEXT NOT NULL,
 subject TEXT NOT NULL, dedup TEXT NOT NULL UNIQUE, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
CREATE TABLE IF NOT EXISTS desired(
 id TEXT PRIMARY KEY, host TEXT, kind TEXT, max_silence INTEGER NOT NULL,
 state TEXT NOT NULL, note TEXT, since REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS signals(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, content TEXT NOT NULL,
 type TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT, publisher TEXT NOT NULL,
 ref TEXT NOT NULL, sha256 TEXT, summary TEXT, caused_by TEXT, depth INTEGER NOT NULL,
 created_at REAL NOT NULL, expires_at REAL NOT NULL,
 requested_action TEXT, context_ref TEXT, deadline TEXT);
CREATE INDEX IF NOT EXISTS signals_pub ON signals(publisher,created_at);
CREATE TABLE IF NOT EXISTS signal_ids(
 event_id TEXT PRIMARY KEY, content TEXT NOT NULL, seq INTEGER NOT NULL, publisher TEXT NOT NULL,
 expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS signal_targets(
 seq INTEGER NOT NULL, target TEXT NOT NULL, PRIMARY KEY(seq,target));
CREATE TABLE IF NOT EXISTS signal_blocked(
 id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, seat TEXT NOT NULL,
 reason TEXT NOT NULL, event_id TEXT);
CREATE TABLE IF NOT EXISTS signal_cursors(
 consumer TEXT PRIMARY KEY, seq INTEGER NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS work_locks(
 key TEXT PRIMARY KEY, target TEXT NOT NULL, action TEXT NOT NULL, scope TEXT NOT NULL,
 holder TEXT NOT NULL, worker TEXT, attempt_id TEXT NOT NULL, fencing INTEGER NOT NULL,
 state TEXT NOT NULL, request_id TEXT, acquired_at REAL NOT NULL, heartbeat_at REAL NOT NULL,
 expires_at REAL NOT NULL, ttl REAL NOT NULL, grace REAL NOT NULL DEFAULT 3600,
 wait_state TEXT NOT NULL DEFAULT 'running');
CREATE TABLE IF NOT EXISTS work_lock_events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, key TEXT NOT NULL,
 event TEXT NOT NULL, actor TEXT NOT NULL, fencing INTEGER, attempt_id TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS work_lock_events_key ON work_lock_events(key,seq);
CREATE TABLE IF NOT EXISTS work_lock_requests(
 request_id TEXT PRIMARY KEY, holder TEXT NOT NULL, key TEXT NOT NULL,
 attempt_id TEXT NOT NULL, fencing INTEGER NOT NULL, created REAL NOT NULL,
 worker TEXT, ttl REAL);
CREATE TABLE IF NOT EXISTS tokens(
 name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
 kinds TEXT, created REAL NOT NULL, revoked REAL);
"""


class Conflict(Exception):
    pass


class Forbidden(Exception):
    pass


class Rejected(Exception):
    """A request refused with a specific status (400/413/429); see Store.publish."""
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


Principal = namedtuple("Principal", "name scopes kinds")
ADMIN = Principal("admin", frozenset(SCOPES), None)


# ---- validation -------------------------------------------------------------

def ident(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}", value):
        raise ValueError("invalid identifier")
    return value


def bounded(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError("invalid integer")
    return value


def ref(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 2000:
        raise ValueError("invalid reference")
    return value


def obj(value):
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value


# ---- authorization ----------------------------------------------------------

def require(p, scope):
    if "admin" not in p.scopes and scope not in p.scopes:
        raise Forbidden(f"scope '{scope}' required")


def require_owner(p, name):
    """Non-admin principals may only act as themselves or `<principal>:<suffix>`."""
    if "admin" not in p.scopes and name != p.name and not name.startswith(p.name + ":"):
        raise Forbidden("identity not owned by token")


def delegate(p, seat, scopes):
    """Principal for a seat acting through a proxy token (the external gateway).

    Only a token holding exactly the `proxy` scope may do this, and it may lend
    nothing but signal/subscribe to an external seat `ext:<client>`. Internal
    seat names live outside that namespace (create_token reserves it), so a
    gateway client can never read or speak as an internal seat. Admin and
    ordinary tokens cannot delegate.
    """
    if "admin" in p.scopes or p.scopes != frozenset({"proxy"}):
        raise Forbidden("delegation not allowed for token")
    if not isinstance(seat, str) or not re.fullmatch(sg.EXTERNAL + r":[a-z][a-z0-9-]{0,63}", seat):
        raise Forbidden("seat not delegable")
    wanted = {x for x in scopes.split(",") if x} if isinstance(scopes, str) else set()
    if not wanted <= DELEGABLE:
        raise ValueError("scope not delegable")
    return Principal(seat, frozenset(wanted), None)


def require_kind(p, kind):
    if p.kinds is not None and "admin" not in p.scopes and kind not in p.kinds:
        raise Forbidden("job kind not allowed for token")


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


# ---- store ------------------------------------------------------------------

def desired_condition(row, now):
    if row["state"] != "active":
        return row["state"]
    if row["seen"] is None:
        return "missing" if now - row["since"] > row["max_silence"] else "pending"
    return "ok" if now - row["seen"] <= row["ttl"] else "stale"


class Store:
    def __init__(self, path, direct_seats=None):
        self.path = str(path)
        # Registry of seats allowed to acquire directly (audit G5). The
        # default is the measured built-in set plus deployment config;
        # tests pass an explicit synthetic registry.
        self.direct_seats = lk.direct_seats_from_env() if direct_seats is None else frozenset(direct_seats)
        self.signal_max_depth = sg.MAX_DEPTH
        self.signal_rate = sg.RATE_LIMIT
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._migrate()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _migrate(self):
        db = self._connect()
        try:
            db.executescript(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            cols = {r["name"] for r in db.execute("PRAGMA table_info(services)")}
            if "state" not in cols:
                db.execute("ALTER TABLE services ADD COLUMN state TEXT NOT NULL DEFAULT 'fresh'")
            cols = {r["name"] for r in db.execute("PRAGMA table_info(jobs)")}
            if "submitter" not in cols:
                db.execute("ALTER TABLE jobs ADD COLUMN submitter TEXT")
            cols = {r["name"] for r in db.execute("PRAGMA table_info(signals)")}
            for col in ("requested_action", "context_ref", "deadline"):
                if col not in cols:
                    db.execute(f"ALTER TABLE signals ADD COLUMN {col} TEXT")
            db.execute("""INSERT OR IGNORE INTO signal_ids(event_id,content,seq,publisher,expires_at)
                SELECT event_id,content,seq,publisher,expires_at FROM signals""")
            cols = {r["name"] for r in db.execute("PRAGMA table_info(work_locks)")}
            if "grace" not in cols:
                # Legacy rows never stored grace: fail closed with max grace
                # rather than letting a contender reclaim early.
                db.execute("ALTER TABLE work_locks ADD COLUMN grace REAL NOT NULL DEFAULT 604800")
            cols = {r["name"] for r in db.execute("PRAGMA table_info(work_locks)")}
            if "wait_state" not in cols:
                db.execute("ALTER TABLE work_locks ADD COLUMN wait_state TEXT NOT NULL DEFAULT 'running'")
            cols = {r["name"] for r in db.execute("PRAGMA table_info(work_lock_requests)")}
            for col, ddl in (("worker", "TEXT"), ("ttl", "REAL")):
                if col not in cols:
                    db.execute(f"ALTER TABLE work_lock_requests ADD COLUMN {col} {ddl}")
            # Backfill the request binding (G2) from the current lock row
            # where it still exists; rows without a binding stay NULL and
            # fail closed as a mismatch on retry.
            db.execute("""INSERT OR IGNORE INTO work_lock_requests(request_id,holder,key,attempt_id,fencing,created,worker,ttl)
                SELECT request_id,holder,key,attempt_id,fencing,acquired_at,worker,ttl FROM work_locks
                WHERE request_id IS NOT NULL""")
            db.execute("""UPDATE work_lock_requests SET
                worker=COALESCE(worker,(SELECT worker FROM work_locks
                    WHERE work_locks.request_id=work_lock_requests.request_id)),
                ttl=COALESCE(ttl,(SELECT ttl FROM work_locks
                    WHERE work_locks.request_id=work_lock_requests.request_id))""")
            db.execute("CREATE INDEX IF NOT EXISTS jobs_expiry ON jobs(status,expires)")
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            db.execute("COMMIT")
        finally:
            db.close()

    @contextmanager
    def tx(self, write=True):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    # -- helpers --
    @staticmethod
    def _event(db, now, type_, subject, dedup, data):
        db.execute("INSERT OR IGNORE INTO events(at,type,subject,dedup,data) VALUES(?,?,?,?,?)",
                   (now, type_, subject, dedup, json.dumps(data, allow_nan=False)))

    @staticmethod
    def _job_event(db, job_id, now, event, actor=None, attempt=None, detail=None):
        db.execute("INSERT INTO job_events(job_id,at,event,actor,attempt,detail) VALUES(?,?,?,?,?,?)",
                   (job_id, now, event, actor, attempt, detail))

    def _failed(self, db, now, row, reason):
        self._event(db, now, "job.failed", row["id"], f"job.failed:{row['id']}",
                    {"kind": row["kind"], "ref": row["ref"], "attempts": row["attempts"], "reason": reason})

    def expire(self, db, now):
        rows = db.execute("SELECT * FROM jobs WHERE status='leased' AND expires<=?", (now,)).fetchall()
        for row in rows:
            status = "failed" if row["attempts"] >= row["max_attempts"] else "queued"
            db.execute("UPDATE jobs SET status=?,worker=NULL,lease=NULL,expires=NULL,updated=? WHERE id=?",
                       (status, now, row["id"]))
            self._job_event(db, row["id"], now, "lease_expired", row["worker"], row["attempts"], status)
            if status == "failed":
                self._failed(db, now, row, "lease expired on final attempt")
        return len(rows)

    def _check_lease(self, db, b, p, now):
        key, worker, token = ident(b["id"]), ident(b["worker"]), ref(b["lease"])
        require(p, "work")
        require_owner(p, worker)
        row = db.execute("SELECT * FROM jobs WHERE id=?", (key,)).fetchone()
        if (not row or row["status"] != "leased" or row["worker"] != worker or row["expires"] <= now
                or not hmac.compare_digest(row["lease"] or "", token)):
            raise Conflict("lease expired or invalid")
        return row

    # -- services --
    def heartbeat(self, b, p=ADMIN):
        key, host, kind = ident(b["id"]), ident(b["host"]), ident(b["kind"])
        require(p, "heartbeat")
        require_owner(p, key)
        ttl = bounded(b.get("ttl", 180), 10, 86400)
        metrics = json.dumps(obj(b.get("metrics", {})), allow_nan=False)
        if len(metrics) > 8192:
            raise ValueError("metrics too large")
        now = time.time()
        with self.tx() as db:
            want = db.execute("SELECT * FROM desired WHERE id=?", (key,)).fetchone()
            if want:
                if want["state"] == "retired":
                    raise Conflict("service retired")
                if (want["host"] and want["host"] != host) or (want["kind"] and want["kind"] != kind):
                    raise Conflict("service identity differs from desired state")
            quiet = bool(want and want["state"] == "paused")
            old = db.execute("SELECT host,kind,state,seen,ttl FROM services WHERE id=?", (key,)).fetchone()
            if old and (old["host"], old["kind"]) != (host, kind):
                raise Conflict("service identity mismatch")
            if not old:
                if db.execute("SELECT COUNT(*) FROM services").fetchone()[0] >= MAX_SERVICES:
                    raise Conflict("registry full")
                self._event(db, now, "service.registered", key, f"service.registered:{key}", {"host": host, "kind": kind})
            elif not quiet and (old["state"] == "stale" or now - old["seen"] > old["ttl"]):
                if old["state"] != "stale":  # sweeper hadn't run yet; keep stale->recovered pairs
                    self._event(db, now, "service.stale", key, f"service.stale:{key}:{old['seen']}",
                                {"host": host, "kind": kind, "last_seen": old["seen"], "ttl": old["ttl"]})
                self._event(db, now, "service.recovered", key, f"service.recovered:{key}:{now}",
                            {"host": host, "kind": kind, "gap_s": round(now - old["seen"], 3)})
            db.execute("""INSERT INTO services(id,host,kind,ttl,seen,metrics,state) VALUES(?,?,?,?,?,?,'fresh')
                ON CONFLICT(id) DO UPDATE SET ttl=excluded.ttl,seen=excluded.seen,metrics=excluded.metrics,state='fresh'""",
                       (key, host, kind, ttl, now, metrics))
        return {"id": key, "seen": now}

    def sweep(self, now=None):
        """Mark stale services and expire leases. Safe to call often."""
        now = now if now is not None else time.time()
        with self.tx() as db:
            rows = db.execute("""SELECT s.*, d.state AS desired_state FROM services s
                LEFT JOIN desired d ON d.id=s.id WHERE s.state='fresh' AND s.seen+s.ttl<?""", (now,)).fetchall()
            for r in rows:
                # Paused services go stale silently: an intentional stop is not an incident.
                db.execute("UPDATE services SET state='stale' WHERE id=?", (r["id"],))
                if r["desired_state"] not in ("paused", "retired"):
                    self._event(db, now, "service.stale", r["id"], f"service.stale:{r['id']}:{r['seen']}",
                                {"host": r["host"], "kind": r["kind"], "last_seen": r["seen"], "ttl": r["ttl"]})
            missing = db.execute("""SELECT d.* FROM desired d LEFT JOIN services s ON s.id=d.id
                WHERE d.state='active' AND s.id IS NULL AND d.since+d.max_silence<?""", (now,)).fetchall()
            for d in missing:
                self._event(db, now, "service.missing", d["id"], f"service.missing:{d['id']}:{d['since']}",
                            {"host": d["host"], "kind": d["kind"], "expected_since": d["since"],
                             "max_silence": d["max_silence"]})
            expired = self.expire(db, now)
        return {"stale": len(rows), "missing": len(missing), "expired": expired}

    # -- desired state --
    def set_desired(self, b, p=ADMIN):
        """Declare that a service is expected (active), intentionally stopped (paused)
        or permanently removed (retired). Admin only."""
        require(p, "admin")
        key = ident(b["id"])
        state = b.get("state", "active")
        if state not in DESIRED_STATES:
            raise ValueError("invalid desired state")
        max_silence = bounded(b.get("max_silence", 300), 10, 7 * 86400)
        host = ident(b["host"]) if b.get("host") is not None else None
        kind = ident(b["kind"]) if b.get("kind") is not None else None
        note = ref(b["note"]) if b.get("note") is not None else None
        now = time.time()
        with self.tx() as db:
            old = db.execute("SELECT * FROM desired WHERE id=?", (key,)).fetchone()
            if old and old["state"] == "retired" and state != "retired":
                raise Conflict("retired services are not resurrected; use a new id")
            since = old["since"] if old and old["state"] == state else now
            db.execute("""INSERT INTO desired(id,host,kind,max_silence,state,note,since,updated) VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET host=excluded.host,kind=excluded.kind,max_silence=excluded.max_silence,
                state=excluded.state,note=excluded.note,since=excluded.since,updated=excluded.updated""",
                       (key, host, kind, max_silence, state, note, since, now))
            if not old or old["state"] != state:
                self._event(db, now, f"service.{state}", key, f"service.{state}:{key}:{now}",
                            {"host": host, "kind": kind, "note": note})
        return {"id": key, "state": state, "since": since}

    def desired(self, p=ADMIN, now=None):
        require(p, "read")
        now = now if now is not None else time.time()
        with self.tx(write=False) as db:
            rows = db.execute("""SELECT d.*, s.seen, s.ttl FROM desired d LEFT JOIN services s ON s.id=d.id
                ORDER BY d.id LIMIT 1000""").fetchall()
        return [dict(row, condition=desired_condition(row, now)) for row in rows]

    # -- jobs --
    def submit(self, b, p=ADMIN):
        key, kind, target = ident(b["id"]), ident(b["kind"]), ref(b["ref"])
        require(p, "submit")
        require_kind(p, kind)
        pri = bounded(b.get("priority", 0), -100, 100)
        limit = bounded(b.get("max_attempts", 3), 1, 10)
        now = time.time()
        with self.tx() as db:
            old = db.execute("SELECT * FROM jobs WHERE id=?", (key,)).fetchone()
            if old:
                if tuple(old[k] for k in ("kind", "ref", "priority", "max_attempts")) != (kind, target, pri, limit):
                    raise Conflict("idempotency conflict")
                return {"id": key, "status": old["status"], "duplicate": True}
            if db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] >= MAX_JOBS:
                raise Conflict("queue storage full")
            db.execute("""INSERT INTO jobs(id,kind,ref,priority,status,max_attempts,created,updated,submitter)
                VALUES(?,?,?,?,'queued',?,?,?,?)""", (key, kind, target, pri, limit, now, now, p.name))
            self._job_event(db, key, now, "submitted", p.name)
        return {"id": key, "status": "queued", "duplicate": False}

    def claim(self, b, p=ADMIN):
        worker, kind = ident(b["worker"]), ident(b["kind"])
        require(p, "work")
        require_owner(p, worker)
        require_kind(p, kind)
        duration = bounded(b.get("seconds", 300), 10, 3600)
        now = time.time()
        with self.tx() as db:
            self.expire(db, now)
            if b.get("id") is not None:
                # Targeted claim: a worker that knows which job it can run
                # (e.g. it holds that job's input) must not lease, and then
                # retry, someone else's job; every lease costs an attempt.
                row = db.execute("SELECT * FROM jobs WHERE id=? AND kind=? AND status='queued'",
                                 (ident(b["id"]), kind)).fetchone()
            else:
                row = db.execute("SELECT * FROM jobs WHERE status='queued' AND kind=? ORDER BY priority DESC,created,id LIMIT 1",
                                 (kind,)).fetchone()
            if not row:
                return {"job": None}
            token = secrets.token_urlsafe(24)
            attempt = row["attempts"] + 1
            db.execute("UPDATE jobs SET status='leased',worker=?,lease=?,expires=?,attempts=?,updated=? WHERE id=?",
                       (worker, token, now + duration, attempt, now, row["id"]))
            self._job_event(db, row["id"], now, "leased", worker, attempt)
            return {"job": {"id": row["id"], "kind": kind, "ref": row["ref"], "lease": token,
                            "expires": now + duration, "attempt": attempt, "max_attempts": row["max_attempts"]}}

    def renew(self, b, p=ADMIN):
        duration = bounded(b.get("seconds", 300), 10, 3600)
        now = time.time()
        with self.tx() as db:
            row = self._check_lease(db, b, p, now)
            db.execute("UPDATE jobs SET expires=?,updated=? WHERE id=?", (now + duration, now, row["id"]))
            self._job_event(db, row["id"], now, "renewed", row["worker"], row["attempts"])
        return {"id": row["id"], "expires": now + duration}

    def finish(self, b, p=ADMIN):
        status = b["status"]
        if status not in ("done", "retry", "failed"):
            raise ValueError("invalid outcome")
        result = ref(b["result"])
        now = time.time()
        with self.tx() as db:
            row = self._check_lease(db, b, p, now)
            if status == "retry":
                status = "queued" if row["attempts"] < row["max_attempts"] else "failed"
            db.execute("UPDATE jobs SET status=?,result=?,worker=NULL,lease=NULL,expires=NULL,updated=? WHERE id=?",
                       (status, result, now, row["id"]))
            self._job_event(db, row["id"], now, "finished", row["worker"], row["attempts"], f"{b['status']}->{status}")
            if status == "failed":
                self._failed(db, now, row, f"worker reported {b['status']}")
        return {"id": row["id"], "status": status}

    def cancel(self, b, p=ADMIN):
        key = ident(b["id"])
        reason = ref(b.get("reason", "cancelled"))
        require(p, "submit")
        now = time.time()
        with self.tx() as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (key,)).fetchone()
            if not row:
                raise KeyError("not found")
            if "admin" not in p.scopes and row["submitter"] != p.name:
                raise Forbidden("only the submitter or admin may cancel")
            if row["status"] in TERMINAL:
                raise Conflict(f"job already {row['status']}")
            db.execute("UPDATE jobs SET status='cancelled',result=?,worker=NULL,lease=NULL,expires=NULL,updated=? WHERE id=?",
                       (reason, now, key))
            self._job_event(db, key, now, "cancelled", p.name, row["attempts"], reason)
        return {"id": key, "status": "cancelled"}

    # -- reads --
    def status(self, p=ADMIN):
        require(p, "read")
        now = time.time()
        with self.tx(write=False) as db:
            services = []
            for row in db.execute("SELECT * FROM services ORDER BY id LIMIT 1000"):
                d = dict(row)
                d["metrics"] = json.loads(d["metrics"])
                d["fresh"] = now - d["seen"] <= d["ttl"]
                services.append(d)
            counts = {r[0]: r[1] for r in db.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status")}
            overdue = db.execute("SELECT COUNT(*) FROM jobs WHERE status='leased' AND expires<=?", (now,)).fetchone()[0]
            desired = {}
            for r in db.execute("""SELECT d.state, d.since, d.max_silence, s.seen, s.ttl FROM desired d
                    LEFT JOIN services s ON s.id=d.id"""):
                c = desired_condition(r, now)
                desired[c] = desired.get(c, 0) + 1
            # Counts cover the full registry even when the detail list is capped.
            total, stale = db.execute(
                "SELECT COUNT(*), COUNT(CASE WHEN ? - seen > ttl THEN 1 END) FROM services", (now,)
            ).fetchone()
            return {"server_time": now, "services": services, "desired": desired,
                    "service_count": total,
                    "stale_count": stale,
                    "jobs": counts, "leases_overdue": overdue,
                    "last_event_seq": db.execute("SELECT COALESCE(MAX(seq),0) FROM events").fetchone()[0],
                    "signals": self.signal_stats(db, now)}

    def job(self, key, p=ADMIN):
        require(p, "read")
        with self.tx(write=False) as db:
            row = db.execute("""SELECT id,kind,ref,status,attempts,max_attempts,priority,created,updated,
                worker,expires,result,submitter FROM jobs WHERE id=?""", (ident(key),)).fetchone()
            return dict(row) if row else None

    def job_events(self, key, p=ADMIN):
        require(p, "read")
        with self.tx(write=False) as db:
            rows = db.execute("SELECT seq,at,event,actor,attempt,detail FROM job_events WHERE job_id=? ORDER BY seq",
                              (ident(key),)).fetchall()
            return [dict(r) for r in rows]

    def jobs(self, q, p=ADMIN):
        require(p, "read")
        where, args = [], []
        if q.get("status"):
            if q["status"] not in JOB_STATES:
                raise ValueError("invalid status")
            where.append("status=?")
            args.append(q["status"])
        if q.get("kind"):
            where.append("kind=?")
            args.append(ident(q["kind"]))
        limit = bounded(int(q.get("limit", 100)), 1, 500)
        sql = ("SELECT id,kind,ref,status,attempts,max_attempts,priority,created,updated,worker,expires,submitter FROM jobs"
               + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY updated DESC,id LIMIT ?")
        with self.tx(write=False) as db:
            return {"jobs": [dict(r) for r in db.execute(sql, (*args, limit))]}

    def events(self, q, p=ADMIN):
        require(p, "read")
        after = bounded(int(q.get("after", 0)), 0, 2**62)
        limit = bounded(int(q.get("limit", 100)), 1, 1000)
        with self.tx(write=False) as db:
            rows = db.execute("SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT ?", (after, limit)).fetchall()
        events = [{"schema": 1, "seq": r["seq"], "at": r["at"], "type": r["type"], "subject": r["subject"],
                   "dedup_key": r["dedup"], "data": json.loads(r["data"])} for r in rows]
        return {"events": events, "next_after": events[-1]["seq"] if events else after}


    # -- work locks (single issuer) --
    @staticmethod
    def _lock_event(db, now, key, event, actor, fencing=None, attempt_id=None, detail=None):
        # Never persist the attempt capability itself; a hash is enough to correlate.
        digest = hashlib.sha256(attempt_id.encode()).hexdigest() if attempt_id else None
        db.execute("INSERT INTO work_lock_events(at,key,event,actor,fencing,attempt_id,detail) VALUES(?,?,?,?,?,?,?)",
                   (now, key, event, actor, fencing, digest, detail))

    @staticmethod
    def _lock_view(row, include_attempt=False):
        if row is None:
            return {"held": False}
        out = {"held": row["state"] == "held", "target": row["target"], "action": row["action"],
               "scope": row["scope"], "holder": row["holder"], "worker": row["worker"],
               "fencing": row["fencing"], "state": row["state"],
               "wait_state": row["wait_state"] if "wait_state" in row.keys() else "running",
               "acquired_at": row["acquired_at"], "heartbeat_at": row["heartbeat_at"],
               "expires_at": row["expires_at"]}
        if include_attempt:
            out["attempt_id"] = row["attempt_id"]
        return out

    def _lock_key(self, b):
        if not set(b) <= {"target", "action", "scope", "repo", "worker", "ttl_s",
                          "attempt_id", "fencing", "state", "request_id"}:
            raise ValueError("unknown field")
        target = lk.canonical_target(b["target"], b.get("repo"))
        action = lk.canonical_action(b["action"])
        scope = lk.canonical_scope(b.get("scope", ""))
        return "\0".join((target, action, scope)), target, action, scope

    def lock_acquire(self, b, p=ADMIN, now=None):
        """Atomic acquire: one BEGIN IMMEDIATE transaction decides the winner.

        Reclaim is never TTL-only: the old holder must be past expires_at
        plus the server-fixed grace (G1, never client input) with no
        heartbeat since expiry. Fencing increases monotonically per key
        and survives release (M1). Only registry seats may acquire (G5);
        there is no admin bypass.
        """
        require(p, "lock")
        if not lk.direct_eligible(p.name, self.direct_seats):
            raise Forbidden("seat is not direct-eligible for locks; issuer-mediated only")
        b = obj(b)
        key, target, action, scope = self._lock_key(b)
        worker = b.get("worker")
        if worker is not None:
            worker = lk._clean(worker, "worker", 100)
            if worker != p.name and worker not in lk.ISSUER_MEDIATED:
                raise ValueError("worker must be the holder or an issuer-mediated seat")
        worker = worker or p.name
        ttl = bounded(b.get("ttl_s", 10800), 10, 7 * 86400)
        grace = lk.GRACE_S
        now = time.time() if now is None else now
        attempt_id = secrets.token_hex(16)
        request_id = b.get("request_id")
        if request_id is not None:
            request_id = ident(request_id)
        with self.tx() as db:
            row = db.execute("SELECT * FROM work_locks WHERE key=?", (key,)).fetchone()
            if request_id:
                seen = db.execute("SELECT * FROM work_lock_requests WHERE request_id=?",
                                  (request_id,)).fetchone()
                if seen:
                    # The request_id is bound to holder+key+worker+ttl (G2):
                    # any difference is a conflict, never a silent duplicate.
                    if (seen["holder"] != p.name or seen["key"] != key
                            or seen["worker"] != worker or seen["ttl"] != ttl):
                        raise Conflict("request_id unavailable")
                    live = (row and row["state"] == "held"
                            and row["attempt_id"] == seen["attempt_id"])
                    # Duplicate return only inside the short response-loss
                    # window and before expiry; an expired attempt must not
                    # be handed back as if still held.
                    if live and 0 <= now - seen["created"] <= lk.REQUEST_ID_WINDOW_S \
                            and now <= row["expires_at"]:
                        return dict(self._lock_view(row, include_attempt=True),
                                    acquired=True, duplicate=True)
                    if not live:
                        # Released or reclaimed: a delayed retry must not
                        # resurrect the work.
                        raise Conflict("request_id unavailable")
                    # Same attempt but outside the window / past expiry:
                    # fall through to the normal acquire decision below.
            if row and row["state"] == "held":
                reclaimable = (now > row["expires_at"] + max(grace, row["grace"])
                               and row["heartbeat_at"] <= row["expires_at"])
                if not reclaimable:
                    self._lock_event(db, now, key, "rejected", p.name, row["fencing"], None, "held")
                    return dict(self._lock_view(row), acquired=False)
                self._lock_event(db, now, key, "reclaimed", p.name, row["fencing"], row["attempt_id"],
                                 f"from {row['holder']}")
            fencing = (row["fencing"] + 1) if row else 1
            db.execute("""INSERT INTO work_locks(key,target,action,scope,holder,worker,attempt_id,fencing,
                state,request_id,acquired_at,heartbeat_at,expires_at,ttl,grace,wait_state)
                VALUES(?,?,?,?,?,?,?,?, 'held',?,?,?,?,?,?,'running')
                ON CONFLICT(key) DO UPDATE SET holder=excluded.holder,worker=excluded.worker,
                attempt_id=excluded.attempt_id,fencing=excluded.fencing,state='held',request_id=excluded.request_id,
                acquired_at=excluded.acquired_at,heartbeat_at=excluded.heartbeat_at,
                expires_at=excluded.expires_at,ttl=excluded.ttl,grace=excluded.grace,wait_state='running'""",
                       (key, target, action, scope, p.name, worker, attempt_id, fencing,
                        request_id, now, now, now + ttl, ttl, grace))
            if request_id:
                db.execute("INSERT INTO work_lock_requests(request_id,holder,key,attempt_id,fencing,created,worker,ttl)"
                           " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET"
                           " attempt_id=excluded.attempt_id,fencing=excluded.fencing,created=excluded.created",
                           (request_id, p.name, key, attempt_id, fencing, now, worker, ttl))
            self._lock_event(db, now, key, "acquired", p.name, fencing, attempt_id, worker)
            row = db.execute("SELECT * FROM work_locks WHERE key=?", (key,)).fetchone()
            return dict(self._lock_view(row, include_attempt=True), acquired=True)

    def _lock_owned(self, db, b, p):
        key, *_ = self._lock_key(b)
        attempt = b.get("attempt_id")
        fencing = b.get("fencing")
        # Strict types at the store boundary (G4): bool/float fencing and
        # malformed attempt_ids are client errors on every route.
        if not lk.valid_attempt_id(attempt) or not lk.valid_fencing(fencing):
            raise ValueError("invalid attempt_id or fencing")
        row = db.execute("SELECT * FROM work_locks WHERE key=?", (key,)).fetchone()
        if (not row or row["state"] != "held" or row["holder"] != p.name
                or not hmac.compare_digest(row["attempt_id"], attempt)
                or fencing != row["fencing"]):
            raise Conflict("lock not owned by this attempt")
        return key, row

    def lock_heartbeat(self, b, p=ADMIN, now=None):
        require(p, "lock")
        b = obj(b)
        state = b.get("state", "running")
        if state not in ("running", "waiting"):
            raise ValueError("invalid lock state")
        now = time.time() if now is None else now
        with self.tx() as db:
            key, row = self._lock_owned(db, b, p)
            if now > row["expires_at"] + max(lk.GRACE_S, row["grace"]):
                # Past expiry+grace the attempt is dead even if nobody has
                # reclaimed yet; reviving here would race the reclaimer.
                raise Conflict("lock attempt expired beyond grace")
            now = max(now, row["heartbeat_at"])  # stale heartbeat must not shorten the lease
            db.execute("UPDATE work_locks SET heartbeat_at=?,expires_at=?,wait_state=? WHERE key=?",
                       (now, max(row["expires_at"], now + row["ttl"]), state, key))
            self._lock_event(db, now, key, "heartbeat", p.name, row["fencing"], row["attempt_id"], state)
            row = db.execute("SELECT * FROM work_locks WHERE key=?", (key,)).fetchone()
            return dict(self._lock_view(row, include_attempt=True), acquired=True)

    def lock_release(self, b, p=ADMIN, now=None):
        require(p, "lock")
        b = obj(b)
        now = time.time() if now is None else now
        with self.tx() as db:
            key, row = self._lock_owned(db, b, p)
            db.execute("UPDATE work_locks SET state='free' WHERE key=?", (key,))
            self._lock_event(db, now, key, "released", p.name, row["fencing"], row["attempt_id"])
            row = db.execute("SELECT * FROM work_locks WHERE key=?", (key,)).fetchone()
            return dict(self._lock_view(row), released=True)

    def lock_check(self, b, p=ADMIN, now=None):
        require(p, "lock")
        b = obj(b)
        key, *_ = self._lock_key(b)
        now = time.time() if now is None else now
        with self.tx(write=False) as db:
            row = db.execute("SELECT * FROM work_locks WHERE key=?", (key,)).fetchone()
        out = self._lock_view(row)
        if row and row["state"] == "held":
            out["stale"] = now > row["expires_at"]
            out["forgotten_release_candidate"] = bool(
                now > row["expires_at"] + max(lk.GRACE_S, row["grace"])
                and row["heartbeat_at"] <= row["expires_at"])
        return out

    def lock_events(self, b, p=ADMIN):
        require(p, "lock")
        b = obj(b)
        key, *_ = self._lock_key({k: v for k, v in b.items() if k not in ("after", "limit")})
        after = bounded(b.get("after", 0), 0, 2**62)
        limit = bounded(b.get("limit", 200), 1, 1000)
        with self.tx(write=False) as db:
            rows = db.execute("SELECT seq,at,event,actor,fencing,detail FROM work_lock_events "
                              "WHERE key=? AND seq>? ORDER BY seq LIMIT ?", (key, after, limit)).fetchall()
        events = [dict(r) for r in rows]
        return {"events": events, "next_after": events[-1]["seq"] if events else after}

    # -- signals --
    @staticmethod
    def _signal_row(r):
        return {"schema": sg.SCHEMA, "seq": r["seq"], "event_id": r["event_id"], "type": r["type"], "from": r["sender"],
                "to": None if r["recipient"] is None else (r["recipient"].split(",") if "," in r["recipient"] else r["recipient"]),
                "ref": r["ref"], "sha256": r["sha256"], "summary": r["summary"],
                "requested_action": r["requested_action"], "context_ref": r["context_ref"], "deadline": r["deadline"],
                "caused_by": r["caused_by"], "depth": r["depth"],
                "created_at": r["created_at"], "expires_at": r["expires_at"]}

    @staticmethod
    def _targets(value):
        """Canonical recipients: None (omitted = "all"), or a sorted list of 1..MAX_TARGETS names.

        Accepts a string or a list; "all" must stand alone.
        """
        if value is None:
            return None
        items = [value] if isinstance(value, str) else value
        if not isinstance(items, list) or not 1 <= len(items) <= sg.MAX_TARGETS:
            raise ValueError("invalid to")
        names = sorted({ident(x) for x in items})
        if "all" in names and len(names) > 1:
            raise ValueError("'all' cannot be combined with other recipients")
        return names

    @staticmethod
    def _deadline(value):
        if value is None:
            return None
        if not isinstance(value, str) or len(value) > sg.MAX_DEADLINE:
            raise ValueError("invalid deadline")
        try:
            when = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("invalid deadline") from None
        if when.tzinfo is None:
            raise ValueError("deadline needs a timezone")
        return value

    def publish(self, b, p=ADMIN):
        require(p, "signal")
        b = obj(b)
        now = time.time()
        sender = p.name if b.get("from") is None else ident(b["from"])
        try:
            require_owner(p, sender)
        except Forbidden:
            self._block(p.name, "forbidden:from", b.get("event_id"), now)
            raise
        if not set(b) <= sg.FIELDS:
            raise ValueError("unknown field")
        event_id = ident(b["event_id"])
        if len(json.dumps(b, allow_nan=False)) > sg.MAX_SIGNAL_BYTES:
            self._block(p.name, "too_large", event_id, now)
            raise Rejected(413, "signal too large")
        kind = b["type"]
        spec = sg.TYPES.get(kind) if isinstance(kind, str) else None
        if spec is None:
            self._block(p.name, "type_not_allowed", event_id, now)
            raise Rejected(400, "type not allowed")
        to = self._targets(b.get("to"))
        everyone = to is None or to == ["all"]  # an omitted `to` is "all" and gets the same limits
        if everyone and kind not in sg.ALL_TYPES:
            self._block(p.name, "all_type_not_allowed", event_id, now)
            raise Rejected(400, "type not allowed for 'all'")
        target = ref(b["ref"])
        digest = b.get("sha256")
        if digest is not None and (not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
            raise ValueError("invalid sha256")
        if digest is None and spec["hash"]:
            raise ValueError("sha256 required for this type")
        summary = b.get("summary")
        if summary is not None and (not isinstance(summary, str) or len(summary) > sg.MAX_SUMMARY):
            raise ValueError("invalid summary")
        action = b.get("requested_action")
        if action is not None and (not isinstance(action, str) or not action.strip() or len(action) > sg.MAX_ACTION
                                   or any(c in action for c in "\r\n")):
            raise ValueError("invalid requested_action")
        if action is None and kind in sg.ACTION_REQUIRED:
            raise ValueError("requested_action required for this type")
        context = b.get("context_ref")
        if context is not None and (not isinstance(context, str) or not 1 <= len(context) <= sg.MAX_CONTEXT_REF):
            raise ValueError("invalid context_ref")
        deadline = self._deadline(b.get("deadline"))
        parent = None if b.get("caused_by") is None else ident(b["caused_by"])
        ttl = b.get("ttl_s", spec["ttl"])
        ttl = bounded(ttl, sg.MIN_TTL, sg.MAX_TTL)
        hit = sg.tripwire([event_id, sender, *(to or []), target, digest, summary, action, context, deadline, parent])
        if hit:
            self._block(p.name, "secret:" + hit, event_id, now)
            raise Rejected(400, "secret-like content rejected")
        content = hashlib.sha256(json.dumps(
            [kind, sender, to, target, digest, summary, parent, ttl, action, context, deadline], allow_nan=False).encode()).hexdigest()
        err = None
        with self.tx() as db:
            old = db.execute("SELECT seq,content,publisher,expires_at FROM signal_ids WHERE event_id=?", (event_id,)).fetchone()
            if old:
                # Another publisher learns only that the id is taken, nothing about content or seq.
                if old["publisher"] != p.name:
                    raise Conflict("event_id unavailable")
                if old["content"] != content:
                    raise Conflict("event_id reused with different content")
                return {"event_id": event_id, "seq": old["seq"], "duplicate": True, "expires_at": old["expires_at"]}
            depth = 0
            if parent is not None:
                # A parent the publisher could not read looks exactly like a missing one.
                where, vparams = self._visible(p, None)
                # Expired parents also look missing (same response as an unknown or unreadable one).
                prow = db.execute(f"SELECT depth FROM signals WHERE event_id=? AND expires_at>? AND (publisher=? OR {where})",
                                  (parent, now, p.name, *vparams)).fetchone()
                if prow is None:
                    err = (400, "unknown caused_by", "unknown_cause")
                else:
                    depth = prow["depth"] + 1
                    if depth > self.signal_max_depth:
                        err = (400, "caused_by depth limit exceeded", "depth")
            if err is None:
                n, window = self.signal_rate
                recent = db.execute("SELECT COUNT(*) FROM signals WHERE publisher=? AND created_at>?",
                                    (p.name, now - window)).fetchone()[0]
                if recent >= n:
                    err = (429, "rate limit", "rate_limit")
            if err is None and everyone:
                n, window = sg.ALL_RATE
                recent = db.execute("SELECT COUNT(*) FROM signals WHERE publisher=? AND (recipient IS NULL OR recipient='all') AND created_at>?",
                                    (p.name, now - window)).fetchone()[0]
                if recent >= n:
                    err = (429, "rate limit for 'all'", "all_rate_limit")
            if err is None:
                cur = db.execute(
                    """INSERT INTO signals(event_id,content,type,sender,recipient,publisher,ref,sha256,summary,
                       caused_by,depth,created_at,expires_at,requested_action,context_ref,deadline)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (event_id, content, kind, sender, None if to is None else ",".join(to), p.name, target, digest,
                     summary, parent, depth, now, now + ttl, action, context, deadline))
                db.execute("INSERT INTO signal_ids(event_id,content,seq,publisher,expires_at) VALUES(?,?,?,?,?)",
                           (event_id, content, cur.lastrowid, p.name, now + ttl))
                db.executemany("INSERT INTO signal_targets(seq,target) VALUES(?,?)",
                               [(cur.lastrowid, t) for t in to or ()])
                return {"event_id": event_id, "seq": cur.lastrowid, "duplicate": False, "expires_at": now + ttl}
        self._block(p.name, err[2], event_id, now)
        raise Rejected(err[0], err[1])

    def _block(self, seat, reason, event_id, now):
        keep = isinstance(event_id, str) and len(event_id) <= 100 and not sg.tripwire_text(event_id)
        try:
            with self.tx() as db:
                db.execute("INSERT INTO signal_blocked(at,seat,reason,event_id) VALUES(?,?,?,?)",
                           (now, seat, reason, event_id if keep else None))
        except sqlite3.Error:
            pass  # recording is best effort; the refusal itself still stands

    @staticmethod
    def _visible(p, topic):
        """SQL fragment + params restricting signals to those `p` may see.

        Legacy broadcast (no recipient) and "all" go to every subscriber; a
        seat-addressed signal (one or several) only to those seats (or
        `seat:suffix`); `topic:<t>` only to an explicit topic subscription.
        Admin sees everything.
        """
        if "admin" in p.scopes:
            return "1=1", []
        # Exact, case-sensitive prefix test (LIKE would fold case and treat % and _ as wildcards).
        prefix = p.name + ":"
        hit, params = ["target IN ('all',?)", "substr(target,1,?)=?"], [p.name, len(prefix), prefix]
        if topic:
            hit.append("target=?")
            params.append("topic:" + topic)
        return ("(recipient IS NULL OR EXISTS(SELECT 1 FROM signal_targets t WHERE t.seq=signals.seq AND ("
                + " OR ".join(hit) + ")))"), params

    def signals(self, q, p=ADMIN):
        require(p, "subscribe")
        limit = bounded(int(q.get("limit", 100)), 1, 1000)
        topic = ident(q["topic"]) if q.get("topic") else None
        consumer = ident(q.get("consumer") or p.name)
        require_owner(p, consumer)
        now = time.time()
        where, params = self._visible(p, topic)
        with self.tx(write=False) as db:
            if "after" in q:
                after = bounded(int(q["after"]), 0, 2**62)
            else:
                row = db.execute("SELECT seq FROM signal_cursors WHERE consumer=?", (consumer,)).fetchone()
                after = row["seq"] if row else 0
            top = db.execute("SELECT COALESCE(MAX(seq),0) FROM signals").fetchone()[0]
            rows = db.execute(f"SELECT * FROM signals WHERE seq>? AND expires_at>? AND {where} ORDER BY seq LIMIT ?",
                              (after, now, *params, limit)).fetchall()
        out = [self._signal_row(r) for r in rows]
        # With nothing visible, everything up to `top` was scanned, so the cursor may skip it.
        nxt = out[-1]["seq"] if len(out) == limit else max(top, after)
        return {"signals": out, "next_after": nxt}

    def ack(self, b, p=ADMIN):
        require(p, "subscribe")
        consumer = ident(b.get("consumer") or p.name)
        require_owner(p, consumer)
        seq = bounded(b["seq"], 0, 2**62)
        with self.tx() as db:
            # Never ack past the last issued seq: an oversized ack would move
            # the cursor beyond future signals and cannot be undone (the
            # cursor never moves backwards), silently skipping deliveries.
            # sqlite_sequence is the AUTOINCREMENT high-water mark: it survives
            # pruning of the latest signal and its id record.
            top = self._last_issued_seq(db)
            seq = min(seq, top)
            # MIN(...,top) also repairs an oversized cursor stored before clamping existed.
            db.execute("""INSERT INTO signal_cursors(consumer,seq,updated) VALUES(?,?,?)
                ON CONFLICT(consumer) DO UPDATE SET seq=MIN(MAX(seq,excluded.seq),?), updated=excluded.updated""",
                       (consumer, seq, time.time(), top))
            cur = db.execute("SELECT seq FROM signal_cursors WHERE consumer=?", (consumer,)).fetchone()[0]
        return {"consumer": consumer, "seq": cur}

    @staticmethod
    def _last_issued_seq(db):
        """Highest signal seq ever issued, surviving pruning of the newest rows."""
        return db.execute("SELECT MAX(COALESCE((SELECT seq FROM sqlite_sequence WHERE name='signals'),0),"
                          "COALESCE((SELECT MAX(seq) FROM signals),0),"
                          "COALESCE((SELECT MAX(seq) FROM signal_ids),0))").fetchone()[0]

    def cursors(self, p=ADMIN):
        """Ack cursors for every consumer (coordination metadata only).

        Internal API only: the gateway does not route this and delegation
        (act-as) is refused here, so external seats cannot read it. A seat
        that never acked is absent from the list, which is exactly the
        un-acked backlog a patrol needs to see.
        """
        require(p, "subscribe")
        with self.tx(write=False) as db:
            rows = db.execute("SELECT consumer,seq,updated FROM signal_cursors ORDER BY consumer").fetchall()
            # Same high-water mark as ack(): pruning the newest signals must not
            # make last_seq drop below a cursor and hide an un-acked backlog.
            last = self._last_issued_seq(db)
        return {"last_seq": last,
                "cursors": [{"consumer": r["consumer"], "seq": r["seq"], "updated": r["updated"]} for r in rows]}

    def signal_stats(self, db, now):
        total, live = db.execute("SELECT COUNT(*), COUNT(CASE WHEN expires_at>? THEN 1 END) FROM signals", (now,)).fetchone()
        blocked = {r[0]: r[1] for r in db.execute("SELECT reason,COUNT(*) FROM signal_blocked GROUP BY reason")}
        return {"published": total, "live": live, "blocked": blocked,
                "last_seq": db.execute("SELECT COALESCE(MAX(seq),0) FROM signals").fetchone()[0]}

    def ready(self):
        with self.tx(write=False) as db:
            return {"ok": True, "schema_version": db.execute("PRAGMA user_version").fetchone()[0]}

    # -- maintenance --
    def prune(self, days, now=None):
        """Delete old terminal jobs/events and stale unmanaged or retired services."""
        now = now if now is not None else time.time()
        cutoff = now - days * 86400
        with self.tx() as db:
            ids = [r[0] for r in db.execute(
                f"SELECT id FROM jobs WHERE status IN ({','.join('?' * len(TERMINAL))}) AND updated<?", (*TERMINAL, cutoff))]
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                marks = ",".join("?" * len(chunk))
                db.execute(f"DELETE FROM job_events WHERE job_id IN ({marks})", chunk)
                db.execute(f"DELETE FROM jobs WHERE id IN ({marks})", chunk)
            ev = db.execute("""DELETE FROM events WHERE at<?
                AND NOT EXISTS (
                    SELECT 1 FROM desired d LEFT JOIN services s ON s.id=d.id
                    WHERE d.state='active' AND s.id IS NULL
                      AND events.type='service.missing' AND events.subject=d.id
                      AND events.at>=d.since
                )""", (cutoff,)).rowcount
            # Keep the last observed state of declared active/paused services.
            # Otherwise pruning turns a known stale service into a never-seen
            # service and the next sweep emits a misleading missing incident.
            sv = db.execute("""DELETE FROM services WHERE state='stale' AND seen<?
                AND NOT EXISTS (SELECT 1 FROM desired d WHERE d.id=services.id
                                AND d.state IN ('active','paused'))""", (cutoff,)).rowcount
            db.execute("DELETE FROM signal_targets WHERE seq IN (SELECT seq FROM signals WHERE expires_at<?)", (cutoff,))
            sig = db.execute("DELETE FROM signals WHERE expires_at<?", (cutoff,)).rowcount
            db.execute("DELETE FROM signal_ids WHERE expires_at<?", (cutoff - sg.ID_KEEP,))
            blk = db.execute("DELETE FROM signal_blocked WHERE at<?", (cutoff,)).rowcount
        return {"jobs": len(ids), "events": ev, "services": sv, "signals": sig, "signal_blocked": blk}

    def backup(self, dest):
        """Online, consistent copy via the SQLite backup API, then integrity check."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.", suffix=".tmp")
        os.close(fd)
        tmp = Path(tmp_name)
        src, dst = sqlite3.connect(self.path), sqlite3.connect(tmp)
        try:
            src.backup(dst)
            if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("backup integrity check failed")
        except BaseException:
            dst.close()
            src.close()
            tmp.unlink(missing_ok=True)
            raise
        dst.close()
        src.close()
        tmp.replace(dest)
        return {"path": str(dest), "bytes": dest.stat().st_size}

    # -- tokens --
    def authenticate(self, token, admin_token):
        if not token:
            return None
        if admin_token and hmac.compare_digest(token.encode(), admin_token.encode()):
            return ADMIN
        with self.tx(write=False) as db:
            row = db.execute("SELECT * FROM tokens WHERE hash=? AND revoked IS NULL", (token_hash(token),)).fetchone()
        if not row:
            return None
        kinds = json.loads(row["kinds"]) if row["kinds"] else None
        return Principal(row["name"], frozenset(row["scopes"].split(",")), frozenset(kinds) if kinds else None)

    def create_token(self, name, scopes, kinds=None):
        name = ident(name)
        if name == "admin":
            raise ValueError("reserved name")
        if name in ("topic", sg.EXTERNAL) or name.startswith(("topic:", sg.EXTERNAL + ":")):
            raise ValueError("reserved name")
        scopes = sorted(set(scopes))
        if not scopes or any(s not in SCOPES for s in scopes):
            raise ValueError(f"scopes must be from {SCOPES}")
        if "proxy" in scopes and scopes != ["proxy"]:
            raise ValueError("proxy scope must be the only scope")
        kinds = sorted({ident(k) for k in kinds}) if kinds else None
        token = "ait_" + secrets.token_urlsafe(32)
        with self.tx() as db:
            if db.execute("SELECT 1 FROM tokens WHERE name=?", (name,)).fetchone():
                raise Conflict("token name exists; revoke first")
            db.execute("INSERT INTO tokens VALUES(?,?,?,?,?,NULL)",
                       (name, token_hash(token), ",".join(scopes), json.dumps(kinds) if kinds else None, time.time()))
        return token

    def revoke_token(self, name):
        with self.tx() as db:
            n = db.execute("DELETE FROM tokens WHERE name=?", (ident(name),)).rowcount
        if not n:
            raise KeyError("no such token")

    def list_tokens(self):
        with self.tx(write=False) as db:
            return [{"name": r["name"], "scopes": r["scopes"].split(","),
                     "kinds": json.loads(r["kinds"]) if r["kinds"] else None, "created": r["created"]}
                    for r in db.execute("SELECT * FROM tokens ORDER BY name")]
