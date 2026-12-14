import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from agentinfra.inbox import inbox
import json
import sqlite3

from agentinfra.store import Forbidden, Principal, Store


def event(n, expiry=4_000_000_000):
    return dict(seq=n, event_id=f"job-{n}", expires_at=expiry)


def client(*items, end=None):
    c = Mock()
    c.signals.return_value = dict(signals=list(items), next_after=items[-1]["seq"] if end is None else end)
    c.ack.side_effect = lambda n, consumer=None: {"seq": n}
    return c


def page(c, *items):
    """Serve a new page from the same client (the journal binds one client per session)."""
    c.signals.return_value = dict(signals=list(items), next_after=items[-1]["seq"])
    return c


def seat_client(store, principal):
    """Mock HTTP client authenticated as `principal`; the real store enforces ownership."""
    c = Mock()
    c.signals.side_effect = lambda **kw: store.signals({k: v for k, v in kw.items() if v is not None}, principal)
    c.ack.side_effect = lambda n, consumer=None: store.ack(
        {k: v for k, v in dict(seq=n, consumer=consumer).items() if v is not None}, principal)
    return c


class InboxTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "inbox.db"

    def open(self):
        return inbox(self.path, "test/worker", consumer="worker")

    def test_pending_does_not_block_work_or_allow_ack(self):
        c = client(event(1), event(2), event(3))
        with self.open() as q:
            q.receive(c, wait=8)
            c.signals.assert_called_once_with(after=0, wait=8, limit=100, consumer="worker")
            q.process({}.get, lambda e: None if e["seq"] == 2 else "receipt")
            self.assertEqual(q.flush_ack(c), 1)
        with self.open() as q:
            self.assertEqual(q.positions(), (3, 1))
            self.assertEqual(q.pending(), [event(2)])
            q.finish("job-2", "no_action", "triage-2")
            self.assertEqual(q.flush_ack(c), 3)

    def test_return_before_local_commit(self):
        receipts = {}
        def deliver(item):
            receipts[item["event_id"]] = "result-1"
            raise TimeoutError
        with self.open() as q:
            q.receive(client(event(1)))
            with self.assertRaises(TimeoutError):
                q.process(receipts.get, deliver)
        with self.open() as q:
            self.assertEqual(q.process(receipts.get, self.fail), 1)
            self.assertEqual(q.ack_target(), 1)
            self.assertFalse(q.pending())

    def test_fetch_and_ack_retry(self):
        c = client(event(1))
        with self.open() as q:
            c.signals.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                q.receive(c)
            self.assertEqual(q.positions(), (0, 0))
            c.signals.side_effect = None
            q.receive(c)
            q.finish("job-1", "returned", "result-1")
            c.ack.side_effect = [TimeoutError, {"seq": 1}]
            with self.assertRaises(TimeoutError):
                q.flush_ack(c)
        with self.open() as q:
            self.assertEqual(q.positions(), (1, 0))
            self.assertFalse(q.pending())
            self.assertEqual(q.flush_ack(c), 1)
            q.flush_ack(c)
            self.assertEqual(c.ack.call_count, 2)
            c.ack.assert_called_with(1, consumer="worker")

    def test_expired_and_hidden(self):
        c = client(event(2, 1), event(3), end=6)
        with self.open() as q:
            q.receive(c)
            q.process({}.get, lambda e: "ok" if e["seq"] == 3 else self.fail())
            self.assertEqual(q.gaps(), [(1, 1), (4, 6)])
            self.assertEqual(q.flush_ack(c), 0)
            c.ack.assert_not_called()
            with self.assertRaises(ValueError):
                q.reconcile(1, 6, "too broad")
            q.reconcile(1, 1, "audit-1")
            self.assertEqual(q.ack_target(), 1)
            q.finish("job-2", "superseded", "replacement")
            self.assertEqual(q.ack_target(), 3)

    def test_page_rollback_and_stream_lock(self):
        with self.open() as q:
            with self.assertRaises(BlockingIOError), self.open():
                pass
            with self.assertRaises(ValueError):
                q.receive(client(event(1), event(1)))
            self.assertEqual(q.positions(), (0, 0))
            self.assertFalse(q.pending())
        with self.assertRaises(ValueError), inbox(self.path, "other", consumer="worker"):
            pass

    def test_collision_and_replay(self):
        c = client(event(1))
        with self.open() as q:
            q.receive(c)
            q.finish("job-1", "returned", "r")
            q.receive(page(c, dict(event(1), seq=2)))
            self.assertFalse(q.pending())
            with self.assertRaises(ValueError):
                q.receive(page(c, dict(event(1), seq=3, ref="changed")))
            with self.assertRaises(ValueError):
                q.finish("job-1", "returned", "different")
            self.assertEqual(q.positions(), (2, 0))

    def test_real_store_filtered_page(self):
        store = Store(self.path.with_name("server.db"))
        seat = Principal("worker", frozenset({"subscribe"}), None)
        for i, target in enumerate(("worker", "other", "worker"), 1):
            store.publish(dict(event_id=f"job-{i}", type="note.posted", to=target, ref="fixture"))
        c = seat_client(store, seat)
        with self.open() as q:
            self.assertEqual(q.receive(c), 2)
            self.assertEqual(q.gaps(), [(2, 2)])
            q.finish("job-3", "returned", "r3")
            self.assertEqual(q.flush_ack(c), 0)
            q.finish("job-1", "returned", "r1")
            self.assertEqual(q.flush_ack(c), 1)
            q.reconcile(2, 2, "fixture-other-seat")
            self.assertEqual(q.flush_ack(c), 3)
            self.assertEqual(store.signals({}, seat)["signals"], [])

    def test_wake_retry_only_read_then_resume_without_duplicate(self):
        c = client(event(1), event(2))
        c.signals.side_effect = [TimeoutError, c.signals.return_value]
        written = {}
        def deliver(item):
            if item["seq"] == 1:
                return None
            key = item["event_id"]
            self.assertNotIn(key, written)
            written[key] = "receipt-2"
            return written[key]
        with self.open() as q:
            result = q.on_wake(c, written.get, deliver, wait=5)
            self.assertEqual(result, dict(received=2, finished=1, pending=1, gaps=[], ack_target=0))
            self.assertEqual(c.signals.call_count, 2)
            c.signals.assert_called_with(after=0, wait=0, limit=100, consumer="worker")
            c.ack.assert_not_called()
        with self.open() as q:
            written["job-1"] = "receipt-1"
            self.assertEqual(q.process(written.get, self.fail), 1)
            self.assertEqual(q.flush_ack(c), 2)

    def test_no_retry_loop(self):
        c = client(end=0)
        c.signals.side_effect = TimeoutError
        with self.open() as q:
            with self.assertRaises(TimeoutError):
                q.on_wake(c, self.fail, self.fail)
            self.assertEqual(c.signals.call_count, 2)
            self.assertEqual(q.positions(), (0, 0))
            c.ack.assert_not_called()

    def test_client_switch_rejected(self):
        a, b = client(event(1)), client(event(1))
        with self.open() as q:
            q.receive(a)
            q.finish("job-1", "returned", "r")
            with self.assertRaises(ValueError):
                q.receive(b)
            with self.assertRaises(ValueError):
                q.flush_ack(b)
            b.signals.assert_not_called()
            b.ack.assert_not_called()
            self.assertEqual(q.positions(), (1, 0))
            self.assertEqual(q.flush_ack(a), 1)

    def test_shadow_cannot_ack_or_share_live_path(self):
        c = client(event(1))
        with inbox(self.path, "test/worker", consumer="worker", shadow=True) as q:
            q.on_wake(c, {}.get, lambda e: "fixture")
            self.assertEqual(q.ack_target(), 1)
            with self.assertRaises(PermissionError):
                q.flush_ack(c)
            c.ack.assert_not_called()
        with self.assertRaises(ValueError), self.open():
            pass
        live = self.path.with_name("live.db")
        with inbox(live, "test/worker", consumer="worker"):
            pass
        with self.assertRaises(ValueError), inbox(live, "test/worker", consumer="worker", shadow=True):
            pass

    def test_reissue_with_regenerated_timestamps(self):
        first = dict(event(1), created_at=100.0, ref="x")
        c = client(first)
        with self.open() as q:
            q.receive(c)
            q.finish("job-1", "returned", "r")
            q.receive(page(c, dict(first, seq=2, created_at=900.0, expires_at=4_100_000_000)))
            self.assertEqual(q.positions(), (2, 0))
            self.assertFalse(q.pending())
            self.assertEqual(q.flush_ack(c), 2)
            with self.assertRaises(ValueError):
                q.receive(page(c, dict(first, seq=3, ref="changed")))

    def test_process_limit_bounds_attempts(self):
        c = client(*(event(i) for i in range(1, 6)), event(6, 1))
        calls = []
        with self.open() as q:
            q.receive(c)
            def deliver(item):
                calls.append(item["seq"])
            self.assertEqual(q.process(lambda k: calls.append(k) and None, deliver, limit=3), 0)
            self.assertEqual(calls, ["job-1", 1, "job-2", 2, "job-3", 3])
            self.assertEqual(len(q.pending()), 6)

    def test_incomplete_read_retried(self):
        import http.client
        c = client(event(1))
        c.signals.side_effect = [http.client.IncompleteRead(b"{"), c.signals.return_value]
        with self.open() as q:
            self.assertEqual(q.on_wake(c, {}.get, lambda e: "r")["finished"], 1)
            self.assertEqual(c.signals.call_count, 2)

    def test_reopen_refuses_wrong_seat_before_cursor_write(self):
        store = Store(self.path.with_name("server.db"))
        worker = Principal("worker", frozenset({"subscribe"}), None)
        intruder = Principal("intruder", frozenset({"subscribe"}), None)
        for i in (1, 2):
            store.publish(dict(event_id=f"job-{i}", type="note.posted", to="worker", ref="fixture"))
        with self.open() as q:
            q.receive(seat_client(store, worker))
        with self.assertRaises(ValueError), inbox(self.path, "test/worker", consumer="intruder"):
            pass
        # First client of a new session is the wrong seat: the server refuses it.
        wrong = seat_client(store, intruder)
        with self.open() as q:
            q.finish("job-1", "returned", "r1")
            with self.assertRaises(Forbidden):
                q.receive(wrong)
            with self.assertRaises(Forbidden):
                q.flush_ack(wrong)
            self.assertEqual(q.positions(), (2, 0))
        self.assertEqual(store.cursors()["cursors"], [])
        with self.open() as q:
            self.assertEqual(q.flush_ack(seat_client(store, worker)), 1)
        self.assertEqual([(r["consumer"], r["seq"]) for r in store.cursors()["cursors"]], [("worker", 1)])

    def legacy(self, *, with_history, mode=None):
        db = sqlite3.connect(self.path)
        db.executescript("""
            CREATE TABLE cursor(id INTEGER PRIMARY KEY CHECK(id=1), stream TEXT, received INTEGER, acked INTEGER);
            CREATE TABLE spans(first INTEGER PRIMARY KEY, last INTEGER, event TEXT, proof TEXT);
            CREATE TABLE events(id TEXT PRIMARY KEY, payload TEXT, disposition TEXT, proof TEXT);
            INSERT INTO cursor VALUES (1,'test/worker',0,0);
        """)
        if mode:
            db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")
            db.execute("INSERT INTO meta VALUES ('mode',?)", (mode,))
        if with_history:
            db.execute("UPDATE cursor SET received=1")
            db.execute("INSERT INTO spans VALUES (1,1,'job-1',NULL)")
            db.execute("INSERT INTO events VALUES ('job-1',?,'returned','fixture')",
                       (json.dumps(event(1), sort_keys=True),))
        db.commit()
        db.close()

    def test_legacy_journal_requires_audited_adoption(self):
        self.legacy(with_history=True)
        for shadow in (False, True):
            with self.assertRaises(ValueError), inbox(self.path, "test/worker", consumer="worker", shadow=shadow):
                pass
        c = client(event(1))
        with inbox(self.path, "test/worker", consumer="worker", adopt_legacy=True) as q:
            self.assertEqual(q.positions(), (1, 0))
            audit = json.loads(q.db.execute("SELECT value FROM meta WHERE key='adopted_legacy'").fetchone()[0])
            self.assertEqual((audit["mode"], audit["consumer"]), ("live", "worker"))
            self.assertEqual(q.flush_ack(c), 1)
        with self.open():
            pass
        with self.assertRaises(ValueError), inbox(self.path, "test/worker", consumer="worker", shadow=True):
            pass

    def test_mode_marker_without_consumer_is_legacy(self):
        self.legacy(with_history=True, mode="live")
        with self.assertRaises(ValueError), self.open():
            pass

    def test_empty_legacy_initializes(self):
        self.legacy(with_history=False)
        with inbox(self.path, "test/worker", consumer="worker", shadow=True) as q:
            self.assertEqual(q.positions(), (0, 0))
            self.assertIsNone(q.db.execute("SELECT 1 FROM meta WHERE key='adopted_legacy'").fetchone())
        with self.assertRaises(ValueError), self.open():
            pass

    def test_round_robin_reaches_later_items(self):
        c = client(event(1), event(2), event(3, 1))
        seen = []
        def deliver(item):
            seen.append(item["seq"])
            return None if item["seq"] == 1 else "r"
        with self.open() as q:
            q.receive(c)
            self.assertEqual(q.process({}.get, deliver, limit=1), 0)
        with self.open() as q:
            self.assertEqual(q.process({}.get, deliver, limit=1), 1)
            self.assertEqual(q.process({}.get, deliver, limit=1), 0)  # expired head-later item: no deliver
            self.assertEqual(q.process({}.get, deliver, limit=1), 0)
            self.assertEqual(seen, [1, 2, 1])
            self.assertEqual(q.ack_target(), 0)
            q.finish("job-3", "superseded", "expired-audit")
            self.assertEqual(q.process({"job-1": "r1"}.get, self.fail, limit=1), 1)
            self.assertEqual(q.ack_target(), 3)

    def test_raising_callback_does_not_pin_rotation(self):
        c = client(event(1), event(2))
        with self.open() as q:
            q.receive(c)
            with self.assertRaises(RuntimeError):
                q.process({}.get, lambda e: (_ for _ in ()).throw(RuntimeError()), limit=1)
            self.assertEqual(q.process({}.get, lambda e: "r" if e["seq"] == 2 else self.fail(), limit=1), 1)
