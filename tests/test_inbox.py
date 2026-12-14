import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from agentinfra.inbox import inbox
from agentinfra.store import Principal, Store


def event(n, expiry=4_000_000_000):
    return dict(seq=n, event_id=f"job-{n}", expires_at=expiry)


def client(*items, end=None):
    c = Mock()
    c.signals.return_value = dict(signals=list(items), next_after=items[-1]["seq"] if end is None else end)
    c.ack.side_effect = lambda n: {"seq": n}
    return c


class InboxTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "inbox.db"

    def open(self):
        return inbox(self.path, "test/worker")

    def test_pending_does_not_block_work_or_allow_ack(self):
        c = client(event(1), event(2), event(3))
        with self.open() as q:
            q.receive(c, wait=8)
            c.signals.assert_called_once_with(after=0, wait=8, limit=100)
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
        with self.assertRaises(ValueError), inbox(self.path, "other"):
            pass

    def test_collision_and_replay(self):
        with self.open() as q:
            q.receive(client(event(1)))
            q.finish("job-1", "returned", "r")
            q.receive(client(dict(event(1), seq=2)))
            self.assertFalse(q.pending())
            with self.assertRaises(ValueError):
                q.receive(client(dict(event(1), seq=3, ref="changed")))
            with self.assertRaises(ValueError):
                q.finish("job-1", "returned", "different")
            self.assertEqual(q.positions(), (2, 0))

    def test_real_store_filtered_page(self):
        store = Store(self.path.with_name("server.db"))
        seat = Principal("worker", frozenset({"subscribe"}), None)
        for i, target in enumerate(("worker", "other", "worker"), 1):
            store.publish(dict(event_id=f"job-{i}", type="note.posted", to=target, ref="fixture"))
        c = Mock()
        c.signals.side_effect = lambda **kw: store.signals(kw, seat)
        c.ack.side_effect = lambda n: store.ack({"seq": n}, seat)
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
            c.signals.assert_called_with(after=0, wait=0, limit=100)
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
