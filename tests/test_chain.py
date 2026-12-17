import os
import sqlite3
import stat
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

from agentinfra import signals as sg
from agentinfra.chain import (ChainBudgetExceeded, ChainDepthExceeded, ChainLedger, ChainParentGone,
                              build_next, next_event_id)
from agentinfra.inbox import inbox
from agentinfra.store import Principal, Store

ME, NEXT = "claude", "codex"
RECEIPT = "repo:agent-infrastructure@abc123/receipts/job-1"


def parent(eid="job-1", to=ME, depth=0):
    p = dict(event_id=eid, type="review.requested", to=to)
    if depth is not None:
        p["depth"] = depth
    return p


def ok_client():
    c = Mock()
    c.publish.side_effect = lambda **kw: dict(event_id=kw["event_id"], seq=7, duplicate=False, expires_at=9e9)
    return c


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class StoreClient:
    """In-process client for one seat; the real store enforces depth, idempotency and visibility."""

    def __init__(self, store, name):
        self.store, self.p = store, Principal(name, frozenset({"signal", "subscribe"}), None)

    def publish(self, **kw):
        if "from_" in kw:  # mirror Client.publish: from_ is the wire field "from"
            kw["from"] = kw.pop("from_")
        return self.store.publish(kw, self.p)

    def signals(self, **kw):
        return self.store.signals({k: v for k, v in kw.items() if v is not None}, self.p)


class ChainTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.path = self.root / "chain.db"
        self.clock = Clock()

    def ledger(self, seat=ME, **kw):
        return ChainLedger(self.path, seat, clock=self.clock, **kw)

    def rows(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT * FROM chain").fetchall()

    def test_publishes_exactly_one_with_chain_fields(self):
        c = ok_client()
        with self.ledger() as led:
            out = led.publish_next(c, parent(), RECEIPT, NEXT, "review the receipt")
        c.publish.assert_called_once()
        kw = c.publish.call_args.kwargs
        self.assertEqual(kw, dict(from_=ME, event_id=next_event_id("job-1", NEXT, RECEIPT),
                                  type="review.requested", ref=RECEIPT, to=NEXT, caused_by="job-1",
                                  requested_action="review the receipt"))
        self.assertEqual(out["seq"], 7)
        self.assertRegex(kw["event_id"], r"^chain-[0-9a-f]{32}$")
        self.assertEqual(next_event_id("job-1", NEXT, RECEIPT), kw["event_id"])
        self.assertNotEqual(next_event_id("job-1", "gemini", RECEIPT), kw["event_id"])
        self.assertNotEqual(next_event_id("job-1", NEXT, RECEIPT + "x"), kw["event_id"])
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_duplicate_call_replays_without_publish(self):
        c = ok_client()
        with self.ledger() as led:
            first = led.publish_next(c, parent(), RECEIPT, NEXT, "review")
        with self.ledger() as led:  # survives reopen
            again = led.publish_next(c, parent(), RECEIPT, NEXT, "review")
        self.assertEqual(c.publish.call_count, 1)
        self.assertEqual((again["event_id"], again["seq"]), (first["event_id"], first["seq"]))
        self.assertTrue(again["replayed"])

    def test_crash_retry_reuses_event_id_and_server_dedups(self):
        store = Store(self.root / "infra.db")
        muse, me = StoreClient(store, "muse"), StoreClient(store, ME)
        muse.publish(event_id="job-1", type="review.requested", ref="r", to=ME, requested_action="do it")
        got = me.signals(after=0)["signals"][0]
        self.assertEqual(got["depth"], 0)

        flaky = Mock(wraps=me)
        def lost_reply(**kw):
            me.publish(**kw)  # reached the server, reply lost
            raise TimeoutError
        flaky.publish.side_effect = lost_reply
        with self.ledger() as led:
            with self.assertRaises(TimeoutError):
                led.publish_next(flaky, got, RECEIPT, NEXT, "review")
            key = next_event_id("job-1", NEXT, RECEIPT)
            self.assertEqual(led.state(key), {"state": "pending", "seq": None})
            out = led.publish_next(me, got, RECEIPT, NEXT, "review")
        self.assertEqual(out["event_id"], key)
        self.assertTrue(out["duplicate"])
        sent = [s for s in store.signals({"after": 0})["signals"] if s["event_id"] == key]
        self.assertEqual(len(sent), 1)
        self.assertEqual((sent[0]["caused_by"], sent[0]["depth"], sent[0]["to"]), ("job-1", 1, NEXT))

    def test_store_depth_cap_is_final_guard_for_depthless_parent(self):
        store = Store(self.root / "infra.db")
        me = StoreClient(store, ME)
        me.publish(event_id="c0", type="note.posted", ref="r", to=NEXT)
        for i in range(1, 4):
            me.publish(event_id=f"c{i}", type="note.posted", ref="r", to=NEXT, caused_by=f"c{i-1}")
        self.assertEqual(store.signals({"after": 0})["signals"][-1]["depth"], 3)
        legacy = parent("c3", to=ME, depth=None)  # old payload without depth: delegated to the server
        with self.ledger() as led:
            with self.assertRaises(ChainDepthExceeded):
                led.publish_next(me, legacy, RECEIPT, NEXT, "review")
            # The explicit argument catches it locally.
            with self.assertRaisesRegex(ValueError, "depth"):
                led.publish_next(me, legacy, RECEIPT, NEXT, "review", parent_depth=3)

    def test_depth_guard(self):
        build_next(ME, parent(depth=2), RECEIPT, NEXT, "a")
        build_next(ME, parent(depth=None), RECEIPT, NEXT, "a", parent_depth=2)
        build_next(ME, parent(depth=None), RECEIPT, NEXT, "a")  # unknown: server decides
        for p, extra in ((parent(depth=sg.MAX_DEPTH), {}), (parent(depth=None), dict(parent_depth=3)),
                         (parent(depth=True), {}), (parent(depth=-1), {}), (parent(depth="1"), {}),
                         (parent(depth=1), dict(parent_depth=2))):
            with self.subTest(p=p, extra=extra), self.assertRaises(ValueError):
                build_next(ME, p, RECEIPT, NEXT, "a", **extra)

    def test_refuses_bad_targets_and_types(self):
        cases = [
            dict(next_seat=ME),                       # self-loop
            dict(next_seat=[NEXT]), dict(next_seat=(NEXT,)), dict(next_seat="all"),
            dict(next_seat="topic:ops"), dict(next_seat="a,b"),
            dict(type="note.posted"), dict(type="job.done"), dict(type="bundle.accepted"), dict(type="nope"),
            dict(receipt_ref=None), dict(receipt_ref=""), dict(receipt_ref="  "), dict(receipt_ref=5),
            dict(receipt_ref="x" * 513), dict(receipt_ref="a\nb"),
            dict(next_seat=None), dict(next_seat=""),
            dict(action=None), dict(action=""), dict(action="x" * (sg.MAX_ACTION + 1)), dict(action="a\nb"),
            dict(summary="x" * (sg.MAX_SUMMARY + 1)), dict(summary=3),
            dict(context_ref="x" * (sg.MAX_CONTEXT_REF + 1)), dict(deadline="x" * (sg.MAX_DEADLINE + 1)),
            dict(parent="job-1"), dict(parent={"to": ME}), dict(parent=parent(to=NEXT)),
            dict(parent=parent(to=["gemini", "topic:ops"])), dict(parent=parent(to="topic:ops")),
        ]
        c = ok_client()
        with self.ledger() as led:
            for case in cases:
                args = dict(parent=parent(), receipt_ref=RECEIPT, next_seat=NEXT, action="review")
                args.update(case)
                with self.subTest(case=case), self.assertRaises(ValueError):
                    led.publish_next(c, args.pop("parent"), args.pop("receipt_ref"), args.pop("next_seat"),
                                     args.pop("action"), **args)
            for i, to in enumerate((None, "all", [ME, "gemini"])):  # addressed to this seat
                led.publish_next(c, parent(f"p{i}", to=to), RECEIPT, NEXT, "review")
        self.assertEqual(c.publish.call_count, 3)
        self.assertEqual(len(self.rows()), 3)

    def test_tripwire_rejects_without_echo(self):
        secret = "ghp_" + "A" * 36
        c = ok_client()
        with self.ledger() as led:
            for case in (dict(receipt_ref=secret), dict(action="token " + secret), dict(summary=secret),
                         dict(context_ref=secret)):
                args = dict(receipt_ref=RECEIPT, action="review")
                args.update(case)
                with self.subTest(case=list(case)), self.assertRaises(ValueError) as cm:
                    led.publish_next(c, parent(), args.pop("receipt_ref"), NEXT, args.pop("action"), **args)
                self.assertNotIn(secret, str(cm.exception))
        c.publish.assert_not_called()
        self.assertEqual(self.rows(), [])

    def test_budget_cap_retry_and_recovery(self):
        c = ok_client()
        with self.ledger(max_per_hour=2) as led:
            led.publish_next(c, parent("p1"), RECEIPT, NEXT, "a")
            c.publish.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                led.publish_next(c, parent("p2"), RECEIPT, NEXT, "a")  # pending reservation counts
            with self.assertRaises(ChainBudgetExceeded):
                led.publish_next(c, parent("p3"), RECEIPT, NEXT, "a")
            calls = c.publish.call_count
            c.publish.side_effect = lambda **kw: dict(event_id=kw["event_id"], seq=8, duplicate=True)
            self.assertEqual(led.publish_next(c, parent("p2"), RECEIPT, NEXT, "a")["seq"], 8)  # retry is free
            self.assertTrue(led.publish_next(c, parent("p1"), RECEIPT, NEXT, "a")["replayed"])
            self.assertEqual(c.publish.call_count, calls + 1)
            self.clock.t += 3601
            led.publish_next(c, parent("p3"), RECEIPT, NEXT, "a")
        self.assertEqual(len(self.rows()), 3)

    def test_same_id_different_payload_is_refused(self):
        c = ok_client()
        with self.ledger() as led:
            led.publish_next(c, parent(), RECEIPT, NEXT, "review")
            with self.assertRaisesRegex(ValueError, "different content"):
                led.publish_next(c, parent(), RECEIPT, NEXT, "merge it")
        self.assertEqual(c.publish.call_count, 1)

    def test_bad_reply_stays_pending(self):
        c = Mock()
        c.publish.return_value = {"event_id": "other", "seq": 1}
        with self.ledger() as led:
            with self.assertRaises(ValueError):
                led.publish_next(c, parent(), RECEIPT, NEXT, "review")
            self.assertEqual(led.state(next_event_id("job-1", NEXT, RECEIPT))["state"], "pending")

    def test_ledger_keeps_no_text_and_binds_seat(self):
        c = ok_client()
        with self.ledger() as led:
            led.publish_next(c, parent(), RECEIPT, NEXT, "unique-action-text", summary="unique-summary")
            with self.assertRaises(BlockingIOError):
                self.ledger().__enter__()
        raw = self.path.read_bytes()
        for text in (RECEIPT, b"unique-action-text", b"unique-summary"):
            self.assertNotIn(text if isinstance(text, bytes) else text.encode(), raw)
        with self.assertRaisesRegex(ValueError, "different seat"):
            with self.ledger(seat="gemini"):
                pass
        with self.assertRaises(ValueError):
            ChainLedger(self.path, ME, max_per_hour=0)


    def test_one_chain_per_parent_no_fanout_by_varying_next_or_receipt(self):
        c = ok_client()
        with self.ledger() as led:
            led.publish_next(c, parent(), RECEIPT, NEXT, "review")
            with self.assertRaisesRegex(ValueError, "already chained"):
                led.publish_next(c, parent(), RECEIPT, "gemini", "review")
            with self.assertRaisesRegex(ValueError, "already chained"):
                led.publish_next(c, parent(), RECEIPT + "/v2", NEXT, "review")
        self.assertEqual(c.publish.call_count, 1)

    def test_stale_pending_is_not_resent(self):
        c = Mock()
        c.publish.side_effect = TimeoutError
        with self.ledger() as led:
            with self.assertRaises(TimeoutError):
                led.publish_next(c, parent(), RECEIPT, NEXT, "review")
            self.clock.t += 3 * 86400 + 1
            with self.assertRaisesRegex(ValueError, "stale pending"):
                led.publish_next(ok_client(), parent(), RECEIPT, NEXT, "review")
        self.assertEqual(c.publish.call_count, 1)

    def test_seat_client_mismatch_refused_by_server(self):
        store = Store(self.root / "infra.db")
        muse, me, other = StoreClient(store, "muse"), StoreClient(store, ME), StoreClient(store, NEXT)
        muse.publish(event_id="job-1", type="review.requested", ref="r", to=ME, requested_action="do it")
        got = me.signals(after=0)["signals"][0]
        with self.ledger() as led:  # ledger seat is ME, client authenticated as NEXT
            with self.assertRaises(Exception):
                led.publish_next(other, got, RECEIPT, NEXT, "review")

    def test_bad_type_and_deadline_are_value_errors(self):
        with self.assertRaises(ValueError):
            build_next(ME, parent(), RECEIPT, NEXT, "review", type=[])
        with self.assertRaises(ValueError):
            build_next(ME, parent(), RECEIPT, NEXT, "review", deadline="tomorrow")
        with self.assertRaises(ValueError):
            build_next(ME, parent(), RECEIPT, NEXT, "review", deadline="2026-12-20T00:00:00")
        with self.assertRaises(ChainDepthExceeded):
            build_next(ME, parent(depth=3), RECEIPT, NEXT, "review")

    def test_parent_gone_is_terminal_type(self):
        class Gone(Exception):
            status = 400
        c = Mock()
        c.publish.side_effect = Gone("unknown caused_by")
        with self.ledger() as led:
            with self.assertRaises(ChainParentGone):
                led.publish_next(c, parent(), RECEIPT, NEXT, "review")

    def test_suffix_family_is_self_loop(self):
        with self.assertRaisesRegex(ValueError, "self-loop"):
            build_next("claude:x", parent(to="claude:x"), RECEIPT, "claude", "review")
        with self.assertRaisesRegex(ValueError, "self-loop"):
            build_next(ME, parent(), RECEIPT, ME + ":x", "review")
        with self.assertRaisesRegex(ValueError, "self-loop"):
            build_next("claude:a", parent(to="claude:a"), RECEIPT, "claude:b", "review")
        # ext:<client> seats are delegated exactly; ext-to-ext is a real hand-off.
        build_next("ext:dot", parent(to="ext:dot"), RECEIPT, "ext:grok", "review")


class InboxChainTests(unittest.TestCase):
    """The documented pattern: chain on both lookup and deliver paths, ACK separately."""

    def test_crash_after_receipt_still_chains_once(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            store = Store(root / "infra.db")
            muse, me = StoreClient(store, "muse"), StoreClient(store, ME)
            muse.publish(event_id="job-1", type="review.requested", ref="r", to=ME, requested_action="do it")
            receipts = {}

            def run(crash):
                with inbox(root / "j.db", "s", consumer=ME) as journal, \
                        ChainLedger(root / "c.db", ME, clock=Clock()) as chain:
                    def chained(signal, receipt):
                        if receipt is not None:
                            if crash:
                                raise TimeoutError  # receipt written, chain not yet sent
                            chain.publish_next(me, signal, receipt, NEXT, "review")
                        return receipt

                    def lookup(key):
                        return chained(next(s for s in journal.pending() if s["event_id"] == key), receipts.get(key))

                    def deliver(signal):
                        receipts[signal["event_id"]] = RECEIPT
                        return chained(signal, RECEIPT)

                    return journal.on_wake(me, lookup, deliver)

            with self.assertRaises(TimeoutError):
                run(crash=True)
            self.assertEqual(run(crash=False)["finished"], 1)
            run(crash=False)
            sent = [s for s in store.signals({"after": 0})["signals"] if s["caused_by"] == "job-1"]
            self.assertEqual(len(sent), 1)
            self.assertEqual((sent[0]["to"], sent[0]["ref"], sent[0]["depth"]), (NEXT, RECEIPT, 1))


class InboxDepthCompatTests(unittest.TestCase):

    def test_payload_stored_without_depth_matches_refetch_with_depth(self):
        with tempfile.TemporaryDirectory() as root:
            item = dict(seq=1, event_id="job-1", expires_at=4_000_000_000, type="review.requested")
            c = Mock()
            c.signals.return_value = dict(signals=[item], next_after=1)
            with inbox(Path(root) / "i.db", "s", consumer="w") as q:
                q.receive(c)
            c.signals.return_value = dict(signals=[dict(item, seq=2, depth=1)], next_after=2)
            with inbox(Path(root) / "i.db", "s", consumer="w") as q:
                q.receive(c)
                self.assertEqual(q.pending(), [item])


if __name__ == "__main__":
    unittest.main()
