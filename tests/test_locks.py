import concurrent.futures
import tempfile
import unittest
from pathlib import Path

from agentinfra import locks as lk
from agentinfra.store import Conflict, Forbidden, Principal, Store

def seat(name):
    return Principal(name, frozenset({"lock"}), None)

class LockTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(Path(tempfile.mkdtemp()) / "db.sqlite")

    def test_concurrent_exactly_one_wins(self):
        def go(i):
            return self.store.lock_acquire(
                {"target": "bot-workspace#85", "action": "確認"}, seat("ext:hello"))["acquired"]
        with concurrent.futures.ThreadPoolExecutor(20) as ex:
            results = list(ex.map(go, range(20)))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 19)

    def test_alias_collapses_with_repo(self):
        a = self.store.lock_acquire({"target": "bot-workspace#85", "action": "確認"}, seat("ext:hello"))
        b = self.store.lock_acquire({"target": "PR85", "action": "verify", "repo": "bot-workspace"}, seat("ext:dot"))
        self.assertTrue(a["acquired"]); self.assertFalse(b["acquired"])
        self.assertEqual(lk.canonical_target("PR #85", "bot-workspace"), "bot-workspace#85")

    def test_parallel_actions_are_distinct_keys(self):
        self.assertTrue(self.store.lock_acquire({"target": "edge-lab#32", "action": "修正"}, seat("muse"))["acquired"])
        self.assertTrue(self.store.lock_acquire({"target": "edge-lab#32", "action": "確認"}, seat("ext:grok"))["acquired"])

    def test_scope_distinguishes_ranges(self):
        self.assertTrue(self.store.lock_acquire(
            {"target": "a77", "action": "execute", "scope": "k=0-99"}, seat("muse"))["acquired"])
        self.assertTrue(self.store.lock_acquire(
            {"target": "a77", "action": "execute", "scope": "k=100-199"}, seat("ext:dot"))["acquired"])

    def test_no_ttl_only_reclaim_while_heartbeat_alive(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10, "grace_s": 0},
                                    seat("ext:hello"), now=1000.0)
        # Heartbeat at 1009 extends expiry to 1019; at 1015 TTL from acquire passed but holder alive.
        self.store.lock_heartbeat({"target": "t#1", "action": "verify",
                                   "attempt_id": a["attempt_id"], "fencing": a["fencing"],
                                   "state": "waiting"}, seat("ext:hello"), now=1009.0)
        b = self.store.lock_acquire({"target": "t#1", "action": "verify", "grace_s": 0},
                                    seat("ext:dot"), now=1015.0)
        self.assertFalse(b["acquired"])

    def test_reclaim_after_expiry_plus_grace_and_fencing_increases(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10, "grace_s": 100},
                                    seat("ext:hello"), now=1000.0)
        early = self.store.lock_acquire({"target": "t#1", "action": "verify", "grace_s": 100},
                                        seat("ext:dot"), now=1050.0)
        self.assertFalse(early["acquired"])
        b = self.store.lock_acquire({"target": "t#1", "action": "verify", "grace_s": 100},
                                    seat("ext:dot"), now=1111.0)
        self.assertTrue(b["acquired"])
        self.assertGreater(b["fencing"], a["fencing"])
        # Old holder can no longer release or heartbeat.
        with self.assertRaises(Conflict):
            self.store.lock_release({"target": "t#1", "action": "verify",
                                     "attempt_id": a["attempt_id"], "fencing": a["fencing"]},
                                    seat("ext:hello"), now=1112.0)

    def test_other_seat_cannot_release(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:hello"))
        with self.assertRaises(Conflict):
            self.store.lock_release({"target": "t#1", "action": "verify",
                                     "attempt_id": a["attempt_id"], "fencing": a["fencing"]}, seat("ext:dot"))
        out = self.store.lock_release({"target": "t#1", "action": "verify",
                                       "attempt_id": a["attempt_id"], "fencing": a["fencing"]}, seat("ext:hello"))
        self.assertTrue(out["released"])
        # Fencing survives release: next acquire is higher.
        b = self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:dot"))
        self.assertGreater(b["fencing"], a["fencing"])

    def test_check_never_exposes_attempt_and_flags_forgotten(self):
        self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10},
                                seat("ext:hello"), now=1000.0)
        out = self.store.lock_check({"target": "t#1", "action": "verify"}, seat("ext:dot"), now=2000.0)
        self.assertTrue(out["held"]); self.assertTrue(out["forgotten_release_candidate"])
        self.assertNotIn("attempt_id", out)

    def test_events_are_append_only_and_countable(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:hello"))
        self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:dot"))
        self.store.lock_release({"target": "t#1", "action": "verify",
                                 "attempt_id": a["attempt_id"], "fencing": a["fencing"]}, seat("ext:hello"))
        events = self.store.lock_events({"target": "t#1", "action": "verify"}, seat("ext:hello"))["events"]
        self.assertEqual([e["event"] for e in events], ["acquired", "rejected", "released"])

    def test_direct_seats_conservative(self):
        self.assertTrue(lk.direct_eligible("ext:hello"))
        for name in ("Codex", "Claude Code", "Gemini", "あわい", "Grok管理"):
            self.assertFalse(lk.direct_eligible(name))

if __name__ == "__main__":
    unittest.main()

class LockIdempotencyTest(unittest.TestCase):
    def test_request_id_retry_returns_same_attempt(self):
        store = Store(Path(tempfile.mkdtemp()) / "db.sqlite")
        body = {"target": "t#1", "action": "verify", "request_id": "req-1"}
        a = store.lock_acquire(body, seat("ext:hello"))
        b = store.lock_acquire(body, seat("ext:hello"))
        self.assertTrue(b["acquired"]); self.assertTrue(b["duplicate"])
        self.assertEqual(a["attempt_id"], b["attempt_id"])
        with self.assertRaises(Conflict):
            store.lock_acquire(body, seat("ext:dot"))


class CodexCounterexamples20261226(unittest.TestCase):
    """Regressions for the 6 HIGH Codex counterexamples on 7142d52."""
    def setUp(self):
        self.store = Store(Path(tempfile.mkdtemp()) / "db.sqlite")

    def test_contender_cannot_shrink_grace(self):
        self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10, "grace_s": 3600},
                                seat("ext:hello"), now=1000.0)
        b = self.store.lock_acquire({"target": "t#1", "action": "verify", "grace_s": 0},
                                    seat("ext:dot"), now=1011.0)
        self.assertFalse(b["acquired"])

    def test_pr_hash_alias_collapses(self):
        self.assertEqual(lk.canonical_target("PR#85", "foo"), "foo#85")
        self.assertEqual(lk.canonical_target("PR #85", "foo"), "foo#85")
        a = self.store.lock_acquire({"target": "PR#85", "action": "verify", "repo": "foo"}, seat("ext:hello"))
        b = self.store.lock_acquire({"target": "PR #85", "action": "verify", "repo": "foo"}, seat("ext:dot"))
        self.assertTrue(a["acquired"]); self.assertFalse(b["acquired"])

    def test_delayed_retry_after_release_does_not_resurrect(self):
        body = {"target": "t#1", "action": "verify", "request_id": "r1"}
        a = self.store.lock_acquire(body, seat("ext:hello"))
        self.store.lock_release({"target": "t#1", "action": "verify",
                                 "attempt_id": a["attempt_id"], "fencing": a["fencing"]}, seat("ext:hello"))
        with self.assertRaises(Conflict):
            self.store.lock_acquire(body, seat("ext:hello"))

    def test_request_id_unique_across_keys_and_seats(self):
        self.store.lock_acquire({"target": "x#1", "action": "verify", "request_id": "r1"}, seat("ext:hello"))
        with self.assertRaises(Conflict):
            self.store.lock_acquire({"target": "y#2", "action": "verify", "request_id": "r1"}, seat("ext:dot"))
        with self.assertRaises(Conflict):
            self.store.lock_acquire({"target": "y#2", "action": "verify", "request_id": "r1"}, seat("ext:hello"))

    def test_direct_eligibility_enforced(self):
        for name in ("ext:unlisted", "Codex", "あわい"):
            with self.assertRaises(Forbidden):
                self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat(name))

    def test_worker_spoof_rejected_and_events_paginated(self):
        with self.assertRaises(ValueError):
            self.store.lock_acquire({"target": "t#1", "action": "verify", "worker": "ext:dot"},
                                    seat("ext:hello"))
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "worker": "Codex"},
                                    seat("muse"))
        self.assertTrue(a["acquired"])
        page = self.store.lock_events({"target": "t#1", "action": "verify", "limit": 1}, seat("muse"))
        self.assertEqual(len(page["events"]), 1); self.assertIn("next_after", page)
