import concurrent.futures
import tempfile
import unittest
from pathlib import Path

from agentinfra import locks as lk
from agentinfra.store import Conflict, Forbidden, Principal, Store

def seat(name):
    return Principal(name, frozenset({"lock"}), None)

# Synthetic registry for tests only: production defaults to measured seats
# (muse) plus deployment configuration, never this list.
TEST_REGISTRY = frozenset({"muse", "ext:hello", "ext:dot", "ext:grok"})

def make_store():
    return Store(Path(tempfile.mkdtemp()) / "db.sqlite", direct_seats=TEST_REGISTRY)

class LockTest(unittest.TestCase):
    def setUp(self):
        self.store = make_store()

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
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10},
                                    seat("ext:hello"), now=1000.0)
        # Heartbeat at 1009 extends expiry to 1019; at 1015 TTL from acquire passed but holder alive.
        self.store.lock_heartbeat({"target": "t#1", "action": "verify",
                                   "attempt_id": a["attempt_id"], "fencing": a["fencing"],
                                   "state": "waiting"}, seat("ext:hello"), now=1009.0)
        b = self.store.lock_acquire({"target": "t#1", "action": "verify"},
                                    seat("ext:dot"), now=1015.0)
        self.assertFalse(b["acquired"])

    def test_reclaim_after_expiry_plus_grace_and_fencing_increases(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10},
                                    seat("ext:hello"), now=1000.0)
        early = self.store.lock_acquire({"target": "t#1", "action": "verify"},
                                        seat("ext:dot"), now=1050.0)
        self.assertFalse(early["acquired"])
        # Server-fixed grace is 3600s past the 1010 expiry.
        b = self.store.lock_acquire({"target": "t#1", "action": "verify"},
                                    seat("ext:dot"), now=4611.0)
        self.assertTrue(b["acquired"])
        self.assertGreater(b["fencing"], a["fencing"])
        # Old holder can no longer release or heartbeat.
        with self.assertRaises(Conflict):
            self.store.lock_release({"target": "t#1", "action": "verify",
                                     "attempt_id": a["attempt_id"], "fencing": a["fencing"]},
                                    seat("ext:hello"), now=4612.0)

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
        self.assertTrue(out["held"]); self.assertFalse(out["forgotten_release_candidate"])
        out = self.store.lock_check({"target": "t#1", "action": "verify"}, seat("ext:dot"), now=5000.0)
        self.assertTrue(out["forgotten_release_candidate"])
        self.assertNotIn("attempt_id", out)

    def test_events_are_append_only_and_countable(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:hello"))
        self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:dot"))
        self.store.lock_release({"target": "t#1", "action": "verify",
                                 "attempt_id": a["attempt_id"], "fencing": a["fencing"]}, seat("ext:hello"))
        events = self.store.lock_events({"target": "t#1", "action": "verify"}, seat("ext:hello"))["events"]
        self.assertEqual([e["event"] for e in events], ["acquired", "rejected", "released"])

    def test_direct_seats_conservative(self):
        # Built-in registry is measured seats only (G5); external seats join
        # via deployment configuration after their round-trip measurement.
        self.assertEqual(lk.DIRECT_SEATS, frozenset({"muse"}))
        for name in ("ext:hello", "ext:dot", "ext:grok", "Codex", "Claude Code",
                     "Gemini", "あわい", "Grok管理"):
            self.assertFalse(lk.direct_eligible(name), name)

if __name__ == "__main__":
    unittest.main()

class LockIdempotencyTest(unittest.TestCase):
    def test_request_id_retry_returns_same_attempt(self):
        store = make_store()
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
        self.store = make_store()

    def test_contender_cannot_shrink_grace(self):
        self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10},
                                seat("ext:hello"), now=1000.0)
        # grace_s is not client input at all (G1): neither side can set it.
        with self.assertRaises(ValueError):
            self.store.lock_acquire({"target": "t#1", "action": "verify", "grace_s": 0},
                                    seat("ext:dot"), now=1011.0)
        b = self.store.lock_acquire({"target": "t#1", "action": "verify"},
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


class AwaiG1G6Counterexamples20261226(unittest.TestCase):
    """Regressions for あわい G1-G6 on 7142d52 (869fc72 left them open)."""
    def setUp(self):
        self.store = make_store()

    def test_g1_holder_cannot_zero_grace_and_no_revival_past_grace(self):
        with self.assertRaises(ValueError):
            self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10,
                                     "grace_s": 0}, seat("ext:hello"), now=1000.0)
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10},
                                    seat("ext:hello"), now=1000.0)
        # Heartbeat inside grace revives; past expiry+grace it is refused
        # even though nobody has reclaimed yet.
        self.store.lock_heartbeat({"target": "t#1", "action": "verify",
                                   "attempt_id": a["attempt_id"], "fencing": a["fencing"],
                                   "state": "waiting"}, seat("ext:hello"), now=2000.0)
        out = self.store.lock_check({"target": "t#1", "action": "verify"},
                                    seat("ext:dot"), now=2001.0)
        self.assertEqual(out["wait_state"], "waiting")
        b = self.store.lock_acquire({"target": "u#1", "action": "verify", "ttl_s": 10},
                                    seat("ext:hello"), now=1000.0)
        with self.assertRaises(Conflict):
            self.store.lock_heartbeat({"target": "u#1", "action": "verify",
                                       "attempt_id": b["attempt_id"], "fencing": b["fencing"]},
                                      seat("ext:hello"), now=99999.0)

    def test_g2_duplicate_window_and_binding(self):
        body = {"target": "t#1", "action": "verify", "ttl_s": 1000, "request_id": "r1"}
        a = self.store.lock_acquire(body, seat("ext:hello"), now=1000.0)
        early = self.store.lock_acquire(body, seat("ext:hello"), now=999.0)
        self.assertFalse(early["acquired"])
        dup = self.store.lock_acquire(body, seat("ext:hello"), now=1100.0)
        self.assertTrue(dup["duplicate"]); self.assertEqual(dup["attempt_id"], a["attempt_id"])
        # worker / ttl differences are conflicts, not silent duplicates.
        for changed in (dict(body, worker="Codex"), dict(body, ttl_s=2000)):
            with self.assertRaises(Conflict):
                self.store.lock_acquire(changed, seat("ext:hello"), now=1100.0)
        # Past expiry the same retry is not handed back as held; it goes
        # through the normal decision (still inside grace: rejected).
        late = self.store.lock_acquire(body, seat("ext:hello"), now=2001.0)
        self.assertFalse(late["acquired"]); self.assertNotIn("attempt_id", late)
        # Past expiry+grace the normal decision reclaims with a new attempt.
        again = self.store.lock_acquire(body, seat("ext:hello"), now=6000.0)
        self.assertTrue(again["acquired"])
        self.assertNotEqual(again["attempt_id"], a["attempt_id"])
        self.assertGreater(again["fencing"], a["fencing"])

    def test_g3_canonical_closure(self):
        forms = ["bot-workspace#85", "Mizumawari/bot-workspace#85",
                 "bot-workspace # 85", "bot-workspace.git#85", "bot-workspace.GIT#85",
                 "https://github.com/Mizumawari/bot-workspace/pull/85",
                 "https://github.com/Mizumawari/bot-workspace/issues/85/"]
        self.assertEqual({lk.canonical_target(f) for f in forms}, {"bot-workspace#85"})
        self.assertEqual(lk.canonical_target("PR85", "Mizumawari/bot-workspace"),
                         "bot-workspace#85")
        for bad in ("PR85", "#85", "foo/bar/baz", "https://example.com/x#1",
                    "bot-workspace#85 extra"):
            with self.assertRaises(ValueError, msg=bad):
                lk.canonical_target(bad)
        with self.assertRaises(ValueError):
            lk.canonical_target("bot-workspace#85", "edge-lab")
        # Action synonyms collapse; unknown actions are refused.
        for alias in ("check", "review", "レビュー", "再確認", "確認"):
            self.assertEqual(lk.canonical_action(alias), "verify")
        with self.assertRaises(ValueError):
            lk.canonical_action("frobnicate")
        # Scope notation differences collapse; free text is refused.
        self.assertEqual(lk.canonical_scope("k=0-99"), lk.canonical_scope("k = 0 – 99"))
        self.assertEqual(lk.canonical_scope("k=0-99"), lk.canonical_scope("k:0-99"))
        with self.assertRaises(ValueError):
            lk.canonical_scope("some free text!")
        # End to end: alias forms contend for one lock.
        a = self.store.lock_acquire(
            {"target": "https://github.com/Mizumawari/bot-workspace/pull/85",
             "action": "review", "scope": "k = 0 – 99"}, seat("ext:hello"))
        b = self.store.lock_acquire(
            {"target": "Mizumawari/bot-workspace #85", "action": "再確認",
             "scope": "k:0-99"}, seat("ext:dot"))
        self.assertTrue(a["acquired"]); self.assertFalse(b["acquired"])

    def test_g4_strict_fencing_and_attempt_types(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:hello"))
        for fencing in (True, 1.0, "1", 0, -1):
            with self.assertRaises(ValueError, msg=repr(fencing)):
                self.store.lock_heartbeat({"target": "t#1", "action": "verify",
                                           "attempt_id": a["attempt_id"], "fencing": fencing},
                                          seat("ext:hello"))
        for attempt in ("あ" * 32, "A" * 32, "abc", 123):
            with self.assertRaises(ValueError, msg=repr(attempt)):
                self.store.lock_heartbeat({"target": "t#1", "action": "verify",
                                           "attempt_id": attempt, "fencing": a["fencing"]},
                                          seat("ext:hello"))

    def test_g5_registry_enforced_without_admin_bypass(self):
        from agentinfra.store import ADMIN
        with self.assertRaises(Forbidden):
            self.store.lock_acquire({"target": "t#1", "action": "verify"}, ADMIN)
        default = Store(Path(tempfile.mkdtemp()) / "db.sqlite", direct_seats=frozenset({"muse"}))
        with self.assertRaises(Forbidden):
            default.lock_acquire({"target": "t#1", "action": "verify"}, seat("ext:hello"))
        self.assertTrue(default.lock_acquire(
            {"target": "t#1", "action": "verify"}, seat("muse"))["acquired"])


class CodexRound2Counterexamples(unittest.TestCase):
    def setUp(self):
        self.store = make_store()

    def test_legacy_long_grace_does_not_extend_revival(self):
        a = self.store.lock_acquire({"target": "t#1", "action": "verify", "ttl_s": 10},
                                    seat("ext:hello"), now=1000.0)
        with self.store.tx() as db:
            db.execute("UPDATE work_locks SET grace=7200")
        with self.assertRaises(Conflict):
            self.store.lock_heartbeat({"target": "t#1", "action": "verify",
                                       "attempt_id": a["attempt_id"], "fencing": a["fencing"]},
                                      seat("ext:hello"), now=4611.0)
        # Reclaim is still conservatively delayed by the legacy grace.
        b = self.store.lock_acquire({"target": "t#1", "action": "verify"},
                                    seat("ext:dot"), now=4611.0)
        self.assertFalse(b["acquired"])

    def test_duplicate_at_expiry_boundary_rejected(self):
        body = {"target": "t#1", "action": "verify", "ttl_s": 10, "request_id": "r1"}
        self.store.lock_acquire(body, seat("ext:hello"), now=1000.0)
        out = self.store.lock_acquire(body, seat("ext:hello"), now=1010.0)
        self.assertFalse(out["acquired"])

    def test_canonical_idempotent_and_bare_number_rejected(self):
        for x in ("org/pr#1", "x.git.git#1", "bot-workspace#85",
                  "https://github.com/org/pr/pull/1"):
            c = lk.canonical_target(x)
            self.assertEqual(lk.canonical_target(c), c, x)
        for bad in ("85", "085"):
            with self.assertRaises(ValueError):
                lk.canonical_target(bad)
        self.assertFalse(lk.valid_attempt_id("a" * 32 + "\n"))


class CodexRound3Counterexamples(unittest.TestCase):
    def test_reserved_repo_hint_and_length_idempotent(self):
        for args in (("#1", "pr"), ("pr#1", "pr"), ("x" * 199 + "#1", None)):
            with self.assertRaises(ValueError, msg=str(args)):
                lk.canonical_target(*args)
        self.assertEqual(lk.canonical_target("org/pr#1"), "org/pr#1")


class CodexRound4Counterexamples(unittest.TestCase):
    def test_unicode_repo_rejected_not_mangled(self):
        for x in ("https://github.com/o/ı/pull/1", "https://github.com/o/İ/pull/1"):
            with self.assertRaises(ValueError, msg=x):
                lk.canonical_target(x)
