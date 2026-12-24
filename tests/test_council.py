import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from agentinfra.council import demo, step


class CouncilTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = temp.name + "/isolated.db"
        self.base = dict(meeting="m", packet="sha1")
        self.start = dict(self.base, seats=["a", "b"], seconds=60)
        self.a = dict(self.base, phase="initial", seat="a", ref="hidden")
        self.b = dict(self.a, seat="b", ref="second")
        self.now = 100
        self.send(self.start)

    def send(self, event):
        return step(self.db, event, clock=lambda: self.now)

    def test_demo_preserves_dissent(self):
        states = list(demo())
        self.assertEqual([s["phase"] for s in states],
                         ["initial"]*3 + ["challenge"]*3 + ["final"]*3 + ["closed"])
        self.assertNotIn("final", states[-2]["published"])
        self.assertEqual(states[-1]["published"]["final"]["gamma"]["decision"], "defer")

    def test_restart_barrier(self):
        self.send(self.a)
        status = self.send({"meeting": "m"})
        self.assertNotIn("hidden", json.dumps(status))
        self.assertEqual(status["pending"], ["b"])
        self.assertEqual(len(self.send(self.b)["published"]["initial"]), 2)

    def test_race(self):
        with ThreadPoolExecutor(2) as pool:
            states = list(pool.map(self.send, [self.a, self.b]))
        self.assertCountEqual([s["phase"] for s in states], ["initial", "challenge"])

    def test_retry_and_conflict(self):
        self.send(self.a)
        self.assertRaises(ValueError, self.send, dict(self.b, ref="hidden"))
        state = self.send(self.b)
        self.assertEqual(self.send(self.a), state)
        self.assertRaises(ValueError, self.send, dict(self.a, ref="changed"))

    def test_expiry_commits_on_rejection(self):
        self.send(self.a)
        self.now = 160
        self.assertRaises(ValueError, self.send, self.b)
        self.now = 101
        state = self.send({"meeting": "m"})
        self.assertEqual((state["phase"], state["interrupted"]), ("expired", "initial"))
        self.assertEqual(state["published"], {})
        self.assertEqual(state["pending"], ["b"])

    def test_invalid_input(self):
        for changes in [dict(seat="outsider"), dict(packet="stale"), dict(ref="https://x"),
                        dict(phase="final", decision="keep"), dict(execute=True)]:
            with self.assertRaises(ValueError):
                self.send(dict(self.a, **changes))
        self.assertEqual(self.send({"meeting": "m"})["pending"], ["a", "b"])

    def test_bounds(self):
        for changes in [dict(seconds=1801), dict(seconds=True), dict(seats=["a"]*2),
                        dict(seats=list("abcdef")), dict(seconds=0)]:
            self.assertRaises(ValueError, self.send, dict(self.start, meeting="new", **changes))
        self.assertRaises(ValueError, self.send, self.start)

    def test_challenge_and_closure(self):
        self.send(self.a)
        self.send(self.b)
        self.assertRaises(ValueError, self.send, dict(self.a, phase="challenge", reply_to="a", ref="c"))
        self.send(dict(self.a, phase="challenge", reply_to="b", ref="c"))
        self.send(dict(self.b, phase="challenge", reply_to="a", ref="d"))
        self.assertRaises(ValueError, self.send, dict(self.a, phase="final", ref="e", decision="approve"))
        self.send(dict(self.a, phase="final", ref="e", decision="withdraw"))
        last = dict(self.b, phase="final", ref="f", decision="defer")
        self.assertEqual(self.send(last)["phase"], "closed")
        self.assertEqual(self.send(last)["phase"], "closed")
        self.assertRaises(ValueError, self.send, dict(last, decision="revise"))

    def test_foreign_database(self):
        db = sqlite3.connect(self.db)
        db.execute("CREATE TABLE jobs (id TEXT)")
        db.close()
        self.assertRaises(ValueError, self.send, self.a)

    def test_db_file_owner_only(self):
        # repro: under umask 022 the rehearsal DB (hidden refs) was created 0644
        old = os.umask(0o022)
        try:
            db = os.path.dirname(self.db) + "/fresh.db"
            step(db, dict(self.start), clock=lambda: self.now)
        finally:
            os.umask(old)
        self.assertEqual(os.stat(db).st_mode & 0o777, 0o600)

    def test_retry_after_expiry_is_idempotent(self):
        # repro: a receipt stored before the deadline was answered "expired, input rejected" on retry
        self.send(self.a)
        self.now = 160
        state = self.send(self.a)
        self.assertEqual((state["phase"], state["pending"]), ("expired", ["b"]))
        for changed in [dict(self.a, ref="other"), self.b, dict(self.a, packet="stale")]:
            self.assertRaises(ValueError, self.send, changed)

    def test_matching_ref_is_an_oracle(self):
        # documented limitation for the trusted-chair model: a guessed hidden ref is
        # refused without consuming the slot, so callers must never be seats themselves
        self.send(self.a)
        self.assertRaisesRegex(ValueError, "receipt already used", self.send, dict(self.b, ref="hidden"))
        self.assertEqual(self.send({"meeting": "m"})["pending"], ["b"])
