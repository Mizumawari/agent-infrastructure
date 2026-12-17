import contextlib
import fcntl
import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from agentinfra import dot_wake as dw
from agentinfra.client import Client
from agentinfra.server import Server
from agentinfra.store import Principal, Store

SCHEMA = """
CREATE TABLE signals(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, type TEXT NOT NULL,
 sender TEXT NOT NULL, recipient TEXT, ref TEXT NOT NULL, expires_at REAL NOT NULL);
CREATE TABLE signal_targets(seq INTEGER NOT NULL, target TEXT NOT NULL, PRIMARY KEY(seq,target));
"""
DAY = datetime(2026, 12, 14, 12, 0, tzinfo=dw.JST).timestamp()      # 12:00 JST
NIGHT = datetime(2026, 12, 14, 23, 0, tzinfo=dw.JST).timestamp()    # 23:00 JST


class Recorder:
    def __init__(self, fail=False, duplicate=False, status=503):
        self.bodies, self.fail, self.duplicate, self.status = [], fail, duplicate, status

    def __call__(self, body):
        self.bodies.append(json.loads(json.dumps(body)))
        if self.fail:
            raise dw.PublishError(f"HTTP {self.status}: refused", self.status)
        return {"event_id": body["event_id"], "seq": 99, "duplicate": self.duplicate}


class DotWakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "infra.db")
        self.state = str(Path(self.tmp.name) / "state.json")
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            c.executescript(SCHEMA)

    def add(self, event_id, type="review.requested", sender="muse", to=("ext:dot",), expires=DAY + 86400, ref="repo:x#1"):
        """`to`: tuple of targets, or None for an omitted recipient."""
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            cur = c.execute("INSERT INTO signals(event_id,type,sender,recipient,ref,expires_at) VALUES(?,?,?,?,?,?)",
                            (event_id, type, sender, None if to is None else ",".join(to), ref, expires))
            c.executemany("INSERT INTO signal_targets(seq,target) VALUES(?,?)", [(cur.lastrowid, t) for t in to or ()])
            return cur.lastrowid

    def init(self, now=DAY):
        return dw.run(self.db, self.state, now=now, init_cursor=True)

    def state_data(self):
        with open(self.state, encoding="utf-8") as f:
            return json.load(f)

    def test_first_run_initialises_cursor_without_waking(self):
        self.add("old1")
        self.add("old2")
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual((code, rep["action"], rep["cursor"]), (0, "init", 2))
        self.assertEqual(pub.bodies, [])
        self.assertEqual(self.state_data()["cursor"], 2)
        self.add("new")
        code, rep = dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual(rep["action"], "woke")
        self.assertEqual(pub.bodies[0]["context_ref"], "new")

    def test_init_cursor_option_moves_existing_cursor(self):
        self.init()
        self.add("a")
        self.add("b")
        code, rep = dw.run(self.db, self.state, Recorder(), now=DAY, init_cursor=True)
        self.assertEqual((rep["action"], rep["cursor"]), ("init", 2))
        self.assertEqual(dw.run(self.db, self.state, Recorder(), now=DAY)[1]["action"], "idle")

    def test_selection_rules(self):
        self.init()
        want = [
            self.add("to-dot"),
            self.add("to-dot-sub", to=("ext:dot:inbox",)),
            self.add("to-all", type="bundle.accepted", to=("all",)),
            self.add("legacy-broadcast", type="dataset.registered", to=None),
            self.add("multi", type="job.done", to=("muse", "ext:dot")),
        ]
        for args in [dict(event_id="to-muse", to=("muse",)),
                     dict(event_id="to-dotty", to=("ext:dotty",)),
                     dict(event_id="note", type="note.posted"),
                     dict(event_id="pending", type="bundle.pending"),
                     dict(event_id="from-dot", sender="ext:dot"),
                     dict(event_id="from-dot-sub", sender="ext:dot:w1"),
                     dict(event_id="from-self", sender="dot-wake-adapter"),
                     dict(event_id="expired", expires=DAY - 1)]:
            self.add(**args)
        code, rep = dw.run(self.db, self.state, now=DAY, dry_run=True)
        self.assertEqual([t["seq"] for t in rep["targets"]], want)
        for t in ("bundle.rejected", "bundle.conflict", "bundle.quarantine"):
            self.add("t-" + t, type=t)
        _, rep = dw.run(self.db, self.state, now=DAY, dry_run=True)
        self.assertEqual(len(rep["targets"]), 8)

    def test_bundles_into_one_wake_and_advances_cursor(self):
        self.init()
        self.add("noise", to=("muse",))
        first = self.add("evt-a", ref="repo:example-workspace#29")
        last = self.add("evt-b", type="bundle.rejected")
        self.add("noise2", to=("muse",))
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual((code, rep["action"], rep["count"]), (0, "woke", 2))
        self.assertEqual(len(pub.bodies), 1)
        b = pub.bodies[0]
        self.assertEqual(b["event_id"], f"dot-wake-{first}-{last}")
        self.assertEqual((b["type"], b["to"], b["ref"], b["caused_by"]),
                         ("review.requested", "muse", "dot-wake", "evt-a"))
        self.assertIn("2件", b["summary"])
        self.assertEqual(b["context_ref"], "evt-a evt-b")
        self.assertLessEqual(len(b["requested_action"]), 140)
        st = self.state_data()
        self.assertEqual(st["cursor"], last)
        self.assertAlmostEqual(st["last_wake_at"], DAY, delta=1)  # time the publish returned
        self.assertEqual(st["history"][0]["first_seq"], first)
        self.assertEqual(st["history"][0]["last_seq"], last)
        self.assertIsNone(st["pending"])
        # next round: only the trailing noise remains -> idle, cursor to top, no publish
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 30)
        self.assertEqual((rep["action"], rep["cursor"]), ("idle", 4))
        self.assertEqual(len(pub.bodies), 1)

    def test_long_fields_are_clipped(self):
        self.init()
        for i in range(40):
            self.add(f"evt-20261214-long-identifier-{i:03}")
        pub = Recorder()
        dw.run(self.db, self.state, pub, now=DAY)
        b = pub.bodies[0]
        self.assertLessEqual(len(b["summary"]), 280)
        self.assertLessEqual(len(b["context_ref"]), 200)
        self.assertEqual(b["event_id"], "dot-wake-1-40")

    def test_ref_is_fixed_and_body_fits_the_api_cap(self):
        self.init()
        for i in range(30):  # worst case: 100-char ids, 2000-char refs
            self.add(f"{i:03}-" + "x" * 96, ref="r" * 2000)
        body = dw.build_wake(dw.scan(self.db, 0, DAY)[1])
        self.assertEqual(body["ref"], "dot-wake")
        self.assertEqual(body["caused_by"], "000-" + "x" * 96)
        self.assertLessEqual(dw.body_size(body), dw.BODY_BUDGET)
        self.assertLess(dw.BODY_BUDGET, 2048)

    def test_oversized_body_is_shrunk(self):
        self.init()
        for i in range(5):
            self.add(f"evt-{i}")
        targets = dw.scan(self.db, 0, DAY)[1]
        full = dw.build_wake(targets)
        with patch.object(dw, "BODY_BUDGET", dw.body_size(full) - 50):
            small = dw.build_wake(targets)
            self.assertLessEqual(dw.body_size(small), dw.BODY_BUDGET)
            self.assertEqual(small["event_id"], full["event_id"])
            self.assertIn("caused_by", small)
        with patch.object(dw, "BODY_BUDGET", 1):  # below anything clipping can reach: minimal body
            tiny = dw.build_wake(targets)
            self.assertEqual(set(tiny) - {"event_id", "type", "to", "ref", "summary", "requested_action"}, set())
            self.assertEqual(tiny["summary"], "ext:dot宛て判断系合図 5件")

    def test_night_does_nothing_and_keeps_cursor(self):
        self.init()
        self.add("noise", to=("muse",))
        pub = Recorder()
        before = Path(self.state).read_bytes()
        for t in (NIGHT, datetime(2026, 12, 15, 6, 29, tzinfo=dw.JST).timestamp(),
                  datetime(2026, 12, 14, 21, 30, tzinfo=dw.JST).timestamp()):
            code, rep = dw.run(self.db, self.state, pub, now=t)
            self.assertEqual((code, rep["action"]), (0, "night"))
        self.add("e", expires=NIGHT + 86400)
        self.assertEqual(dw.run(self.db, self.state, pub, now=NIGHT)[1]["pending"], 1)
        self.assertEqual(pub.bodies, [])
        self.assertEqual(Path(self.state).read_bytes(), before)
        morning = datetime(2026, 12, 15, 6, 30, tzinfo=dw.JST).timestamp()
        code, rep = dw.run(self.db, self.state, pub, now=morning)
        self.assertEqual((rep["action"], rep["count"]), ("woke", 1))

    def test_rate_limit_holds_cursor(self):
        self.init()
        pub = Recorder()
        for i in range(6):
            self.add(f"e{i}")
            self.assertEqual(dw.run(self.db, self.state, pub, now=DAY + i * 60)[1]["action"], "woke")
        self.add("e6")
        self.add("e7")
        cursor = self.state_data()["cursor"]
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 400)
        self.assertEqual((code, rep["action"], rep["pending"]), (0, "rate_limited", 2))
        self.assertEqual(self.state_data()["cursor"], cursor)
        self.assertEqual(len(pub.bodies), 6)
        # first wake leaves the 1-hour window -> the held pair goes out as one
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 3601)
        self.assertEqual((rep["action"], rep["count"]), ("woke", 2))

    def test_failure_keeps_cursor_and_retries_same_event_id(self):
        self.init()
        self.add("e1")
        failing = Recorder(fail=True)
        code, rep = dw.run(self.db, self.state, failing, now=DAY)
        self.assertEqual((code, rep["action"], rep["resend"]), (1, "publish_failed", False))
        st = self.state_data()
        self.assertEqual(st["cursor"], 0)
        self.assertEqual(st["pending"]["body"], failing.bodies[0])
        self.assertEqual(st["history"], [])
        pub = Recorder(duplicate=True)  # e.g. the first try landed but the answer was lost
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 30)
        self.assertEqual((code, rep["action"], rep["duplicate"], rep["resend"]), (0, "woke", True, True))
        self.assertEqual(pub.bodies, failing.bodies)
        self.assertEqual(self.state_data()["cursor"], 1)
        self.assertIsNone(self.state_data()["pending"])

    def test_lost_answer_resends_identical_body_despite_new_and_expired_targets(self):
        """Codex High1: published, then the answer/state write is lost; targets change meanwhile."""
        self.init()
        self.add("e1", expires=DAY + 60)
        self.add("e2")
        pub = Recorder()
        real_save, calls = dw.save_state, []

        def save_then_crash(path, state):
            calls.append(1)
            if len(calls) == 2:  # 1st = pending, 2nd = completion after a successful publish
                raise OSError("disk full")
            real_save(path, state)

        with patch.object(dw, "save_state", save_then_crash), self.assertRaises(OSError):
            dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual(len(pub.bodies), 1)
        sent = pub.bodies[0]
        self.assertEqual(sent["event_id"], "dot-wake-1-2")
        self.assertEqual(self.state_data()["pending"]["body"], sent)
        self.add("e3")  # new target arrives; e1 expires before the next run
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 120)
        self.assertEqual((rep["action"], rep["resend"], rep["count"]), ("woke", True, 2))
        self.assertEqual(pub.bodies[1], sent)  # same event_id and content -> API answers duplicate
        self.assertEqual(self.state_data()["cursor"], 2)
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 150)
        self.assertEqual((rep["action"], rep["event_id"], rep["resend"]), ("woke", "dot-wake-3-3", False))
        self.assertEqual(len(self.state_data()["history"]), 2)

    def test_pending_resend_is_not_blocked_by_rate_limit_but_waits_for_morning(self):
        self.init()
        st = self.state_data()
        st["history"] = [{"event_id": f"w{i}", "at": DAY - 60} for i in range(6)]
        st["pending"] = {"body": {"event_id": "dot-wake-1-1"}, "first_seq": 1, "last_seq": 1,
                         "count": 1, "created_at": DAY - 90}
        dw.save_state(self.state, st)
        self.add("e1")
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=NIGHT)
        self.assertEqual((rep["action"], rep["resend"]), ("night", True))
        self.assertEqual(pub.bodies, [])
        code, rep = dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual((rep["action"], rep["resend"]), ("woke", True))
        self.add("e2")  # a fresh batch is still held by the limit
        self.assertEqual(dw.run(self.db, self.state, pub, now=DAY + 30)[1]["action"], "rate_limited")
        self.assertEqual(len(pub.bodies), 1)

    def test_permanent_refusal_is_recorded_and_skipped(self):
        """Codex High2: a 400/413 must not be resent forever and block later targets."""
        self.init()
        self.add("e1")
        bad = Recorder(fail=True, status=413)
        code, rep = dw.run(self.db, self.state, bad, now=DAY)
        self.assertEqual((code, rep["action"], rep["cursor"]), (1, "rejected", 1))
        st = self.state_data()
        self.assertIsNone(st["pending"])
        self.assertIn("413", st["history"][-1]["rejected"])
        self.assertIsNone(st["last_wake_at"])
        self.add("e2")
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 30)
        self.assertEqual((rep["action"], rep["event_id"]), ("woke", "dot-wake-2-2"))
        self.assertEqual(len(bad.bodies), 1)
        for k, status in enumerate((401, 403, 429, 500, None), 1):  # transient or configuration: keep and resend
            self.add(f"t{status}")
            at = DAY + k * 3700  # out of the previous wake's rate window
            code, rep = dw.run(self.db, self.state, Recorder(fail=True, status=status), now=at)
            self.assertEqual(rep["action"], "publish_failed", status)
            self.assertIsNotNone(self.state_data()["pending"])
            self.assertEqual(dw.run(self.db, self.state, Recorder(), now=at + 30)[1]["action"], "woke")

    def test_event_id_held_by_another_publisher_is_rejected_and_skipped(self):
        """Codex High (re-review): 409 event_id unavailable must not be resent forever."""
        self.init()
        self.add("e1")
        taken = Recorder(fail=True, status=409)
        code, rep = dw.run(self.db, self.state, taken, now=DAY)
        self.assertEqual((code, rep["action"], rep["cursor"]), (1, "rejected", 1))
        st = self.state_data()
        self.assertIsNone(st["pending"])
        self.assertEqual(st["cursor"], 1)
        self.assertIn("409", st["history"][-1]["rejected"])
        self.add("e2")
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 30)
        self.assertEqual((code, rep["action"], rep["event_id"]), (0, "woke", "dot-wake-2-2"))
        self.assertEqual(len(taken.bodies), 1)

    def test_rate_window_uses_time_the_publish_returned(self):
        """Codex Medium (re-review): a slow publish must not be backdated to the round start."""
        self.init()
        clock = [0.0]

        def slow(body):  # each publish takes 100 s
            clock[0] += 100
            return {"event_id": body["event_id"], "duplicate": False}

        with patch.object(dw.time, "monotonic", lambda: clock[0]):
            for i in range(6):
                self.add(f"e{i}")
                self.assertEqual(dw.run(self.db, self.state, slow, now=DAY + i * 200)[1]["action"], "woke")
            st = self.state_data()
            self.assertEqual([h["at"] for h in st["history"]], [DAY + i * 200 + 100 for i in range(6)])
            self.assertEqual(st["last_wake_at"], DAY + 5 * 200 + 100)
            self.add("e6")
            # 3650 s after the first round started but only 3550 s after the first wake landed.
            self.assertEqual(dw.run(self.db, self.state, slow, now=DAY + 3650)[1]["action"], "rate_limited")
            self.assertEqual(dw.run(self.db, self.state, slow, now=DAY + 3701)[1]["action"], "woke")

    def test_pending_resent_later_is_recorded_at_send_time_and_hour_stays_at_six(self):
        """History time is the successful publish, not pending creation; every rolling hour <= 6 wakes."""
        self.init()
        sent = []
        for i in range(5):
            self.add(f"a{i}")
            dw.run(self.db, self.state, Recorder(), now=DAY + i * 60)
        # 6th batch admitted at DAY+300 (5 in the window), but the API is down for 50 minutes.
        self.add("b")
        self.assertEqual(dw.run(self.db, self.state, Recorder(fail=True), now=DAY + 300)[1]["action"],
                         "publish_failed")
        self.assertEqual(self.state_data()["pending"]["created_at"], DAY + 300)
        self.assertEqual(dw.run(self.db, self.state, Recorder(), now=DAY + 3300)[1]["action"], "woke")
        st = self.state_data()
        self.assertAlmostEqual(st["history"][-1]["at"], DAY + 3300, delta=1)
        # More targets keep arriving; run every 30 s for two hours and check every rolling hour.
        for k in range(240):
            t = DAY + 3330 + k * 30
            self.add(f"c{k}")
            dw.run(self.db, self.state, Recorder(), now=t)
        times = [h["at"] for h in self.state_data()["history"] if "rejected" not in h]
        for t in times:
            self.assertLessEqual(sum(1 for u in times if t - dw.RATE[1] < u <= t), 6)
        # A wake is admitted again as soon as the oldest of the six leaves the window.
        self.assertGreaterEqual(times[6] - times[0], dw.RATE[1])
        self.assertLess(times[6] - times[0], dw.RATE[1] + 31)  # next 30 s run at the latest

    def test_rejected_batches_do_not_use_the_hourly_budget(self):
        self.init()
        for i in range(6):
            self.add(f"r{i}")
            self.assertEqual(dw.run(self.db, self.state, Recorder(fail=True, status=400), now=DAY + i * 30)[1]["action"],
                             "rejected")
        self.add("ok")
        self.assertEqual(dw.run(self.db, self.state, Recorder(), now=DAY + 200)[1]["action"], "woke")

    def test_concurrent_run_exits_quietly(self):
        self.init()
        self.add("e1")
        before = Path(self.state).read_bytes()
        fd = os.open(self.state + ".lock", os.O_RDWR | os.O_CREAT)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            pub = Recorder()
            self.assertEqual(dw.run(self.db, self.state, pub, now=DAY), (0, {"action": "locked"}))
            self.assertEqual(pub.bodies, [])
            self.assertEqual(Path(self.state).read_bytes(), before)
            # dry-run does not write, so it does not need the lock
            self.assertEqual(dw.run(self.db, self.state, now=DAY, dry_run=True)[1]["action"], "dry_run")
        finally:
            os.close(fd)
        self.assertEqual(dw.run(self.db, self.state, pub, now=DAY)[1]["action"], "woke")

    def test_init_cursor_drops_pending(self):
        self.init()
        self.add("e1")
        dw.run(self.db, self.state, Recorder(fail=True), now=DAY)
        self.assertIsNotNone(self.state_data()["pending"])
        self.add("e2")
        self.assertEqual(self.init()[1]["cursor"], 2)
        self.assertIsNone(self.state_data()["pending"])

    def test_dry_run_changes_nothing(self):
        self.add("old")
        code, rep = dw.run(self.db, self.state, Recorder(), now=DAY, dry_run=True)
        self.assertEqual(rep["action"], "would_init")
        self.assertFalse(os.path.exists(self.state))
        self.init()
        self.add("e1")
        before = Path(self.state).read_bytes()
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=NIGHT, dry_run=True)
        self.assertEqual([t["event_id"] for t in rep["targets"]], ["e1"])
        self.assertEqual(rep["wake"]["event_id"], "dot-wake-2-2")
        self.assertEqual(pub.bodies, [])
        self.assertEqual(Path(self.state).read_bytes(), before)

    def test_history_capped(self):
        self.init()
        st = self.state_data()
        st["history"] = [{"event_id": f"old{i}", "at": 0} for i in range(100)]
        dw.save_state(self.state, st)
        self.add("e")
        dw.run(self.db, self.state, Recorder(), now=DAY)
        hist = self.state_data()["history"]
        self.assertEqual(len(hist), 100)
        self.assertEqual(hist[-1]["event_id"], "dot-wake-1-1")

    def test_db_opened_read_only(self):
        self.init()
        self.add("e")
        before = Path(self.db).read_bytes()
        real, seen = sqlite3.connect, []
        with patch.object(dw.sqlite3, "connect", lambda p, **k: seen.append(p) or real(p, **k)):
            self.assertEqual(dw.run(self.db, self.state, Recorder(), now=DAY)[1]["action"], "woke")
        self.assertTrue(seen and all(p.endswith("?mode=ro") for p in seen))
        self.assertEqual(Path(self.db).read_bytes(), before)

    def test_cli_env_now_and_missing_token(self):
        self.add("e")
        quiet = contextlib.ExitStack()
        quiet.enter_context(contextlib.redirect_stdout(io.StringIO()))
        quiet.enter_context(contextlib.redirect_stderr(io.StringIO()))
        with quiet, patch.dict(os.environ, {"DOT_WAKE_NOW": str(DAY)}):
            self.assertEqual(dw.main(["--db", self.db, "--state", self.state]), 0)  # first run initialises
            self.add("f")
            os.environ.pop("DOT_WAKE_TOKEN", None)
            self.assertEqual(dw.main(["--db", self.db, "--state", self.state]), 2)
            self.assertEqual(self.state_data()["cursor"], 1)

    def test_cli_db_unavailable_exits_1(self):
        self.init()
        err = io.StringIO()
        with contextlib.redirect_stderr(err), patch.dict(os.environ, {"DOT_WAKE_TOKEN": "t", "DOT_WAKE_NOW": str(DAY)}):
            code = dw.main(["--db", str(Path(self.tmp.name) / "missing.db"), "--state", self.state])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(err.getvalue())["action"], "db_unavailable")


class DotWakeEndToEnd(unittest.TestCase):
    """Real store + HTTP API: the wake body passes validation and reaches muse."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dbpath = Path(self.tmp.name) / "infra.db"
        self.state = str(Path(self.tmp.name) / "state.json")
        self.s = Store(self.dbpath)
        self.server = Server(("127.0.0.1", 0), self.s, "a" * 40, max_concurrency=8, access_log=False)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.token = self.s.create_token("dot-wake-adapter", ["signal"])
        self.muse = Client(self.url, self.s.create_token("muse", ["signal", "subscribe"]))

    def test_wake_reaches_muse_and_resend_is_duplicate(self):
        dw.run(str(self.dbpath), self.state, now=DAY, init_cursor=True)
        self.muse.publish("evt-review-1", "review.requested", "repo:agent-infrastructure#7", to="ext:dot",
                          requested_action="review the bundle")
        self.s.publish({"event_id": "evt-dot-reply", "type": "job.done", "ref": "r", "to": "muse"},
                       Principal("ext:dot", frozenset({"signal"}), None))  # from dot: ignored
        pub = dw.api_publisher(self.url, self.token)
        code, rep = dw.run(str(self.dbpath), self.state, pub, now=DAY)
        self.assertEqual((code, rep["action"], rep["duplicate"]), (0, "woke", False))
        got = self.muse.signals(after=0)["signals"]
        wake = [x for x in got if x["event_id"].startswith("dot-wake-")]
        self.assertEqual(len(wake), 1)
        self.assertEqual((wake[0]["from"], wake[0]["to"], wake[0]["type"]), ("dot-wake-adapter", "muse", "review.requested"))
        self.assertEqual(wake[0]["context_ref"], "evt-review-1")
        # The adapter cannot read signals addressed to ext:dot, so caused_by falls back to omitted.
        self.assertIsNone(wake[0]["caused_by"])
        # Resend of the same body is a duplicate, i.e. success.
        self.assertTrue(pub(dw.build_wake([{"seq": 1, "event_id": "evt-review-1", "ref": "repo:agent-infrastructure#7"}]))["duplicate"])

    def test_long_ids_and_refs_pass_the_real_api(self):
        dw.run(str(self.dbpath), self.state, now=DAY, init_cursor=True)
        for i in range(20):  # refs as long as the source signal's own 2048-byte cap allows
            self.muse.publish(f"{i:03}-" + "x" * 96, "review.requested", "r" * 1700, to="ext:dot",
                              requested_action="review")
        pub = dw.api_publisher(self.url, self.token)
        code, rep = dw.run(str(self.dbpath), self.state, pub, now=DAY)
        self.assertEqual((code, rep["action"], rep["count"]), (0, "woke", 20))
        wake = [x for x in self.muse.signals(after=0)["signals"] if x["event_id"].startswith("dot-wake-")]
        self.assertEqual([w["ref"] for w in wake], ["dot-wake"])

    def test_action_can_be_overridden_via_env_or_arg(self):
        t = [{"seq": 1, "event_id": "evt-1", "ref": "r"}]
        self.assertEqual(dw.build_wake(t)["requested_action"], dw.DEFAULT_ACTION)
        self.assertEqual(dw.build_wake(t, action="custom action")["requested_action"], "custom action")
        from unittest.mock import patch
        with patch.dict(os.environ, {"DOT_WAKE_ACTION": "env action"}):
            self.assertEqual(dw.build_wake(t)["requested_action"], "env action")
            self.assertEqual(dw.build_wake(t, action="arg wins")["requested_action"], "arg wins")

    def test_wake_id_taken_by_another_seat_is_skipped_against_the_real_api(self):
        dw.run(str(self.dbpath), self.state, now=DAY, init_cursor=True)
        self.muse.publish("evt-a", "review.requested", "r", to="ext:dot", requested_action="review")
        # Another seat already holds the id the adapter will choose for targets seq 1 and 3.
        self.muse.publish("dot-wake-1-3", "job.done", "r", to="muse")
        self.muse.publish("evt-b", "review.requested", "r", to="ext:dot", requested_action="review")
        pub = dw.api_publisher(self.url, self.token)
        code, rep = dw.run(str(self.dbpath), self.state, pub, now=DAY)
        self.assertEqual((code, rep["action"]), (1, "rejected"))
        self.assertIn("unavailable", rep["error"])
        # seq 1..3 consumed (evt-a, the foreign signal, evt-b): later targets are not blocked.
        st = json.loads(Path(self.state).read_text())
        self.assertEqual((st["cursor"], st["pending"]), (3, None))
        self.muse.publish("evt-c", "review.requested", "r", to="ext:dot", requested_action="review")
        code, rep = dw.run(str(self.dbpath), self.state, pub, now=DAY + 30)
        self.assertEqual((code, rep["action"], rep["event_id"]), (0, "woke", "dot-wake-4-4"))

    def test_api_refusal_status_is_carried(self):
        pub = dw.api_publisher(self.url, self.token)
        with self.assertRaises(dw.PublishError) as cm:
            pub({**dw.build_wake([{"seq": 1, "event_id": "a", "ref": "r"}]), "summary": "s" * 3000})
        self.assertEqual(cm.exception.status, 413)
        self.assertTrue(cm.exception.permanent)
        with self.assertRaises(dw.PublishError) as cm:
            dw.api_publisher(self.url, "wrong-token")(dw.build_wake([{"seq": 2, "event_id": "b", "ref": "r"}]))
        self.assertFalse(cm.exception.permanent)


if __name__ == "__main__":
    unittest.main()
