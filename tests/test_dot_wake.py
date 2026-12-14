import contextlib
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
    def __init__(self, fail=False, duplicate=False):
        self.bodies, self.fail, self.duplicate = [], fail, duplicate

    def __call__(self, body):
        self.bodies.append(body)
        if self.fail:
            raise dw.PublishError("HTTP 503: down")
        return {"event_id": body["event_id"], "seq": 99, "duplicate": self.duplicate}


class DotWakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "infra.db")
        self.state = str(Path(self.tmp.name) / "state.json")
        with sqlite3.connect(self.db) as c:
            c.executescript(SCHEMA)

    def add(self, event_id, type="review.requested", sender="muse", to=("ext:dot",), expires=DAY + 86400, ref="repo:x#1"):
        """`to`: tuple of targets, or None for an omitted recipient."""
        with sqlite3.connect(self.db) as c:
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
        first = self.add("evt-a", ref="repo:bot-workspace#29")
        last = self.add("evt-b", type="bundle.rejected")
        self.add("noise2", to=("muse",))
        pub = Recorder()
        code, rep = dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual((code, rep["action"], rep["count"]), (0, "woke", 2))
        self.assertEqual(len(pub.bodies), 1)
        b = pub.bodies[0]
        self.assertEqual(b["event_id"], f"dot-wake-{first}-{last}")
        self.assertEqual((b["type"], b["to"], b["ref"], b["caused_by"]),
                         ("review.requested", "muse", "repo:bot-workspace#29", "evt-a"))
        self.assertIn("2件", b["summary"])
        self.assertEqual(b["context_ref"], "evt-a evt-b")
        self.assertLessEqual(len(b["requested_action"]), 140)
        st = self.state_data()
        self.assertEqual(st["cursor"], last)
        self.assertEqual(st["last_wake_at"], DAY)
        self.assertEqual(st["history"][0]["first_seq"], first)
        self.assertEqual(st["history"][0]["last_seq"], last)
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

    def test_ref_fallback(self):
        self.init()
        self.add("e", ref="")
        pub = Recorder()
        dw.run(self.db, self.state, pub, now=DAY)
        self.assertEqual(pub.bodies[0]["ref"], "dot-wake")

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
        before = Path(self.state).read_bytes()
        code, rep = dw.run(self.db, self.state, Recorder(fail=True), now=DAY)
        self.assertEqual((code, rep["action"]), (1, "publish_failed"))
        self.assertEqual(Path(self.state).read_bytes(), before)
        pub = Recorder(duplicate=True)  # e.g. the first try landed but the answer was lost
        code, rep = dw.run(self.db, self.state, pub, now=DAY + 30)
        self.assertEqual((code, rep["action"], rep["duplicate"]), (0, "woke", True))
        self.assertEqual(pub.bodies[0]["event_id"], rep["event_id"])
        self.assertEqual(self.state_data()["cursor"], 1)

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


if __name__ == "__main__":
    unittest.main()
