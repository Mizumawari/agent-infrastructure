import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from agentinfra.client import APIError, Client, Fail, Retry, probe_file, run_worker
from agentinfra.server import Server
from agentinfra.store import Conflict, Forbidden, Principal, Store

T = "agentinfra.store.time.time"
ADMIN_TOKEN = "a" * 40


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "db"
        self.s = Store(self.path)

    def test_stale_count_includes_services_beyond_page(self):
        with self.s.tx() as db:
            db.executemany("INSERT INTO services(id,host,kind,ttl,seen,metrics) VALUES(?, 'h','k',10,?, '{}')",
                           [(f"s{i:04}", 100) for i in range(1000)] + [("z", 99)])
        with patch(T, return_value=110):
            status = self.s.status()
        self.assertEqual(len(status["services"]), 1000)
        self.assertEqual(status["service_count"], 1001)
        self.assertEqual(status["stale_count"], 1)

    def test_heartbeat_freshness(self):
        with patch(T, return_value=100):
            self.s.heartbeat({"id": "s", "host": "h", "kind": "collector", "ttl": 10})
            self.assertTrue(self.s.status()["services"][0]["fresh"])
        with patch(T, return_value=111):
            self.assertFalse(self.s.status()["services"][0]["fresh"])
        with self.assertRaises(Conflict):
            self.s.heartbeat({"id": "s", "host": "other", "kind": "collector"})

    def test_job_lifecycle_and_restart_persistence(self):
        b = {"id": "j", "kind": "research", "ref": "issue:1"}
        self.assertFalse(self.s.submit(b)["duplicate"])
        self.assertTrue(self.s.submit(b)["duplicate"])
        with self.assertRaises(Conflict):
            self.s.submit(dict(b, ref="issue:2"))
        job = self.s.claim({"worker": "w", "kind": "research"})["job"]
        self.assertIsNone(self.s.claim({"worker": "x", "kind": "research"})["job"])
        self.s = Store(self.path)  # restart
        with self.assertRaises(Conflict):
            self.s.finish({"id": "j", "worker": "x", "lease": job["lease"], "status": "done", "result": "ref:2"})
        self.s.finish({"id": "j", "worker": "w", "lease": job["lease"], "status": "done", "result": "ref:2"})
        self.assertEqual(self.s.job("j")["status"], "done")
        self.assertEqual([e["event"] for e in self.s.job_events("j")], ["submitted", "leased", "finished"])

    def test_expiry_and_old_lease_rejected(self):
        with patch(T, return_value=100):
            self.s.submit({"id": "j", "kind": "r", "ref": "x", "max_attempts": 2})
            first = self.s.claim({"worker": "a", "kind": "r", "seconds": 10})["job"]
        with patch(T, return_value=111):
            second = self.s.claim({"worker": "b", "kind": "r", "seconds": 10})["job"]
            self.assertNotEqual(first["lease"], second["lease"])
            with self.assertRaises(Conflict):
                self.s.finish({"id": "j", "worker": "a", "lease": first["lease"], "status": "done", "result": "x"})
        self.s.sweep(now=122)
        self.assertEqual(self.s.status()["jobs"]["failed"], 1)
        types = [e["type"] for e in self.s.events({})["events"]]
        self.assertEqual(types.count("job.failed"), 1)

    def test_renew_extends_lease(self):
        with patch(T, return_value=100):
            self.s.submit({"id": "j", "kind": "r", "ref": "x"})
            job = self.s.claim({"worker": "w", "kind": "r", "seconds": 10})["job"]
        with patch(T, return_value=105):
            self.s.renew({"id": "j", "worker": "w", "lease": job["lease"], "seconds": 60})
        self.s.sweep(now=130)
        with patch(T, return_value=140):
            self.assertEqual(self.s.finish({"id": "j", "worker": "w", "lease": job["lease"],
                                            "status": "done", "result": "ok"})["status"], "done")

    def test_retry_then_final_failure(self):
        self.s.submit({"id": "j", "kind": "r", "ref": "x", "max_attempts": 2})
        for expected in ("queued", "failed"):
            job = self.s.claim({"worker": "w", "kind": "r"})["job"]
            r = self.s.finish({"id": "j", "worker": "w", "lease": job["lease"], "status": "retry", "result": "e"})
            self.assertEqual(r["status"], expected)

    def test_cancel(self):
        self.s.submit({"id": "j", "kind": "r", "ref": "x"})
        job = self.s.claim({"worker": "w", "kind": "r"})["job"]
        self.s.cancel({"id": "j", "reason": "superseded"})
        with self.assertRaises(Conflict):
            self.s.finish({"id": "j", "worker": "w", "lease": job["lease"], "status": "done", "result": "x"})
        with self.assertRaises(Conflict):
            self.s.cancel({"id": "j"})

    def test_stale_and_recovered_events_dedup(self):
        with patch(T, return_value=100):
            self.s.heartbeat({"id": "svc", "host": "h", "kind": "collector", "ttl": 10})
        self.s.sweep(now=200)
        self.s.sweep(now=300)  # no duplicate stale event
        with patch(T, return_value=400):
            self.s.heartbeat({"id": "svc", "host": "h", "kind": "collector", "ttl": 10})
        types = [e["type"] for e in self.s.events({})["events"]]
        self.assertEqual(types, ["service.registered", "service.stale", "service.recovered"])
        page = self.s.events({"after": 1, "limit": 1})
        self.assertEqual(page["events"][0]["type"], "service.stale")
        self.assertEqual(page["next_after"], 2)

    def test_recovered_without_sweep_still_emits_stale(self):
        with patch(T, return_value=100):
            self.s.heartbeat({"id": "svc", "host": "h", "kind": "c", "ttl": 10})
        with patch(T, return_value=500):
            self.s.heartbeat({"id": "svc", "host": "h", "kind": "c", "ttl": 10})
        self.assertEqual([e["type"] for e in self.s.events({})["events"]],
                         ["service.registered", "service.stale", "service.recovered"])

    def test_principal_scopes_and_ownership(self):
        muse = Principal("muse", frozenset({"work", "submit", "read"}), frozenset({"research"}))
        self.s.submit({"id": "j", "kind": "research", "ref": "x"}, muse)
        with self.assertRaises(Forbidden):
            self.s.submit({"id": "k", "kind": "trade", "ref": "x"}, muse)
        with self.assertRaises(Forbidden):
            self.s.claim({"worker": "dots", "kind": "research"}, muse)
        with self.assertRaises(Forbidden):
            self.s.heartbeat({"id": "muse", "host": "h", "kind": "agent"}, muse)
        self.assertIsNotNone(self.s.claim({"worker": "muse:w1", "kind": "research"}, muse)["job"])
        other = Principal("dots", frozenset({"submit"}), None)
        with self.assertRaises(Forbidden):
            self.s.cancel({"id": "j"}, other)

    def test_tokens(self):
        tok = self.s.create_token("muse", ["read", "work"], ["research"])
        p = self.s.authenticate(tok, ADMIN_TOKEN)
        self.assertEqual((p.name, p.kinds), ("muse", frozenset({"research"})))
        self.assertEqual(self.s.authenticate(ADMIN_TOKEN, ADMIN_TOKEN).name, "admin")
        self.assertIsNone(self.s.authenticate("ait_wrong", ADMIN_TOKEN))
        self.assertNotIn(tok, str(self.s.list_tokens()))
        self.s.revoke_token("muse")
        self.assertIsNone(self.s.authenticate(tok, ADMIN_TOKEN))
        with self.assertRaises(ValueError):
            self.s.create_token("x", ["root"])

    def test_desired_missing_paused_retired(self):
        with patch(T, return_value=100):
            self.s.set_desired({"id": "mdf:hl", "max_silence": 60, "host": "vps1", "kind": "collector"})
            self.s.heartbeat({"id": "svc", "host": "h", "kind": "c", "ttl": 10})
            self.s.set_desired({"id": "svc", "state": "paused", "note": "maintenance"})
        self.assertEqual(self.s.desired(now=120)[0]["condition"], "pending")
        self.assertEqual(self.s.sweep(now=200)["missing"], 1)
        self.s.sweep(now=300)  # dedup: still one missing event
        types = [e["type"] for e in self.s.events({})["events"]]
        self.assertEqual(types.count("service.missing"), 1)
        self.assertNotIn("service.stale", types)  # paused service went stale silently
        self.assertEqual({d["id"]: d["condition"] for d in self.s.desired(now=300)}, {"mdf:hl": "missing", "svc": "paused"})
        with self.assertRaises(Conflict):
            self.s.heartbeat({"id": "mdf:hl", "host": "other", "kind": "collector"})
        with patch(T, return_value=310):
            self.s.heartbeat({"id": "mdf:hl", "host": "vps1", "kind": "collector", "ttl": 60})
        self.assertEqual(self.s.desired(now=320)[0]["condition"], "ok")
        self.s.set_desired({"id": "svc", "state": "retired"})
        with self.assertRaises(Conflict):
            self.s.heartbeat({"id": "svc", "host": "h", "kind": "c"})
        with self.assertRaises(Conflict):
            self.s.set_desired({"id": "svc", "state": "active"})
        with self.assertRaises(Forbidden):
            self.s.set_desired({"id": "x"}, Principal("muse", frozenset({"read", "heartbeat"}), None))

    def test_backup_restore(self):
        self.s.submit({"id": "j", "kind": "r", "ref": "x"})
        out = Path(self.tmp.name) / "bk" / "copy.db"
        self.s.backup(out)
        self.assertEqual(Store(out).job("j")["status"], "queued")

    def test_prune(self):
        with patch(T, return_value=100):
            self.s.submit({"id": "old", "kind": "r", "ref": "x"})
            self.s.cancel({"id": "old"})
            self.s.submit({"id": "live", "kind": "r", "ref": "x"})
        r = self.s.prune(1, now=100 + 2 * 86400)
        self.assertEqual(r["jobs"], 1)
        self.assertIsNone(self.s.job("old"))
        self.assertEqual(self.s.job("live")["status"], "queued")
        self.assertEqual(self.s.job_events("old"), [])

    def test_prune_preserves_declared_service_observation(self):
        with patch(T, return_value=100):
            for key, state in (("active", "active"), ("paused", "paused"),
                               ("retired", "retired"), ("unmanaged", None)):
                self.s.heartbeat({"id": key, "host": "h", "kind": "c", "ttl": 10})
                if state:
                    self.s.set_desired({"id": key, "state": state})
        self.s.sweep(now=200)
        now = 100 + 2 * 86400
        self.assertEqual(self.s.prune(1, now=now)["services"], 2)
        self.assertEqual({r["id"]: r["condition"] for r in self.s.desired(now=now)},
                         {"active": "stale", "paused": "paused", "retired": "retired"})
        self.assertEqual(self.s.sweep(now=now)["missing"], 0)
        reopened = Store(self.path)
        self.assertEqual(reopened.sweep(now=now + 1)["missing"], 0)
        with patch(T, return_value=now + 2):
            reopened.heartbeat({"id": "active", "host": "h", "kind": "c", "ttl": 10})
        self.assertEqual({r["id"]: r["condition"] for r in reopened.desired(now=now + 3)}["active"], "ok")
        self.assertIn("service.recovered", [e["type"] for e in reopened.events({})["events"]])

    def test_migrates_v1_database(self):
        legacy = Path(self.tmp.name) / "legacy.db"
        db = sqlite3.connect(legacy)
        db.executescript("""
            CREATE TABLE services(id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL,
              ttl INTEGER NOT NULL, seen REAL NOT NULL, metrics TEXT NOT NULL);
            CREATE TABLE jobs(id TEXT PRIMARY KEY, kind TEXT NOT NULL, ref TEXT NOT NULL,
              priority INTEGER NOT NULL, status TEXT NOT NULL, attempts INTEGER DEFAULT 0,
              max_attempts INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
              worker TEXT, lease TEXT, expires REAL, result TEXT);
            INSERT INTO services VALUES('s','h','c',60,1,'{}');
            INSERT INTO jobs(id,kind,ref,priority,status,max_attempts,created,updated) VALUES('j','r','x',0,'queued',3,1,1);
        """)
        db.close()
        s = Store(legacy)
        self.assertEqual(s.ready()["schema_version"], 3)
        self.assertEqual(s.job("j")["status"], "queued")
        s.sweep(now=1000)
        self.assertEqual(s.events({})["events"][0]["type"], "service.stale")


class AdminTokenEnvTests(unittest.TestCase):
    def test_prefers_admin_name_and_keeps_legacy(self):
        from agentinfra.cli import admin_token_from_env
        a, b = "a" * 32, "b" * 32
        self.assertEqual(admin_token_from_env({"INFRA_ADMIN_TOKEN": a, "INFRA_TOKEN": b}), a)
        with patch("sys.stderr"):
            self.assertEqual(admin_token_from_env({"INFRA_TOKEN": b}), b)
        with self.assertRaises(SystemExit):
            admin_token_from_env({"INFRA_ADMIN_TOKEN": "short"})
        with self.assertRaises(SystemExit):
            admin_token_from_env({})


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "db")
        self.server = Server(("127.0.0.1", 0), self.store, ADMIN_TOKEN, max_concurrency=8, access_log=False)
        t = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.admin = Client(self.url, ADMIN_TOKEN)

    def test_auth_rejection(self):
        with self.assertRaises(APIError) as e:
            Client(self.url, "wrong-token").status()
        self.assertEqual(e.exception.status, 401)

    def test_scope_enforced_over_http(self):
        reader = Client(self.url, self.store.create_token("reader", ["read"]))
        reader.status()
        with self.assertRaises(APIError) as e:
            reader.submit("j", "r", "x")
        self.assertEqual(e.exception.status, 403)

    def test_routes_and_errors(self):
        self.admin.submit("j1", "research", "issue:1")
        self.assertEqual(self.admin.job("j1")["status"], "queued")
        self.assertEqual(len(self.admin.jobs(status="queued", kind="research")), 1)
        self.assertEqual(self.admin.job_events("j1")[0]["event"], "submitted")
        for bad in (lambda: self.admin.job("missing"), lambda: self.admin.call("/v1/nope")):
            with self.assertRaises(APIError) as e:
                bad()
            self.assertEqual(e.exception.status, 404)
        with self.assertRaises(APIError) as e:
            self.admin.call("/v1/jobs", {"kind": "r"})  # missing id
        self.assertEqual(e.exception.status, 400)
        with self.assertRaises(APIError) as e:
            self.admin.jobs(status="bogus")
        self.assertEqual(e.exception.status, 400)
        self.assertTrue(self.admin.call("/ready")["ok"])
        self.admin.set_desired("expected:svc", max_silence=600)
        self.assertEqual(self.admin.desired()[0]["condition"], "pending")
        self.assertEqual(self.admin.status()["desired"], {"pending": 1})
        self.assertIn("server", self.admin.status())

    def test_competing_claims_single_winner(self):
        self.admin.submit("only", "r", "x")
        wins, lock = [], threading.Lock()

        def grab(i):
            job = self.admin.claim(f"w{i}", "r", 60)
            if job:
                with lock:
                    wins.append(job["id"])

        threads = [threading.Thread(target=grab, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(wins, ["only"])

    def test_targeted_claim_leaves_other_jobs_untouched(self):
        self.admin.submit("a", "r", "x", priority=5)
        self.admin.submit("b", "r", "y")
        job = self.admin.claim("w", "r", 60, job_id="b")
        self.assertEqual(job["id"], "b")
        self.assertEqual(self.admin.job("a")["attempts"], 0)  # never leased
        self.assertIsNone(self.admin.claim("w", "r", 60, job_id="b"))  # already leased
        self.assertIsNone(self.admin.claim("w", "other", 60, job_id="a"))  # kind must match
        self.assertIsNone(self.admin.claim("w", "r", 60, job_id="nope"))
        self.assertEqual(self.admin.claim("w", "r", 60)["id"], "a")  # untargeted still works


        for i, ref in enumerate(["ok", "retry", "fail"]):
            self.admin.submit(f"j{i}", "r", ref, max_attempts=1)

        def handle(job):
            if job["ref"] == "retry":
                raise Retry("transient")
            if job["ref"] == "fail":
                raise Fail("bad input")
            return "result:" + job["id"]

        self.assertEqual(run_worker(self.admin, "w", "r", handle, lease_seconds=30, max_jobs=10, log=lambda *_: None), 3)
        self.assertEqual(self.admin.job("j0")["result"], "result:j0")
        self.assertEqual(self.admin.job("j1")["status"], "failed")  # retry on last attempt
        self.assertEqual(self.admin.job("j2")["status"], "failed")

    def test_client_refuses_plain_remote_http(self):
        with self.assertRaises(ValueError):
            Client("http://10.0.0.5:8765", ADMIN_TOKEN)

    def test_probe_file(self):
        p = Path(self.tmp.name) / "h.json"
        self.assertFalse(probe_file(p, 60)[0])
        p.write_text("{}")
        self.assertTrue(probe_file(p, 60)[0])
        # mdf rewrites health on failure: fresh mtime, stale last_success
        p.write_text('{"ok": false, "last_success": "2026-01-01T00:00:00+00:00"}')
        self.assertTrue(probe_file(p, 60)[0])
        self.assertFalse(probe_file(p, 60, "last_success")[0])
        p.write_text('{"ok": true, "last_success": %f}' % time.time())
        self.assertTrue(probe_file(p, 60, "last_success")[0])
        p.write_text('{"last_success": null}')
        self.assertFalse(probe_file(p, 60, "last_success")[0])

    def test_prune_does_not_refire_never_seen_missing_service(self):
        s = self.server.store
        s.set_desired({"id": "never:started", "max_silence": 10})
        t0 = time.time()
        self.assertEqual(s.sweep(now=t0 + 20)["missing"], 1)
        seqs_before = [e["seq"] for e in s.events({})["events"] if e["subject"] == "never:started" and e["type"] == "service.missing"]
        self.assertEqual(len(seqs_before), 1)
        # Prune older than 1 day at t0 + 2 days: active missing dedup marker must survive
        s.prune(1, now=t0 + 2 * 86400)
        s.sweep(now=t0 + 2 * 86400 + 15)
        seqs_after = [e["seq"] for e in s.events({})["events"] if e["subject"] == "never:started" and e["type"] == "service.missing"]
        self.assertEqual(seqs_after, seqs_before)


if __name__ == "__main__":
    unittest.main()


class SignalTests(unittest.TestCase):
    """Signal layer: publish/subscribe rules, run both on the store and over HTTP."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "db"
        self.s = Store(self.path)
        self.server = Server(("127.0.0.1", 0), self.s, ADMIN_TOKEN, max_concurrency=8, access_log=False)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.dot = Client(self.url, self.s.create_token("dot", ["signal", "subscribe"]))
        self.muse = Client(self.url, self.s.create_token("muse", ["signal", "subscribe"]))
        self.codex = Client(self.url, self.s.create_token("codex", ["subscribe"]))
        self.nosub = Client(self.url, self.s.create_token("quiet", ["signal"]))

    def status_of(self, fn, *a, **k):
        with self.assertRaises(APIError) as cm:
            fn(*a, **k)
        return cm.exception.status

    def test_idempotent_and_conflict(self):
        r1 = self.dot.publish("e1", "note.posted", "repo:a#1", to="muse", summary="x")
        r2 = self.dot.publish("e1", "note.posted", "repo:a#1", to="muse", summary="x")
        self.assertFalse(r1["duplicate"])
        self.assertTrue(r2["duplicate"])
        self.assertEqual(r1["seq"], r2["seq"])
        self.assertEqual(self.status_of(self.dot.publish, "e1", "note.posted", "repo:a#2", to="muse"), 409)

    def test_from_binding_and_scope(self):
        self.assertEqual(self.status_of(self.dot.publish, "e2", "note.posted", "r", to="muse", from_="muse"), 403)
        self.dot.publish("e3", "note.posted", "r", to="muse", from_="dot:w1")  # suffix allowed
        self.assertEqual(self.status_of(self.codex.publish, "e4", "note.posted", "r", to="muse"), 403)  # no signal scope
        self.assertEqual(self.status_of(self.nosub.signals), 403)  # no subscribe scope
        self.assertEqual(self.s.status()["signals"]["blocked"]["forbidden:from"], 1)

    def test_type_allowlist_hash_and_size(self):
        self.assertEqual(self.status_of(self.dot.publish, "e5", "greeting.hello", "r"), 400)
        self.assertEqual(self.status_of(self.dot.publish, "e6", "bundle.accepted", "r"), 400)  # sha256 required
        self.dot.publish("e6", "bundle.accepted", "r", sha256="a" * 64)
        self.assertEqual(self.status_of(self.dot.publish, "e7", "note.posted", "r", to="muse" * 1900, summary="s" * 280), 413)
        self.assertEqual(self.s.status()["signals"]["blocked"]["type_not_allowed"], 1)

    def test_secret_tripwire(self):
        for i, text in enumerate(["token ait_" + "A" * 30, "api_key=abcdef123456", "-----BEGIN RSA PRIVATE KEY-----"]):
            self.assertEqual(self.status_of(self.dot.publish, f"s{i}", "note.posted", "r", to="muse", summary=text), 400)
        self.assertEqual(self.s.status()["signals"]["blocked"]["secret:agent-infra token"], 1)
        self.assertEqual(self.s.status()["signals"]["published"], 0)
        with self.s.tx(write=False) as db:  # the offending text is never stored
            self.assertNotIn("ait_", " ".join(str(tuple(r)) for r in db.execute("SELECT * FROM signal_blocked")))

    def test_caused_by_depth_limit(self):
        self.dot.publish("c0", "note.posted", "r", to="muse")
        for i in range(1, 4):
            self.dot.publish(f"c{i}", "note.posted", "r", to="muse", caused_by=f"c{i-1}")
        self.assertEqual(self.status_of(self.dot.publish, "c4", "note.posted", "r", to="muse", caused_by="c3"), 400)
        self.assertEqual(self.status_of(self.dot.publish, "cx", "note.posted", "r", to="muse", caused_by="nope"), 400)
        self.assertEqual(self.s.status()["signals"]["blocked"]["depth"], 1)
        self.assertTrue(self.dot.publish("c3", "note.posted", "r", to="muse", caused_by="c2")["duplicate"])  # retry still ok

    def test_rate_limit_per_seat(self):
        self.s.signal_rate = (2, 60)
        self.dot.publish("r1", "note.posted", "r", to="muse")
        self.dot.publish("r2", "note.posted", "r", to="muse")
        self.assertEqual(self.status_of(self.dot.publish, "r3", "note.posted", "r", to="muse"), 429)
        self.assertTrue(self.dot.publish("r2", "note.posted", "r", to="muse")["duplicate"])  # retries are free
        self.muse.publish("r4", "note.posted", "r", to="muse")  # other seat unaffected

    def test_visibility(self):
        self.dot.publish("v1", "note.posted", "r", to="muse")
        self.dot.publish("v2", "note.posted", "r", to="codex")
        self.dot.publish("v3", "bundle.accepted", "r", sha256="a" * 64)  # omitted `to` = "all"
        self.dot.publish("v4", "note.posted", "r", to="topic:ops")
        ids = lambda c, **k: [x["event_id"] for x in c.signals(after=0, **k)["signals"]]
        self.assertEqual(ids(self.muse), ["v1", "v3"])
        self.assertEqual(ids(self.codex), ["v2", "v3"])
        self.assertEqual(ids(self.codex, topic="ops"), ["v2", "v3", "v4"])
        self.assertEqual(len(self.s.signals({"after": "0"})["signals"]), 4)  # admin sees all

    def test_multi_target_and_all_visibility(self):
        sha = "a" * 64
        self.dot.publish("m1", "note.posted", "r", to=["muse", "codex"])
        self.dot.publish("m2", "note.posted", "r", to=["topic:ops", "muse"])
        self.dot.publish("m3", "bundle.accepted", "r", to="all", sha256=sha)
        self.dot.publish("m4", "note.posted", "r", to=["muse", "muse"])  # duplicates collapse
        ids = lambda c, **k: [x["event_id"] for x in c.signals(after=0, **k)["signals"]]
        self.assertEqual(ids(self.muse), ["m1", "m2", "m3", "m4"])
        self.assertEqual(ids(self.codex), ["m1", "m3"])
        self.assertEqual(ids(self.codex, topic="ops"), ["m1", "m2", "m3"])
        self.assertEqual(ids(self.nosub_reader()), ["m3"])  # a seat not named still sees "all"
        rows = {x["event_id"]: x for x in self.s.signals({"after": "0"})["signals"]}
        self.assertEqual(rows["m1"]["to"], ["codex", "muse"])  # canonical order
        self.assertEqual(rows["m3"]["to"], "all")
        self.assertEqual(rows["m4"]["to"], "muse")  # a single seat stays a plain string

    def nosub_reader(self):
        return Client(self.url, self.s.create_token("other", ["subscribe"]))

    def test_invalid_targets(self):
        for i, to in enumerate(([], ["muse", "all"], ["a", "b", "c", "d", "e", "f"], [1], "bad target", ["muse", None])):
            self.assertEqual(self.status_of(self.dot.publish, f"bt{i}", "note.posted", "r", to=to), 400)

    def test_all_is_restricted(self):
        sha = "a" * 64
        for i, kind in enumerate(("note.posted", "review.requested", "job.done", "bundle.pending")):
            self.assertEqual(self.status_of(self.dot.publish, f"al{i}", kind, "r", to="all",
                                            requested_action="look"), 400)
        self.assertEqual(self.s.status()["signals"]["blocked"], {"all_type_not_allowed": 4})
        for i in range(5):
            self.dot.publish(f"ok{i}", "bundle.accepted", "r", to="all", sha256=sha)
        self.assertEqual(self.status_of(self.dot.publish, "ok5", "bundle.accepted", "r", to="all", sha256=sha), 429)
        self.assertTrue(self.dot.publish("ok0", "bundle.accepted", "r", to="all", sha256=sha)["duplicate"])
        self.dot.publish("direct", "note.posted", "r", to="muse")  # ordinary addressing is untouched
        self.assertEqual(self.s.status()["signals"]["blocked"]["all_rate_limit"], 1)

    def test_schema_version_on_rows(self):
        self.dot.publish("sv1", "note.posted", "r", to="muse")
        self.assertEqual({x["schema"] for x in self.muse.signals(after=0)["signals"]}, {1})

    def test_omitted_to_is_all(self):
        sha = "a" * 64
        for i, kind in enumerate(("note.posted", "job.done", "bundle.pending")):
            self.assertEqual(self.status_of(self.dot.publish, f"om{i}", kind, "r"), 400)  # chatter via omission refused
        self.assertEqual(self.s.status()["signals"]["blocked"], {"all_type_not_allowed": 3})
        for i in range(5):
            self.dot.publish(f"oa{i}", "bundle.accepted", "r", sha256=sha)
        self.assertEqual(self.status_of(self.dot.publish, "oa5", "bundle.accepted", "r", sha256=sha), 429)
        # omitted and explicit "all" share one budget
        self.assertEqual(self.status_of(self.dot.publish, "oa6", "bundle.accepted", "r", to="all", sha256=sha), 429)
        self.assertEqual(self.s.status()["signals"]["blocked"]["all_rate_limit"], 2)

    def test_requested_action_required_by_type(self):
        self.assertEqual(self.status_of(self.dot.publish, "ra1", "review.requested", "r", to="codex"), 400)
        self.dot.publish("ra2", "review.requested", "r", to="codex", requested_action="review diff, reply approve/changes")
        for kind in ("bundle.rejected", "bundle.conflict", "bundle.quarantine"):
            self.assertEqual(self.status_of(self.dot.publish, "ra-" + kind, kind, "r", to="muse"), 400)
        self.dot.publish("ra3", "note.posted", "r", to="muse")  # optional elsewhere
        for i, bad in enumerate(("", "  ", "x" * 141, "a\nb", 5)):
            self.assertEqual(self.status_of(self.dot.publish, f"rb{i}", "note.posted", "r", to="muse",
                                            requested_action=bad), 400)
        got = self.muse.signals(after=0)["signals"][-1]
        self.assertEqual((got["event_id"], got["requested_action"], got["context_ref"], got["deadline"]),
                         ("ra3", None, None, None))

    def test_context_and_deadline(self):
        d = "2026-12-15T09:00:00+09:00"
        self.dot.publish("cd1", "note.posted", "r", to="muse", requested_action="check", context_ref="repo:a#1/pull/3",
                         deadline=d)
        got = self.muse.signals(after=0)["signals"][0]
        self.assertEqual((got["requested_action"], got["context_ref"], got["deadline"]), ("check", "repo:a#1/pull/3", d))
        self.dot.publish("cd2", "note.posted", "r", to="muse", deadline="2026-12-15T00:00:00Z")
        for i, bad in enumerate(("tomorrow", "2026-12-15", "2026-12-15T09:00:00", "2026-13-40T00:00:00Z", "x" * 41, 7)):
            self.assertEqual(self.status_of(self.dot.publish, f"cb{i}", "note.posted", "r", to="muse", deadline=bad), 400)
        self.assertEqual(self.status_of(self.dot.publish, "cb9", "note.posted", "r", to="muse", context_ref="x" * 201), 400)

    def test_new_fields_are_content_and_tripwired(self):
        base = dict(to=["muse", "codex"], requested_action="check", context_ref="c", deadline="2026-12-15T00:00:00Z")
        r1 = self.dot.publish("n1", "note.posted", "r", **base)
        self.assertTrue(self.dot.publish("n1", "note.posted", "r", **base)["duplicate"])
        self.assertTrue(self.dot.publish("n1", "note.posted", "r", **dict(base, to=["codex", "muse"]))["duplicate"])
        for change in ({"requested_action": "other"}, {"context_ref": "d"}, {"deadline": "2026-12-16T00:00:00Z"},
                       {"to": ["muse"]}, {"to": ["muse", "codex", "dot"]}):
            self.assertEqual(self.status_of(self.dot.publish, "n1", "note.posted", "r", **dict(base, **change)), 409)
        for field in ("requested_action", "context_ref"):
            self.assertEqual(self.status_of(self.dot.publish, "n2", "note.posted", "r", to="muse",
                                            **{field: "api_key=abcdef123456"}), 400)
        self.assertEqual(self.status_of(self.dot.publish, "n3", "note.posted", "r", to=["muse", "password=hunter22"]), 400)
        self.assertEqual(r1["duplicate"], False)

    def test_size_cap_counts_new_fields(self):
        to = ["s" * 99 + str(i) for i in range(5)]
        kw = dict(requested_action="x" * 140, context_ref="y" * 200)
        self.dot.publish("sz0", "note.posted", "r" * 1000, to=to, **kw)  # fits
        self.assertEqual(self.status_of(self.dot.publish, "sz1", "note.posted", "r" * 1500, to=to, **kw), 413)
        self.assertEqual(self.s.status()["signals"]["blocked"], {"too_large": 1})

    def test_ttl_and_cursor_reread(self):
        with patch(T, return_value=1000):
            self.s.publish({"event_id": "t1", "type": "note.posted", "to": "muse", "ref": "r", "ttl_s": 100}, Principal("dot", frozenset({"signal"}), None))
            self.s.publish({"event_id": "t2", "type": "note.posted", "to": "muse", "ref": "r"}, Principal("dot", frozenset({"signal"}), None))
        m = Principal("muse", frozenset({"subscribe"}), None)
        with patch(T, return_value=1050):
            first = self.s.signals({"after": "0"}, m)
        self.assertEqual([x["event_id"] for x in first["signals"]], ["t1", "t2"])
        with patch(T, return_value=1101):  # t1 expired; re-reading from a middle cursor stays stable
            self.assertEqual([x["event_id"] for x in self.s.signals({"after": "0"}, m)["signals"]], ["t2"])
            self.assertEqual(self.s.signals({"after": "1"}, m)["signals"][0]["seq"], 2)
        again = self.s.signals({"after": str(first["next_after"])}, m)
        self.assertEqual(again["signals"], [])
        with patch(T, return_value=1000 + 86400 + 1):
            self.assertEqual(self.s.signals({"after": "0"}, m)["signals"], [])
        with patch(T, return_value=1000 + 86400 * 40):
            self.assertEqual(self.s.prune(30)["signals"], 2)

    def test_server_side_cursor_survives_restart(self):
        self.dot.publish("k1", "note.posted", "r", to="muse")
        self.dot.publish("k2", "note.posted", "r", to="muse")
        first = self.muse.signals()
        self.assertEqual(len(first["signals"]), 2)
        self.muse.ack(first["signals"][0]["seq"])
        self.muse.ack(0)  # cursor never moves backwards
        self.s = Store(self.path)  # restart
        self.assertEqual([x["event_id"] for x in self.s.signals({}, Principal("muse", frozenset({"subscribe"}), None))["signals"]], ["k2"])

    def test_cursors_lists_ack_backlog(self):
        self.dot.publish("c1", "note.posted", "r", to="muse")
        self.dot.publish("c2", "note.posted", "r", to="grok")
        sub = Principal("muse", frozenset({"subscribe"}), None)
        self.assertEqual(self.s.cursors(sub), {"last_seq": 2, "cursors": []})  # never acked = absent
        self.s.ack({"seq": 1}, sub)
        self.s.ack({"seq": 2}, Principal("grok", frozenset({"subscribe"}), None))
        out = self.s.cursors(sub)
        self.assertEqual(out["last_seq"], 2)
        self.assertEqual([(c["consumer"], c["seq"]) for c in out["cursors"]],
                         [("grok", 2), ("muse", 1)])
        self.assertTrue(all(isinstance(c["updated"], float) for c in out["cursors"]))
        with self.assertRaises(Exception):  # subscribe scope required
            self.s.cursors(Principal("muse", frozenset({"signal"}), None))
        # ack past the last issued seq clamps instead of skipping future signals
        self.assertEqual(self.s.ack({"seq": 2**62}, sub), {"consumer": "muse", "seq": 2})
        self.dot.publish("c3", "note.posted", "r", to="muse")
        self.assertEqual([x["event_id"] for x in self.s.signals({}, sub)["signals"]], ["c3"])

    def test_cursors_last_seq_survives_pruning(self):
        # After the newest signals expire, last_seq must still match what ack()
        # clamps to, or a patrol would read an existing cursor as "nothing pending".
        sub = Principal("muse", frozenset({"subscribe"}), None)
        dot = Principal("dot", frozenset({"signal"}), None)
        with patch(T, return_value=1000):
            self.s.publish({"event_id": "p1", "type": "note.posted", "to": "muse", "ref": "r"}, dot)
            self.s.publish({"event_id": "p2", "type": "note.posted", "to": "muse", "ref": "r"}, dot)
            self.s.ack({"seq": 2}, sub)
        with patch(T, return_value=1000 + 86400 * 40):
            self.assertEqual(self.s.prune(30)["signals"], 2)
            out = self.s.cursors(sub)
        self.assertEqual(out["last_seq"], 2)
        self.assertEqual([(c["consumer"], c["seq"]) for c in out["cursors"]], [("muse", 2)])

    def test_long_poll_timeout_and_wakeup(self):
        t0 = time.monotonic()
        r = self.muse.signals(after=0, wait=1)
        self.assertEqual(r["signals"], [])
        self.assertGreaterEqual(time.monotonic() - t0, 0.9)
        self.assertEqual(self.status_of(self.muse.signals, wait=31), 400)
        threading.Timer(0.4, lambda: self.dot.publish("w1", "note.posted", "r", to="muse")).start()
        t0 = time.monotonic()
        r = self.muse.signals(after=0, wait=5)
        self.assertEqual([x["event_id"] for x in r["signals"]], ["w1"])
        self.assertLess(time.monotonic() - t0, 3)
        # an invisible signal does not wake the poll, but the cursor moves past it
        self.dot.publish("w2", "note.posted", "r", to="codex")
        r2 = self.muse.signals(after=r["next_after"], wait=0)
        self.assertEqual(r2["signals"], [])
        self.assertEqual(r2["next_after"], 2)

    def test_consume_signals_helper(self):
        from agentinfra.client import consume_signals
        f = str(Path(self.tmp.name) / "cursor.json")
        self.dot.publish("h1", "note.posted", "r", to="muse")
        got = []
        self.assertEqual(consume_signals(self.muse, got.append, f, wait=0), 1)
        self.assertEqual(consume_signals(self.muse, got.append, f, wait=0), 0)  # idle run: nothing handled
        self.assertEqual([g["event_id"] for g in got], ["h1"])

    def test_suffix_visibility_is_exact(self):
        # "Muse:x" / "mus_:x" must not reach seat muse (LIKE would fold case and treat _ as a wildcard)
        for i, to in enumerate(["Muse:x", "MUSE:x", "mus_:x", "mu.:x", "muse:x", "muse"]):
            self.dot.publish(f"v{i}", "note.posted", "r", to=to)
        self.assertEqual([x["event_id"] for x in self.muse.signals(after=0)["signals"]], ["v4", "v5"])

    def test_event_id_secret_tripwire_and_audit(self):
        secret = "ait_" + "A" * 30
        self.assertEqual(self.status_of(self.dot.publish, secret, "note.posted", "r", to="muse"), 400)
        self.assertEqual(self.status_of(self.dot.publish, secret, "bad.type", "r", to="muse"), 400)  # earlier refusals too
        self.assertEqual(self.status_of(self.dot.publish, secret, "note.posted", "r", to="muse", from_="muse"), 403)
        self.assertEqual(self.s.status()["signals"]["published"], 0)
        with self.s.tx(write=False) as db:
            rows = [tuple(r) for r in db.execute("SELECT * FROM signal_blocked")]
        self.assertEqual(len(rows), 3)
        self.assertNotIn("ait_", str(rows))

    def test_resend_after_prune_is_still_duplicate(self):
        d = Principal("dot", frozenset({"signal"}), None)
        with patch(T, return_value=1000):
            first = self.s.publish({"event_id": "p1", "type": "note.posted", "to": "muse", "ref": "r", "ttl_s": 100}, d)
        with patch(T, return_value=1000 + 86400 * 5):  # signal row pruned, id record kept
            self.assertEqual(self.s.prune(2)["signals"], 1)
            again = self.s.publish({"event_id": "p1", "type": "note.posted", "to": "muse", "ref": "r", "ttl_s": 100}, d)
            self.assertEqual((again["duplicate"], again["seq"]), (True, first["seq"]))
            self.assertEqual(self.s.status()["signals"]["published"], 0)  # no new delivery row
            self.assertEqual(self.s.signals({"after": "0"}, Principal("muse", frozenset({"subscribe"}), None))["signals"], [])
        with patch(T, return_value=1000 + 86400 * 5 + 86400 * 33):  # id record eventually goes too
            self.s.prune(2)
            with self.s.tx(write=False) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM signal_ids").fetchone()[0], 0)

    def test_event_id_probe_by_other_publisher_is_uninformative(self):
        self.dot.publish("q1", "note.posted", "r", to="codex", summary="a")
        for kw in ({"summary": "a"}, {"summary": "different"}):  # same and different content: same answer
            e = self.status_of(self.muse.publish, "q1", "note.posted", "r", to="codex", **kw)
            self.assertEqual(e, 409)
        with self.assertRaises(APIError) as cm:
            self.muse.publish("q1", "note.posted", "r", to="codex", summary="a")
        self.assertNotIn("content", str(cm.exception))
        self.assertEqual(self.s.signals({"after": "0"})["signals"][0]["event_id"], "q1")

    def test_caused_by_requires_a_readable_parent(self):
        self.dot.publish("c1", "note.posted", "r", to="codex")  # muse cannot read this
        self.assertEqual(self.status_of(self.muse.publish, "c2", "note.posted", "r", to="dot", caused_by="c1"), 400)
        self.assertEqual(self.status_of(self.muse.publish, "c3", "note.posted", "r", to="dot", caused_by="ghost"), 400)
        self.assertEqual(self.s.status()["signals"]["blocked"], {"unknown_cause": 2})  # indistinguishable
        self.dot.publish("c4", "note.posted", "r", to="muse")
        self.muse.publish("c5", "note.posted", "r", to="dot", caused_by="c4")  # addressed to me: fine
        self.dot.publish("c6", "note.posted", "r", to="codex", caused_by="c1")  # own signal: fine

    def test_caused_by_expired_parent_looks_missing(self):
        import time as _t
        now = _t.time()
        with patch(T, return_value=now):
            self.dot.publish("e1", "note.posted", "r", to="muse", ttl_s=60)
        with patch(T, return_value=now + 120):  # past expiry, row not yet pruned
            codes = [self.status_of(self.dot.publish, "e2", "note.posted", "r", to="muse", caused_by="e1"),
                     self.status_of(self.dot.publish, "e3", "note.posted", "r", to="muse", caused_by="ghost")]
            self.assertEqual(codes, [400, 400])
            self.assertEqual(self.s.status()["signals"]["blocked"], {"unknown_cause": 2})  # same category

    def test_consume_signals_exclusive_per_cursor_file(self):
        from agentinfra.client import consume_signals
        f = str(Path(self.tmp.name) / "cursor3.json")
        self.dot.publish("x1", "note.posted", "r", to="muse")
        got, inner = [], []

        def slow(sig):
            got.append(sig["event_id"])
            # a concurrent run on the same cursor file backs off at once, no duplicate handling
            inner.append(consume_signals(self.muse, lambda x: got.append("dup"), f, wait=0))
        self.assertEqual(consume_signals(self.muse, slow, f, wait=0), 1)
        self.assertEqual(inner, [0])
        self.assertEqual(got, ["x1"])
        self.assertEqual(consume_signals(self.muse, got.append, f, wait=0), 0)  # lock released afterwards
        self.assertEqual([n for n in os.listdir(self.tmp.name) if n.endswith(".tmp")], [])

    def test_consume_signals_saves_per_signal(self):
        from agentinfra.client import consume_signals
        f = str(Path(self.tmp.name) / "cursor2.json")
        for i in range(3):
            self.dot.publish(f"m{i}", "note.posted", "r", to="muse")
        got = []

        def flaky(sig):
            if sig["event_id"] == "m2":
                raise RuntimeError("stop")
            got.append(sig["event_id"])
        with self.assertRaises(RuntimeError):
            consume_signals(self.muse, flaky, f, wait=0)
        self.assertEqual(consume_signals(self.muse, lambda x: got.append(x["event_id"]), f, wait=0), 1)  # only m2 left
        self.assertEqual(got, ["m0", "m1", "m2"])

    def test_client_timeout_covers_wait(self):
        seen = []
        c = Client(self.url, "t" * 40, timeout=10)
        c.call = lambda path, body=None, query=None, timeout=None: seen.append(timeout) or {}
        c.signals(wait=25)
        c.signals(wait=0)
        self.assertEqual(seen, [35, 10])

    def test_probe_url_rejects_non_http_schemes(self):
        from agentinfra.client import probe_url
        ok, msg = probe_url("file:///etc/passwd")
        self.assertFalse(ok)
        self.assertEqual(msg, "invalid scheme")
        ok2, msg2 = probe_url("ftp://127.0.0.1/test")
        self.assertFalse(ok2)
        self.assertEqual(msg2, "invalid scheme")

    def test_run_worker_survives_oserror_on_finish(self):
        from agentinfra.client import run_worker

        class FlakyClient:
            def __init__(self):
                self.claimed = False
            def claim(self, worker, kind=None, lease=60, wait=0):
                if self.claimed:
                    return None
                self.claimed = True
                return {"id": "j1", "kind": "demo", "lease": "l1", "payload": {}}
            def renew(self, jid, worker, lease, extend=60):
                return {}
            def finish(self, jid, worker, lease, status, result):
                raise OSError("transient disconnect")

        logs = []
        done = run_worker(FlakyClient(), "w1", "demo", lambda job: "ok", max_jobs=1, log=logs.append)
        self.assertEqual(done, 1)
        self.assertTrue(any("finish failed" in m for m in logs))
