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
