import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock
import urllib.request
from contextlib import closing
from pathlib import Path

from agentinfra.gateway import (FLAG_RPM, MAX_BYTES, Gateway, Handler, access_claims, authenticate, authenticate_headers, load_clients, main, read_export,
                                signal_query)
from agentinfra.server import Server
from agentinfra.store import Principal, Store
from tools.export_status import build
from tools.publish_export import publish, tripwire

TOKEN = "x" * 40


def envelope(now, **kw):
    return dict({"schema": 1, "sensitivity": "external-approved", "generated_at": now, "data": {"ok": True}}, **kw)


def jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.sig"


class Unit(unittest.TestCase):
    def test_auth(self):
        clients = {"dot": {"sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "exports": ["status"]}}
        self.assertEqual(authenticate(clients, "Bearer " + TOKEN), "dot")
        self.assertIsNone(authenticate(clients, "Bearer " + "y" * 40))
        self.assertEqual(authenticate_headers(clients, {"X-API-Key": TOKEN}), "dot")
        self.assertEqual(authenticate_headers(clients, {"Api-Key": TOKEN}), "dot")
        self.assertIsNone(authenticate_headers(clients, {"X-API-Key": "y" * 40}))

    def test_exports(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root / "status.json"
            now = time.time()
            data = envelope(now)
            path.write_text(json.dumps(data))
            self.assertEqual(read_export(root, "status", 60, now), data)
            with self.assertRaises(ValueError):
                read_export(root, "status", 60, now + 61)
            with self.assertRaises(ValueError):
                read_export(root, "../status", 60, now)
            path.write_text(json.dumps(dict(data, sensitivity="internal")))
            with self.assertRaises(ValueError):
                read_export(root, "status", 60, now)
            path.write_bytes(b"x" * (MAX_BYTES + 1))
            with self.assertRaises(ValueError):
                read_export(root, "status", 60, now)
            path.unlink()
            (root / "secret").write_text(json.dumps(data))
            path.symlink_to(root / "secret")
            with self.assertRaises(OSError):
                read_export(root, "status", 60, now)

    def test_per_export_max_age(self):
        with tempfile.TemporaryDirectory() as d:
            root, now = Path(d), time.time()
            (root / "catalog.json").write_text(json.dumps(envelope(now - 86400, max_age_s=7 * 86400)))
            self.assertTrue(read_export(root, "catalog", 900, now))
            (root / "catalog.json").write_text(json.dumps(envelope(now, max_age_s=10**9)))
            with self.assertRaises(ValueError):  # above the cap
                read_export(root, "catalog", 900, now)

    def test_access_claims(self):
        self.assertEqual(access_claims(jwt({"aud": ["a"]}))["aud"], ["a"])
        self.assertIsNone(access_claims("garbage"))

    def test_tripwire_and_publish(self):
        self.assertIn("agent-infra token", tripwire('{"t":"ait_' + "a" * 30 + '"}'))
        self.assertIn("private ipv4", tripwire('{"h":"100.101.1.2"}'))
        self.assertIn("secret-like key", tripwire('{"api_key": "x"}'))
        self.assertEqual(tripwire('{"market":"BTC-PERP","sharpe":1.2}'), [])
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                publish(d, "status", {"host": "10.0.0.5"})
            publish(d, "catalog", {"markets": ["BTC"]}, max_age=86400)
            self.assertEqual(read_export(d, "catalog", 900)["max_age_s"], 86400)
            self.assertEqual(oct(os.stat(Path(d) / "catalog.json").st_mode & 0o777), "0o640")

    def test_status_exporter_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            s = Store(Path(d) / "db")
            s.heartbeat({"id": "mdf:hl", "host": "secret-host-name", "kind": "collector", "metrics": {"ip": "1.2.3.4"}})
            s.set_desired({"id": "mdf:pm", "max_silence": 60})
            s.submit({"id": "j", "kind": "r", "ref": "private-ref"})
            out = build(Path(d) / "db", now=time.time() + 120)
            text = json.dumps(out)
            for leaked in ("secret-host-name", "1.2.3.4", "private-ref"):
                self.assertNotIn(leaked, text)
            self.assertEqual(out["desired"], {"missing": 1})
            self.assertEqual(out["jobs"], {"queued": 1})
            self.assertEqual(out["services"][0]["id"], "mdf:hl")


class HTTP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "status.json").write_text(json.dumps(envelope(time.time())))
        clients = {"dot": {"sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "exports": ["status"]}}
        self.server = Gateway(("127.0.0.1", 0), root, clients, rpm=5, access_aud="aud1", unauth_rpm=3)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def get(self, path, token=TOKEN, access=True, method="GET"):
        h = {}
        if token:
            h["Authorization"] = "Bearer " + token
        if access:
            h["Cf-Access-Jwt-Assertion"] = jwt({"aud": ["aud1"], "exp": time.time() + 60}) if access is True else access
        req = urllib.request.Request(self.base + path, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_flow(self):
        self.assertEqual(self.get("/v1/exports/status")[0], 200)
        self.assertEqual(self.get("/v1/exports/features")[0], 403)
        self.assertEqual(self.get("/v1/exports/nope")[0], 404)
        self.assertEqual(self.get("/v1/exports/status?x=1")[0], 200)
        self.assertEqual(self.get("/v1/exports/status", method="POST")[0], 405)

    def test_access_mode_off(self):
        # Funnel-style route: no Access header, bearer token is the authentication.
        root = Path(self.tmp.name)
        clients = {"dot": {"sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "exports": ["status"]}}
        server = Gateway(("127.0.0.1", 0), root, clients, require_access=False)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        def get(path, token=TOKEN):
            h = {"Authorization": "Bearer " + token} if token else {}
            req = urllib.request.Request(base + path, headers=h)
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code

        self.assertEqual(get("/v1/exports/status"), 200)
        self.assertEqual(get("/v1/exports/status", token=None), 401)
        self.assertEqual(get("/v1/exports/status", token="y" * 40), 401)

    def test_access_mode_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            clients = Path(d) / "clients.json"
            clients.write_text(json.dumps(
                {"dot": {"sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "exports": ["status"]}}))
            for extra in (["--access-mode", "off", "--require-access"],
                          ["--access-mode", "off", "--access-aud", "aud1"],
                          ["--access-mode", "require", "--access-mode", "off"],
                          ["--access-mode", "off", "--access-aud="]):
                with self.assertRaises(SystemExit):
                    main(["--root", d, "--clients", str(clients)] + extra)

    def test_access_tripwire(self):
        self.assertEqual(self.get("/health", access=False)[0], 401)
        self.assertEqual(self.get("/health", access=jwt({"aud": ["other"]}))[0], 401)
        self.assertEqual(self.get("/health", access=jwt({"aud": "aud1", "exp": time.time() - 10}))[0], 401)

    def test_rate_limits(self):
        codes = [self.get("/health")[0] for _ in range(6)]
        self.assertEqual(codes[-1], 429)
        bad = [self.get("/health", token="z" * 40)[0] for _ in range(4)]
        self.assertEqual(bad, [401, 401, 401, 429])

    def test_write_methods_rate_limited(self):
        codes = [self.get("/health", method=m)[0] for m in ("POST", "PUT", "PATCH", "DELETE")]
        self.assertEqual(codes, [405, 405, 405, 429])
        self.assertEqual(self.get("/health", token="z" * 40)[0], 429)  # shared bucket

    def test_reload_between_auth_and_authz(self):
        import agentinfra.gateway as gw
        original = gw.authenticate

        def auth_then_reload(clients, header):
            result = original(clients, header)
            self.server.clients = {"other": {"sha256": "0" * 64, "exports": []}}  # client removed
            return result

        initial = self.server.clients
        gw.authenticate = auth_then_reload
        self.addCleanup(setattr, gw, "authenticate", original)
        for path in ("/v1/exports", "/v1/exports/status"):
            self.server.clients = initial
            self.assertEqual(self.get(path)[0], 200)
        self.assertEqual(self.get("/v1/exports/status")[0], 401)  # next request sees the new map

    def test_slow_client_does_not_block(self):
        import socket
        s = socket.create_connection(self.server.server_address)  # sends nothing
        self.addCleanup(s.close)
        t0 = time.monotonic()
        self.assertEqual(self.get("/health")[0], 200)
        self.assertLess(time.monotonic() - t0, 2)

    def test_post_with_unread_body_closes_connection_cleanly(self):
        import http.client
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        self.addCleanup(conn.close)
        conn.request("POST", "/v1/exports/status", body=b"A" * 4096,
                     headers={"Content-Length": "4096"})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 405)
        self.assertEqual(resp.getheader("Connection"), "close")


PROXY = "p" * 40


class SignalsHTTP(unittest.TestCase):
    """External signal API: Gateway (authenticates, limits) -> internal API (proxy scope only)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "status.json").write_text(json.dumps(envelope(time.time())))
        self.store = Store(root / "db")
        self.admin = "a" * 40
        self.internal = Server(("127.0.0.1", 0), self.store, self.admin, access_log=False)
        self.iurl = f"http://127.0.0.1:{self.internal.server_address[1]}"
        self.start(self.internal)
        self.proxy = self.store.create_token("gw", ["proxy"])
        self.plain = self.store.create_token("muse", ["signal", "subscribe"])
        self.tokens = {n: n[0] * 40 for n in ("dot", "reader", "writer", "none")}
        self.tokens["awai"] = "q" * 40
        self.tokens["hello"] = "h" * 40
        perms = {"dot": {"publish": True, "subscribe": True}, "reader": {"subscribe": True},
                 "writer": {"publish": True}, "none": {},
                 "awai": {"publish": True, "subscribe": True},
                 "hello": {"publish": True, "subscribe": True}}
        clients = {n: {"sha256": hashlib.sha256(t.encode()).hexdigest(), "exports": [], "signals": perms[n]}
                   for n, t in self.tokens.items()}
        clients["hello"].update({"exports": ["status"], "mcp": True})
        for who in ("reader", "writer", "none"):
            clients[who]["mcp"] = True
        self.gw = Gateway(("127.0.0.1", 0), root, clients, rpm=100, internal_url=self.iurl,
                          proxy_token=self.proxy, signal_rpm=5, flag_seats=("awai",))
        self.start(self.gw)
        self.base = f"http://127.0.0.1:{self.gw.server_address[1]}"

    def start(self, server):
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def call(self, base, path, token, body=None, headers=None, method=None):
        h = dict(headers or {})
        if token:
            h["Authorization"] = "Bearer " + token
        data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        req = urllib.request.Request(base + path, data=data, headers=h, method=method or ("POST" if data else "GET"))
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def ext(self, who, path="/v1/signals", body=None):
        return self.call(self.base, path, self.tokens.get(who, who), body)

    @staticmethod
    def sig(event_id, **kw):
        return dict({"event_id": event_id, "type": "note.posted", "ref": "repo#1", "to": "muse"}, **kw)

    def test_external_auth_rejected(self):
        self.assertEqual(self.ext(None, body=self.sig("a1"))[0], 401)
        self.assertEqual(self.ext("z" * 40, body=self.sig("a1"))[0], 401)
        self.assertEqual(self.ext(None)[0], 401)
        self.assertEqual(self.ext(self.proxy)[0], 401)  # the internal token is not a client credential
        self.assertEqual(self.store.status()["signals"]["published"], 0)

    def test_flag_unauthenticated_seq_only(self):
        # No signals yet: seq 0, and only the seq field is exposed.
        self.assertEqual(self.call(self.base, "/v1/flag/awai", None), (200, {"seq": 0}))
        # A signal to another seat does not move the flag.
        self.assertEqual(self.ext("dot", body=self.sig("f1", to="muse"))[0], 200)
        self.gw.flag_cache.clear()
        self.assertEqual(self.call(self.base, "/v1/flag/awai", None), (200, {"seq": 0}))
        # A signal to ext:awai moves it to that seq.
        code, out = self.ext("dot", body=self.sig("f2", to="ext:awai"))
        self.assertEqual(code, 200)
        self.gw.flag_cache.clear()
        self.assertEqual(self.call(self.base, "/v1/flag/awai", None), (200, {"seq": out["seq"]}))
        # Unconfigured seats and query shaping are refused; auth endpoints unchanged.
        self.assertEqual(self.call(self.base, "/v1/flag/dot", None)[0], 404)
        self.assertEqual(self.call(self.base, "/v1/flag/awai?after=0", None)[0], 404)
        self.assertEqual(self.call(self.base, "/health", None)[0], 401)
        self.assertEqual(self.ext(None)[0], 401)

    def test_flag_cached_reads_do_not_spend_budget(self):
        # Reads inside the cache window are served without touching the shared
        # budget, so a flood of reads cannot hold the flag at 429.
        self.assertEqual(self.call(self.base, "/v1/flag/awai", None), (200, {"seq": 0}))
        for _ in range(FLAG_RPM + 5):
            self.assertEqual(self.call(self.base, "/v1/flag/awai", None), (200, {"seq": 0}))
        # Refreshes still share one budget once the cache has expired.
        for _ in range(FLAG_RPM - 1):
            self.gw.flag_cache.clear()
            self.assertEqual(self.call(self.base, "/v1/flag/awai", None)[0], 200)
        self.gw.flag_cache.clear()
        self.assertEqual(self.call(self.base, "/v1/flag/awai", None)[0], 429)

    def test_external_new_fields_and_all(self):
        ok = self.sig("x1", to=["muse", "codex"], requested_action="review", context_ref="repo#1",
                      deadline="2026-12-15T09:00:00+09:00")
        self.assertEqual(self.ext("dot", body=ok)[0], 200)
        row = self.store.signals({"after": "0"})["signals"][0]
        self.assertEqual((row["to"], row["requested_action"], row["from"]), (["codex", "muse"], "review", "ext:dot"))
        self.assertEqual(self.ext("dot", body=self.sig("x2", to="all"))[0], 400)  # note.posted is not an "all" type
        self.assertEqual(self.ext("dot", body=self.sig("x3", type="review.requested", to="muse"))[0], 400)
        self.assertEqual(self.ext("dot", body=self.sig("x4", deadline="soon"))[0], 400)
        self.assertEqual(self.ext("dot", body=self.sig("x5", requested_action="a" * 1100))[0], 413)  # gateway cap first

    def test_permissions(self):
        for who in ("none", "reader"):
            self.assertEqual(self.ext(who, body=self.sig("p1"))[0], 403)
        for who in ("none", "writer"):
            self.assertEqual(self.ext(who)[0], 403)
        self.assertEqual(self.ext("writer", body=self.sig("p2"))[0], 200)
        self.assertEqual(self.ext("reader")[0], 200)
        self.assertEqual(self.store.status()["signals"]["published"], 1)

    def test_roundtrip_and_identity(self):
        code, out = self.ext("dot", body=self.sig("r1", to="muse", summary="hi"))
        self.assertEqual((code, out["duplicate"]), (200, False))
        self.assertTrue(self.ext("dot", body=self.sig("r1", to="muse", summary="hi"))[1]["duplicate"])
        self.assertEqual(self.ext("dot", body=self.sig("r1", to="muse", summary="other"))[0], 409)
        row = self.store.signals({"after": "0"})["signals"][0]
        self.assertEqual((row["from"], row["to"]), ("ext:dot", "muse"))  # identity is ext:<authenticated client>
        self.store.publish({"event_id": "r2", "type": "note.posted", "ref": "x", "to": "ext:dot"},
                           Principal("muse", frozenset({"signal"}), None))
        self.store.publish({"event_id": "r3", "type": "note.posted", "ref": "x", "to": "other"},
                           Principal("muse", frozenset({"signal"}), None))
        got = self.ext("dot", "/v1/signals?after=0")[1]
        self.assertEqual([x["event_id"] for x in got["signals"]], ["r2"])
        # unknown/internal-only parameters are refused; another seat's cursor cannot be chosen
        self.assertEqual(self.ext("dot", "/v1/signals?consumer=muse")[0], 400)
        self.assertEqual(self.ext("dot", "/v1/signals?after=x")[0], 400)

    def test_long_poll_wakes(self):
        def later():
            time.sleep(0.5)
            self.store.publish({"event_id": "w1", "type": "note.posted", "ref": "x", "to": "ext:dot"},
                               Principal("muse", frozenset({"signal"}), None))
        threading.Thread(target=later, daemon=True).start()
        t0 = time.monotonic()
        code, out = self.ext("dot", "/v1/signals?after=0&wait=5")
        self.assertEqual((code, [x["event_id"] for x in out["signals"]]), (200, ["w1"]))
        self.assertLess(time.monotonic() - t0, 4)

    def test_wait_and_limit_clamped(self):
        self.assertEqual(signal_query({"wait": "999", "limit": "5000", "after": "7", "topic": "t"}),
                         {"wait": 10, "limit": 100, "after": 7, "topic": "t"})
        for bad in ({"wait": "-1"}, {"wait": "1.5"}, {"consumer": "x"}, {"topic": "a b"}):
            with self.assertRaises(ValueError):
                signal_query(bad)
        # consumer: only the caller's own seat, and it is stripped from the upstream query
        self.assertEqual(signal_query({"after": "3", "consumer": "ext:dot"}, "ext:dot"), {"after": 3})
        for seat, bad in ((None, "ext:dot"), ("ext:dot", "ext:reader"), ("ext:dot", "dot"), ("ext:dot", ""),
                          ("ext:dot", "ext:dot:w1"), ("ext:dot", "EXT:dot")):
            with self.assertRaises(ValueError):
                signal_query({"consumer": bad}, seat)

    def upstream_spy(self):
        spy = mock.patch.object(Handler, "_upstream", autospec=True, side_effect=Handler._upstream)
        self.addCleanup(spy.stop)
        return spy.start()

    def cursor(self, seat):
        with closing(sqlite3.connect(self.store.path)) as db:
            row = db.execute(
                "SELECT seq FROM signal_cursors WHERE consumer=?", (seat,)).fetchone()
        return row and row[0]

    def test_inbox_consumer_via_gateway(self):
        mus = Principal("muse", frozenset({"signal"}), None)
        for i in (1, 2):
            self.store.publish({"event_id": f"c{i}", "type": "note.posted", "ref": "x", "to": "ext:dot"}, mus)
        spy = self.upstream_spy()
        # matching consumer: GET and ack succeed; consumer is not forwarded upstream
        code, out = self.ext("dot", "/v1/signals?after=0&consumer=ext:dot")
        self.assertEqual((code, [x["event_id"] for x in out["signals"]]), (200, ["c1", "c2"]))
        self.assertNotIn("consumer", spy.call_args.args[3])
        code, out = self.ext("dot", "/v1/signals/ack", {"seq": 1, "consumer": "ext:dot"})
        self.assertEqual((code, out), (200, {"consumer": "ext:dot", "seq": 1}))
        self.assertEqual(json.loads(spy.call_args.args[4]), {"seq": 1})
        self.assertEqual(self.cursor("ext:dot"), 1)
        # mismatched / duplicated consumer: 400, upstream not called, cursors unchanged
        spy.reset_mock()
        for q in ("consumer=muse", "consumer=ext:reader", "consumer=dot", "consumer=", "consumer=ext:dot:w1",
                  "consumer=ext:dot&consumer=muse", "consumer=muse&consumer=ext:dot", "after=0&after=1"):
            self.assertEqual(self.ext("dot", "/v1/signals?" + q)[0], 400, q)
        for bad in ({"seq": 2, "consumer": "muse"}, {"seq": 2, "consumer": "ext:reader"},
                    {"seq": 2, "consumer": "dot"}, {"seq": 2, "consumer": None}, {"seq": 2, "consumer": ["ext:dot"]},
                    {"consumer": "ext:dot"}, {"seq": 2, "consumer": "ext:dot", "extra": 1}):
            self.assertEqual(self.ext("dot", "/v1/signals/ack", bad)[0], 400, bad)
        dup = b'{"seq": 2, "consumer": "muse", "consumer": "ext:dot"}'
        self.assertEqual(self.ext("dot", "/v1/signals/ack", dup)[0], 400)
        self.assertEqual(self.ext("reader", "/v1/signals/ack", {"seq": 2, "consumer": "ext:dot"})[0], 400)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual((self.cursor("ext:dot"), self.cursor("ext:reader"), self.cursor("muse")), (1, None, None))
        # extra keys are still refused alongside a valid consumer
        for q in ("consumer=ext:dot&cursor=1", "consumer=ext:dot&from=muse"):
            self.assertEqual(self.ext("dot", "/v1/signals?" + q)[0], 400, q)
        self.assertEqual(spy.call_count, 0)

    def test_inbox_journal_via_gateway(self):
        from agentinfra.client import Client
        from agentinfra.inbox import inbox
        self.store.publish({"event_id": "j1", "type": "note.posted", "ref": "x", "to": "ext:dot"},
                           Principal("muse", frozenset({"signal"}), None))
        client = Client(self.base, self.tokens["dot"])
        with inbox(Path(self.tmp.name) / "inbox.db", "gw", consumer="ext:dot") as j:
            self.assertEqual(j.receive(client), 1)
            self.assertEqual(j.process({}.get, lambda e: "receipt"), 1)
            self.assertEqual(j.flush_ack(client), 1)
        self.assertEqual(self.cursor("ext:dot"), 1)

    def test_delegation_cannot_be_forged(self):
        sigs = {"event_id": "d1", "type": "note.posted", "ref": "x", "to": "muse"}
        act = {"X-Infra-Act-As": "ext:muse", "X-Infra-Act-Scopes": "signal,subscribe"}
        # an ordinary or admin token cannot borrow another seat
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.plain, sigs, act)[0], 403)
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.admin, sigs, act)[0], 403)
        # the proxy token alone grants nothing, and reaches nothing but /v1/signals
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.proxy, sigs)[0], 403)
        self.assertEqual(self.call(self.iurl, "/v1/status", self.proxy, headers=act)[0], 403)
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.proxy, sigs, {**act, "X-Infra-Act-Scopes": "admin"})[0], 400)
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.proxy, sigs, {**act, "X-Infra-Act-As": "admin"})[0], 403)
        # a delegated seat still cannot publish as another seat (from spoof stays 403)
        dot = {"X-Infra-Act-As": "ext:dot", "X-Infra-Act-Scopes": "signal"}
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.proxy, dict(sigs, **{"from": "ext:muse"}), dot)[0], 403)
        self.assertEqual(self.store.status()["signals"]["blocked"]["forbidden:from"], 1)
        self.assertEqual(self.call(self.iurl, "/v1/signals", self.proxy, sigs, dot)[0], 200)
        # same through the gateway: a client cannot name another seat
        self.assertEqual(self.ext("dot", body=self.sig("d2", **{"from": "muse"}))[0], 403)
        self.assertEqual(self.ext("dot", body=self.sig("d3", **{"from": "ext:dot:w1"}))[0], 200)
        # delegation is not part of the token type: proxy scope cannot be combined
        with self.assertRaises(ValueError):
            self.store.create_token("bad", ["proxy", "read"])

    def test_external_namespace_cannot_touch_internal_seats(self):
        mus = Principal("muse", frozenset({"signal"}), None)
        self.store.publish({"event_id": "n1", "type": "note.posted", "ref": "x", "to": "dot"}, mus)  # internal seat "dot"
        self.store.publish({"event_id": "n2", "type": "note.posted", "ref": "x", "to": "ext:dot"}, mus)
        got = self.ext("dot", "/v1/signals?after=0")[1]
        self.assertEqual([x["event_id"] for x in got["signals"]], ["n2"])  # never n1
        # the proxy cannot act as a bare/internal seat name, only ext:<client>
        sigs = {"event_id": "n3", "type": "note.posted", "ref": "x", "to": "muse"}
        for seat in ("dot", "muse", "ext", "ext:", "ext:Dot", "ext:dot:sub", "topic:x"):
            self.assertEqual(self.call(self.iurl, "/v1/signals", self.proxy, sigs,
                                       {"X-Infra-Act-As": seat, "X-Infra-Act-Scopes": "signal"})[0], 403, seat)
        # and no internal token can occupy the namespace
        for name in ("ext", "ext:dot", "ext:x"):
            with self.assertRaises(ValueError):
                self.store.create_token(name, ["signal"])

    def test_external_ack(self):
        # subscribe permission is required; publish-only / no-perm clients cannot ack
        for who in ("none", "writer"):
            self.assertEqual(self.ext(who, "/v1/signals/ack", {"seq": 1})[0], 403, who)
        self.store.publish({"event_id": "a0", "type": "note.posted", "ref": "x", "to": "ext:dot"},
                           Principal("muse", frozenset({"signal"}), None))
        code, out = self.ext("dot", "/v1/signals/ack", {"seq": 7})  # clamps to last issued seq
        self.assertEqual((code, out), (200, {"consumer": "ext:dot", "seq": 1}))
        code, out = self.ext("reader", "/v1/signals/ack", {"seq": 1})
        self.assertEqual((code, out["consumer"]), (200, "ext:reader"))
        # cursor never moves backwards, and the consumer cannot be chosen by the client
        self.assertEqual(self.ext("dot", "/v1/signals/ack", {"seq": 0})[1]["seq"], 1)
        for bad in ({"seq": 8, "consumer": "muse"}, {"seq": "8"}, {"seq": -1}, {"seq": True}, {}, {"consumer": "muse"}):
            self.assertEqual(self.ext("dot", "/v1/signals/ack", bad)[0], 400, bad)
        # ack is POST-only and the cursor list is not exposed externally
        self.assertEqual(self.call(self.base, "/v1/signals/ack", self.tokens["dot"], {"seq": 9}, method="PUT")[0], 405)
        self.assertEqual(self.ext("dot", "/v1/signals/cursors")[0], 404)
        # delegation reaches ack but not the cursor list on the internal API
        act = {"X-Infra-Act-As": "ext:dot", "X-Infra-Act-Scopes": "subscribe"}
        self.assertEqual(self.call(self.iurl, "/v1/signals/ack", self.proxy, {"seq": 1}, act)[0], 200)
        self.assertEqual(self.call(self.iurl, "/v1/signals/cursors", self.proxy, headers=act)[0], 403)

    def test_signals_are_post_only(self):
        for m in ("PUT", "PATCH", "DELETE"):
            self.assertEqual(self.call(self.base, "/v1/signals", self.tokens["dot"], self.sig("m1"), method=m)[0], 405, m)
        self.assertEqual(self.store.status()["signals"]["published"], 0)

    def test_limits_and_internal_rules_pass_through(self):
        self.assertEqual(self.ext("dot", body=self.sig("l1", ref="y" * 900))[0], 200)
        self.assertEqual(self.ext("dot", body=self.sig("l2", summary="x" * 270, ref="y" * 800))[0], 413)  # > 1 KiB
        self.assertEqual(self.ext("dot", body=b"{" + b" " * 2000 + b"}")[0], 413)
        self.assertEqual(self.ext("dot", body=b"[1]")[0], 400)
        self.assertEqual(self.ext("dot", body=self.sig("l3", type="hello.world"))[0], 400)
        self.assertEqual(self.ext("dot", body=self.sig("l4", summary="password=hunter2hunter2"))[0], 400)
        self.assertEqual(self.ext("dot", body=self.sig("l5", caused_by="ghost"))[0], 400)
        self.assertEqual(self.ext("dot", body=self.sig("l6"))[0], 429)  # 5 publishes/min externally; oversize bodies do not count
        self.assertEqual(self.ext("reader")[0], 200)  # subscribe is a separate budget

    def test_internal_down(self):
        self.internal.shutdown()
        self.internal.server_close()
        self.assertEqual(self.ext("dot", "/v1/signals?after=0")[0], 503)
        self.assertEqual(self.ext("dot", body=self.sig("x1"))[0], 503)

    def test_client_config_validation(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "c.json"
            base = {"sha256": "0" * 64, "exports": []}
            for bad in ({"publish": "yes"}, {"post": True}, [True]):
                f.write_text(json.dumps({"dot": dict(base, signals=bad)}))
                with self.assertRaises(ValueError):
                    load_clients(f)
            f.write_text(json.dumps({"dot": dict(base, signals={"publish": True, "subscribe": False})}))
            self.assertTrue(load_clients(f))
            for bad in ({"mcp": "yes"}, {"unknown": True}):
                f.write_text(json.dumps({"dot": dict(base, **bad)}))
                with self.assertRaises(ValueError):
                    load_clients(f)

    def test_access_jwt_requires_numeric_unexpired_exp(self):
        import base64
        from agentinfra.gateway import Handler

        def make_jwt(claims):
            h = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
            p = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            return f"{h}.{p}.sig"

        class DummyServer:
            require_access = True
            access_aud = ""

        class DummyHandler:
            server = DummyServer()
            def __init__(self, jwt):
                self.headers = {"Cf-Access-Jwt-Assertion": jwt}

        self.assertFalse(Handler._access_ok(DummyHandler(make_jwt({"sub": "u"}))))
        self.assertFalse(Handler._access_ok(DummyHandler(make_jwt({"exp": "9999999999"}))))
        self.assertFalse(Handler._access_ok(DummyHandler(make_jwt({"exp": True}))))
        self.assertFalse(Handler._access_ok(DummyHandler(make_jwt({"exp": 1}))))
        self.assertTrue(Handler._access_ok(DummyHandler(make_jwt({"exp": time.time() + 300}))))

    def mcp(self, who="hello", method="tools/list", params=None, request_id=1, headers=None, raw=None):
        body = raw if raw is not None else {"jsonrpc": "2.0", "id": request_id, "method": method,
                                            "params": params or {}}
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        h.update(headers or {})
        return self.call(self.base, "/mcp", self.tokens.get(who, who), body, h)

    def mcp_tool(self, tool, args, who="hello"):
        code, out = self.mcp(who, "tools/call", {"name": tool, "arguments": args})
        self.assertEqual(code, 200, out)
        return out["result"]

    def test_mcp_initialize_and_tools(self):
        code, out = self.mcp(method="initialize", params={
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "hello", "version": "1"}})
        self.assertEqual(code, 200)
        self.assertEqual(out["result"]["protocolVersion"], "2025-03-26")
        self.assertIn("ext:hello", out["result"]["instructions"])
        code, out = self.mcp(method="tools/list")
        self.assertEqual([t["name"] for t in out["result"]["tools"]],
                         ["inbox_poll", "inbox_ack", "inbox_emit", "snapshot_get"])
        # MCP is opt-in per client even when the same bearer can use REST signals.
        self.assertEqual(self.mcp("dot")[0], 403)
        self.assertEqual(self.mcp(None)[0], 401)
        code, out = self.call(self.base, "/mcp", None,
                              {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                              {"Content-Type": "application/json", "Accept": "application/json",
                               "X-API-Key": self.tokens["hello"]})
        self.assertEqual(code, 200, out)
        self.assertEqual(self.call(self.base, "/mcp", self.tokens["hello"], method="GET")[0], 405)
        self.assertEqual(self.call(self.base, "/mcp", self.tokens["hello"], b"{}", method="DELETE")[0], 405)

    def test_mcp_signal_roundtrip_and_cursor(self):
        mus = Principal("muse", frozenset({"signal"}), None)
        self.store.publish({"event_id": "h1", "type": "review.requested", "ref": "repo#82",
                            "to": "ext:hello", "requested_action": "review"}, mus)
        self.store.publish({"event_id": "h2", "type": "note.posted", "ref": "x", "to": "ext:dot"}, mus)
        result = self.mcp_tool("inbox_poll", {"limit": 20})
        self.assertFalse(result["isError"])
        rows = result["structuredContent"]["signals"]
        self.assertEqual([r["event_id"] for r in rows], ["h1"])
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        result = self.mcp_tool("inbox_ack", {"seq": rows[0]["seq"]})
        self.assertEqual(result["structuredContent"], {"consumer": "ext:hello", "seq": rows[0]["seq"]})
        # Omitting after now uses the server-side cursor, so local state loss cannot replay h1.
        self.assertEqual(self.mcp_tool("inbox_poll", {})["structuredContent"]["signals"], [])
        result = self.mcp_tool("inbox_emit", {"signal": {
            "event_id": "h1-done", "type": "job.done", "ref": "repo#82", "to": "muse",
            "caused_by": "h1", "summary": "reviewed"}})
        self.assertFalse(result["isError"], result)
        row = [r for r in self.store.signals({"after": "0"})["signals"] if r["event_id"] == "h1-done"][0]
        self.assertEqual((row["from"], row["to"], row["caused_by"]), ("ext:hello", "muse", "h1"))

    def test_mcp_snapshot_and_validation(self):
        result = self.mcp_tool("snapshot_get", {"name": "status"})
        self.assertEqual(result["structuredContent"]["data"], {"ok": True})
        for tool, args in (("snapshot_get", {"name": "catalog"}),
                           ("inbox_poll", {"wait": 11}),
                           ("inbox_poll", {"after": True}),
                           ("inbox_ack", {"seq": -1}),
                           ("inbox_emit", {"signal": {"event_id": "x", "type": "job.done", "ref": "x",
                                                       "from": "muse"}}),
                           ("inbox_emit", {"signal": {"event_id": "x", "type": "job.done"}})):
            code, out = self.mcp(method="tools/call", params={"name": tool, "arguments": args})
            if tool == "snapshot_get":
                self.assertTrue(out["result"]["isError"], out)
            else:
                self.assertEqual(out["error"]["code"], -32602, out)
        self.assertEqual(self.mcp(method="nope")[1]["error"]["code"], -32601)
        self.assertEqual(self.mcp(raw=b"{")[0], 400)
        self.assertEqual(self.mcp(headers={"Origin": "https://example.invalid"})[0], 403)
        self.assertEqual(self.mcp(headers={"Content-Type": "text/plain"})[0], 415)
        # Notifications get 202 and no JSON-RPC body.
        req = urllib.request.Request(self.base + "/mcp", data=json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}).encode(), headers={
                "Authorization": "Bearer " + self.tokens["hello"], "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual((r.status, r.read()), (202, b""))


    def test_mcp_partial_permissions_and_shared_publish_budget(self):
        for who, expected in (("reader", ["inbox_poll", "inbox_ack"]),
                              ("writer", ["inbox_emit"]), ("none", [])):
            code, out = self.mcp(who, "tools/list")
            self.assertEqual([t["name"] for t in out["result"]["tools"]], expected)
        for who, tool, args in (("reader", "inbox_emit", {"signal": self.sig("no1")}),
                                ("writer", "inbox_poll", {}),
                                ("none", "inbox_poll", {}),
                                ("hello", [], {})):
            code, out = self.mcp(who, "tools/call", {"name": tool, "arguments": args})
            self.assertEqual(out["error"]["code"], -32602, out)
        # REST and MCP publishes share the same 5/min budget; ack remains available.
        for i in range(3):
            self.assertEqual(self.ext("hello", body=self.sig(f"budget-rest-{i}", to="muse"))[0], 200)
        for i in range(2):
            self.assertFalse(self.mcp_tool("inbox_emit", {"signal": self.sig(f"budget-mcp-{i}", to="muse")})["isError"])
        self.assertTrue(self.mcp_tool("inbox_emit", {"signal": self.sig("budget-over", to="muse")})["isError"])
        self.assertFalse(self.mcp_tool("inbox_ack", {"seq": 0})["isError"])

    def test_mcp_protocol_header_and_batch(self):
        self.assertEqual(self.mcp(headers={"MCP-Protocol-Version": "2099-01-01"})[0], 400)
        self.assertEqual(self.mcp(headers={"MCP-Protocol-Version": "2025-06-18"})[0], 200)
        batch = [{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}]
        code, out = self.mcp(raw=json.dumps(batch).encode())
        self.assertEqual(code, 200)
        self.assertEqual([x["id"] for x in out], [1, 2])
        self.assertEqual(self.mcp(raw=json.dumps(batch).encode(),
                                  headers={"MCP-Protocol-Version": "2025-06-18"})[0], 400)
        code, out = self.mcp(raw=b'{"jsonrpc":"2.0","id":1e999,"method":"ping"}')
        self.assertEqual((code, out["id"]), (400, None))
        # Invalid numeric/surrogate JSON values are a clean 400, not a dropped connection.
        for raw in (b'{"event_id":"bad1","type":"note.posted","ref":1e999}',
                    b'{"event_id":"bad2","type":"note.posted","ref":"\\ud800"}'):
            self.assertEqual(self.ext("hello", body=raw)[0], 400)


    def test_locks_via_gateway_and_mcp_single_winner(self):
        import concurrent.futures
        # Synthetic registry for this test only (production: measured seats
        # registered one at a time in deployment configuration).
        self.store.direct_seats = frozenset({"muse", "ext:hello", "ext:dot"})
        self.gw.lock_direct_seats = frozenset({"ext:hello", "ext:dot"})
        for who in ("hello", "dot"):
            self.gw.clients[who]["locks"] = True
        # No locks permission -> 403, upstream identity is ext:<client> only.
        self.assertEqual(self.ext("reader", "/v1/locks/acquire",
                                  {"target": "bot-workspace#85", "action": "確認"})[0], 403)
        def go(who):
            return self.ext(who, "/v1/locks/acquire",
                            {"target": "PR85", "action": "verify", "repo": "bot-workspace",
                             "request_id": f"req-{who}"})[1]["acquired"]
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            results = list(ex.map(go, ["hello", "dot"]))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 1)
        # MCP tools appear only with locks permission and share the same store.
        code, out = self.mcp(method="tools/list")
        names = [t["name"] for t in out["result"]["tools"]]
        self.assertIn("lock_acquire", names)
        result = self.mcp_tool("lock_check", {"target": "bot-workspace#85", "action": "確認"})
        self.assertTrue(result["structuredContent"]["held"])
        self.assertNotIn("attempt_id", result["structuredContent"])


if __name__ == "__main__":
    unittest.main()


class LockGatewayG5G6(unittest.TestCase):
    """あわい G5/G6 regressions: registry mismatch and upstream validation."""

    def test_load_clients_locks_without_registry_is_startup_error(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "c.json"
            base = {"sha256": "0" * 64, "exports": [], "locks": True}
            f.write_text(json.dumps({"hello": base}))
            with self.assertRaises(ValueError):
                load_clients(f)
            self.assertTrue(load_clients(f, frozenset({"ext:hello"})))

    def test_upstream_lock_response_validation(self):
        from agentinfra.gateway import Handler
        body = {"target": "PR85", "action": "review", "repo": "Mizumawari/bot-workspace"}
        expected = Handler._lock_expected("acquire", body)
        self.assertEqual(expected, ("bot-workspace#85", "verify", ""))
        good = {"held": True, "target": "bot-workspace#85", "action": "verify", "scope": "",
                "holder": "ext:hello", "worker": "ext:hello", "fencing": 1, "state": "held",
                "wait_state": "running",
                "acquired_at": 1.0, "heartbeat_at": 1.0, "expires_at": 10801.0,
                "acquired": True, "attempt_id": "a" * 32}
        ok = lambda *a: Handler._lock_response_ok(*a, now=100.0)
        self.assertTrue(ok("acquire", body, expected, "ext:hello", good))
        for bad in ({"acquired": True},                       # shape-only success
                    dict(good, holder="ext:dot"),             # other seat's grant
                    dict(good, acquired="yes"),               # non-bool
                    dict(good, attempt_id=None),
                    dict(good, fencing=True),
                    dict(good, target="bot-workspace#86"),    # key mismatch
                    dict(good, action="fix"),
                    dict(good, expires_at=float("inf"))):
            self.assertFalse(ok("acquire", body, expected, "ext:hello", bad), bad)
        for bad in (dict(good, worker="Codex"),
                    dict(good, acquired_at=1000.0, heartbeat_at=1000.0, expires_at=999.0),
                    dict(good, attempt_id="a" * 32 + "\n")):
            self.assertFalse(ok("acquire", body, expected, "ext:hello", bad), bad)
        # A released check response (full view, state=free) is valid.
        free = dict(good, held=False, state="free")
        del free["attempt_id"], free["acquired"]
        self.assertTrue(ok("check", body, expected, "ext:hello", free))
        self.assertTrue(ok("check", body, expected, "ext:hello", {"held": False}))
        self.assertFalse(ok("acquire", body, expected, "ext:hello",
                            dict(good, acquired_at=1000.0, heartbeat_at=1010.0,
                                 expires_at=1010.0)))
        self.assertTrue(ok("acquire", dict(body, worker=" Codex "), expected, "ext:hello",
                           dict(good, worker="Codex")))
        self.assertFalse(ok("acquire", body, expected, "ext:hello",
                            dict(good, released=True)))
        self.assertFalse(ok("acquire", body, expected, "ext:hello",
                            dict(good, expires_at=10**309)))
        for bad in (dict(good, expires_at=1e308), dict(good, duplicate=True),
                    dict(good, wait_state={})):
            self.assertFalse(ok("acquire", body, expected, "ext:hello", bad), bad)
        hb = dict(body, attempt_id="a" * 32, fencing=1, state="waiting")
        self.assertFalse(ok("heartbeat", hb, expected, "ext:hello", good))
        self.assertFalse(ok("acquire", body, expected, "ext:hello",
                            dict(good, wait_state="waiting")))
        self.assertFalse(ok("acquire", dict(body, ttl_s=10), expected, "ext:hello",
                            dict(good, acquired_at=1000.0, heartbeat_at=2000.0,
                                 expires_at=2010.0)))
        self.assertFalse(ok("acquire", dict(body, ttl_s=10), expected, "ext:hello",
                            dict(good, acquired_at=1000.0, heartbeat_at=1000.0,
                                 expires_at=1001.0)))
        self.assertFalse(ok("events", dict(body, after=42), expected, "ext:hello",
                            {"events": [], "next_after": 0}))
        self.assertFalse(ok("check", body, expected, "ext:hello",
                            dict(good, stale=False, forgotten_release_candidate=True)))
        ev = {"seq": 1, "at": 1.0, "event": "acquired", "actor": "ext:hello",
              "fencing": 1, "detail": None}
        self.assertFalse(ok("events", body, expected, "ext:hello",
                            {"events": [None], "next_after": 1}))
        self.assertFalse(ok("events", body, expected, "ext:hello",
                            {"events": [ev, ev], "next_after": 1}))
        self.assertFalse(ok("events", dict(body, limit=1), expected, "ext:hello",
                            {"events": [ev, dict(ev, seq=2)], "next_after": 2}))
        self.assertFalse(ok("check", body, expected, "ext:hello",
                            dict(free, stale=False, forgotten_release_candidate=True)))
        hb2 = dict(body, attempt_id="a" * 32, fencing=1)
        self.assertFalse(ok("heartbeat", hb2, expected, "ext:hello",
                            dict(good, expires_at=good["heartbeat_at"] + 1)))
        self.assertFalse(ok("check", body, expected, "ext:hello", dict(free, stale=1)))
        self.assertFalse(ok("check", body, expected, "ext:hello",
                            dict(free, worker=[], wait_state={})))
        self.assertFalse(ok("acquire", dict(body, ttl_s=1000, request_id="r1"),
                            expected, "ext:hello",
                            dict(good, duplicate=True, acquired_at=1000.0,
                                 heartbeat_at=1000.0, expires_at=1001.0)))
        self.assertFalse(ok("events", body, expected, "ext:hello",
                            {"events": [dict(ev, detail={"attempt_id": "a" * 32})],
                             "next_after": 1}))
        many = [dict(ev, seq=i + 1) for i in range(101)]
        self.assertTrue(ok("events", body, expected, "ext:hello",
                           {"events": many, "next_after": 101}))
        for ttl, span in ((10, 1), (1000, 700)):
            self.assertFalse(ok("acquire", dict(body, ttl_s=ttl, request_id="r1"),
                                expected, "ext:hello",
                                dict(good, duplicate=True, acquired_at=1000.0,
                                     heartbeat_at=1000.0, expires_at=1000.0 + span)))
        for span in (9, 11):
            self.assertFalse(ok("acquire", dict(body, ttl_s=10, request_id="r1"),
                                expected, "ext:hello",
                                dict(good, duplicate=True, acquired_at=1000.0,
                                     heartbeat_at=1000.0, expires_at=1000.0 + span)))
        self.assertFalse(ok("heartbeat", hb2, expected, "ext:hello",
                            dict(good, expires_at=good["heartbeat_at"] + 604801)))
        self.assertFalse(ok("acquire", dict(body, ttl_s=10, request_id="r1"),
                            expected, "ext:hello",
                            dict(good, duplicate=True, acquired_at=1000.0,
                                 heartbeat_at=1301.0, expires_at=1311.0)))
        self.assertFalse(ok("heartbeat", hb2, expected, "ext:hello",
                            dict(good, expires_at=good["heartbeat_at"] + 10.5)))
        rej0 = dict(good, acquired=False, holder="ext:dot", worker="ext:dot")
        del rej0["attempt_id"]
        for span in (1, 604801):
            self.assertFalse(ok("acquire", body, expected, "ext:hello",
                                dict(rej0, expires_at=rej0["heartbeat_at"] + span)))
        # H1 freshness: expired acquire/heartbeat success is refused.
        expired = dict(good, acquired_at=1.0, heartbeat_at=1.0, expires_at=11.0)
        self.assertFalse(Handler._lock_response_ok(
            "acquire", dict(body, ttl_s=10), expected, "ext:hello", expired, now=100.0))
        self.assertFalse(Handler._lock_response_ok(
            "heartbeat", hb2, expected, "ext:hello", expired, now=100.0))
        self.assertFalse(ok("acquire", body, expected, "ext:hello",
                            dict(good, worker="ext:dot")))
        for bad_worker in ("   ", "x" * 101):
            self.assertFalse(ok("heartbeat", hb2, expected, "ext:hello",
                                dict(good, worker=bad_worker)))
        with self.assertRaises(ValueError):
            Handler._lock_expected("events", dict(body, limit=0))
        with self.assertRaises(ValueError):
            Handler._lock_expected("acquire", dict(body, worker="ext:dot"), "ext:hello")
        self.assertFalse(Handler._lock_response_ok(
            "acquire", dict(body, ttl_s=1000, request_id="r1"), expected, "ext:hello",
            dict(good, duplicate=True, acquired_at=1000.0, heartbeat_at=1000.0,
                 expires_at=2000.0), now=1900.0))
        for bad_worker in ("ext:dot", "   ", "x" * 101):
            self.assertFalse(ok("check", body, expected, "ext:hello",
                                dict(free, worker=bad_worker)))
        for bad_ev in (dict(ev, event=""), dict(ev, actor=""),
                       {k: v for k, v in ev.items() if k != "fencing"},
                       {k: v for k, v in ev.items() if k != "detail"}):
            self.assertFalse(ok("events", body, expected, "ext:hello",
                                {"events": [bad_ev], "next_after": 1}))
        held_check = dict(good, stale=False, forgotten_release_candidate=False)
        del held_check["attempt_id"], held_check["acquired"]
        self.assertTrue(ok("check", body, expected, "ext:hello", held_check))
        no_flags = dict(held_check)
        del no_flags["stale"], no_flags["forgotten_release_candidate"]
        self.assertFalse(ok("check", body, expected, "ext:hello", no_flags))
        self.assertFalse(ok("check", body, expected, "ext:hello",
                            dict(held_check, holder="   ", worker="Codex")))
        for bad_ev in (dict(ev, event="   "), dict(ev, actor="   ")):
            self.assertFalse(ok("events", body, expected, "ext:hello",
                                {"events": [bad_ev], "next_after": 1}))
        self.assertFalse(Handler._lock_response_ok(
            "check", body, expected, "ext:hello",
            dict(held_check, expires_at=1010.0), now=99999.0))
        self.assertFalse(ok("check", body, expected, "ext:hello",
                            dict(free, holder=" ext:hello ", worker="Codex")))
        self.assertFalse(Handler._lock_response_ok(
            "check", body, expected, "ext:hello",
            dict(held_check, acquired_at=10000.0, heartbeat_at=10000.0,
                 expires_at=10010.0), now=100.0))
        no_acq = dict(free)
        del no_acq["acquired_at"]
        self.assertFalse(ok("check", body, expected, "ext:hello", no_acq))
        self.assertFalse(ok("check", body, expected, "ext:hello",
                            dict(free, acquired_at=None)))
        future = dict(good, acquired_at=10000.0, heartbeat_at=10000.0,
                      expires_at=10010.0)
        rel = dict(future, released=True, held=False, state="free")
        del rel["attempt_id"], rel["acquired"]
        self.assertFalse(Handler._lock_response_ok(
            "release", dict(body, fencing=1), expected, "ext:hello", rel, now=100.0))
        rej_f = dict(future, acquired=False, holder="ext:dot", worker="ext:dot")
        del rej_f["attempt_id"]
        self.assertFalse(Handler._lock_response_ok(
            "acquire", body, expected, "ext:hello", rej_f, now=100.0))
        rejected = dict(good, acquired=False, holder="ext:dot", worker="ext:dot")
        del rejected["attempt_id"]
        # Holder TTL may exceed the contender's requested TTL on rejection.
        self.assertTrue(ok("acquire", dict(body, ttl_s=10), expected, "ext:hello",
                           dict(rejected, expires_at=good["heartbeat_at"] + 10800)))
        self.assertFalse(ok("acquire", dict(body, request_id="r1"), expected, "ext:hello",
                            dict(rejected, duplicate=True)))
        self.assertTrue(ok("acquire", body, expected, "ext:hello", rejected))
        self.assertFalse(ok("acquire", body, expected, "ext:hello",
                            dict(rejected, attempt_id="a" * 32)))
        # Malformed requests are refused before upstream.
        for bad_body in ({"target": "PR85", "action": "verify"},
                         {"target": "t#1", "action": "frobnicate"},
                         {"target": "t#1", "action": "verify", "grace_s": 0}):
            with self.assertRaises(ValueError):
                Handler._lock_expected("acquire", bad_body)
