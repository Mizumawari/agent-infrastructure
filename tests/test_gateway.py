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
import urllib.request
from pathlib import Path

from agentinfra.gateway import MAX_BYTES, Gateway, access_claims, authenticate, main, read_export
from agentinfra.store import Store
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


if __name__ == "__main__":
    unittest.main()
