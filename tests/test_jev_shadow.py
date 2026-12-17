import hashlib
import io
import json
import os
import re
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from agentinfra import jev_shadow
from agentinfra.gateway import Gateway, load_clients
from agentinfra.jev_shadow import JevShadow, Limits, create_token, load_tokens, main, revoke_token

SECRET_KEY_VALUE = "tsk-" + "k" * 40
SECRET_RE = re.compile(r"(?:bearer\s+|sk-)\S+|(?:api[-_ ]?key|password|secret|token)\s*[:=]", re.I)


OK_ANSWERS = {"kind": {"choice": "result", "confidence": 0.9}, "role": {"choice": "review", "confidence": 0.8},
              "review": {"noul": 0.7}, "evidence": {"score": 1.5, "confidence": 0.6}}


class FakeEvaluate:
    """Mirrors the agent_shadow.evaluate contract without network or httpx."""

    def __init__(self):
        self.calls = []

    async def __call__(self, event, *, send=False):
        self.calls.append((dict(event) if isinstance(event, dict) else event, send))
        base = {"mode": "shadow", "model": "jev-1.16.0", "schema": 1}
        if (not isinstance(event, dict) or "text" not in event or set(event) - {"text", "previous"}
                or any(not isinstance(v, str) or not v.strip() or len(v) > 4000 or SECRET_RE.search(v)
                       for v in event.values())):
            return dict(base, status="blocked")
        if not send:
            return dict(base, status="dry_run", questions=["kind", "role", "review", "evidence"])
        if not os.environ.get("TYPESAFE_API_KEY", "").strip():
            return dict(base, status="missing_key")
        return dict(base, status="ok", answers=dict(OK_ANSWERS), input_tokens=123, latency_ms=45)


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(base, path, token=None, body=None, headers=None, method=None):
    h = dict(headers or {})
    if token:
        h["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, headers=h, method=method or ("POST" if data else "GET"))
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


class Base(unittest.TestCase):
    send_enabled = False

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.tokens_path, self.audit_path = root / "jev-tokens.json", root / "jev-audit.jsonl"
        self.muse = create_token(self.tokens_path, "muse")
        self.grok = create_token(self.tokens_path, "grok")
        self.gwtoken = create_token(self.tokens_path, "gateway", gateway=True)
        self.fake = FakeEvaluate()
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("TYPESAFE_API_KEY", None)
        self.jev = self.make()
        self.url = self.base_of(self.jev)

    def make(self, **kw):
        kw.setdefault("evaluate", self.fake)
        kw.setdefault("send_enabled", self.send_enabled)
        server = JevShadow(("127.0.0.1", 0), self.tokens_path, self.audit_path, **kw)
        self.start(server)
        return server

    def start(self, server):
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    @staticmethod
    def base_of(server):
        return f"http://127.0.0.1:{server.server_address[1]}"

    def evaluate(self, body, token=None, headers=None, url=None):
        return call(url or self.url, "/v1/jev/evaluate", token or self.muse, body, headers)

    def audit(self):
        if not self.audit_path.exists():
            return []
        return [json.loads(x) for x in self.audit_path.read_text().splitlines()]


class TokenCLI(Base):
    def test_hash_only_0600_and_cli(self):
        raw = self.tokens_path.read_text()
        self.assertNotIn(self.muse, raw)
        self.assertEqual(stat.S_IMODE(self.tokens_path.stat().st_mode), 0o600)
        data = load_tokens(self.tokens_path)
        self.assertEqual(data["muse"]["sha256"], hashlib.sha256(self.muse.encode()).hexdigest())
        self.assertEqual(data["muse"]["scope"], "jev")
        self.assertTrue(data["gateway"]["gateway"])
        with mock.patch.dict(os.environ, {"JEV_SHADOW_TOKENS": str(self.tokens_path)}):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["token", "create", "dot:probe"]), 0)
            token = out.getvalue().strip()
            self.assertTrue(token.startswith("jev_") and len(token) > 40)
            out = io.StringIO()
            with redirect_stdout(out):
                main(["token", "list"])
            self.assertEqual(out.getvalue().split(), ["dot:probe", "gateway", "grok", "muse"])
            self.assertNotIn(token, out.getvalue())
            self.assertEqual(main(["token", "revoke", "dot:probe"]), 0)
            self.assertEqual(main(["token", "create", "Bad Seat"]), 2)
            self.assertEqual(main(["token", "create", "muse"]), 2)  # no silent overwrite
        self.assertNotIn("dot:probe", load_tokens(self.tokens_path))
        # revoked token stops working without restart
        self.assertTrue(revoke_token(self.tokens_path, "grok"))
        self.assertEqual(self.evaluate({"text": "x"}, self.grok)[0], 401)

    def test_signal_tokens_not_accepted(self):
        # a token from another scope/file (e.g. the signal API) is not a jev token
        self.assertEqual(self.evaluate({"text": "x"}, "ait_" + "a" * 40)[0], 401)
        bad = dict(load_tokens(self.tokens_path))
        bad["muse"] = dict(bad["muse"], scope="signal")
        self.tokens_path.write_text(json.dumps(bad))
        with self.assertRaises(ValueError):
            load_tokens(self.tokens_path)
        self.assertEqual(self.evaluate({"text": "x"})[0], 401)  # invalid file fails closed


class Service(Base):
    def test_health_no_auth_no_key_value(self):
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": SECRET_KEY_VALUE}):
            code, out = call(self.url, "/health")
        self.assertEqual(code, 200)
        self.assertEqual(out, {"ok": True, "service": "jev-shadow", "send_enabled": False, "key_present": True})
        self.assertNotIn(SECRET_KEY_VALUE, json.dumps(out))

    def test_auth_required(self):
        self.assertEqual(call(self.url, "/v1/jev/evaluate", None, {"text": "x"}, {"Authorization": "Bearer"})[0], 401)
        self.assertEqual(call(self.url, "/v1/jev/evaluate", None, {"text": "x"})[0], 401)
        self.assertEqual(self.evaluate({"text": "x"}, "y" * 40)[0], 401)
        self.assertEqual(self.fake.calls, [])

    def test_dry_run_default(self):
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": SECRET_KEY_VALUE}):
            code, out = self.evaluate({"text": "検証結果を報告します", "ref": "issue#42"})
        self.assertEqual(code, 200)
        self.assertEqual(out["status"], "dry_run")
        self.assertEqual((out["seat"], out["ref"]), ("muse", "issue#42"))
        self.assertEqual(self.fake.calls, [({"text": "検証結果を報告します"}, False)])  # ref is not forwarded

    def test_blocked_passthrough(self):
        for body in ({"text": "my api_key: abc"}, {"text": "x" * 4001}, {"text": "ok", "extra": 1}, {"previous": "x"}):
            code, out = self.evaluate(body)
            self.assertEqual((code, out["status"]), (200, "blocked"), body)

    def test_ref_validation(self):
        for ref in ("a\nb", "x" * 201, 5):
            code, out = self.evaluate({"text": "ok", "ref": ref})
            self.assertEqual((code, out["status"]), (200, "invalid_request"))
        self.assertEqual(self.evaluate({"text": "ok", "ref": "x" * 200})[1]["status"], "dry_run")
        self.assertEqual(self.evaluate([1, 2])[1]["status"], "invalid_request")

    def test_body_limit_413(self):
        code, out = self.evaluate({"text": "x" * (17 * 1024)})
        self.assertEqual((code, out["error"]), (413, "too_large"))
        self.assertEqual(self.fake.calls, [])

    def test_seat_rate_limit_429(self):
        server = self.make(rpm=2, clock=lambda: 1_800_000_000.0)
        url = self.base_of(server)
        codes = [self.evaluate({"text": "ok"}, url=url)[0] for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])
        self.assertEqual(self.evaluate({"text": "ok"}, self.grok, url=url)[0], 200)  # per seat

    def test_daily_cap_429_and_utc_reset(self):
        now = [1_800_000_000.0]
        server = self.make(daily_cap=2, clock=lambda: now[0])
        url = self.base_of(server)
        self.assertEqual(self.evaluate({"text": "a"}, url=url)[0], 200)
        self.assertEqual(self.evaluate({"text": "b"}, self.grok, url=url)[0], 200)
        code, out = self.evaluate({"text": "c"}, url=url)
        self.assertEqual((code, out["error"]), (429, "daily_cap"))
        now[0] += 86400
        self.assertEqual(self.evaluate({"text": "d"}, url=url)[0], 200)

    def test_limits_unit(self):
        t = [0.0]
        lim = Limits(1, 10, clock=lambda: t[0])
        self.assertIsNone(lim.permit("a"))
        self.assertEqual(lim.permit("a"), "rate_limited")
        t[0] = 60.0
        self.assertIsNone(lim.permit("a"))

    def test_audit_has_no_content(self):
        text, prev = "機密ではないが本文そのもの-UNIQUE-TEXT", "前回の本文-UNIQUE-PREV"
        self.evaluate({"text": text, "previous": prev, "ref": "r1"})
        self.evaluate({"text": "x" * (17 * 1024)})
        raw = self.audit_path.read_text()
        for needle in (text, prev, self.muse, "UNIQUE"):
            self.assertNotIn(needle, raw)
        self.assertEqual(stat.S_IMODE(self.audit_path.stat().st_mode), 0o600)
        first, second = self.audit()
        self.assertEqual(first["seat"], "muse")
        self.assertNotIn("ref", first)
        self.assertEqual(first["ref_sha256"], hashlib.sha256(b"r1").hexdigest())
        self.assertEqual(first["status"], "dry_run")
        self.assertEqual(first["text_sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertTrue(first["ts"].endswith("Z"))
        self.assertEqual(second["status"], "too_large")

    def test_audit_failure_does_not_break_response(self):
        server = self.make()
        server.audit_path = Path(self.tmp.name) / "missing-dir" / "audit.jsonl"
        self.assertEqual(self.evaluate({"text": "ok"}, url=self.base_of(server))[1]["status"], "dry_run")

    def test_import_failure_degrades(self):
        server = JevShadow(("127.0.0.1", 0), self.tokens_path, self.audit_path)
        with mock.patch.object(server, "evaluate", jev_shadow._unavailable):
            self.start(server)
            url = self.base_of(server)
            self.assertEqual(call(url, "/health")[0], 200)
            self.assertEqual(self.evaluate({"text": "ok"}, url=url)[1]["status"], "transport_config_error")

    def test_evaluator_exception_does_not_crash(self):
        async def boom(event, *, send=False):
            raise RuntimeError("x")
        url = self.base_of(self.make(evaluate=boom))
        self.assertEqual(self.evaluate({"text": "ok"}, url=url)[1]["status"], "transport_config_error")
        self.assertEqual(call(url, "/health")[0], 200)

    def test_seat_header_with_ordinary_token_rejected(self):
        # a delegation claim on a non-gateway token is rejected before evaluation/quota/audit
        for seat in ("ext:dot", "muse", ""):
            self.assertEqual(self.evaluate({"text": "ok"}, headers={"X-Jev-Seat": seat}),
                             (401, {"error": "unauthorized"}), seat)
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.audit(), [])
        code, out = self.evaluate({"text": "ok"})  # no header: unaffected, quota not consumed
        self.assertEqual((code, out["seat"]), (200, "muse"))
        self.assertEqual([r["seat"] for r in self.audit()], ["muse"])

    def test_gateway_token_needs_ext_seat(self):
        self.assertEqual(self.evaluate({"text": "ok"}, self.gwtoken)[0], 401)
        for seat in ("muse", "ext:", "ext:Dot", "gateway", "ext:dot x", "ext:dot:sub"):
            self.assertEqual(self.evaluate({"text": "ok"}, self.gwtoken, {"X-Jev-Seat": seat})[0], 401, seat)
        code, out = self.evaluate({"text": "ok"}, self.gwtoken, {"X-Jev-Seat": "ext:dot"})
        self.assertEqual((code, out["seat"]), (200, "ext:dot"))


class ReviewFixes(Base):
    """Regression tests for the independent review (jev-brief2)."""

    def raw_audit(self):
        return self.audit_path.read_text() if self.audit_path.exists() else ""

    # 1. audit secrecy / evaluator schema
    def test_secret_ref_not_in_audit(self):
        ref = "token=" + SECRET_KEY_VALUE
        code, out = self.evaluate({"text": "ok", "ref": ref})
        self.assertEqual((code, out["ref"]), (200, ref))  # response echoes ref unchanged
        raw = self.raw_audit()
        self.assertNotIn(SECRET_KEY_VALUE, raw)
        self.assertEqual(self.audit()[-1]["ref_sha256"], hashlib.sha256(ref.encode()).hexdigest())

    def _with(self, result):
        async def ev(event, *, send=False):
            return result
        return self.base_of(self.make(evaluate=ev))

    def test_extra_secret_fields_dropped(self):
        url = self._with({"mode": "shadow", "schema": 1, "model": "jev-1.16.0", "status": "ok",
                          "answers": dict(OK_ANSWERS), "input_tokens": 5, "latency_ms": 7.5,
                          "api_key": SECRET_KEY_VALUE, "debug": {"auth": SECRET_KEY_VALUE}})
        code, out = self.evaluate({"text": "ok"}, url=url)
        self.assertEqual((code, out["status"]), (200, "ok"))
        self.assertEqual(set(out), {"mode", "schema", "model", "status", "answers", "input_tokens", "latency_ms",
                                    "seat", "ref"})
        self.assertEqual(out["answers"], OK_ANSWERS)
        self.assertNotIn(SECRET_KEY_VALUE, json.dumps(out))
        self.assertNotIn(SECRET_KEY_VALUE, self.raw_audit())

    def test_bad_answers_become_invalid_response(self):
        bad = [
            {"kind": {"choice": SECRET_KEY_VALUE, "confidence": 0.5}},           # unknown choice
            {"kind": {"choice": "result", "confidence": 0.5, "leak": SECRET_KEY_VALUE}},  # extra field
            {"kind": {"choice": "result", "confidence": 1.5}},                   # out of range
            {"evidence": {"score": 3, "confidence": 0.5}},
            {"review": {"noul": True}},                                           # bool is not a number
            {"review": {"noul": SECRET_KEY_VALUE}},
            {"extra_q": {"noul": 0.5}},
        ]
        for patch in bad:
            answers = dict(OK_ANSWERS, **patch)
            url = self._with({"mode": "shadow", "schema": 1, "status": "ok", "answers": answers})
            code, out = self.evaluate({"text": "ok"}, url=url)
            self.assertEqual((code, out["status"]), (200, "invalid_response"), patch)
            self.assertNotIn("answers", out)
            self.assertNotIn("answers", self.audit()[-1])
        missing = {k: v for k, v in OK_ANSWERS.items() if k != "role"}
        url = self._with({"mode": "shadow", "schema": 1, "status": "ok", "answers": missing})
        self.assertEqual(self.evaluate({"text": "ok"}, url=url)[1]["status"], "invalid_response")
        self.assertNotIn(SECRET_KEY_VALUE, self.raw_audit())

    def test_bad_scalar_fields_and_status(self):
        base = {"mode": "shadow", "schema": 1}
        for result in (dict(base, status="pwned"), dict(base, status="http_error", code="500"),
                       dict(base, status="timeout", latency_ms=-1), dict(base, status="ok", answers=OK_ANSWERS,
                                                                         input_tokens=1.5),
                       dict(base, status="dry_run", questions=[SECRET_KEY_VALUE]),
                       dict(base, status="blocked", answers=OK_ANSWERS), {"status": "ok"}, "not a dict",
                       dict(base, status="ok", answers=OK_ANSWERS, latency_ms=float("nan")),
                       # huge ints must not raise OverflowError (regression: Codex re-review)
                       dict(base, status="ok", answers=OK_ANSWERS, latency_ms=10 ** 400),
                       dict(base, status="ok", answers=OK_ANSWERS, input_tokens=10 ** 400),
                       dict(base, status="http_error", code=10 ** 400),
                       dict(base, status="ok", answers=dict(OK_ANSWERS, role=dict(OK_ANSWERS["role"], **{
                           k: 10 ** 400 for k, v in OK_ANSWERS["role"].items() if k != "choice"})))):
            code, out = self.evaluate({"text": "ok"}, url=self._with(result))
            self.assertEqual((code, out["status"]), (200, "invalid_response"), result)
        code, out = self.evaluate({"text": "ok"}, url=self._with(dict(base, status="http_error", code=500,
                                                                          latency_ms=12)))
        self.assertEqual((out["status"], out["code"]), ("http_error", 500))
        self.assertEqual(self.audit()[-1]["code"], 500)
        self.assertNotIn(SECRET_KEY_VALUE, self.raw_audit())

    # 2. token reload race
    def test_concurrent_rotation_snapshot(self):
        server = self.make()
        stop = threading.Event()
        errors = []

        def reader():
            while not stop.is_set():
                tokens = server.tokens()
                try:  # every published snapshot is a fully validated token map
                    for seat, cfg in tokens.items():
                        assert len(cfg["sha256"]) == 64 and cfg["scope"] == "jev", seat
                except Exception as e:  # noqa: BLE001
                    errors.append(e)
                time.sleep(0.001)
        threads = [threading.Thread(target=reader) for _ in range(4)]
        for t in threads:
            t.start()
        try:
            for i in range(30):
                tok = create_token(self.tokens_path, f"rot{i}")
                self.assertIn(f"rot{i}", server.tokens())
                self.assertTrue(revoke_token(self.tokens_path, f"rot{i}"))
                # once revoke returns, the token must never authenticate again
                self.assertIsNone(jev_shadow.authenticate(server.tokens(), "Bearer " + tok))
        finally:
            stop.set()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.evaluate({"text": "ok"}, url=self.base_of(server))[0], 200)

    def test_token_snapshot_aba_rotation(self):
        # Regression (post-review 2026-12-17): the hashed bytes must be the parsed
        # bytes. Simulate a read that hashes content A while the file already holds
        # B=A+aba; after aba is revoked the file returns to A byte-for-byte, and a
        # (hash(A), tokens(B)) snapshot would keep the revoked token alive.
        server = self.make()
        raw_a = self.tokens_path.read_bytes()
        tok = create_token(self.tokens_path, "aba")
        with mock.patch.object(Path, "read_bytes", return_value=raw_a):
            self.assertEqual(set(server.tokens()), {"muse", "grok", "gateway"})
        self.assertTrue(revoke_token(self.tokens_path, "aba"))
        self.assertEqual(self.tokens_path.read_bytes(), raw_a)
        self.assertNotIn("aba", server.tokens())
        self.assertIsNone(jev_shadow.authenticate(server.tokens(), "Bearer " + tok))

    def test_token_file_utf8_only(self):
        # json.loads(bytes) auto-detects UTF-16/32 and accepts a BOM; the token
        # file must stay UTF-8-only (fail closed) as under the old read_text().
        server = self.make()
        text = self.tokens_path.read_text()
        for enc in ("utf-16", "utf-32", "utf-8-sig"):
            self.tokens_path.write_bytes(text.encode(enc))
            with self.assertRaises(ValueError, msg=enc):
                load_tokens(self.tokens_path)
            self.assertEqual(server.tokens(), {}, enc)
        self.tokens_path.write_text(text)
        self.assertEqual(set(server.tokens()), {"muse", "grok", "gateway"})

    def test_snapshot_is_single_tuple(self):
        server = self.make()
        server.tokens()
        sig, tokens = server._token_snapshot
        self.assertIsNotNone(sig)
        self.assertIn("muse", tokens)
        self.tokens_path.unlink()
        self.assertEqual(server.tokens(), {})
        self.assertEqual(server._token_snapshot, (None, {}))

    # 3. concurrent create/revoke read-modify-write
    def test_concurrent_create_no_lost_updates(self):
        names = [f"seat{i}" for i in range(24)]
        errors = []

        def make(n):
            try:
                create_token(self.tokens_path, n)
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=make, args=(n,)) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(set(names) <= set(load_tokens(self.tokens_path)))
        threads = [threading.Thread(target=revoke_token, args=(self.tokens_path, n)) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(set(load_tokens(self.tokens_path)), {"muse", "grok", "gateway"})

    # 4. default paths
    def test_default_paths(self):
        self.assertEqual(jev_shadow.DEFAULT_TOKENS, "/var/lib/jev-shadow/jev-tokens.json")
        self.assertEqual(jev_shadow.DEFAULT_AUDIT, "/var/lib/jev-shadow/jev-audit.jsonl")
        unit = (Path(__file__).resolve().parent.parent / "deployment" / "jev-shadow.service").read_text()
        self.assertIn("User=jevshadow", unit)
        self.assertIn("StateDirectory=jev-shadow", unit)
        self.assertNotIn("agentinfra\n", unit)

    # 5. audit growth
    def test_audit_rotation_two_generations(self):
        server = self.make(audit_max_bytes=600)
        url = self.base_of(server)
        for i in range(20):
            server.audit({"i": i, "pad": "x" * 100})
        self.assertTrue(Path(str(self.audit_path) + ".1").exists())
        self.assertTrue(Path(str(self.audit_path) + ".2").exists())
        self.assertFalse(Path(str(self.audit_path) + ".3").exists())
        for p in (self.audit_path, Path(str(self.audit_path) + ".1"), Path(str(self.audit_path) + ".2")):
            self.assertLessEqual(p.stat().st_size, 600)
        self.assertEqual(self.evaluate({"text": "ok"}, url=url)[0], 200)

    def test_rejection_records_bounded(self):
        self.jev = self.make(clock=lambda: 1_800_000_000.0)
        self.url = self.base_of(self.jev)
        for _ in range(12):
            self.assertEqual(self.evaluate({"text": "x" * (17 * 1024)})[0], 413)
        recs = [r for r in self.audit() if r["seat"] == "muse"]
        self.assertEqual(len(recs), jev_shadow.REJECT_AUDIT_PER_MIN)
        # evaluated requests are always recorded
        self.evaluate({"text": "ok"})
        self.assertEqual(self.audit()[-1]["status"], "dry_run")

    def test_reject_audit_reports_suppressed(self):
        t = [0.0]
        ra = jev_shadow.RejectAudit(per_min=2, clock=lambda: t[0])
        self.assertEqual([ra.admit("a") for _ in range(4)], [(True, 0), (True, 0), (False, 0), (False, 0)])
        t[0] = 60.0
        self.assertEqual(ra.admit("a"), (True, 2))
        self.assertEqual(ra.admit("b"), (True, 0))

    def test_audit_failure_warns_without_content(self):
        server = self.make()
        server.audit_path = Path(self.tmp.name) / "missing-dir" / "audit.jsonl"
        err = io.StringIO()
        with mock.patch.object(jev_shadow.sys, "stderr", err):
            server.audit({"seat": "muse", "secret": SECRET_KEY_VALUE})
            server.audit({"seat": "muse"})
        lines = err.getvalue().splitlines()
        self.assertEqual(lines, ["jev-shadow: audit write failed (ENOENT)"])  # rate limited to one
        self.assertNotIn(SECRET_KEY_VALUE, err.getvalue())

    # 6. bounded connections
    def test_connection_cap(self):
        import socket
        server = self.make(max_connections=2)
        url = self.base_of(server)
        held = [socket.create_connection(server.server_address) for _ in range(2)]
        self.addCleanup(lambda: [s.close() for s in held])
        deadline = time.monotonic() + 5
        while server.connections._value > 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(server.connections._value, 0)
        extra = socket.create_connection(server.server_address)
        extra.settimeout(3)
        extra.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            data = extra.recv(100)
        except ConnectionResetError:
            data = b""
        extra.close()
        self.assertEqual(data, b"")  # closed before a handler thread was spawned
        for s in held:
            s.close()
        deadline = time.monotonic() + 5
        while server.connections._value < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(server.connections._value, 2)
        self.assertEqual(call(url, "/health")[0], 200)

    # 8. ext: reserved for gateway delegation
    def test_ext_prefix_reserved(self):
        with self.assertRaises(ValueError):
            create_token(self.tokens_path, "ext:dot")
        data = json.loads(self.tokens_path.read_text())
        data["ext:dot"] = {"sha256": "b" * 64, "scope": "jev"}
        self.tokens_path.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            load_tokens(self.tokens_path)
        self.assertEqual(self.evaluate({"text": "ok"})[0], 401)  # fail closed


class SendEnabled(Base):
    send_enabled = True

    def test_missing_key(self):
        code, out = self.evaluate({"text": "ok"})
        self.assertEqual((code, out["status"]), (200, "missing_key"))
        self.assertEqual(self.fake.calls[-1][1], True)
        self.assertTrue(call(self.url, "/health")[1]["send_enabled"])

    def test_ok_audit_fields_without_key(self):
        with mock.patch.dict(os.environ, {"TYPESAFE_API_KEY": SECRET_KEY_VALUE}):
            code, out = self.evaluate({"text": "ok", "ref": "r"})
        self.assertEqual(out["status"], "ok")
        rec = self.audit()[-1]
        self.assertEqual((rec["input_tokens"], rec["latency_ms"]), (123, 45))
        self.assertEqual(rec["answers"]["kind"]["choice"], "result")
        self.assertNotIn(SECRET_KEY_VALUE, self.audit_path.read_text())
        self.assertNotIn(SECRET_KEY_VALUE, json.dumps(out))


class GatewayForward(Base):
    def setUp(self):
        super().setUp()
        self.ctoken = {n: n[0] * 40 for n in ("dot", "nojev", "legacy")}
        clients = {
            "dot": {"sha256": hashlib.sha256(self.ctoken["dot"].encode()).hexdigest(), "exports": [], "jev": True},
            "nojev": {"sha256": hashlib.sha256(self.ctoken["nojev"].encode()).hexdigest(), "exports": [],
                      "jev": False},
            "legacy": {"sha256": hashlib.sha256(self.ctoken["legacy"].encode()).hexdigest(), "exports": []},
        }
        self.gw = Gateway(("127.0.0.1", 0), Path(self.tmp.name), clients, rpm=100,
                          jev_url=self.url, jev_token=self.gwtoken, jev_rpm=3,
                          clock=lambda: 1_800_000_000.0)
        self.start(self.gw)
        self.gurl = self.base_of(self.gw)

    def ext(self, who, body, headers=None):
        return call(self.gurl, "/v1/jev/evaluate", self.ctoken.get(who, who), body, headers)

    def test_forward_acts_as_ext_seat(self):
        code, out = self.ext("dot", {"text": "ok", "ref": "dot-1"}, {"X-Jev-Seat": "muse"})  # spoof ignored
        self.assertEqual((code, out["status"], out["seat"], out["ref"]), (200, "dry_run", "ext:dot", "dot-1"))
        self.assertEqual(self.audit()[-1]["seat"], "ext:dot")

    def test_unauthenticated_rejected(self):
        self.assertEqual(self.ext("", {"text": "ok"})[0], 401)
        self.assertEqual(self.ext("z" * 40, {"text": "ok"})[0], 401)
        self.assertEqual(self.fake.calls, [])

    def test_no_jev_permission(self):
        for who in ("nojev", "legacy"):
            self.assertEqual(self.ext(who, {"text": "ok"})[0], 403, who)
        self.assertEqual(self.fake.calls, [])

    def test_gateway_limits(self):
        self.assertEqual(self.ext("dot", {"text": "x" * (17 * 1024)})[0], 413)
        codes = [self.ext("dot", {"text": "ok"})[0] for _ in range(4)]
        self.assertEqual(codes, [200, 200, 200, 429])
        self.assertEqual(len(self.fake.calls), 3)

    def test_method_and_unavailable(self):
        self.assertEqual(call(self.gurl, "/v1/jev/evaluate", self.ctoken["dot"], method="DELETE")[0], 405)
        clients = {"dot": {"sha256": hashlib.sha256(self.ctoken["dot"].encode()).hexdigest(), "exports": [],
                           "jev": True}}
        off = Gateway(("127.0.0.1", 0), Path(self.tmp.name), clients)
        self.start(off)
        self.assertEqual(call(self.base_of(off), "/v1/jev/evaluate", self.ctoken["dot"], {"text": "ok"})[0], 503)

    def test_wrong_act_as_token_is_unavailable(self):
        # upstream 401 (miswired token) surfaces as 503 without detail
        self.gw.jev_token = self.muse.replace("jev_", "bad_")
        self.assertEqual(self.ext("dot", {"text": "ok"}), (503, {"error": "jev_unavailable"}))

    def test_ordinary_seat_token_as_gateway_token_rejected(self):
        # JEV_GATEWAY_TOKEN misconfigured with a normal seat token: upstream rejects the
        # X-Jev-Seat claim with 401 before evaluating, quota or audit attribution
        self.gw.jev_token = self.muse
        self.assertEqual(self.ext("dot", {"text": "ok"}), (503, {"error": "jev_unavailable"}))
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.audit(), [])

    def test_reserialized_compact_utf8_and_size(self):
        text = "日本語の報告" * 10
        self.assertEqual(self.ext("dot", {"text": text})[1]["status"], "dry_run")
        self.assertEqual(self.fake.calls[-1][0], {"text": text})
        # \uXXXX-escaped input (~15 KiB) re-encodes as compact UTF-8 (~7 KiB) and passes
        body = json.dumps({"text": "あ" * 2500}).encode()
        self.assertTrue(12 * 1024 < len(body) < 16 * 1024)
        self.assertEqual(self.ext("dot", body)[0], 200)
        # input under the limit whose re-encoding grows past it (1e15 -> 1000000000000000.0)
        grow = ('{"text":"ok","n":[' + ",".join(["1e15"] * 3000) + "]}").encode()
        self.assertLess(len(grow), 16 * 1024)
        n = len(self.fake.calls)
        self.assertEqual(self.ext("dot", grow), (413, {"error": "too_large"}))
        self.assertEqual(len(self.fake.calls), n)

    def test_client_config_validation(self):
        path = Path(self.tmp.name) / "clients.json"
        path.write_text(json.dumps({"dot": {"sha256": "a" * 64, "exports": [], "jev": "yes"}}))
        with self.assertRaises(ValueError):
            load_clients(path)
        path.write_text(json.dumps({"dot": {"sha256": "a" * 64, "exports": []}}))
        self.assertNotIn("jev", load_clients(path)["dot"])


if __name__ == "__main__":
    unittest.main()
