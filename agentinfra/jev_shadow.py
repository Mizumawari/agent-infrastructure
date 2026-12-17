"""JEV shadow evaluation service (advisory only, loopback).

Wraps `jev_runtime.agent_shadow.evaluate` behind seat-token authentication,
rate limits and a content-free audit log. Results are advice for comparison
with human routing; this service never publishes signals, dispatches work or
talks to anything except the evaluator (which alone may call the TypeSafe API).

  python3 -m agentinfra.jev_shadow serve
  python3 -m agentinfra.jev_shadow token create <seat> [--gateway]
  python3 -m agentinfra.jev_shadow token revoke <seat>
  python3 -m agentinfra.jev_shadow token list

See docs/jev-shadow.md.
"""
import argparse
import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:  # deployed with PYTHONPATH=/opt/JEV/src; the service must survive its absence
    from jev_runtime.agent_shadow import evaluate as _jev_evaluate
except Exception:  # noqa: BLE001 - any import-time failure degrades to transport_config_error
    _jev_evaluate = None

DEFAULT_PORT = 8767
DEFAULT_TOKENS = "/var/lib/agent-infrastructure/jev-tokens.json"
DEFAULT_AUDIT = "/var/lib/agent-infrastructure/jev-audit.jsonl"
MAX_BODY = 16 * 1024
DEFAULT_RPM = 10
DEFAULT_DAILY_CAP = 200
MAX_CONCURRENCY = 4
SCOPE = "jev"
SEAT = re.compile(r"[a-z][a-z0-9:_-]{0,63}")
# Seats a gateway token may act as: ext:<gateway client name> (gateway NAME rule).
EXT_SEAT = re.compile(r"ext:[a-z][a-z0-9-]{0,63}")
SEAT_HEADER = "X-Jev-Seat"
REF_MAX = 200
KEY_ENV = "TYPESAFE_API_KEY"


# ---------------------------------------------------------------- tokens

def load_tokens(path):
    """{seat: {"sha256": hex, "scope": "jev", "gateway"?: bool}} — hashes only."""
    try:
        data = json.loads(Path(path).read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or len(data) > 256:
        raise ValueError("invalid token file")
    seen = set()
    for seat, cfg in data.items():
        if (not SEAT.fullmatch(seat) or not isinstance(cfg, dict) or cfg.get("scope") != SCOPE
                or not isinstance(cfg.get("sha256"), str) or not re.fullmatch("[0-9a-f]{64}", cfg["sha256"])
                or cfg["sha256"] in seen or type(cfg.get("gateway", False)) is not bool):
            raise ValueError("invalid token entry")
        seen.add(cfg["sha256"])
    return data


def write_tokens(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".jev-tokens-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def create_token(path, seat, gateway=False):
    if not SEAT.fullmatch(seat):
        raise ValueError("invalid seat name")
    data = load_tokens(path)
    if seat in data:
        raise ValueError("seat already has a token; revoke it first")
    token = "jev_" + secrets.token_urlsafe(32)
    entry = {"sha256": hashlib.sha256(token.encode()).hexdigest(), "scope": SCOPE}
    if gateway:
        entry["gateway"] = True
    data[seat] = entry
    write_tokens(path, data)
    return token


def revoke_token(path, seat):
    data = load_tokens(path)
    if seat not in data:
        return False
    del data[seat]
    write_tokens(path, data)
    return True


def authenticate(tokens, header):
    """Return (seat, cfg) for a valid bearer, else None. Constant-time per entry."""
    if not header.startswith("Bearer ") or not 32 <= len(header[7:]) <= 256:
        return None
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    found = None
    for seat, cfg in tokens.items():
        if hmac.compare_digest(digest, cfg["sha256"]):
            found = (seat, cfg)
    return found


# ---------------------------------------------------------------- limits

class Limits:
    """Per-seat fixed one-minute windows plus one global UTC-day counter (in memory)."""

    def __init__(self, rpm, daily_cap, clock=time.time):
        self.rpm, self.daily_cap, self.clock = rpm, daily_cap, clock
        self.windows, self.day, self.count = {}, None, 0
        self.lock = threading.Lock()

    def permit(self, seat):
        """Return None when allowed, else "rate_limited" / "daily_cap"."""
        now = self.clock()
        minute = int(now // 60)
        day = datetime.fromtimestamp(now, timezone.utc).date()
        with self.lock:
            if day != self.day:
                self.day, self.count = day, 0
            old, n = self.windows.get(seat, (-1, 0))
            n = n + 1 if old == minute else 1
            if n > self.rpm:
                return "rate_limited"
            if self.count >= self.daily_cap:
                return "daily_cap"
            self.windows[seat] = (minute, n)
            self.count += 1
            if len(self.windows) > 1024:  # seats are bounded by the token file; prune stale windows anyway
                self.windows = {k: v for k, v in self.windows.items() if v[0] == minute}
            return None


# ---------------------------------------------------------------- server

def _no_constants(x):
    raise ValueError("nonfinite")


def _unavailable(event, *, send=False):
    return {"mode": "shadow", "schema": 1, "status": "transport_config_error"}


class JevShadow(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, tokens_path, audit_path, *, evaluate=None, send_enabled=False,
                 rpm=DEFAULT_RPM, daily_cap=DEFAULT_DAILY_CAP, clock=time.time):
        super().__init__(address, Handler)
        self.tokens_path, self.audit_path = tokens_path, audit_path
        self.evaluate = evaluate or _jev_evaluate or _unavailable
        self.send_enabled = bool(send_enabled)
        self.limits = Limits(rpm, daily_cap, clock)
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENCY)
        self.audit_lock = threading.Lock()
        self._tokens, self._tokens_sig = {}, None

    def tokens(self):
        """Token file re-read on change (mtime/size), so create/revoke need no restart.
        An unreadable or invalid file authenticates nobody (fail closed)."""
        try:
            st = os.stat(self.tokens_path)
            sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            return {}
        except OSError:
            return {}
        if sig != self._tokens_sig:
            try:
                self._tokens = load_tokens(self.tokens_path)
            except (OSError, ValueError):
                self._tokens = {}
            self._tokens_sig = sig
        return self._tokens

    def audit(self, record):
        """Append one JSON line. Never contains text, previous, tokens or keys. Never raises."""
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            with self.audit_lock:
                fd = os.open(self.audit_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(fd, line.encode())
                finally:
                    os.close(fd)
        except OSError:
            pass


def key_present():
    return bool(os.environ.get(KEY_ENV, "").strip())


class Handler(BaseHTTPRequestHandler):
    server_version = "jev-shadow"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def log_message(self, *args):
        pass  # never log request lines or headers

    def respond(self, code, payload):
        raw = json.dumps(payload, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.close_connection = True
        if self.path.split("?", 1)[0] == "/health":
            return self.respond(200, {"ok": True, "service": "jev-shadow",
                                      "send_enabled": self.server.send_enabled, "key_present": key_present()})
        return self.respond(404, {"error": "not_found"})

    def do_POST(self):
        self.close_connection = True  # unread bodies must not desync keep-alive
        if self.path.split("?", 1)[0] != "/v1/jev/evaluate":
            return self.respond(404, {"error": "not_found"})
        if not self.server.slots.acquire(blocking=False):
            return self.respond(429, {"error": "busy"})
        try:
            self._evaluate()
        finally:
            self.server.slots.release()

    def do_PUT(self):
        self.close_connection = True
        return self.respond(405, {"error": "method_not_allowed"})

    do_PATCH = do_DELETE = do_PUT

    def _seat(self):
        """Authenticated seat, or None after replying 401.

        A token marked gateway=true is the gateway's own act-as credential: it is
        not a seat itself and must name ext:<client> in X-Jev-Seat. For every
        other token X-Jev-Seat is ignored, so it cannot be spoofed from outside.
        """
        found = authenticate(self.server.tokens(), self.headers.get("Authorization", ""))
        if found is None:
            self.respond(401, {"error": "unauthorized"})
            return None
        seat, cfg = found
        if not cfg.get("gateway"):
            return seat
        claimed = self.headers.get(SEAT_HEADER, "")
        if not EXT_SEAT.fullmatch(claimed):
            self.respond(401, {"error": "unauthorized"})
            return None
        return claimed

    def _evaluate(self):
        seat = self._seat()
        if seat is None:
            return
        srv = self.server
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
               "seat": seat, "ref": None, "text_sha256": None}

        def reply(code, payload):
            rec["status"] = payload.get("status") or payload.get("error")
            for k in ("latency_ms", "input_tokens", "answers"):
                if payload.get(k) is not None:
                    rec[k] = payload[k]
            srv.audit(rec)
            return self.respond(code, payload)

        if self.headers.get("Transfer-Encoding"):
            return reply(200, {"status": "invalid_request", "seat": seat, "ref": None})
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return reply(200, {"status": "invalid_request", "seat": seat, "ref": None})
        if size > MAX_BODY:
            return reply(413, {"error": "too_large", "seat": seat})
        if size < 1:
            return reply(200, {"status": "invalid_request", "seat": seat, "ref": None})
        denied = srv.limits.permit(seat)
        if denied:
            return reply(429, {"error": denied, "seat": seat})
        try:
            body = json.loads(self.rfile.read(size), parse_constant=_no_constants)
            if not isinstance(body, dict):
                raise ValueError("object expected")
        except (ValueError, UnicodeDecodeError, RecursionError):
            return reply(200, {"status": "invalid_request", "seat": seat, "ref": None})
        ref = body.pop("ref", None)
        if ref is not None and (not isinstance(ref, str) or len(ref) > REF_MAX
                                or any(ord(c) < 32 or ord(c) == 127 for c in ref)):
            return reply(200, {"status": "invalid_request", "seat": seat, "ref": None})
        rec["ref"] = ref
        if isinstance(body.get("text"), str):
            rec["text_sha256"] = hashlib.sha256(body["text"].encode("utf-8", "surrogatepass")).hexdigest()
        # Everything except ref goes to evaluate unchanged: it owns text/previous validation
        # (unknown keys, length, secrets tripwire → status "blocked").
        try:
            result = asyncio.run(srv.evaluate(body, send=srv.send_enabled))
            if not isinstance(result, dict):
                raise TypeError("evaluate returned non-dict")
        except Exception:  # noqa: BLE001 - the service must not fall over on evaluator faults
            result = {"mode": "shadow", "schema": 1, "status": "transport_config_error"}
        out = dict(result, seat=seat, ref=ref)
        try:
            json.dumps(out, allow_nan=False)
        except (TypeError, ValueError):
            out = {"mode": "shadow", "schema": 1, "status": "invalid_response", "seat": seat, "ref": ref}
        return reply(200, out)


# ---------------------------------------------------------------- CLI

def _env_int(name, default, lo, hi):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = int(raw)
    if not lo <= value <= hi:
        raise ValueError(f"{name} out of range")
    return value


def serve():
    port = _env_int("JEV_SHADOW_PORT", DEFAULT_PORT, 1, 65535)
    rpm = _env_int("JEV_SHADOW_RPM", DEFAULT_RPM, 1, 600)
    cap = _env_int("JEV_SHADOW_DAILY_CAP", DEFAULT_DAILY_CAP, 1, 100000)
    send = os.environ.get("JEV_SHADOW_SEND") == "1"
    server = JevShadow(("127.0.0.1", port), os.environ.get("JEV_SHADOW_TOKENS", DEFAULT_TOKENS),
                       os.environ.get("JEV_SHADOW_AUDIT", DEFAULT_AUDIT), send_enabled=send, rpm=rpm, daily_cap=cap)
    print(json.dumps({"service": "jev-shadow", "port": port, "send_enabled": send, "key_present": key_present(),
                      "evaluator": _jev_evaluate is not None, "rpm": rpm, "daily_cap": cap}), flush=True)

    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


def main(argv=None):
    p = argparse.ArgumentParser(prog="agentinfra.jev_shadow")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    tok = sub.add_parser("token").add_subparsers(dest="action", required=True)
    c = tok.add_parser("create")
    c.add_argument("seat")
    c.add_argument("--gateway", action="store_true",
                   help="gateway act-as token: may name ext:<client> via X-Jev-Seat; not a seat itself")
    tok.add_parser("revoke").add_argument("seat")
    tok.add_parser("list")
    a = p.parse_args(argv)
    if a.cmd == "serve":
        return serve()
    path = os.environ.get("JEV_SHADOW_TOKENS", DEFAULT_TOKENS)
    try:
        if a.action == "create":
            print(create_token(path, a.seat, a.gateway))  # shown once; only the hash is stored
        elif a.action == "revoke":
            if not revoke_token(path, a.seat):
                print("no such seat", file=sys.stderr)
                return 1
        else:
            for seat in sorted(load_tokens(path)):
                print(seat)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
