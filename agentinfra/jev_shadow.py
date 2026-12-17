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
import errno
import fcntl
import hmac
import json
import math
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
DEFAULT_TOKENS = "/var/lib/jev-shadow/jev-tokens.json"
DEFAULT_AUDIT = "/var/lib/jev-shadow/jev-audit.jsonl"
DEFAULT_AUDIT_MAX_BYTES = 10 * 1024 * 1024  # rotate to .1 (then .2) beyond this
AUDIT_GENERATIONS = 2
REJECT_AUDIT_PER_MIN = 5   # rejection records (413/429/invalid_request) per seat per minute; rest counted
WARN_INTERVAL = 60         # seconds between stderr warnings about audit write failures
MAX_CONNECTIONS = 16       # connections in the request-read phase (before handler admission)
MAX_BODY = 16 * 1024
DEFAULT_RPM = 10
DEFAULT_DAILY_CAP = 200
MAX_CONCURRENCY = 4
SCOPE = "jev"
SEAT = re.compile(r"[a-z][a-z0-9:_-]{0,63}")
# "ext:" is reserved for seats the gateway acts as; direct tokens may not use it.
RESERVED_PREFIX = "ext:"
# Seats a gateway token may act as: ext:<gateway client name> (gateway NAME rule).
EXT_SEAT = re.compile(r"ext:[a-z][a-z0-9-]{0,63}")
SEAT_HEADER = "X-Jev-Seat"
REF_MAX = 200
KEY_ENV = "TYPESAFE_API_KEY"

# Evaluator output schema (jev_runtime.agent_shadow, model jev-1.16.0). Anything else is
# dropped; a mismatch becomes status=invalid_response with no answers.
STATUSES = frozenset({"dry_run", "missing_key", "ok", "blocked", "http_error", "timeout",
                      "transport_error", "transport_config_error", "invalid_response"})
MODEL_RE = re.compile(r"[a-z0-9][a-z0-9.-]{0,31}")
CHOICES = {
    "kind": frozenset({"proposal", "implementation", "result", "correction", "other"}),
    "role": frozenset({"review", "build", "research", "coordinate", "none"}),
}
ANSWER_SHAPES = {  # name -> {field: validator}
    "kind": {"choice": "kind", "confidence": 1},
    "role": {"choice": "role", "confidence": 1},
    "review": {"noul": 1},
    "evidence": {"score": 2, "confidence": 1},
    "duplicate": {"noul": 1},
}
REQUIRED_ANSWERS = frozenset({"kind", "role", "review", "evidence"})


# ---------------------------------------------------------------- tokens

def parse_tokens(raw):
    """Validate token-file bytes: {seat: {"sha256": hex, "scope": "jev", "gateway"?: bool}}.
    UTF-8 only: json.loads(bytes) would auto-detect UTF-16/32 and accept a BOM,
    widening what authenticates beyond the previous read_text() behavior."""
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or len(data) > 256:
        raise ValueError("invalid token file")
    seen = set()
    for seat, cfg in data.items():
        if (not SEAT.fullmatch(seat) or seat.startswith(RESERVED_PREFIX) or not isinstance(cfg, dict) or cfg.get("scope") != SCOPE
                or not isinstance(cfg.get("sha256"), str) or not re.fullmatch("[0-9a-f]{64}", cfg["sha256"])
                or cfg["sha256"] in seen or type(cfg.get("gateway", False)) is not bool):
            raise ValueError("invalid token entry")
        seen.add(cfg["sha256"])
    return data


def load_tokens(path):
    """{seat: {"sha256": hex, "scope": "jev", "gateway"?: bool}} — hashes only."""
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return {}
    return parse_tokens(raw)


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


class _FileLock:
    """Exclusive flock on a stable sidecar file (<tokens>.lock) around read-modify-write.
    The token file itself is replaced atomically, so it cannot carry the lock."""

    def __init__(self, path):
        self.path = Path(str(path) + ".lock")

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(self.fd)
            raise
        return self

    def __exit__(self, *exc):
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)


def create_token(path, seat, gateway=False):
    if not SEAT.fullmatch(seat):
        raise ValueError("invalid seat name")
    if seat.startswith(RESERVED_PREFIX):
        raise ValueError("seat prefix ext: is reserved for gateway-delegated seats")
    with _FileLock(path):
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
    with _FileLock(path):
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


class RejectAudit:
    """Bounds rejection records per seat per minute; suppressed ones are counted and
    reported on the next record that is written for that seat."""

    def __init__(self, per_min=REJECT_AUDIT_PER_MIN, clock=time.time):
        self.per_min, self.clock = per_min, clock
        self.state = {}  # seat -> [minute, written, suppressed]
        self.lock = threading.Lock()

    def admit(self, seat):
        """Return (write?, suppressed_so_far)."""
        minute = int(self.clock() // 60)
        with self.lock:
            st = self.state.get(seat)
            if st is None or st[0] != minute:
                st = self.state[seat] = [minute, 0, st[2] if st else 0]
            if st[1] >= self.per_min:
                st[2] += 1
                return False, 0
            st[1] += 1
            suppressed, st[2] = st[2], 0
            if len(self.state) > 1024:
                self.state = {k: v for k, v in self.state.items() if v[0] == minute or v[2]}
            return True, suppressed


# ---------------------------------------------------------------- evaluator output

# Upper bound for any integer the evaluator reports: huge ints would overflow float
# conversion (math.isfinite) or int->str serialization; they are invalid_response.
MAX_INT = 2 ** 63 - 1


def _int(value):
    if type(value) is not int or not -MAX_INT <= value <= MAX_INT:
        raise ValueError
    return value


def _num(value, maximum=None):
    if type(value) is int:
        _int(value)
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError
    if maximum is not None and value > maximum:
        raise ValueError
    return value


def _answers(raw):
    if not isinstance(raw, dict) or not REQUIRED_ANSWERS <= set(raw) <= set(ANSWER_SHAPES):
        raise ValueError
    out = {}
    for name, answer in raw.items():
        shape = ANSWER_SHAPES[name]
        if not isinstance(answer, dict) or set(answer) != set(shape):
            raise ValueError
        clean = {}
        for field, rule in shape.items():
            value = answer[field]
            if field == "choice":
                if not isinstance(value, str) or value not in CHOICES[rule]:
                    raise ValueError
                clean[field] = value
            else:
                clean[field] = _num(value, rule)
        out[name] = clean
    return out


def sanitize_result(result):
    """Validate evaluator output against the explicit schema and return only known fields.
    Raises ValueError on any mismatch (caller maps it to invalid_response)."""
    if not isinstance(result, dict) or result.get("mode") != "shadow" or result.get("schema") != 1:
        raise ValueError
    status = result.get("status")
    if status not in STATUSES:
        raise ValueError
    out = {"mode": "shadow", "schema": 1, "status": status}
    model = result.get("model")
    if model is not None:
        if not isinstance(model, str) or not MODEL_RE.fullmatch(model):
            raise ValueError
        out["model"] = model
    if status == "ok":
        out["answers"] = _answers(result.get("answers"))
    elif result.get("answers") is not None:
        raise ValueError
    if status == "dry_run" and result.get("questions") is not None:
        q = result["questions"]
        if not isinstance(q, list) or not all(isinstance(x, str) and x in ANSWER_SHAPES for x in q):
            raise ValueError
        out["questions"] = list(q)
    if result.get("input_tokens") is not None:
        if _int(result["input_tokens"]) < 0:
            raise ValueError
        out["input_tokens"] = result["input_tokens"]
    if result.get("latency_ms") is not None:
        out["latency_ms"] = _num(result["latency_ms"])
    if result.get("code") is not None:
        out["code"] = _int(result["code"])
    return out


# ---------------------------------------------------------------- server

def _no_constants(x):
    raise ValueError("nonfinite")


def _unavailable(event, *, send=False):
    return {"mode": "shadow", "schema": 1, "status": "transport_config_error"}


class JevShadow(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, tokens_path, audit_path, *, evaluate=None, send_enabled=False,
                 rpm=DEFAULT_RPM, daily_cap=DEFAULT_DAILY_CAP, clock=time.time,
                 audit_max_bytes=DEFAULT_AUDIT_MAX_BYTES, max_connections=MAX_CONNECTIONS):
        super().__init__(address, Handler)
        self.tokens_path, self.audit_path = tokens_path, audit_path
        self.evaluate = evaluate or _jev_evaluate or _unavailable
        self.send_enabled = bool(send_enabled)
        self.limits = Limits(rpm, daily_cap, clock)
        self.rejects = RejectAudit(clock=clock)
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENCY)
        # Cap connections still in the request-read phase (before do_POST admission), so
        # slow-trickling clients cannot spawn unbounded handler threads (gateway pattern).
        self.connections = threading.BoundedSemaphore(max_connections)
        self.audit_lock = threading.Lock()
        self.audit_max_bytes = audit_max_bytes
        self._warned_at = None
        self.tokens_lock = threading.Lock()
        self._token_snapshot = (None, {})  # (sig, tokens), always replaced as one tuple

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()

    def tokens(self):
        """Token file re-read on change, so create/revoke need no restart. The change
        signature is a hash of the file bytes: atomic replace can reuse an inode with
        the same size inside one mtime tick, which a stat-based signature would miss
        and keep a revoked token alive. The hashed bytes are the parsed bytes (a
        re-read could pair hash(A) with tokens(B), and an A->B->A rotation would then
        keep B's revoked token alive). Read, parse and publish run under one lock
        and the (sig, tokens) pair is swapped as a single snapshot. An unreadable or
        invalid file authenticates nobody (fail closed)."""
        with self.tokens_lock:
            try:
                raw = Path(self.tokens_path).read_bytes()
            except OSError:
                self._token_snapshot = (None, {})
                return {}
            sig = hashlib.sha256(raw).hexdigest()
            if sig != self._token_snapshot[0]:
                try:
                    tokens = parse_tokens(raw)
                except ValueError:
                    tokens = {}
                self._token_snapshot = (sig, tokens)
            return self._token_snapshot[1]

    def _warn(self, exc):
        now = time.monotonic()
        if self._warned_at is None or now - self._warned_at >= WARN_INTERVAL:
            self._warned_at = now
            name = errno.errorcode.get(getattr(exc, "errno", None) or 0, type(exc).__name__)
            print(f"jev-shadow: audit write failed ({name})", file=sys.stderr, flush=True)

    def _rotate(self):
        base = str(self.audit_path)
        for i in range(AUDIT_GENERATIONS, 1, -1):
            if os.path.exists(f"{base}.{i - 1}"):
                os.replace(f"{base}.{i - 1}", f"{base}.{i}")
        os.replace(base, base + ".1")

    def audit(self, record):
        """Append one JSON line, rotating past audit_max_bytes. Never contains text,
        previous, tokens, keys or raw ref. Never raises; failures warn on stderr (no content)."""
        data = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        try:
            with self.audit_lock:
                try:
                    size = os.stat(self.audit_path).st_size
                except FileNotFoundError:
                    size = 0
                if size and size + len(data) > self.audit_max_bytes:
                    self._rotate()
                fd = os.open(self.audit_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(fd, data)
                finally:
                    os.close(fd)
        except OSError as e:
            self._warn(e)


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
        not a seat itself and must name ext:<client> in X-Jev-Seat. Any other
        token presented with X-Jev-Seat (even empty) is rejected with 401 before
        evaluation, quota or audit attribution, so a delegation claim is never
        silently re-attributed to the presenting seat.
        """
        found = authenticate(self.server.tokens(), self.headers.get("Authorization", ""))
        if found is None:
            self.respond(401, {"error": "unauthorized"})
            return None
        seat, cfg = found
        if not cfg.get("gateway"):
            if self.headers.get(SEAT_HEADER) is not None:
                self.respond(401, {"error": "unauthorized"})
                return None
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
               "seat": seat, "ref_sha256": None, "text_sha256": None}

        def reply(code, payload, evaluated=False):
            rec["status"] = payload.get("status") or payload.get("error")
            for k in ("latency_ms", "input_tokens", "answers", "code"):
                if payload.get(k) is not None:
                    rec[k] = payload[k]
            write = True
            if not evaluated:  # rejections are bounded per seat so they cannot grow the log unboundedly
                write, suppressed = srv.rejects.admit(seat)
                if suppressed:
                    rec["suppressed"] = suppressed
            if write:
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
        if ref is not None:  # the raw ref goes back to the caller only, never to the audit log
            rec["ref_sha256"] = hashlib.sha256(ref.encode("utf-8", "surrogatepass")).hexdigest()
        if isinstance(body.get("text"), str):
            rec["text_sha256"] = hashlib.sha256(body["text"].encode("utf-8", "surrogatepass")).hexdigest()
        # Everything except ref goes to evaluate unchanged: it owns text/previous validation
        # (unknown keys, length, secrets tripwire → status "blocked").
        try:
            result = asyncio.run(srv.evaluate(body, send=srv.send_enabled))
        except Exception:  # noqa: BLE001 - the service must not fall over on evaluator faults
            result = {"mode": "shadow", "schema": 1, "status": "transport_config_error"}
        try:
            out = sanitize_result(result)
        except (ValueError, TypeError, RecursionError):
            out = {"mode": "shadow", "schema": 1, "status": "invalid_response"}
        out.update(seat=seat, ref=ref)
        return reply(200, out, evaluated=True)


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
    audit_max = _env_int("JEV_SHADOW_AUDIT_MAX_BYTES", DEFAULT_AUDIT_MAX_BYTES, 64 * 1024, 1024 ** 3)
    send = os.environ.get("JEV_SHADOW_SEND") == "1"
    server = JevShadow(("127.0.0.1", port), os.environ.get("JEV_SHADOW_TOKENS", DEFAULT_TOKENS),
                       os.environ.get("JEV_SHADOW_AUDIT", DEFAULT_AUDIT), send_enabled=send, rpm=rpm, daily_cap=cap,
                       audit_max_bytes=audit_max)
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
