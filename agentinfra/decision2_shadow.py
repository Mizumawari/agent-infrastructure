"""Decision 2 shadow evaluation service (advisory only, loopback).

Mirrors jev-shadow controls: seat-token auth (hashes only), per-seat
10/min, global daily budget counter persisted in the state dir
(default 50/day, the research slice within the overall 200/day),
hash-only audit, no retries. Never dispatches work or adopts/discards
candidates; results are shadow advice for comparison only.

  python3 -m agentinfra.decision2_shadow serve
  python3 -m agentinfra.decision2_shadow token create <seat>
  python3 -m agentinfra.decision2_shadow token revoke <seat>
  python3 -m agentinfra.decision2_shadow token list

See docs/decision2-shadow.md.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agentinfra import decision2

DEFAULT_PORT = 8768
DEFAULT_TOKENS = "/var/lib/decision2-shadow/decision2-tokens.json"
DEFAULT_AUDIT = "/var/lib/decision2-shadow/decision2-audit.jsonl"
DEFAULT_STATE = "/var/lib/decision2-shadow/decision2-budget.json"
MAX_BODY = 16 * 1024
DEFAULT_RPM = 10
DEFAULT_DAILY_CAP = 50
SCOPE = "decision2"
SEAT = re.compile(r"[a-z][a-z0-9:_-]{0,63}")
REF_MAX = 200


# ---------------------------------------------------------------- tokens

def parse_tokens(raw):
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or len(data) > 256:
        raise ValueError("invalid token file")
    seen = set()
    for seat, cfg in data.items():
        if (not SEAT.fullmatch(seat) or not isinstance(cfg, dict)
                or cfg.get("scope") != SCOPE
                or not isinstance(cfg.get("sha256"), str)
                or not re.fullmatch("[0-9a-f]{64}", cfg["sha256"])
                or cfg["sha256"] in seen):
            raise ValueError("invalid token entry")
        seen.add(cfg["sha256"])
    return data


def load_tokens(path):
    try:
        return parse_tokens(Path(path).read_bytes())
    except FileNotFoundError:
        return {}


def _atomic_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".d2-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def create_token(path, seat):
    if not SEAT.fullmatch(seat):
        raise ValueError("invalid seat name")
    data = load_tokens(path)
    if seat in data:
        raise ValueError("seat already has a token; revoke it first")
    token = secrets.token_urlsafe(32)
    data[seat] = {"sha256": hashlib.sha256(token.encode()).hexdigest(),
                  "scope": SCOPE}
    _atomic_write(path, json.dumps(data, indent=1, sort_keys=True) + "\n")
    return token


def revoke_token(path, seat):
    data = load_tokens(path)
    if seat not in data:
        return False
    del data[seat]
    _atomic_write(path, json.dumps(data, indent=1, sort_keys=True) + "\n")
    return True


def authenticate(tokens, header):
    if not header.startswith("Bearer ") or not 32 <= len(header[7:]) <= 256:
        return None
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    found = None
    for seat, cfg in tokens.items():
        if hmac.compare_digest(digest, cfg["sha256"]):
            found = seat
    return found


# ---------------------------------------------------------------- limits

class Limits:
    """Per-seat 1-minute windows + persisted global UTC-day budget counter."""

    def __init__(self, rpm, daily_cap, state_path, clock=time.time):
        self.rpm, self.daily_cap = rpm, daily_cap
        self.state_path, self.clock = state_path, clock
        self.windows = {}
        self.lock = threading.Lock()
        self.day, self.count = self._load()

    def _today(self):
        return datetime.fromtimestamp(self.clock(), timezone.utc).strftime("%Y-%m-%d")

    def _load(self):
        try:
            raw = Path(self.state_path).read_text()
        except FileNotFoundError:
            return self._today(), 0
        except OSError:
            return self._today(), self.daily_cap
        try:
            data = json.loads(raw)
            if data.get("day") == self._today() and type(data.get("count")) is int:
                return data["day"], max(0, data["count"])
            if isinstance(data.get("day"), str) and type(data.get("count")) is int:
                return self._today(), 0  # stale day rolls over
        except Exception:  # noqa: BLE001 - corrupt state fails closed
            pass
        return self._today(), self.daily_cap

    def _save(self):
        _atomic_write(self.state_path,
                      json.dumps({"day": self.day, "count": self.count}) + "\n")

    def admit(self, seat):
        """Return None if admitted (budget consumed), else error string."""
        with self.lock:
            today = self._today()
            if today != self.day:
                self.day, self.count = today, 0
            if self.count >= self.daily_cap:
                return "daily_cap"
            minute = int(self.clock() // 60)
            win = self.windows.get(seat)
            if win is None or win[0] != minute:
                win = [minute, 0]
                self.windows[seat] = win
            if win[1] >= self.rpm:
                return "rate_limited"
            win[1] += 1
            self.count += 1
            try:
                self._save()
            except OSError:
                return "budget_state_error"
            return None


# ---------------------------------------------------------------- service

class Service:
    def __init__(self, tokens_path, audit_path, limits, send):
        self.tokens_path, self.audit_path = tokens_path, audit_path
        self.limits, self.send = limits, send
        self.audit_lock = threading.Lock()

    def audit(self, record):
        try:
            with self.audit_lock:
                Path(self.audit_path).parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError as e:
            print(f"decision2-shadow: audit write failed ({e.errno})",
                  file=sys.stderr, flush=True)

    def evaluate(self, seat, payload):
        text = payload.get("text")
        questions = payload.get("questions")
        ref = payload.get("ref", "")
        if not isinstance(ref, str) or len(ref) > REF_MAX or any(
                ord(c) < 32 or ord(c) == 127 for c in ref):
            return 400, {"error": "invalid_request"}
        err = decision2.validate_request(text, questions)
        record = {"ts": datetime.now(timezone.utc).isoformat(), "seat": seat,
                  "ref_sha256": hashlib.sha256(ref.encode()).hexdigest() if ref else None,
                  "text_sha256": hashlib.sha256(text.encode()).hexdigest()
                  if isinstance(text, str) else None}
        if err:
            record["status"] = "blocked"
            self.audit(record)
            return 200, {"mode": "shadow", "provider": "gemini-decision-2",
                         "model": decision2.MODEL, "status": "blocked", "error": err}
        if self.send:
            denied = self.limits.admit(seat)
            if denied:
                record["status"] = denied
                self.audit(record)
                return 429, {"error": denied}
        result = decision2.evaluate(text, questions, send=self.send)
        record.update({k: result[k] for k in
                       ("status", "latency_ms", "input_tokens", "code")
                       if k in result})
        if result.get("status") == "ok":
            record["answers"] = result["answers"]
        self.audit(record)
        return 200, result


def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        server_version = "decision2-shadow"

        def log_message(self, *args):  # no bodies/headers in journal
            pass

        def respond(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self.respond(200, {"ok": True, "service": "decision2-shadow",
                                   "send_enabled": service.send,
                                   "key_present": decision2.key_present()})
            else:
                self.respond(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/v1/decision2/evaluate":
                return self.respond(404, {"error": "not_found"})
            try:
                tokens = load_tokens(service.tokens_path)
            except Exception:  # noqa: BLE001 - corrupt token file fails closed
                return self.respond(503, {"error": "auth_unavailable"})
            seat = authenticate(tokens, self.headers.get("Authorization", ""))
            if seat is None:
                return self.respond(401, {"error": "unauthorized"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.respond(400, {"error": "invalid_request"})
            if length < 0 or length > MAX_BODY:
                return self.respond(413, {"error": "too_large"})
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:  # noqa: BLE001
                return self.respond(400, {"error": "invalid_request"})
            if not isinstance(payload, dict):
                return self.respond(400, {"error": "invalid_request"})
            code, obj = service.evaluate(seat, payload)
            self.respond(code, obj)

    return Handler


def main(argv=None):
    p = argparse.ArgumentParser(prog="decision2_shadow")
    p.add_argument("--tokens", default=os.environ.get("DECISION2_SHADOW_TOKENS", DEFAULT_TOKENS))
    p.add_argument("--audit", default=os.environ.get("DECISION2_SHADOW_AUDIT", DEFAULT_AUDIT))
    p.add_argument("--state", default=os.environ.get("DECISION2_SHADOW_STATE", DEFAULT_STATE))
    sub = p.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    tok = sub.add_parser("token")
    tok_sub = tok.add_subparsers(dest="tok_cmd", required=True)
    for name in ("create", "revoke"):
        t = tok_sub.add_parser(name)
        t.add_argument("seat")
    tok_sub.add_parser("list")
    args = p.parse_args(argv)

    if args.cmd == "token":
        if args.tok_cmd == "create":
            print(create_token(args.tokens, args.seat))
        elif args.tok_cmd == "revoke":
            print("revoked" if revoke_token(args.tokens, args.seat) else "no such seat")
        else:
            print("\n".join(sorted(load_tokens(args.tokens))))
        return 0

    send = os.environ.get("DECISION2_SHADOW_SEND") == "1"
    limits = Limits(DEFAULT_RPM,
                    int(os.environ.get("DECISION2_SHADOW_DAILY_CAP", DEFAULT_DAILY_CAP)),
                    args.state)
    service = Service(args.tokens, args.audit, limits, send)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(service))
    print(json.dumps({"service": "decision2-shadow", "port": args.port,
                      "send_enabled": send, "key_present": decision2.key_present()}),
          flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
