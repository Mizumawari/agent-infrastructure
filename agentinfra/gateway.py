"""Read-only export gateway. Separate from the internal control plane.

Serves a fixed set of reviewed JSON exports to external cloud agents behind
Cloudflare Access. No generic file access, upstream proxy, SQL or execution.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import signal
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
EXPORTS = ("status", "catalog", "features", "experiments", "bots", "manifest", "artifacts")
DEFAULT_MAX_AGE_CAP = 7 * 86400


def _no_constants(x):
    raise ValueError("nonfinite")


def load_clients(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or not 1 <= len(data) <= 64:
        raise ValueError("invalid clients")
    seen = set()
    for name, cfg in data.items():
        digest = cfg["sha256"]
        allowed = cfg["exports"]
        if not NAME.fullmatch(name) or not re.fullmatch("[0-9a-f]{64}", digest) or digest in seen:
            raise ValueError("invalid or duplicate client")
        if not isinstance(allowed, list) or not set(allowed) <= set(EXPORTS):
            raise ValueError("invalid export permissions")
        seen.add(digest)
    return data


def authenticate(clients, header):
    if not header.startswith("Bearer ") or not 32 <= len(header[7:]) <= 256:
        return None
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    result = None
    for name, cfg in clients.items():
        if hmac.compare_digest(digest, cfg["sha256"]):
            result = name
    return result


def access_claims(token):
    """Decode (without verifying the signature) a Cloudflare Access JWT payload.

    This is a tripwire, not authentication: it proves the request passed an
    Access application (cloudflared only forwards this header from Access),
    so a misrouted tunnel or a bypass policy fails closed. Signature
    verification would need the team's JWKS over the network; the local
    bearer remains the authentication of record.
    """
    try:
        _, payload, _ = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, UnicodeDecodeError):
        return None
    return claims if isinstance(claims, dict) else None


def read_export(root, name, max_age, now=None, max_age_cap=DEFAULT_MAX_AGE_CAP):
    """Load and validate an export. The envelope may declare its own `max_age_s`
    (for slowly changing exports such as catalog/manifest), bounded by max_age_cap."""
    if name not in EXPORTS:
        raise ValueError("unknown export")
    now = time.time() if now is None else now
    # Open the configured directory and fixed filename without following symlinks.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        item = os.open(name + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(item, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError("invalid export file")
            raw = f.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise ValueError("export too large")
    data = json.loads(raw, parse_constant=_no_constants)
    if not isinstance(data, dict) or data.get("schema") != 1 or data.get("sensitivity") != "external-approved":
        raise ValueError("export not approved")
    limit = data.get("max_age_s", max_age)
    if type(limit) not in (int, float) or not 0 < limit <= max_age_cap:
        raise ValueError("invalid max_age_s")
    stamp = data.get("generated_at")
    if type(stamp) not in (int, float) or not -5 <= now - stamp <= limit:
        raise ValueError("stale or future export")
    if "data" not in data:
        raise ValueError("missing data")
    json.dumps(data, allow_nan=False)  # rejects overflowed exponents too
    return data


class RateLimiter:
    """Fixed one-minute windows per key. Thread-safe; keys are bounded by the caller."""

    def __init__(self, limit):
        self.limit = limit
        self.windows = {}
        self.lock = threading.Lock()

    def permit(self, key):
        minute = int(time.monotonic() // 60)
        with self.lock:
            old, count = self.windows.get(key, (-1, 0))
            count = count + 1 if old == minute else 1
            self.windows[key] = (minute, count)
            return count <= self.limit


class Gateway(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, root, clients, max_age=900, rpm=30, clients_path=None,
                 access_aud=None, require_access=False, max_concurrency=8, unauth_rpm=60,
                 max_age_cap=DEFAULT_MAX_AGE_CAP):
        super().__init__(address, Handler)
        self.root, self.clients, self.max_age, self.max_age_cap = root, clients, max_age, max_age_cap
        self.clients_path = clients_path
        self.require_access = require_access or bool(access_aud)
        self.access_aud = access_aud
        self.rates = RateLimiter(rpm)
        self.unauth = RateLimiter(unauth_rpm)  # one shared bucket for failed/absent auth
        self.slots = threading.BoundedSemaphore(max_concurrency)

    def permit(self, name):  # backward compatible helper
        return self.rates.permit(name)

    def reload_clients(self):
        if self.clients_path:
            self.clients = load_clients(self.clients_path)


class Handler(BaseHTTPRequestHandler):
    server_version = "agent-data-gateway"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def respond(self, code, payload, client="-", export="-"):
        # Fixed identifiers only; never log URLs, credentials, payloads or headers.
        print(json.dumps({"at": round(time.time(), 3), "client": client, "export": export, "code": code}), flush=True)
        raw = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _access_ok(self):
        if not self.server.require_access:
            return True
        claims = access_claims(self.headers.get("Cf-Access-Jwt-Assertion", ""))
        if claims is None:
            return False
        if self.server.access_aud:
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            if self.server.access_aud not in auds:
                return False
        exp = claims.get("exp")
        return not (type(exp) in (int, float) and exp < time.time())

    def do_GET(self):
        if not self.server.slots.acquire(blocking=False):
            self.close_connection = True
            return self.respond(503, {"error": "busy"})
        try:
            self._get()
        finally:
            self.server.slots.release()

    def _get(self):
        if not self._access_ok():
            self.close_connection = True
            if not self.server.unauth.permit("-"):
                return self.respond(429, {"error": "rate_limited"})
            return self.respond(401, {"error": "access_required"})
        # One snapshot per request: a SIGHUP reload swaps server.clients atomically,
        # so authentication and authorization must both use the same map.
        clients = self.server.clients
        name = authenticate(clients, self.headers.get("Authorization", ""))
        if not name:
            self.close_connection = True
            if not self.server.unauth.permit("-"):
                return self.respond(429, {"error": "rate_limited"})
            return self.respond(401, {"error": "unauthorized"})
        if not self.server.rates.permit(name):
            return self.respond(429, {"error": "rate_limited"}, name)
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self.respond(200, {"ok": True}, name)
        if path == "/v1/exports":
            return self.respond(200, {"exports": clients[name]["exports"]}, name)
        prefix = "/v1/exports/"
        export = path[len(prefix):] if path.startswith(prefix) else ""
        if export not in EXPORTS:
            return self.respond(404, {"error": "not_found"}, name)
        if export not in clients[name]["exports"]:
            return self.respond(403, {"error": "forbidden"}, name, export)
        try:
            data = read_export(self.server.root, export, self.server.max_age, max_age_cap=self.server.max_age_cap)
        except (OSError, ValueError, TypeError, OverflowError):
            return self.respond(503, {"error": "export_unavailable"}, name, export)
        return self.respond(200, data, name, export)

    def do_POST(self):
        # Close the socket so unread request bodies cannot desync HTTP/1.1 keep-alive.
        self.close_connection = True
        if not self.server.slots.acquire(blocking=False):
            return self.respond(503, {"error": "busy"})
        try:
            # Write methods are never authenticated, so they share the unauthenticated budget.
            if not self.server.unauth.permit("-"):
                return self.respond(429, {"error": "rate_limited"})
            return self.respond(405, {"error": "read_only"})
        finally:
            self.server.slots.release()

    do_PUT = do_PATCH = do_DELETE = do_POST


def main(argv=None):
    p = argparse.ArgumentParser(prog="agentinfra.gateway")
    p.add_argument("--root", required=True)
    p.add_argument("--clients", required=True)
    p.add_argument("--port", type=int, default=8766)
    p.add_argument("--max-age", type=int, default=900, help="default freshness for exports without max_age_s")
    p.add_argument("--max-age-cap", type=int, default=DEFAULT_MAX_AGE_CAP, help="upper bound for max_age_s")
    p.add_argument("--rpm", type=int, default=30)
    p.add_argument("--unauth-rpm", type=int, default=60, help="shared budget for failed/absent auth")
    p.add_argument("--max-concurrency", type=int, default=8)
    p.add_argument("--require-access", action="store_true",
                   help="reject requests without a Cloudflare Access JWT header (tripwire for misrouted tunnels)")
    p.add_argument("--access-aud", help="expected Access application AUD tag (implies --require-access)")
    p.add_argument("--access-mode", choices=("off", "require"), action="append", default=None,
                   help="explicit Access tripwire mode: 'require' for Cloudflare Tunnel+Access, "
                        "'off' for routes without Access (e.g. Tailscale Funnel; bearer token remains the "
                        "authentication of record). Default: require when --require-access/--access-aud "
                        "is given, otherwise off")
    a = p.parse_args(argv)
    if not 1 <= a.max_age <= a.max_age_cap <= 30 * 86400 or not 1 <= a.rpm <= 120 or not 1 <= a.unauth_rpm <= 600:
        p.error("invalid limits")
    modes = set(a.access_mode or [])
    if len(modes) > 1:
        p.error("conflicting --access-mode values")
    access_mode = modes.pop() if modes else None
    if a.access_aud is not None and not a.access_aud:
        p.error("--access-aud must not be empty")
    if access_mode == "off" and (a.require_access or a.access_aud is not None):
        p.error("--access-mode off conflicts with --require-access/--access-aud")
    require_access = access_mode == "require" or a.require_access or bool(a.access_aud)
    server = Gateway(("127.0.0.1", a.port), a.root, load_clients(a.clients), a.max_age, a.rpm, a.clients,
                     a.access_aud, require_access, a.max_concurrency, a.unauth_rpm, a.max_age_cap)
    print(json.dumps({"access_mode": "require" if require_access else "off", "port": a.port}), flush=True)

    def reload(*_):
        try:
            server.reload_clients()
            print(json.dumps({"reloaded": "clients", "count": len(server.clients)}), flush=True)
        except (OSError, ValueError, KeyError) as e:  # keep the previous, valid set
            print(json.dumps({"reload_error": type(e).__name__}), file=sys.stderr, flush=True)

    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGHUP, reload)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
