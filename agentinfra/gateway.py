"""Read-only export gateway. Separate from the internal control plane.

Serves a fixed set of reviewed JSON exports to external cloud agents behind
Cloudflare Access. No generic file access, upstream proxy, SQL or execution.
"""
import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import re
import signal
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import locks as lk

MAX_BYTES = 2 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
EXPORTS = ("status", "catalog", "features", "experiments", "bots", "manifest", "artifacts")
DEFAULT_MAX_AGE_CAP = 7 * 86400

# External signal API: stricter than the internal one (2048 B, 30 s, 30/min).
SIGNAL_MAX_BODY = 1024
LOCK_MAX_BODY = 8192  # target/scope/attempt_id must fit heartbeat+release too
SIGNAL_MAX_WAIT = 10
SIGNAL_MAX_LIMIT = 100
SIGNAL_QUERY = ("after", "wait", "limit", "topic")
SIGNAL_RPM = 10                 # publishes per client per minute
SIGNAL_POLLERS = 2              # concurrent long-polls held by the gateway
UPSTREAM_MAX = 512 * 1024
PROXY_TOKEN_ENV = "GATEWAY_PROXY_TOKEN"
SIGNAL_SEAT = "ext:"             # external seat = ext:<client>; internal seats can never collide with it

# JEV shadow evaluation (advisory only): forwarded to the loopback jev-shadow service.
JEV_MAX_BODY = 16 * 1024
JEV_RPM = 10                    # evaluations per client per minute (gateway side; jev side limits again)
JEV_TIMEOUT = 15                # evaluator itself stops at 10 s
JEV_TOKEN_ENV = "JEV_GATEWAY_TOKEN"

# Unauthenticated wake flag: GET /v1/flag/<seat> returns only the latest seq
# visible to that external seat, so a credential-free hook script can detect
# new signals and wake its agent. No content, sender, or subject is exposed;
# the existence/timing of signals for a configured seat is public by design.
# Seats are opt-in via --flag-seat; unconfigured seats get 404.
FLAG_RPM = 30                   # flag reads per minute, one shared bucket
FLAG_CACHE_S = 5                # upstream results are cached this long
FLAG_MAX_PAGES = 20             # upstream pages scanned per flag read

# Stateless Streamable HTTP MCP facade over the same external-seat permissions.
# It exposes no capability beyond signals/exports; the bearer token identifies
# the client and therefore the ext:<client> seat.
MCP_MAX_BODY = 16 * 1024
MCP_RPM = 180  # MCP clients re-initialize/list tools around each call; publish limits stay separate
MCP_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
MCP_SIGNAL_FIELDS = {"event_id", "type", "ref", "to", "sha256", "summary", "caused_by",
                     "ttl_s", "requested_action", "context_ref", "deadline"}


def _no_constants(x):
    raise ValueError("nonfinite")


def load_clients(path, lock_direct_seats=()):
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
        perm = cfg.get("signals", {})
        if (not isinstance(perm, dict) or not set(perm) <= {"publish", "subscribe"}
                or any(type(v) is not bool for v in perm.values())):
            raise ValueError("invalid signal permissions")
        if any(perm.values()) and name in ("admin", "topic"):
            raise ValueError("reserved client name")
        if type(cfg.get("jev", False)) is not bool:
            raise ValueError("invalid jev permission")
        if type(cfg.get("mcp", False)) is not bool:
            raise ValueError("invalid mcp permission")
        if type(cfg.get("locks", False)) is not bool:
            raise ValueError("invalid locks permission")
        if cfg.get("locks") and SIGNAL_SEAT + name not in set(lock_direct_seats):
            # clients.json opt-in without a direct-seat registry entry is a
            # startup error, never a silent grant (audit G5).
            raise ValueError("locks client is not in the direct-seat registry")
        if not set(cfg) <= {"sha256", "exports", "signals", "jev", "mcp", "locks"}:
            raise ValueError("unknown client field")
        seen.add(digest)
    return data


def _authenticate_token(clients, token):
    if not isinstance(token, str) or not 32 <= len(token) <= 256:
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    result = None
    for name, cfg in clients.items():
        if hmac.compare_digest(digest, cfg["sha256"]):
            result = name
    return result


def authenticate(clients, header):
    if not header.startswith("Bearer "):
        return None
    return _authenticate_token(clients, header[7:])


def authenticate_headers(clients, headers):
    """Bearer is canonical; X-API-Key is accepted for MCP clients that label
    the credential an API key and send it under that header instead."""
    name = authenticate(clients, headers.get("Authorization", ""))
    if name:
        return name
    for header in ("X-API-Key", "Api-Key"):
        name = _authenticate_token(clients, headers.get(header, ""))
        if name:
            return name
    return None


def own_consumer(raw, seat):
    """Strip an optional `consumer` that names the caller's own seat.

    The durable inbox always sends consumer=<seat>. It is accepted only when it
    equals the authenticated seat exactly (`seat` is None → never accepted) and
    is never forwarded: upstream the seat comes from X-Infra-Act-As alone.
    """
    if "consumer" not in raw:
        return raw
    if seat is None or raw["consumer"] != seat:
        raise ValueError("consumer must be the authenticated seat")
    return {k: v for k, v in raw.items() if k != "consumer"}


def _unique_pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def signal_query(raw, seat=None):
    """Validate an external subscribe query and return the upstream one.

    Unknown keys and non-integers are refused; `wait` and `limit` are clamped to
    the external ceilings. `consumer` is accepted only as the caller's own seat
    and is stripped, so another seat's cursor is never reachable.
    """
    raw = own_consumer(raw, seat)
    if not set(raw) <= set(SIGNAL_QUERY):
        raise ValueError("unknown parameter")
    out = {}
    for key, cap in (("after", None), ("wait", SIGNAL_MAX_WAIT), ("limit", SIGNAL_MAX_LIMIT)):
        if key in raw:
            if not re.fullmatch(r"[0-9]{1,18}", raw[key]):
                raise ValueError("invalid " + key)
            out[key] = min(int(raw[key]), cap) if cap else int(raw[key])
    if "topic" in raw:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", raw["topic"]):
            raise ValueError("invalid topic")
        out["topic"] = raw["topic"]
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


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

    def __init__(self, limit, clock=time.monotonic):
        self.limit = limit
        self.clock = clock
        self.windows = {}
        self.lock = threading.Lock()

    def permit(self, key):
        minute = int(self.clock() // 60)
        with self.lock:
            old, count = self.windows.get(key, (-1, 0))
            count = count + 1 if old == minute else 1
            self.windows[key] = (minute, count)
            return count <= self.limit


class Gateway(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, root, clients, max_age=900, rpm=30, clients_path=None,
                 access_aud=None, require_access=False, max_concurrency=8, unauth_rpm=60,
                 max_age_cap=DEFAULT_MAX_AGE_CAP, internal_url=None, proxy_token=None, signal_rpm=SIGNAL_RPM,
                 jev_url=None, jev_token=None, jev_rpm=JEV_RPM, flag_seats=(), flag_rpm=FLAG_RPM,
                 clock=time.monotonic, lock_direct_seats=()):
        super().__init__(address, Handler)
        # JEV shadow evaluation is forwarded with a gateway act-as token held only in memory.
        self.jev_url = jev_url.rstrip("/") if jev_url and jev_token else None
        self.jev_token = jev_token
        self.jev_rates = RateLimiter(min(jev_rpm, JEV_RPM), clock)
        # Signals are proxied to the internal API with a proxy-scope token held only in memory.
        self.internal_url = internal_url.rstrip("/") if internal_url and proxy_token else None
        self.proxy_token = proxy_token
        self.signal_rates = RateLimiter(signal_rpm, clock)
        self.lock_rates = RateLimiter(60, clock)
        self.lock_direct_seats = frozenset(lock_direct_seats)
        self.flag_seats = frozenset(flag_seats)
        self.flag_rates = RateLimiter(flag_rpm, clock)
        self.flag_cache = {}    # seat -> (monotonic expiry, seq)
        self.flag_lock = threading.Lock()
        self.pollers = threading.BoundedSemaphore(SIGNAL_POLLERS)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        self.root, self.clients, self.max_age, self.max_age_cap = root, clients, max_age, max_age_cap
        self.clients_path = clients_path
        self.require_access = require_access or bool(access_aud)
        self.access_aud = access_aud
        self.rates = RateLimiter(rpm, clock)
        self.mcp_rates = RateLimiter(MCP_RPM, clock)
        self.unauth = RateLimiter(unauth_rpm, clock)  # one shared bucket for failed/absent auth
        self.slots = threading.BoundedSemaphore(max_concurrency)
        # Cap connections still in the request-read phase (before do_GET /
        # do_POST admission), so slow-trickling headers cannot spawn
        # unbounded handler threads now that the socket timeout is 30 s.
        self.connections = threading.BoundedSemaphore(32)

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

    def permit(self, name):  # backward compatible helper
        return self.rates.permit(name)

    def reload_clients(self):
        if self.clients_path:
            self.clients = load_clients(self.clients_path, self.lock_direct_seats)


class Handler(BaseHTTPRequestHandler):
    server_version = "agent-data-gateway"
    sys_version = ""

    def setup(self):
        super().setup()
        # Funnel relay can trickle request bytes over several seconds; a 5 s
        # socket timeout dropped such requests before they were logged and
        # the ingress returned 503 (dot self-test, 2026-12-14).
        self.connection.settimeout(30)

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
        if code == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="agent-gateway"')
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def respond_empty(self, code, client="-", export="-"):
        print(json.dumps({"at": round(time.time(), 3), "client": client, "export": export, "code": code}), flush=True)
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Content-Length", "0")
        self.end_headers()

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
        return type(exp) in (int, float) and exp >= time.time()

    def do_GET(self):
        if not self.server.slots.acquire(blocking=False):
            self.close_connection = True
            return self.respond(503, {"error": "busy"})
        try:
            self._get()
        finally:
            self.server.slots.release()

    def _auth(self):
        """Access tripwire + bearer. Returns (clients, name), or None after replying."""
        if not self._access_ok():
            self.close_connection = True
            if not self.server.unauth.permit("-"):
                self.respond(429, {"error": "rate_limited"})
            else:
                self.respond(401, {"error": "access_required"})
            return None
        # One snapshot per request: a SIGHUP reload swaps server.clients atomically,
        # so authentication and authorization must both use the same map.
        clients = self.server.clients
        name = authenticate_headers(clients, self.headers)
        if not name:
            self.close_connection = True
            if self.path.split("?", 1)[0] == "/mcp":
                # Header presence/shape only, never values: distinguishes a client
                # that sent no key from one using an unexpected credential header.
                print(json.dumps({"mcp_auth_failed": True, "method": self.command,
                                  "authorization": bool(self.headers.get("Authorization")),
                                  "x_api_key": bool(self.headers.get("X-API-Key") or self.headers.get("Api-Key")),
                                  "content_type": self.headers.get("Content-Type", "").split(";", 1)[0],
                                  "protocol": self.headers.get("MCP-Protocol-Version")}), flush=True)
            if not self.server.unauth.permit("-"):
                self.respond(429, {"error": "rate_limited"})
            else:
                self.respond(401, {"error": "unauthorized"})
            return None
        limiter = self.server.mcp_rates if self.path.split("?", 1)[0] == "/mcp" else self.server.rates
        if not limiter.permit(name):
            self.respond(429, {"error": "rate_limited"}, name)
            return None
        return clients, name

    def _get(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/v1/flag/"):
            return self._flag(path[len("/v1/flag/"):])
        auth = self._auth()
        if auth is None:
            return
        clients, name = auth
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self.respond(200, {"ok": True}, name)
        if path == "/v1/exports":
            return self.respond(200, {"exports": clients[name]["exports"]}, name)
        if path == "/v1/signals":
            return self._signals(clients[name], name, "GET")
        if path == "/mcp":
            return self.respond(405, {"error": "method_not_allowed"}, name, "mcp")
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
            if self.path.split("?", 1)[0] == "/mcp":
                auth = self._auth()
                if auth is None:
                    return
                if self.command != "POST":
                    return self.respond(405, {"error": "method_not_allowed"}, auth[1], "mcp")
                return self._mcp(auth[0][auth[1]], auth[1])
            if self.path.split("?", 1)[0] in ("/v1/signals", "/v1/signals/ack"):
                auth = self._auth()
                if auth is None:
                    return
                if self.command != "POST":  # publishing/ack are POST only; PUT/PATCH/DELETE never reach upstream
                    return self.respond(405, {"error": "method_not_allowed"}, auth[1], "signals")
                ack = self.path.split("?", 1)[0] == "/v1/signals/ack"
                return self._signals(auth[0][auth[1]], auth[1], "POST", ack=ack)
            if self.path.split("?", 1)[0].startswith("/v1/locks/"):
                auth = self._auth()
                if auth is None:
                    return
                if self.command != "POST":
                    return self.respond(405, {"error": "method_not_allowed"}, auth[1], "locks")
                return self._locks(auth[0][auth[1]], auth[1],
                                   self.path.split("?", 1)[0].removeprefix("/v1/locks/"))
            if self.path.split("?", 1)[0] == "/v1/jev/evaluate":
                auth = self._auth()
                if auth is None:
                    return
                if self.command != "POST":
                    return self.respond(405, {"error": "method_not_allowed"}, auth[1], "jev")
                return self._jev(auth[0][auth[1]], auth[1])
            # Other write methods are never authenticated, so they share the unauthenticated budget.
            if not self.server.unauth.permit("-"):
                return self.respond(429, {"error": "rate_limited"})
            return self.respond(405, {"error": "read_only"})
        finally:
            self.server.slots.release()

    def _flag(self, seat):
        """Unauthenticated wake flag for one configured external seat.

        Returns {"seq": <int>} only: the latest seq visible to ext:<seat>.
        The hook that polls this holds no credential, so nothing else may
        leak here — no content, sender, type, or counts. Query parameters
        are refused so the response cannot be shaped by the caller.
        """
        if seat not in self.server.flag_seats or "?" in self.path:
            return self.respond(404, {"error": "not_found"}, "-", "flag")
        cfg = self.server.clients.get(seat)
        if not self.server.internal_url or not cfg or not cfg.get("signals", {}).get("subscribe"):
            return self.respond(503, {"error": "flag_unavailable"}, "-", "flag")
        # The shared budget limits upstream refreshes, not reads: a fresh cached
        # value is served without spending it, so unauthenticated callers cannot
        # hold the hook at 429 by reading inside the cache window.
        now = time.monotonic()
        with self.server.flag_lock:
            cached = self.server.flag_cache.get(seat)
            if cached and cached[0] > now:
                return self.respond(200, {"seq": cached[1]}, "-", "flag")
        if not self.server.flag_rates.permit("-"):
            return self.respond(429, {"error": "rate_limited"}, "-", "flag")
        seq, after = 0, 0
        for _ in range(FLAG_MAX_PAGES):
            code, out = self._upstream("GET", "", {"after": after, "limit": SIGNAL_MAX_LIMIT},
                                       None, seat, "subscribe", 5)
            rows = out.get("signals") if code == 200 and isinstance(out, dict) else None
            if not isinstance(rows, list) or any(
                    not isinstance(r, dict) or type(r.get("seq")) is not int for r in rows):
                return self.respond(503, {"error": "flag_unavailable"}, "-", "flag")
            if rows:
                seq = max(seq, rows[-1]["seq"])
            if len(rows) < SIGNAL_MAX_LIMIT:
                break
            after = rows[-1]["seq"]
        else:
            # More visible signals than we scan: report unavailable rather
            # than a stale seq that could hide newer signals from the hook.
            return self.respond(503, {"error": "flag_unavailable"}, "-", "flag")
        with self.server.flag_lock:
            self.server.flag_cache[seat] = (time.monotonic() + FLAG_CACHE_S, seq)
        return self.respond(200, {"seq": seq}, "-", "flag")

    def _signal_scopes(self, cfg, ack=False):
        perm = cfg.get("signals", {})
        return "subscribe" if ack else ",".join(
            s for s, k in (("signal", "publish"), ("subscribe", "subscribe")) if perm.get(k))

    def _signal_poll(self, cfg, name, query):
        if not cfg.get("signals", {}).get("subscribe"):
            return 403, {"error": "forbidden"}
        if not self.server.internal_url:
            return 503, {"error": "signals_unavailable"}
        query = dict(query)
        held = False
        if query.get("wait"):
            held = self.server.pollers.acquire(blocking=False)
            if not held:
                query["wait"] = 0  # degrade to an immediate answer rather than pile up waiters
        try:
            return self._upstream("GET", "", query, None, name, self._signal_scopes(cfg),
                                  query.get("wait", 0) + 5)
        finally:
            if held:
                self.server.pollers.release()

    def _signal_post(self, cfg, name, body, ack=False, rate=True):
        perm = cfg.get("signals", {})
        if not perm.get("subscribe" if ack else "publish"):
            return 403, {"error": "forbidden"}
        if not self.server.internal_url:
            return 503, {"error": "signals_unavailable"}
        try:
            data = json.dumps(body, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        except (ValueError, UnicodeEncodeError, RecursionError):
            return 400, {"error": "invalid_request"}
        if len(data) > SIGNAL_MAX_BODY:
            return 413, {"error": "too_large"}
        if rate and not ack and not self.server.signal_rates.permit(name):
            return 429, {"error": "rate_limited"}
        return self._upstream("POST", "/ack" if ack else "", None, data, name,
                              self._signal_scopes(cfg, ack), 5)

    # -- work locks: request validation + upstream response validation (G6) --
    _LOCK_FIELDS = {
        "acquire": {"target", "action", "scope", "repo", "worker", "ttl_s", "request_id"},
        "heartbeat": {"target", "action", "scope", "repo", "attempt_id", "fencing", "state"},
        "release": {"target", "action", "scope", "repo", "attempt_id", "fencing"},
        "check": {"target", "action", "scope", "repo"},
        "events": {"target", "action", "scope", "repo", "after", "limit"},
    }

    @classmethod
    def _lock_expected(cls, op, body, seat=None):
        """Canonical (target, action, scope) the upstream must echo back.

        Raises ValueError for any malformed request, so a bad key shape is
        refused here (400) and never reaches upstream as a second key.
        """
        if not isinstance(body, dict) or not set(body) <= cls._LOCK_FIELDS[op] \
                or "target" not in body or "action" not in body:
            raise ValueError("lock fields")
        expected = (lk.canonical_target(body["target"], body.get("repo")),
                    lk.canonical_action(body["action"]),
                    lk.canonical_scope(body.get("scope", "")))
        if op == "acquire":
            if "ttl_s" in body and (type(body["ttl_s"]) is not int
                                    or not 10 <= body["ttl_s"] <= 7 * 86400):
                raise ValueError("ttl_s")
            if "request_id" in body and not (
                    isinstance(body["request_id"], str)
                    and re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}", body["request_id"])):
                raise ValueError("request_id")
            if "worker" in body:
                worker = lk._clean(body["worker"], "worker", 100)
                if seat is not None and worker != seat \
                        and worker not in lk.ISSUER_MEDIATED:
                    raise ValueError("worker")
        if op in ("heartbeat", "release"):
            if not lk.valid_attempt_id(body.get("attempt_id")) \
                    or not lk.valid_fencing(body.get("fencing")):
                raise ValueError("attempt_id or fencing")
        if op == "heartbeat" and body.get("state", "running") not in ("running", "waiting"):
            raise ValueError("state")
        if op == "events":
            for key, lo, hi in (("after", 0, 2**62), ("limit", 1, 1000)):
                if key in body and (type(body[key]) is not int or not lo <= body[key] <= hi):
                    raise ValueError(key)
        return expected

    @staticmethod
    def _finite_number(value):
        if type(value) is int:
            return abs(value) <= 10**15
        return type(value) is float and math.isfinite(value) and abs(value) <= 10**15

    @classmethod
    def _lock_response_ok(cls, op, body, expected, seat, out, now=None):
        """Fail-closed shape check for upstream lock responses (G6).

        A success the seat may act on must name this seat as holder (when
        it grants anything), echo the canonical key, and carry a well-typed
        attempt_id/fencing. Anything else is locks_unavailable upstream.
        """
        if not isinstance(out, dict):
            return False
        base_fields = {"held", "target", "action", "scope", "holder", "worker",
                       "fencing", "state", "wait_state",
                       "acquired_at", "heartbeat_at", "expires_at"}
        allowed = {"acquire": base_fields | {"acquired", "attempt_id", "duplicate"},
                   "heartbeat": base_fields | {"acquired", "attempt_id"},
                   "release": base_fields | {"released"},
                   "check": base_fields | {"stale", "forgotten_release_candidate"},
                   "events": {"events", "next_after"}}[op]
        if not set(out) <= allowed:
            return False
        if op == "events":
            events = out.get("events")
            after = body.get("after", 0)
            if not isinstance(events, list) or len(events) > body.get("limit", 200) \
                    or not all(isinstance(e, dict) for e in events):
                return False
            seqs = [e.get("seq") for e in events]
            return (type(out.get("next_after")) is int
                    and after <= out["next_after"] <= 2**62
                    and out["next_after"] == (seqs[-1] if seqs else after)
                    and all(type(q) is int and after < q <= 2**62 for q in seqs)
                    and seqs == sorted(set(seqs))
                    and all("attempt_id" not in e
                            and set(e) <= {"seq", "at", "event", "actor", "fencing", "detail"}
                            and cls._finite_number(e.get("at"))
                            and {"seq", "at", "event", "actor", "fencing", "detail"} <= set(e)
                            and isinstance(e.get("event"), str) and bool(e["event"].strip())
                            and isinstance(e.get("actor"), str) and bool(e["actor"].strip())
                            and (e.get("fencing") is None or lk.valid_fencing(e.get("fencing")))
                            and (e.get("detail") is None or isinstance(e.get("detail"), str))
                            for e in events))
        if out.get("held") is False and op == "check":
            if set(out) == {"held"}:
                return True
            # Released rows keep their full view with state=free.
            return (out.get("state") == "free" and "attempt_id" not in out
                    and (out.get("target"), out.get("action"), out.get("scope")) == expected
                    and isinstance(out.get("holder"), str) and bool(out["holder"].strip())
                    and out["holder"] == out["holder"].strip()
                    and lk.valid_fencing(out.get("fencing"))
                    and all(cls._finite_number(out.get(k))
                            for k in ("acquired_at", "heartbeat_at", "expires_at"))
                    and out["acquired_at"] <= (time.time() if now is None else now) + 5
                    and out["heartbeat_at"] <= (time.time() if now is None else now) + 5
                    and out["acquired_at"] <= out["heartbeat_at"] <= out["expires_at"]
                    and float(out["expires_at"] - out["heartbeat_at"]).is_integer()
                    and 10 <= out["expires_at"] - out["heartbeat_at"] <= 7 * 86400
                    and isinstance(out.get("worker"), str) and bool(out["worker"])
                    and len(out["worker"]) <= 100
                    and out["worker"] == out["worker"].strip()
                    and (out["worker"] == out["holder"]
                         or out["worker"] in lk.ISSUER_MEDIATED)
                    and out.get("wait_state") in ("running", "waiting")
                    and all(out.get(k) is False for k in
                            ("stale", "forgotten_release_candidate") if k in out))
        if (out.get("target"), out.get("action"), out.get("scope")) != expected:
            return False
        if not isinstance(out.get("holder"), str) or not out["holder"].strip() \
                or out["holder"] != out["holder"].strip():
            return False
        if not lk.valid_fencing(out.get("fencing")):
            return False
        for key in ("acquired_at", "heartbeat_at", "expires_at"):
            if not cls._finite_number(out.get(key)):
                return False
        if not out["acquired_at"] <= out["heartbeat_at"] <= out["expires_at"] \
                or out["acquired_at"] >= out["expires_at"]:
            return False
        if op in ("acquire", "heartbeat") and out["heartbeat_at"] >= out["expires_at"]:
            return False
        span = out["expires_at"] - out["heartbeat_at"]
        if not float(span).is_integer() or not 10 <= span <= 7 * 86400:
            return False
        moment = time.time() if now is None else now
        if out["acquired_at"] > moment + 5 or out["heartbeat_at"] > moment + 5:
            return False
        if not isinstance(out.get("worker"), str) or not out["worker"] \
                or len(out["worker"]) > 100 or out["worker"] != out["worker"].strip() \
                or (out["worker"] != out["holder"]
                    and out["worker"] not in lk.ISSUER_MEDIATED):
            return False
        # H1 freshness: a success the seat may act on must still be live.
        if op == "heartbeat" or (op == "acquire" and out.get("acquired") is True):
            moment = time.time() if now is None else now
            if out["expires_at"] <= moment or out["heartbeat_at"] > moment + 5 \
                    or out["acquired_at"] > moment + 5:
                return False
            if op == "acquire" and "duplicate" in out \
                    and moment - out["acquired_at"] > 300:
                return False
        if out.get("wait_state") not in ("running", "waiting"):
            return False
        if op == "acquire":
            if type(out.get("acquired")) is not bool or out.get("held") is not True \
                    or out.get("state") != "held":
                return False
            if "duplicate" in out and not (out["duplicate"] is True
                                           and out["acquired"] is True
                                           and "request_id" in body):
                return False
            if out["acquired"] and abs((out["expires_at"] - out["heartbeat_at"])
                                       - body.get("ttl_s", 10800)) > 1e-6:
                return False
            if out["acquired"] and "duplicate" not in out and (
                    out["wait_state"] != "running"
                    or out["acquired_at"] != out["heartbeat_at"]):
                return False
            if out["acquired"] and "duplicate" in out \
                    and out["heartbeat_at"] - out["acquired_at"] > 300:
                return False
            if out["acquired"]:
                return (out["holder"] == seat and lk.valid_attempt_id(out.get("attempt_id"))
                        and out["worker"] == (lk._clean(body["worker"], "worker", 100) if body.get("worker") else seat))
            return "attempt_id" not in out
        if op == "heartbeat":
            return (out.get("acquired") is True and out.get("held") is True
                    and out.get("state") == "held" and out["holder"] == seat
                    and out.get("attempt_id") == body["attempt_id"]
                    and out["fencing"] == body["fencing"]
                    and out["wait_state"] == body.get("state", "running")
                    and 10 <= out["expires_at"] - out["heartbeat_at"] <= 7 * 86400)
        if op == "release":
            return (out.get("released") is True and out.get("held") is False
                    and out.get("state") == "free" and out["holder"] == seat
                    and "attempt_id" not in out and out["fencing"] == body["fencing"])
        if op == "check":
            moment = time.time() if now is None else now
            return (out.get("held") is True and out.get("state") == "held"
                    and "attempt_id" not in out
                    and type(out.get("stale")) is bool
                    and type(out.get("forgotten_release_candidate")) is bool
                    and not (out["forgotten_release_candidate"] and not out["stale"])
                    and (abs(moment - out["expires_at"]) <= 5
                         or out["stale"] is (moment > out["expires_at"]))
                    and not (out["forgotten_release_candidate"]
                             and moment <= out["expires_at"] + lk.GRACE_S)
                    and out["acquired_at"] <= moment + 5
                    and out["heartbeat_at"] <= moment + 5)
        return False

    def _lock_post(self, cfg, name, op, body):
        seat = SIGNAL_SEAT + name
        if cfg.get("locks") is not True or seat not in self.server.lock_direct_seats:
            return 403, {"error": "forbidden"}
        if not self.server.internal_url:
            return 503, {"error": "locks_unavailable"}
        if op not in self._LOCK_FIELDS:
            return 404, {"error": "not_found"}
        try:
            expected = self._lock_expected(op, body, seat)
            data = json.dumps(body, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        except (ValueError, UnicodeEncodeError, RecursionError):
            return 400, {"error": "invalid_request"}
        if len(data) > LOCK_MAX_BODY:
            return 413, {"error": "too_large"}
        if op == "acquire" and not self.server.lock_rates.permit(name):
            return 429, {"error": "rate_limited"}
        code, out = self._upstream("POST", "/" + op, None, data, name, "lock", 5, base="/v1/locks")
        if code == 200 and not self._lock_response_ok(op, body, expected, seat, out):
            return 503, {"error": "locks_unavailable"}
        return code, out

    def _locks(self, cfg, name, op):
        if cfg.get("locks") is not True:
            return self.respond(403, {"error": "forbidden"}, name, "locks")
        if self.headers.get("Transfer-Encoding"):
            return self.respond(400, {"error": "invalid_request"}, name, "locks")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.respond(400, {"error": "invalid_request"}, name, "locks")
        if size > LOCK_MAX_BODY:
            return self.respond(413, {"error": "too_large"}, name, "locks")
        if size < 1:
            return self.respond(400, {"error": "invalid_request"}, name, "locks")
        try:
            body = json.loads(self.rfile.read(size), parse_constant=_no_constants,
                              object_pairs_hook=_unique_pairs)
            if not isinstance(body, dict):
                raise ValueError("object expected")
        except (ValueError, UnicodeDecodeError, RecursionError):
            return self.respond(400, {"error": "invalid_request"}, name, "locks")
        code, out = self._lock_post(cfg, name, op, body)
        return self.respond(code, out, name, "locks")

    def _signals(self, cfg, name, method, ack=False):
        """External signal API: authorize here, validate, then proxy to the internal API."""
        perm = cfg.get("signals", {})
        mine = "subscribe" if ack or method != "POST" else "publish"
        if not perm.get(mine):
            return self.respond(403, {"error": "forbidden"}, name, "signals")
        if not self.server.internal_url:
            return self.respond(503, {"error": "signals_unavailable"}, name, "signals")
        if method == "POST":
            if self.headers.get("Transfer-Encoding"):
                return self.respond(400, {"error": "invalid_request"}, name, "signals")
            try:
                size = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.respond(400, {"error": "invalid_request"}, name, "signals")
            if size > SIGNAL_MAX_BODY:
                return self.respond(413, {"error": "too_large"}, name, "signals")
            if size < 1:
                return self.respond(400, {"error": "invalid_request"}, name, "signals")
            if not ack and not self.server.signal_rates.permit(name):
                return self.respond(429, {"error": "rate_limited"}, name, "signals")
            try:
                body = json.loads(self.rfile.read(size), parse_constant=_no_constants,
                                  object_pairs_hook=_unique_pairs if ack else None)
                if not isinstance(body, dict):
                    raise ValueError("object expected")
                if ack:
                    # The consumer is the authenticated seat, never client input:
                    # {"seq": <int>} plus an optional consumer equal to ext:<client>,
                    # which is stripped; anything else is refused.
                    body = own_consumer(body, SIGNAL_SEAT + name)
                    seq = body.get("seq")
                    if set(body) != {"seq"} or not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
                        raise ValueError("ack body must be {seq: int >= 0}")
            except (ValueError, UnicodeDecodeError, RecursionError):
                return self.respond(400, {"error": "invalid_request"}, name, "signals")
            code, out = self._signal_post(cfg, name, body, ack, rate=False)
            return self.respond(code, out, name, "signals")
        try:
            query = signal_query(_unique_pairs(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)),
                                 SIGNAL_SEAT + name)
        except ValueError:
            return self.respond(400, {"error": "invalid_request"}, name, "signals")
        code, out = self._signal_poll(cfg, name, query)
        return self.respond(code, out, name, "signals")

    def _mcp_tools(self, cfg, name=None):
        perm = cfg.get("signals", {})
        tools = []
        if perm.get("subscribe"):
            tools += [
                {"name": "inbox_poll", "title": "Poll signal inbox",
                 "description": "Read signals addressed to this external seat. Omit after to use the server-side ack cursor. Signals are pointers; read the referenced canonical material before acting.",
                 "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
                     "after": {"type": "integer", "minimum": 0},
                     "wait": {"type": "integer", "minimum": 0, "maximum": SIGNAL_MAX_WAIT, "default": 0},
                     "limit": {"type": "integer", "minimum": 1, "maximum": SIGNAL_MAX_LIMIT, "default": 20}}},
                 "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}},
                {"name": "inbox_ack", "title": "Acknowledge processed signals",
                 "description": "Advance this seat's server-side cursor after triaging/processing signals up to seq. Ack is not a completion report; emit a separate result signal when work finishes or fails.",
                 "inputSchema": {"type": "object", "additionalProperties": False, "required": ["seq"],
                                 "properties": {"seq": {"type": "integer", "minimum": 0}}},
                 "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}},
            ]
        if perm.get("publish"):
            tools.append(
                {"name": "inbox_emit", "title": "Emit a signal",
                 "description": "Publish one small pointer signal as this external seat. Put artifacts in GitHub/Drive and reference them; never include secrets or artifact bodies.",
                 "inputSchema": {"type": "object", "additionalProperties": False, "required": ["signal"],
                                 "properties": {"signal": {
                                     "type": "object", "additionalProperties": False,
                                     "required": ["event_id", "type", "ref"],
                                     "properties": {
                                         "event_id": {"type": "string", "minLength": 1, "maxLength": 200},
                                         "type": {"type": "string", "minLength": 1, "maxLength": 100},
                                         "ref": {"type": "string", "minLength": 1, "maxLength": 500},
                                         "to": {"type": ["string", "array"], "items": {"type": "string"}},
                                         "sha256": {"type": "string"},
                                         "summary": {"type": "string", "maxLength": 500},
                                         "caused_by": {"type": "string"},
                                         "ttl_s": {"type": "integer", "minimum": 1},
                                         "requested_action": {"type": "string", "maxLength": 500},
                                         "context_ref": {"type": "string", "maxLength": 500},
                                         "deadline": {"type": "string"}}}}},
                 "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}})
        if cfg.get("locks") and (name is None or SIGNAL_SEAT + name in self.server.lock_direct_seats):
            lock_props = {"target": {"type": "string"}, "action": {"type": "string"},
                          "scope": {"type": "string"}, "repo": {"type": "string"}}
            tools += [
                {"name": "lock_acquire", "title": "Acquire work lock",
                 "description": "Atomically acquire the single-issuer lock for target+action+scope. acquired=false means another seat holds it: stop before starting. Keep attempt_id+fencing for heartbeat/release.",
                 "inputSchema": {"type": "object", "additionalProperties": False,
                                 "required": ["target", "action"],
                                 "properties": dict(lock_props, worker={"type": "string"},
                                                    ttl_s={"type": "integer", "minimum": 10},
                                                    request_id={"type": "string"})},
                 "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False,
                                 "openWorldHint": False}},
                {"name": "lock_heartbeat", "title": "Heartbeat work lock",
                 "description": "Extend a held lock; state=waiting for approval/long runs so reclaim does not fire on TTL alone.",
                 "inputSchema": {"type": "object", "additionalProperties": False,
                                 "required": ["target", "action", "attempt_id", "fencing"],
                                 "properties": dict(lock_props, attempt_id={"type": "string"},
                                                    fencing={"type": "integer"},
                                                    state={"type": "string", "enum": ["running", "waiting"]})},
                 "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}},
                {"name": "lock_release", "title": "Release work lock",
                 "description": "Release only with the holder attempt_id+fencing from lock_acquire.",
                 "inputSchema": {"type": "object", "additionalProperties": False,
                                 "required": ["target", "action", "attempt_id", "fencing"],
                                 "properties": dict(lock_props, attempt_id={"type": "string"},
                                                    fencing={"type": "integer"})},
                 "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}},
                {"name": "lock_check", "title": "Check work lock",
                 "description": "Read holder/fencing/expiry without the attempt capability. A check never grants the right to start; only lock_acquire does.",
                 "inputSchema": {"type": "object", "additionalProperties": False,
                                 "required": ["target", "action"], "properties": lock_props},
                 "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}},
            ]
        if cfg.get("exports"):
            tools.append(
                {"name": "snapshot_get", "title": "Get approved snapshot",
                 "description": "Read one reviewed, freshness-checked export snapshot allowed for this client.",
                 "inputSchema": {"type": "object", "additionalProperties": False, "required": ["name"],
                                 "properties": {"name": {"type": "string", "enum": list(cfg["exports"])}}},
                 "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                                 "openWorldHint": False}})
        return tools

    @staticmethod
    def _mcp_result(request_id, result):
        return 200, {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _mcp_error(request_id, code, message, http=200):
        return http, {"jsonrpc": "2.0", "id": request_id,
                      "error": {"code": code, "message": message}}

    @staticmethod
    def _mcp_int(args, key, default, low, high):
        value = args.get(key, default)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(key)
        return value

    def _mcp_call(self, cfg, name, tool, args):
        if not isinstance(args, dict):
            raise ValueError("arguments")
        if tool == "inbox_poll":
            if not set(args) <= {"after", "wait", "limit"}:
                raise ValueError("arguments")
            query = {"wait": self._mcp_int(args, "wait", 0, 0, SIGNAL_MAX_WAIT),
                     "limit": self._mcp_int(args, "limit", 20, 1, SIGNAL_MAX_LIMIT)}
            if "after" in args:
                query["after"] = self._mcp_int(args, "after", 0, 0, 10**18)
            return self._signal_poll(cfg, name, query)
        if tool == "inbox_ack":
            if set(args) != {"seq"}:
                raise ValueError("arguments")
            return self._signal_post(cfg, name, {"seq": self._mcp_int(args, "seq", 0, 0, 10**18)}, ack=True)
        if tool == "inbox_emit":
            if set(args) != {"signal"} or not isinstance(args["signal"], dict):
                raise ValueError("arguments")
            body = args["signal"]
            if not {"event_id", "type", "ref"} <= set(body) <= MCP_SIGNAL_FIELDS:
                raise ValueError("signal fields")
            return self._signal_post(cfg, name, body)
        if tool in ("lock_acquire", "lock_heartbeat", "lock_release", "lock_check"):
            allowed = {"target", "action", "scope", "repo", "worker", "ttl_s",
                       "attempt_id", "fencing", "state", "request_id"}
            if not set(args) <= allowed:
                raise ValueError("arguments")
            return self._lock_post(cfg, name, tool.removeprefix("lock_"), args)
        if tool == "snapshot_get":
            if set(args) != {"name"} or args["name"] not in EXPORTS:
                raise ValueError("arguments")
            if args["name"] not in cfg.get("exports", []):
                return 403, {"error": "forbidden"}
            try:
                return 200, read_export(self.server.root, args["name"], self.server.max_age,
                                        max_age_cap=self.server.max_age_cap)
            except (OSError, ValueError, TypeError, OverflowError):
                return 503, {"error": "export_unavailable"}
        raise KeyError(tool)

    def _mcp(self, cfg, name):
        """Stateless Streamable HTTP MCP facade; same auth/permissions as REST."""
        if cfg.get("mcp") is not True:
            return self.respond(403, {"error": "forbidden"}, name, "mcp")
        if self.headers.get("Origin"):
            return self.respond(403, {"error": "origin_not_allowed"}, name, "mcp")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        accept = self.headers.get("Accept", "")
        if content_type != "application/json" or (accept and "application/json" not in accept and "*/*" not in accept):
            return self.respond(415, {"error": "unsupported_media_type"}, name, "mcp")
        if self.headers.get("Transfer-Encoding"):
            return self.respond(400, {"error": "invalid_request"}, name, "mcp")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.respond(400, {"error": "invalid_request"}, name, "mcp")
        if size > MCP_MAX_BODY:
            return self.respond(413, {"error": "too_large"}, name, "mcp")
        if size < 1:
            return self.respond(400, {"error": "invalid_request"}, name, "mcp")
        protocol = self.headers.get("MCP-Protocol-Version")
        if protocol is not None and protocol not in MCP_PROTOCOLS:
            return self.respond(400, {"error": "unsupported_protocol_version"}, name, "mcp")
        try:
            req = json.loads(self.rfile.read(size), parse_constant=_no_constants,
                             object_pairs_hook=_unique_pairs)
        except (ValueError, UnicodeDecodeError, RecursionError):
            http, payload = self._mcp_error(None, -32700, "Parse error", http=400)
            return self.respond(http, payload, name, "mcp")
        if isinstance(req, list) and protocol == "2025-06-18":  # batching was removed in this revision
            http, payload = self._mcp_error(None, -32600, "Invalid Request", http=400)
            return self.respond(http, payload, name, "mcp")
        if isinstance(req, list):  # JSON-RPC batches (2025-03-26); bounded by MCP_MAX_BODY
            if not req or len(req) > 20:
                http, payload = self._mcp_error(None, -32600, "Invalid Request", http=400)
                return self.respond(http, payload, name, "mcp")
            replies = [reply for item in req
                       if (reply := self._mcp_dispatch(cfg, name, item)[1]) is not None]
            if not replies:
                return self.respond_empty(202, name, "mcp")
            return self.respond(200, replies, name, "mcp")
        http, payload = self._mcp_dispatch(cfg, name, req)
        if payload is None:
            return self.respond_empty(202, name, "mcp")
        return self.respond(http, payload, name, "mcp")

    def _mcp_dispatch(self, cfg, name, req):
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            request_id = req.get("id") if isinstance(req, dict) else None
            if type(request_id) not in (str, int) or isinstance(request_id, bool):
                request_id = None
            return self._mcp_error(request_id, -32600, "Invalid Request", http=400)
        method, params = req["method"], req.get("params", {})
        if "id" not in req:  # notification; no response body
            if method.startswith("notifications/") and isinstance(params, dict):
                return 202, None
            return self._mcp_error(None, -32600, "Invalid Request", http=400)
        request_id = req["id"]
        if type(request_id) not in (str, int) or isinstance(request_id, bool):
            return self._mcp_error(None, -32600, "Invalid Request", http=400)
        if not isinstance(params, dict):
            return self._mcp_error(request_id, -32602, "Invalid params")
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in MCP_PROTOCOLS else MCP_PROTOCOLS[0]
            return self._mcp_result(request_id, {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-gateway", "version": "1.0.0"},
                "instructions": (f"You are external seat {SIGNAL_SEAT}{name}. Poll for pointer signals, "
                                 "read the referenced canonical material, ack after triage, and emit a "
                                 "separate result signal. Never put secrets or artifact bodies in signals.")})
        if method == "ping":
            return self._mcp_result(request_id, {})
        if method == "tools/list":
            return self._mcp_result(request_id, {"tools": self._mcp_tools(cfg, name)})
        if method == "tools/call":
            tool = params.get("name")
            if not isinstance(tool, str) or tool not in {t["name"] for t in self._mcp_tools(cfg, name)}:
                return self._mcp_error(request_id, -32602, "Unknown tool")
            try:
                code, out = self._mcp_call(cfg, name, tool, params.get("arguments", {}))
                text = json.dumps(out, ensure_ascii=False, allow_nan=False)
            except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
                return self._mcp_error(request_id, -32602, "Invalid params")
            return self._mcp_result(request_id, {
                "content": [{"type": "text", "text": text}],
                "structuredContent": out,
                "isError": code != 200})
        return self._mcp_error(request_id, -32601, "Method not found")

    def _upstream(self, method, suffix, query, data, name, scopes, timeout, base="/v1/signals"):
        """One proxied call. The seat is ext:<authenticated client name>, never client input."""
        url = self.server.internal_url + base + suffix + ("?" + urlencode(query) if query else "")
        headers = {"Authorization": "Bearer " + self.server.proxy_token, "X-Infra-Act-As": SIGNAL_SEAT + name,
                   "X-Infra-Act-Scopes": scopes}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self.server.opener.open(req, timeout=timeout) as r:
                code, raw = r.status, r.read(UPSTREAM_MAX + 1)
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read(UPSTREAM_MAX + 1)
        except (OSError, ValueError):
            return 503, {"error": "locks_unavailable" if base == "/v1/locks" else "signals_unavailable"}
        try:
            out = json.loads(raw, parse_constant=_no_constants,
                             object_pairs_hook=_unique_pairs) if len(raw) <= UPSTREAM_MAX else None
        except ValueError:
            out = None
        if code == 200 and isinstance(out, dict):
            return 200, out
        if code in (400, 403, 404, 409, 413, 429) and isinstance(out, dict) and isinstance(out.get("error"), str):
            return code, {"error": out["error"][:200]}
        # Upstream 401/5xx or garbage means our own wiring is broken; do not leak its detail.
        return 503, {"error": "locks_unavailable" if base == "/v1/locks" else "signals_unavailable"}

    def _jev(self, cfg, name):
        """Forward one shadow evaluation as seat ext:<client>. Advisory only; nothing is dispatched."""
        if cfg.get("jev") is not True:
            return self.respond(403, {"error": "forbidden"}, name, "jev")
        if not self.server.jev_url:
            return self.respond(503, {"error": "jev_unavailable"}, name, "jev")
        if self.headers.get("Transfer-Encoding"):
            return self.respond(400, {"error": "invalid_request"}, name, "jev")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.respond(400, {"error": "invalid_request"}, name, "jev")
        if size > JEV_MAX_BODY:
            return self.respond(413, {"error": "too_large"}, name, "jev")
        if size < 1:
            return self.respond(400, {"error": "invalid_request"}, name, "jev")
        if not self.server.jev_rates.permit(name):
            return self.respond(429, {"error": "rate_limited"}, name, "jev")
        try:
            body = json.loads(self.rfile.read(size), parse_constant=_no_constants)
            if not isinstance(body, dict):
                raise ValueError("object expected")
            data = json.dumps(body, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        except (ValueError, UnicodeDecodeError, UnicodeEncodeError, RecursionError):
            return self.respond(400, {"error": "invalid_request"}, name, "jev")
        if len(data) > JEV_MAX_BODY:  # re-encoded size is what upstream checks
            return self.respond(413, {"error": "too_large"}, name, "jev")
        # Headers are built here from scratch: a client-sent X-Jev-Seat never reaches upstream.
        req = urllib.request.Request(self.server.jev_url + "/v1/jev/evaluate", data=data, method="POST", headers={
            "Authorization": "Bearer " + self.server.jev_token, "X-Jev-Seat": SIGNAL_SEAT + name,
            "Content-Type": "application/json"})
        try:
            with self.server.opener.open(req, timeout=JEV_TIMEOUT) as r:
                code, raw = r.status, r.read(UPSTREAM_MAX + 1)
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read(UPSTREAM_MAX + 1)
        except (OSError, ValueError):
            return self.respond(503, {"error": "jev_unavailable"}, name, "jev")
        try:
            out = json.loads(raw) if len(raw) <= UPSTREAM_MAX else None
        except ValueError:
            out = None
        if code == 200 and isinstance(out, dict):
            # A seat other than ours means JEV_GATEWAY_TOKEN is an ordinary seat token, not
            # the act-as token: refuse rather than return another seat's attribution.
            if out.get("seat") != SIGNAL_SEAT + name:
                return self.respond(503, {"error": "jev_unavailable"}, name, "jev")
            return self.respond(200, out, name, "jev")
        if code in (413, 429) and isinstance(out, dict) and isinstance(out.get("error"), str):
            return self.respond(code, {"error": out["error"][:200]}, name, "jev")
        # Upstream 401/5xx means our own wiring is broken; do not leak detail.
        return self.respond(503, {"error": "jev_unavailable"}, name, "jev")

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
    p.add_argument("--internal-url", help="internal API base (e.g. http://127.0.0.1:8765); enables /v1/signals. "
                   f"The proxy-scope token is read from ${PROXY_TOKEN_ENV}, never from arguments")
    p.add_argument("--signal-rpm", type=int, default=SIGNAL_RPM, help="signal publishes per client per minute")
    p.add_argument("--jev-url", help="loopback jev-shadow base (e.g. http://127.0.0.1:8767); enables "
                   f"/v1/jev/evaluate. The act-as token is read from ${JEV_TOKEN_ENV}, never from arguments")
    p.add_argument("--jev-rpm", type=int, default=JEV_RPM, help=f"JEV evaluations per client per minute (<= {JEV_RPM})")
    p.add_argument("--lock-direct-seat", action="append", default=[],
                   help="external client name registered for direct work locks "
                        "(repeatable; clients.json \"locks\": true without this is a startup error)")
    p.add_argument("--flag-seat", action="append", default=[],
                   help="external client name whose latest visible signal seq is exposed unauthenticated "
                        "at GET /v1/flag/<seat> for credential-free wake hooks (repeatable)")
    a = p.parse_args(argv)
    proxy_token = os.environ.get(PROXY_TOKEN_ENV, "")
    if a.internal_url and (not a.internal_url.startswith(("http://", "https://")) or len(proxy_token) < 32):
        p.error(f"--internal-url needs an http(s) URL and ${PROXY_TOKEN_ENV} (>= 32 chars)")
    jev_token = os.environ.get(JEV_TOKEN_ENV, "")
    if a.jev_url and (not a.jev_url.startswith("http://127.0.0.1:") or len(jev_token) < 32):
        p.error(f"--jev-url needs a http://127.0.0.1:<port> URL and ${JEV_TOKEN_ENV} (>= 32 chars)")
    if not 1 <= a.jev_rpm <= JEV_RPM:
        p.error("invalid limits")
    if not 1 <= a.signal_rpm <= 60:
        p.error("invalid limits")
    if len(a.flag_seat) > 8 or len(set(a.flag_seat)) != len(a.flag_seat) or \
            any(not NAME.fullmatch(s) for s in a.flag_seat):
        p.error("invalid --flag-seat")
    if len(a.lock_direct_seat) > 8 or len(set(a.lock_direct_seat)) != len(a.lock_direct_seat) or \
            any(not NAME.fullmatch(s) for s in a.lock_direct_seat):
        p.error("invalid --lock-direct-seat")
    lock_direct_seats = frozenset(SIGNAL_SEAT + s for s in a.lock_direct_seat)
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
    server = Gateway(("127.0.0.1", a.port), a.root, load_clients(a.clients, lock_direct_seats),
                     a.max_age, a.rpm, a.clients,
                     a.access_aud, require_access, a.max_concurrency, a.unauth_rpm, a.max_age_cap,
                     a.internal_url, proxy_token, a.signal_rpm, a.jev_url, jev_token, a.jev_rpm,
                     flag_seats=a.flag_seat, lock_direct_seats=lock_direct_seats)
    print(json.dumps({"access_mode": "require" if require_access else "off", "port": a.port,
                      "signals": bool(server.internal_url), "jev": bool(server.jev_url),
                      "lock_direct_seats": sorted(lock_direct_seats)}), flush=True)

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
