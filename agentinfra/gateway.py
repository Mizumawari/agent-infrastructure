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
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

MAX_BYTES = 2 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
EXPORTS = ("status", "catalog", "features", "experiments", "bots", "manifest", "artifacts")
DEFAULT_MAX_AGE_CAP = 7 * 86400

# External signal API: stricter than the internal one (2048 B, 30 s, 30/min).
SIGNAL_MAX_BODY = 1024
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
        perm = cfg.get("signals", {})
        if (not isinstance(perm, dict) or not set(perm) <= {"publish", "subscribe"}
                or any(type(v) is not bool for v in perm.values())):
            raise ValueError("invalid signal permissions")
        if any(perm.values()) and name in ("admin", "topic"):
            raise ValueError("reserved client name")
        if type(cfg.get("jev", False)) is not bool:
            raise ValueError("invalid jev permission")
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
                 clock=time.monotonic):
        super().__init__(address, Handler)
        # JEV shadow evaluation is forwarded with a gateway act-as token held only in memory.
        self.jev_url = jev_url.rstrip("/") if jev_url and jev_token else None
        self.jev_token = jev_token
        self.jev_rates = RateLimiter(min(jev_rpm, JEV_RPM), clock)
        # Signals are proxied to the internal API with a proxy-scope token held only in memory.
        self.internal_url = internal_url.rstrip("/") if internal_url and proxy_token else None
        self.proxy_token = proxy_token
        self.signal_rates = RateLimiter(signal_rpm, clock)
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
            self.clients = load_clients(self.clients_path)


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
        name = authenticate(clients, self.headers.get("Authorization", ""))
        if not name:
            self.close_connection = True
            if not self.server.unauth.permit("-"):
                self.respond(429, {"error": "rate_limited"})
            else:
                self.respond(401, {"error": "unauthorized"})
            return None
        if not self.server.rates.permit(name):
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
            if self.path.split("?", 1)[0] in ("/v1/signals", "/v1/signals/ack"):
                auth = self._auth()
                if auth is None:
                    return
                if self.command != "POST":  # publishing/ack are POST only; PUT/PATCH/DELETE never reach upstream
                    return self.respond(405, {"error": "method_not_allowed"}, auth[1], "signals")
                ack = self.path.split("?", 1)[0] == "/v1/signals/ack"
                return self._signals(auth[0][auth[1]], auth[1], "POST", ack=ack)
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

    def _signals(self, cfg, name, method, ack=False):
        """External signal API: authorize here, validate, then proxy to the internal API."""
        perm = cfg.get("signals", {})
        mine = "subscribe" if ack or method != "POST" else "publish"
        if not perm.get(mine):
            return self.respond(403, {"error": "forbidden"}, name, "signals")
        if not self.server.internal_url:
            return self.respond(503, {"error": "signals_unavailable"}, name, "signals")
        scopes = "subscribe" if ack else ",".join(
            s for s, k in (("signal", "publish"), ("subscribe", "subscribe")) if perm.get(k))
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
                data = json.dumps(body, allow_nan=False).encode()
            except (ValueError, UnicodeDecodeError, RecursionError):
                return self.respond(400, {"error": "invalid_request"}, name, "signals")
            code, out = self._upstream("POST", "/ack" if ack else "", None, data, name, scopes, 5)
            return self.respond(code, out, name, "signals")
        try:
            query = signal_query(_unique_pairs(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)),
                                 SIGNAL_SEAT + name)
        except ValueError:
            return self.respond(400, {"error": "invalid_request"}, name, "signals")
        held = False
        if query.get("wait"):
            held = self.server.pollers.acquire(blocking=False)
            if not held:
                query["wait"] = 0  # degrade to an immediate answer rather than pile up waiters
        try:
            code, out = self._upstream("GET", "", query, None, name, scopes, query.get("wait", 0) + 5)
        finally:
            if held:
                self.server.pollers.release()
        return self.respond(code, out, name, "signals")

    def _upstream(self, method, suffix, query, data, name, scopes, timeout):
        """One proxied call. The seat is ext:<authenticated client name>, never client input."""
        url = self.server.internal_url + "/v1/signals" + suffix + ("?" + urlencode(query) if query else "")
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
            return 503, {"error": "signals_unavailable"}
        try:
            out = json.loads(raw) if len(raw) <= UPSTREAM_MAX else None
        except ValueError:
            out = None
        if code == 200 and isinstance(out, dict):
            return 200, out
        if code in (400, 403, 404, 409, 413, 429) and isinstance(out, dict) and isinstance(out.get("error"), str):
            return code, {"error": out["error"][:200]}
        # Upstream 401/5xx or garbage means our own wiring is broken; do not leak its detail.
        return 503, {"error": "signals_unavailable"}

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
        except (ValueError, UnicodeDecodeError, RecursionError):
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
                     a.access_aud, require_access, a.max_concurrency, a.unauth_rpm, a.max_age_cap,
                     a.internal_url, proxy_token, a.signal_rpm, a.jev_url, jev_token, a.jev_rpm,
                     flag_seats=a.flag_seat)
    print(json.dumps({"access_mode": "require" if require_access else "off", "port": a.port,
                      "signals": bool(server.internal_url), "jev": bool(server.jev_url)}), flush=True)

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
