"""HTTP API. Loopback by default; bearer tokens; bounded concurrency; no path logging."""
import ipaddress
import json
import signal
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from . import signals as sg
from .store import Conflict, Forbidden, Rejected, Store, bounded, delegate, obj

MAX_BODY = 32768


def _no_constants(x):
    raise ValueError("invalid number")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, store, admin_token, max_concurrency=16, access_log=True):
        super().__init__(addr, Handler)
        self.access_log = access_log
        self.store = store
        self.admin_token = admin_token
        self.slots = threading.BoundedSemaphore(max_concurrency)
        self.poll_slots = threading.BoundedSemaphore(max(1, max_concurrency // 4))
        self.started = time.time()
        self.counts = {}
        self.counts_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "agent-infrastructure"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, fmt, *args):
        pass  # access log is written by _log without paths, queries or credentials

    def _log(self, method, route, status, started, principal):
        with self.server.counts_lock:
            self.server.counts[status] = self.server.counts.get(status, 0) + 1
        if not self.server.access_log:
            return
        print(json.dumps({"t": round(time.time(), 3), "m": method, "r": route, "s": status,
                          "ms": round((time.monotonic() - started) * 1000, 1), "p": principal}),
              file=sys.stderr, flush=True)

    def reply(self, status, data):
        raw = json.dumps(data, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        return status

    def _body(self):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("unsupported transfer")
        size = bounded(int(self.headers.get("Content-Length", "0")), 1, MAX_BODY)
        return obj(json.loads(self.rfile.read(size), parse_constant=_no_constants))

    def _poll(self, query, p):
        """Long poll: wait up to `wait` seconds (cap 30) for a visible signal.

        Waiters are capped separately from request slots; without a free
        waiter slot the call degrades to an immediate answer.
        """
        wait = bounded(int(query.get("wait", 0)), 0, sg.MAX_WAIT)
        s = self.server.store
        result = s.signals(query, p)
        if result["signals"] or not wait or not self.server.poll_slots.acquire(blocking=False):
            return result
        try:
            deadline = time.monotonic() + wait
            while not result["signals"] and time.monotonic() < deadline:
                time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
                q = dict(query, after=str(result["next_after"]))
                result = s.signals(q, p)
        finally:
            self.server.poll_slots.release()
        return result

    def _route(self, method, path, query, p):
        s = self.server.store
        if method == "GET":
            if path == "/health":
                return "/health", lambda: {"ok": True, "uptime_s": round(time.time() - self.server.started)}
            if path == "/ready":
                return "/ready", s.ready
            if path == "/v1/status":
                def status():
                    d = s.status(p)
                    with self.server.counts_lock:
                        d["server"] = {"uptime_s": round(time.time() - self.server.started),
                                       "responses": {str(k): v for k, v in self.server.counts.items()}}
                    return d
                return "/v1/status", status
            if path == "/v1/jobs":
                return "/v1/jobs", lambda: s.jobs(query, p)
            if path == "/v1/desired":
                return "/v1/desired", lambda: {"desired": s.desired(p)}
            if path == "/v1/events":
                return "/v1/events", lambda: s.events(query, p)
            if path == "/v1/signals":
                return "/v1/signals", lambda: self._poll(query, p)
            if path == "/v1/signals/cursors":
                return "/v1/signals/cursors", lambda: s.cursors(p)
            if path.startswith("/v1/jobs/"):
                rest = path.removeprefix("/v1/jobs/")
                if rest.endswith("/events"):
                    key = rest.removesuffix("/events")
                    return "/v1/jobs/{id}/events", lambda: {"id": key, "events": s.job_events(key, p)}
                def one():
                    job = s.job(rest, p)
                    if job is None:
                        raise KeyError("not found")
                    return job
                return "/v1/jobs/{id}", one
        if method == "POST":
            routes = {"/v1/heartbeat": s.heartbeat, "/v1/jobs": s.submit, "/v1/claim": s.claim,
                      "/v1/renew": s.renew, "/v1/finish": s.finish, "/v1/cancel": s.cancel,
                      "/v1/desired": s.set_desired,
                      "/v1/signals": s.publish, "/v1/signals/ack": s.ack,
                      "/v1/locks/acquire": s.lock_acquire, "/v1/locks/heartbeat": s.lock_heartbeat,
                      "/v1/locks/release": s.lock_release, "/v1/locks/check": s.lock_check,
                      "/v1/locks/events": s.lock_events}
            if path in routes:
                fn = routes[path]
                return path, lambda: fn(self._body(), p)
        return "unknown", None

    def _handle(self, method):
        started = time.monotonic()
        route, principal, status = "unknown", None, 500
        if not self.server.slots.acquire(blocking=False):
            status = self.reply(503, {"error": "busy"})
            self.close_connection = True
            return self._log(method, route, status, started, principal)
        try:
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            p = self.server.store.authenticate(token, self.server.admin_token)
            if p is None:
                status = self.reply(401, {"error": "unauthorized"})
                return
            principal = p.name
            url = urlsplit(self.path)
            act_as = self.headers.get("X-Infra-Act-As")
            if act_as is not None:
                if url.path not in ("/v1/signals", "/v1/signals/ack", "/v1/locks/acquire", "/v1/locks/heartbeat",
                                   "/v1/locks/release", "/v1/locks/check", "/v1/locks/events"):
                    raise Forbidden("delegation not allowed here")
                p = delegate(p, act_as, self.headers.get("X-Infra-Act-Scopes", ""))
                principal += ">" + p.name
            query = dict(parse_qsl(url.query, keep_blank_values=False))
            route, fn = self._route(method, url.path, query, p)
            if fn is None:
                status = self.reply(404, {"error": "not found"})
                return
            status = self.reply(200, fn())
        except Rejected as e:
            status = self.reply(e.status, {"error": str(e)})
        except Forbidden as e:
            status = self.reply(403, {"error": str(e)})
        except Conflict as e:
            status = self.reply(409, {"error": str(e)})
        except KeyError as e:
            # Missing body fields are client errors; lookups raise KeyError("not found").
            status = self.reply(404, {"error": "not found"}) if e.args == ("not found",) else self.reply(400, {"error": "invalid request"})
        except (ValueError, TypeError, OverflowError, UnicodeDecodeError, RecursionError):
            status = self.reply(400, {"error": "invalid request"})
        except sqlite3.Error:
            status = self.reply(503, {"error": "database unavailable"})
        except Exception as e:  # noqa: BLE001
            print(json.dumps({"internal_error": type(e).__name__, "route": route}), file=sys.stderr, flush=True)
            status = self.reply(500, {"error": "internal error"})
        finally:
            self.server.slots.release()
            self._log(method, route, status, started, principal)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


def sweeper(store, stop, every, retention_days):
    last_prune = 0.0
    while not stop.wait(every):
        try:
            r = store.sweep()
            if r["stale"] or r["expired"] or r.get("missing"):
                print(json.dumps({"sweep": r}), file=sys.stderr, flush=True)
            if retention_days and time.time() - last_prune > 3600:
                last_prune = time.time()
                print(json.dumps({"prune": store.prune(retention_days)}), file=sys.stderr, flush=True)
        except Exception as e:  # noqa: BLE001 - keep sweeping; surfaced via logs
            print(json.dumps({"sweep_error": type(e).__name__}), file=sys.stderr, flush=True)


def serve(db, host, port, admin_token, allow_non_loopback=False, max_concurrency=16,
          sweep_seconds=15, retention_days=0):
    if not ipaddress.ip_address(host).is_loopback and not allow_non_loopback:
        raise SystemExit("refusing non-loopback bind without --allow-non-loopback (plain HTTP)")
    store = Store(db)
    server = Server((host, port), store, admin_token, max_concurrency)
    stop = threading.Event()
    threading.Thread(target=sweeper, args=(store, stop, sweep_seconds, retention_days), daemon=True).start()

    def shutdown(*_):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)
    print(json.dumps({"listening": f"{host}:{server.server_address[1]}", "db": str(db)}), file=sys.stderr, flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
