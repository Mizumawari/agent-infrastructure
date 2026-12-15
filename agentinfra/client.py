"""Standard-library client, worker helper and heartbeat probes."""
import json
import os
import shutil
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlsplit

LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


class APIError(Exception):
    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, url=None, token=None, timeout=10):
        self.url = (url or os.environ.get("INFRA_URL", "http://127.0.0.1:8765")).rstrip("/")
        parts = urlsplit(self.url)
        if not (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS)):
            raise ValueError("use HTTPS or a localhost tunnel")
        self.token = token or os.environ["INFRA_TOKEN"]
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect())

    def call(self, path, body=None, query=None, timeout=None):
        url = self.url + path + ("?" + urlencode(query) if query else "")
        req = urllib.request.Request(
            url, data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            try:
                msg = json.load(e).get("error", "")
            except ValueError:
                msg = ""
            raise APIError(e.code, msg) from None

    # API wrappers
    def status(self):
        return self.call("/v1/status")

    def heartbeat(self, id, host, kind="host", ttl=180, metrics=None):
        return self.call("/v1/heartbeat", {"id": id, "host": host, "kind": kind, "ttl": ttl, "metrics": metrics or {}})

    def submit(self, id, kind, ref, priority=0, max_attempts=3):
        return self.call("/v1/jobs", {"id": id, "kind": kind, "ref": ref, "priority": priority, "max_attempts": max_attempts})

    def claim(self, worker, kind, seconds=300, job_id=None):
        body = {"worker": worker, "kind": kind, "seconds": seconds}
        if job_id is not None:
            body["id"] = job_id
        return self.call("/v1/claim", body)["job"]

    def renew(self, id, worker, lease, seconds=300):
        return self.call("/v1/renew", {"id": id, "worker": worker, "lease": lease, "seconds": seconds})

    def finish(self, id, worker, lease, status, result):
        return self.call("/v1/finish", {"id": id, "worker": worker, "lease": lease, "status": status, "result": result})

    def cancel(self, id, reason="cancelled"):
        return self.call("/v1/cancel", {"id": id, "reason": reason})

    def job(self, id):
        return self.call(f"/v1/jobs/{id}")

    def job_events(self, id):
        return self.call(f"/v1/jobs/{id}/events")["events"]

    def jobs(self, status=None, kind=None, limit=100):
        q = {k: v for k, v in {"status": status, "kind": kind, "limit": limit}.items() if v is not None}
        return self.call("/v1/jobs", query=q)["jobs"]

    def set_desired(self, id, state="active", max_silence=300, host=None, kind=None, note=None):
        body = {"id": id, "state": state, "max_silence": max_silence}
        body.update({k: v for k, v in {"host": host, "kind": kind, "note": note}.items() if v is not None})
        return self.call("/v1/desired", body)

    def desired(self):
        return self.call("/v1/desired")["desired"]

    def events(self, after=0, limit=100):
        return self.call("/v1/events", query={"after": after, "limit": limit})

    # signals
    def publish(self, event_id, type, ref, to=None, sha256=None, summary=None, caused_by=None, ttl_s=None, from_=None,
                requested_action=None, context_ref=None, deadline=None):
        """`to`: a seat, a list of seats/`topic:x`, "all" (decision types only), or None (= "all", same limits)."""
        body = {"event_id": event_id, "type": type, "ref": ref}
        body.update({k: v for k, v in {"to": to, "sha256": sha256, "summary": summary, "caused_by": caused_by,
                                       "ttl_s": ttl_s, "from": from_, "requested_action": requested_action,
                                       "context_ref": context_ref, "deadline": deadline}.items() if v is not None})
        return self.call("/v1/signals", body)

    def signals(self, after=None, wait=0, limit=100, topic=None, consumer=None):
        """One long-poll round. Without `after`, the server-side cursor is used."""
        q = {"wait": wait, "limit": limit}
        q.update({k: v for k, v in {"after": after, "topic": topic, "consumer": consumer}.items() if v is not None})
        # The socket must outlive the server-side wait, or every idle long poll would time out locally.
        return self.call("/v1/signals", query=q, timeout=max(self.timeout, wait + 10))

    def ack(self, seq, consumer=None):
        body = {"seq": seq}
        if consumer:
            body["consumer"] = consumer
        return self.call("/v1/signals/ack", body)

    def cursors(self):
        """All consumers' ack cursors + last_seq (internal API, subscribe scope)."""
        return self.call("/v1/signals/cursors")


try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt


def _try_lock(fh):
    """Non-blocking exclusive lock on an open file; False if another process holds it."""
    try:
        if fcntl:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def consume_signals(client, handle, cursor_file, wait=25, topic=None, seen_limit=1000):
    """Run one subscription round and exit; call it from cron or a loop.

    Delivery is at least once: the cursor file is advanced after each signal
    is handled (a crash re-runs at most the one in flight), and `handle(signal)`
    is skipped for event_ids already handled (kept in the same file). No new signals within
    `wait` seconds returns 0 without side effects, so an idle run costs
    nothing. Returns the number of signals newly handled.

    Runs sharing one cursor file are mutually exclusive (an OS lock on
    `<cursor_file>.lock`, released automatically if the process dies). A run that
    finds the lock held returns 0 at once instead of waiting: the running one
    handles the signals, and the next cron tick picks up anything left. Waiting
    would only stack up cron processes behind a long `handle`.
    """
    with open(cursor_file + ".lock", "a+") as lock:
        if not _try_lock(lock):
            return 0
        return _consume_locked(client, handle, cursor_file, wait, topic, seen_limit)


def _consume_locked(client, handle, cursor_file, wait, topic, seen_limit):
    state = {"after": 0, "seen": []}
    try:
        with open(cursor_file) as f:
            state.update(json.load(f))
    except (OSError, ValueError):
        pass

    def save():
        tmp = "%s.%d.tmp" % (cursor_file, os.getpid())
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, cursor_file)

    result = client.signals(after=state["after"], wait=wait, topic=topic)
    handled = 0
    for sig in result["signals"]:
        # Persist after every signal: if `handle` fails on a later one, the earlier
        # ones are not handled again on the next run.
        if sig["event_id"] not in state["seen"]:
            handle(sig)
            state["seen"] = (state["seen"] + [sig["event_id"]])[-seen_limit:]
            handled += 1
        state["after"] = max(state["after"], sig["seq"])
        save()
    if result["next_after"] > state["after"]:
        state["after"] = result["next_after"]
        save()
    return handled


# ---- worker -----------------------------------------------------------------

class Retry(Exception):
    """Raise from a handler to requeue the job (counts as an attempt)."""


class Fail(Exception):
    """Raise from a handler to fail the job permanently."""


def _renew_loop(client, job, worker, seconds, stop, lost):
    while not stop.wait(seconds / 3):
        try:
            client.renew(job["id"], worker, job["lease"], seconds)
        except APIError as e:
            if e.status == 409:
                lost.set()
                return
        except OSError:
            pass  # transient; next tick retries before the lease runs out


def run_worker(client, worker, kind, handle, lease_seconds=300, idle_seconds=5, stop=None, max_jobs=None, log=print):
    """Claim jobs of `kind` and call handle(job) -> result reference (str).

    The lease is renewed in the background, so handlers may run longer than
    one lease. Delivery is at least once: handlers must be idempotent and must
    re-check authorization for the referenced work themselves.
    """
    stop = stop or threading.Event()
    done = 0
    while not stop.is_set() and (max_jobs is None or done < max_jobs):
        try:
            job = client.claim(worker, kind, lease_seconds)
        except (APIError, OSError) as e:
            log(f"claim failed: {e}")
            stop.wait(idle_seconds)
            continue
        if not job:
            if max_jobs is not None:
                return done
            stop.wait(idle_seconds)
            continue
        renew_stop, lost = threading.Event(), threading.Event()
        t = threading.Thread(target=_renew_loop, args=(client, job, worker, lease_seconds, renew_stop, lost), daemon=True)
        t.start()
        try:
            status, result = "done", handle(job)
        except Retry as e:
            status, result = "retry", str(e) or "retry"
        except Fail as e:
            status, result = "failed", str(e) or "failed"
        except Exception as e:  # noqa: BLE001
            status, result = "retry", f"error:{type(e).__name__}"
        finally:
            renew_stop.set()
            t.join()
        done += 1
        if lost.is_set():
            log(f"lease lost for {job['id']}; result discarded")
            continue
        try:
            client.finish(job["id"], worker, job["lease"], status, str(result)[:2000] or status)
        except (APIError, OSError) as e:
            log(f"finish failed for {job['id']}: {e}")
    return done


# ---- heartbeat probes -------------------------------------------------------

def host_metrics():
    out = {}
    try:
        out["load1"] = os.getloadavg()[0]
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                if k in ("MemTotal", "MemAvailable"):
                    out[k + "_kib"] = int(v.split()[0])
    except OSError:
        pass
    out["disk_free_bytes"] = shutil.disk_usage("/").free
    return out


def _timestamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        from datetime import datetime
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    raise ValueError("not a timestamp")


def probe_file(path, max_age, field=None):
    """Fresh if the file is recent.

    Without `field` the file mtime is used. Many health files (e.g.
    a collector's) are rewritten on *every* attempt, including
    failures, so mtime only proves the writer is alive. With `field` (e.g.
    "last_success") the JSON value — ISO 8601 or Unix seconds — must be
    within max_age instead, which proves recent success.
    """
    try:
        if field is None:
            age = time.time() - os.stat(path).st_mtime
        else:
            with open(path) as f:
                ts = _timestamp(json.load(f).get(field))
            age = time.time() - ts
    except OSError as e:
        return False, f"missing: {type(e).__name__}"
    except (ValueError, TypeError, AttributeError):
        return False, f"invalid {field}"
    return age <= max_age, f"{field or 'mtime'} age {age:.0f}s"


def probe_url(url, timeout=5):
    """Healthy if an HTTP(S) endpoint answers 2xx without redirecting."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False, "invalid scheme"
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(url, timeout=timeout) as r:
            return 200 <= r.status < 300, f"HTTP {r.status}"
    except (urllib.error.URLError, OSError) as e:
        return False, type(e).__name__
