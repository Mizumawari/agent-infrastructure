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

    def call(self, path, body=None, query=None):
        url = self.url + path + ("?" + urlencode(query) if query else "")
        req = urllib.request.Request(
            url, data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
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
        except APIError as e:
            log(f"finish rejected for {job['id']}: {e}")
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
    market-data-factory's) are rewritten on *every* attempt, including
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
    """Healthy if a local endpoint answers 2xx."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return 200 <= r.status < 300, f"HTTP {r.status}"
    except (urllib.error.URLError, OSError) as e:
        return False, type(e).__name__
