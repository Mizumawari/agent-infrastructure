"""Gemini-facing Jev batch relay (shadow only).

Gemini cannot call HTTPS directly (confirmed 2026-12-14), so it places a
batch request file in Drive `Learning-Lab/hypotheses/jev-batch/` (a bridge
pull area that is not a bundle-receive area, so loose files there do not
pollute receive health). The existing learning-lab bridge mirrors it to the
VPS; this relay consumes request files from the mirror, calls jev-shadow
(loopback, muse seat token) item by item under the caps, and writes a
results file for `Learning-Lab/inbox/jev-batch/` (Muse -> Gemini). Waking
Gemini with an [LLAB-EVENT] mail stays with Muse (Gmail connector, owner
sender only); this module never sends mail, signals, or anything except
jev-shadow evaluate calls.

Request  (`learning-lab/jev-batch-request@1`):
  {"schema": ..., "batch_id": "<unique id>", "items": [
      {"item_id": "...", "text": "<excerpt <=4000 chars>",
       "previous": "<optional excerpt <=4000>", "ref": "<optional <=200>"}]}
Results  (`learning-lab/jev-batch-results@1`): per-item status/model/answers/
latency/input_tokens or error, totals, shadow disclaimer. Bodies are never
echoed; only item_id/ref are carried back.

Controls: excerpt limits and a secret tripwire are checked before any call
(the evaluator re-checks); calls are paced under the per-seat 10/min cap;
a persisted daily counter enforces the research slice (<=50/day, inside the
global 200/day); processing stops (remaining items left pending, resumable)
when the invalid_response rate exceeds 10% or the daily slice is exhausted.
Idempotency: per-batch state under --state-dir caches finished items, so the
same batch_id is never charged twice; pending items resume on re-run.

  python3 -m agentinfra.jev_batch process <request.json> --state-dir D --out R.json
  python3 -m agentinfra.jev_batch scan <mirror>/hypotheses/jev-batch \
      --state-dir D --out-dir <results dir>

Token: JEV_BATCH_TOKEN env, or --token-file (read, never logged).
See docs/jev-batch-relay.md.
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REQUEST_SCHEMA = "learning-lab/jev-batch-request@1"
RESULTS_SCHEMA = "learning-lab/jev-batch-results@1"
MAX_EXCERPT = 4000
MAX_REF = 200
MAX_ITEMS = 100
DEFAULT_URL = "http://127.0.0.1:8767/v1/jev/evaluate"
DEFAULT_PACE_SECONDS = 6.5          # < 10/min per-seat cap, with margin
DEFAULT_DAILY_SLICE = 50            # research slice inside global 200/day
INVALID_RATE_LIMIT = 0.10
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# Secret tripwire: refuse to forward anything that looks like a credential.
# The evaluator has its own tripwire; this stops it leaving the relay at all.
TRIPWIRE = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I),
    re.compile(r"[\"']?(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|token|key)"
               r"[\"']?\s*[:=]\s*[\"']?\S{8,}", re.I),
    re.compile(r"\bjev_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
]
# Statuses that are a real verdict on the item and may be cached as final.
FINAL_STATUSES = frozenset({"ok", "blocked", "invalid_response",
                            "invalid_request", "too_large"})
# Upstream may have accepted the call: keep the reservation, never replay.
AMBIGUOUS_STATUSES = frozenset({"timeout", "transport_error"})
# Anything else (rate_limited, busy, daily_cap, dry_run, missing_key,
# transport_config_error, unauthorized, upstream 5xx/429 http_error, unknown)
# says the service did not evaluate the item: release it, stop, retry later.


def _is_final(status, code):
    if status in FINAL_STATUSES:
        return True
    # An upstream 4xx other than 408/429 is a verdict on this request;
    # retrying it would stall the batch on every run.
    return status == "http_error" and isinstance(code, int) \
        and 400 <= code < 500 and code not in (408, 429)


SHADOW_NOTE = ("shadow evaluation only: advisory results for comparison with "
               "human routing; do not use for automatic routing/notification")


def _tripwire_hit(*texts):
    return any(p.search(t) for t in texts if t for p in TRIPWIRE)


def validate_request(doc):
    """Return (batch_id, items, fatal_error). Per-item problems are kept as
    items with an 'error' key so results can report them individually."""
    if not isinstance(doc, dict) or doc.get("schema") != REQUEST_SCHEMA:
        return None, [], "bad_schema"
    batch_id = doc.get("batch_id")
    if not isinstance(batch_id, str) or not ID_RE.fullmatch(batch_id) \
            or _tripwire_hit(batch_id):
        return None, [], "bad_batch_id"
    raw = doc.get("items")
    if not isinstance(raw, list) or not raw:
        return batch_id, [], "no_items"
    if len(raw) > MAX_ITEMS:
        return batch_id, [], "too_many_items"
    items, seen = [], set()
    for entry in raw:
        if not isinstance(entry, dict):
            items.append({"item_id": None, "error": "item_not_object"})
            continue
        item_id = entry.get("item_id")
        item = {"item_id": item_id if isinstance(item_id, str)
                and not _tripwire_hit(item_id) else None}
        text, previous, ref = entry.get("text"), entry.get("previous"), entry.get("ref")
        if not item["item_id"] or not ID_RE.fullmatch(item["item_id"]):
            item["error"] = "bad_item_id"
        elif item["item_id"] in seen:
            item["error"] = "duplicate_item_id"
        elif not isinstance(text, str) or not text:
            item["error"] = "missing_text"
        elif len(text) > MAX_EXCERPT:
            item["error"] = "text_too_long"
        elif previous is not None and (not isinstance(previous, str)
                                       or len(previous) > MAX_EXCERPT):
            item["error"] = "previous_too_long"
        elif ref is not None and (not isinstance(ref, str) or len(ref) > MAX_REF
                                  or any(ord(c) < 32 for c in ref)):
            item["error"] = "bad_ref"
        elif _tripwire_hit(text, previous or "", ref or ""):
            item["error"] = "secret_tripwire"
        else:
            item.update(text=text, previous=previous, ref=ref)
        if item["item_id"]:
            seen.add(item["item_id"])
        items.append(item)
    return batch_id, items, None


class StateCorrupt(Exception):
    pass


class State:
    """Persisted per-batch item cache + daily research counter (JSON files).

    Fail closed: unreadable/corrupt state raises StateCorrupt and no calls
    are made (a reset counter/cache would break caps and idempotency).
    """

    def __init__(self, state_dir):
        self.dir = Path(state_dir)
        (self.dir / "batches").mkdir(parents=True, exist_ok=True)
        self._lock_fh = None

    def lock(self):
        """Exclusive lock for the whole run (concurrent relays must not race)."""
        self._lock_fh = open(self.dir / ".lock", "a+")
        fcntl.flock(self._lock_fh, fcntl.LOCK_EX)
        return self

    def _read_json(self, path, default):
        if not path.exists():
            return default
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise StateCorrupt(f"{path.name}: {type(e).__name__}") from e
        if not isinstance(doc, dict):
            raise StateCorrupt(f"{path.name}: not an object")
        return doc

    def _batch_path(self, batch_id):
        return self.dir / "batches" / f"{batch_id}.json"

    def load_batch(self, batch_id):
        doc = self._read_json(self._batch_path(batch_id),
                              {"batch_id": batch_id, "items": {}})
        if not isinstance(doc.get("items"), dict):
            raise StateCorrupt(f"{batch_id}: items not an object")
        if doc.get("batch_id") not in (None, batch_id):
            raise StateCorrupt(f"{batch_id}: batch_id mismatch")
        return doc

    def save_batch(self, doc):
        p = self._batch_path(doc["batch_id"])
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(p)

    def daily_used(self, day):
        doc = self._read_json(self.dir / "daily.json", {})
        used = doc.get(day, 0)
        if not isinstance(used, int) or isinstance(used, bool) or used < 0:
            raise StateCorrupt("daily.json: bad counter")
        return used

    def daily_add(self, day, n=1):
        p = self.dir / "daily.json"
        doc = self._read_json(p, {})
        doc = {k: v for k, v in doc.items() if k >= day}  # drop old days
        doc[day] = int(doc.get(day, 0)) + n
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(p)
        return doc[day]

    def pace(self, pace_seconds, sleep, now_ts):
        """Persisted pacing across batches/invocations (<10 calls/min)."""
        p = self.dir / "last-call.json"
        last = self._read_json(p, {}).get("ts", 0)
        wait = pace_seconds - (now_ts - last)
        if wait > 0:
            sleep(wait)
            now_ts += wait
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"ts": now_ts}), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(p)
        return now_ts


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # never forward the Authorization header elsewhere


def http_evaluator(url, token, timeout=30):
    host = urllib.parse.urlparse(url).hostname
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"jev_batch: refusing non-loopback URL host {host!r}")

    def evaluate(item):
        payload = {"text": item["text"]}
        if item.get("previous"):
            payload["previous"] = item["previous"]
        if item.get("ref"):
            payload["ref"] = item["ref"]
        req = urllib.request.Request(
            url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {token}"}, method="POST")
        # Loopback only by default; never route through a proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             _NoRedirect())
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read().decode("utf-8"))
            except Exception:  # noqa: BLE001
                return {"status": "http_error", "code": e.code}
            if isinstance(body, dict) and "status" not in body and "error" in body:
                # jev-shadow 429s are {"error": "rate_limited"|"busy"|"daily_cap"}
                body = {"status": body["error"], "code": e.code}
            return body
        except Exception as e:  # noqa: BLE001 - transport failure is a status
            return {"status": "transport_error", "error": type(e).__name__}
    return evaluate


def process(doc, *, state, evaluate, pace_seconds=DEFAULT_PACE_SECONDS,
            daily_slice=DEFAULT_DAILY_SLICE, sleep=time.sleep, now=None,
            clock=time.time):
    """Process one request document; returns the results document.

    Idempotency: before each call an in-flight reservation is persisted.
    A crash/timeout after upstream acceptance therefore never replays the
    call on re-run; the item stays pending with
    error=ambiguous_inflight (manual reconciliation, never double-charge).
    """
    now = now or datetime.now(timezone.utc)
    batch_id, items, fatal = validate_request(doc)
    results = {"schema": RESULTS_SCHEMA, "batch_id": batch_id,
               "processed_at": now.isoformat(), "shadow": SHADOW_NOTE,
               "items": [], "totals": {}}
    if fatal:
        results["error"] = fatal
        return results
    try:
        cache = state.load_batch(batch_id)
    except StateCorrupt:
        results["error"] = "state_corrupt_fail_closed"
        return results
    request_hash = hashlib.sha256(json.dumps(
        doc, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    if cache.get("request_sha256") not in (None, request_hash):
        results["error"] = "batch_id_reused_with_different_content"
        return results
    if cache.get("final_results") is not None:
        return cache["final_results"]  # stable bytes: no re-publish churn
    cache["request_sha256"] = request_hash
    done = cache["items"]

    called = invalid = 0
    stopped = None
    for item in items:
        item_id = item["item_id"]
        if "error" in item:
            results["items"].append({"item_id": item_id, "status": "rejected",
                                     "error": item["error"]})
            continue
        prior = done.get(item_id)
        if prior is not None and prior.get("status") != "in_flight":
            results["items"].append(prior)  # idempotent: never charge twice
            continue
        if prior is not None:  # in-flight reservation from a crashed/timed-out run
            results["items"].append({"item_id": item_id, "status": "pending",
                                     "error": "ambiguous_inflight"})
            continue
        if stopped:
            results["items"].append({"item_id": item_id, "status": "pending",
                                     "error": stopped})
            continue
        try:
            if pace_seconds:
                state.pace(pace_seconds, sleep, clock())
            # Day is decided after pacing (pacing may cross midnight).
            day = datetime.fromtimestamp(clock(), timezone.utc).strftime("%Y-%m-%d")
            if state.daily_used(day) >= daily_slice:
                stopped = "daily_research_slice_exhausted"
                results["items"].append({"item_id": item_id, "status": "pending",
                                         "error": stopped})
                continue
            # Reserve before calling: counter + in-flight marker persisted first,
            # so a crash cannot re-charge or replay.
            state.daily_add(day)
            done[item_id] = {"item_id": item_id, "status": "in_flight",
                             "reserved_day": day}
            cache["items"] = done
            state.save_batch(cache)
        except StateCorrupt:
            results["error"] = "state_corrupt_fail_closed"
            stopped = "state_corrupt_fail_closed"
            results["items"].append({"item_id": item_id, "status": "pending",
                                     "error": stopped})
            continue
        resp = evaluate(item)
        called += 1
        status = resp.get("status") or resp.get("error") or "invalid_response"
        if status in AMBIGUOUS_STATUSES:
            # Ambiguous: upstream may have accepted. Keep the reservation.
            entry = {"item_id": item_id, "status": "pending",
                     "error": "ambiguous_inflight"}
            stopped = "ambiguous_inflight"
        elif not _is_final(status, resp.get("code")):
            # The service did not evaluate the item (cap, dry run, missing key,
            # auth/config fault, upstream 5xx): release the reservation and
            # stop, so the batch is retried instead of being finalised.
            del done[item_id]
            cache["items"] = done
            state.save_batch(cache)
            entry = {"item_id": item_id, "status": "pending", "error": status}
            stopped = status
        else:
            entry = {"item_id": item_id, "status": status}
            for key in ("model", "answers", "latency_ms", "input_tokens", "code"):
                if key in resp:
                    entry[key] = resp[key]
            if status == "invalid_response":
                invalid += 1
            done[item_id] = entry
            cache["items"] = done
            state.save_batch(cache)
        results["items"].append(entry)
        if called >= 10 and invalid / called > INVALID_RATE_LIMIT:
            stopped = "invalid_rate_over_10pct"
    ok = [i for i in results["items"] if i["status"] == "ok"]
    day = datetime.fromtimestamp(clock(), timezone.utc).strftime("%Y-%m-%d")
    try:
        used = state.daily_used(day)
    except StateCorrupt:
        used = None
    results["totals"] = {
        "items": len(results["items"]), "ok": len(ok),
        "rejected": sum(i["status"] == "rejected" for i in results["items"]),
        "pending": sum(i["status"] == "pending" for i in results["items"]),
        "called_this_run": called,
        "input_tokens": sum(i.get("input_tokens", 0) for i in ok),
        "latency_ms_total": round(sum(i.get("latency_ms", 0) for i in ok), 1),
        "daily_research_used": used,
        "daily_research_slice": daily_slice,
    }
    if stopped:
        results["stopped"] = stopped
    if results["totals"]["pending"] == 0 and "error" not in results:
        cache["final_results"] = results
    else:
        # Unchanged pending results must keep stable bytes (no re-upload churn).
        sig = hashlib.sha256(json.dumps(
            [results["items"], results.get("stopped")],
            ensure_ascii=False, sort_keys=True).encode()).hexdigest()
        if cache.get("last_signature") == sig and cache.get("last_results"):
            return cache["last_results"]
        cache["last_signature"] = sig
        cache["last_results"] = results
    cache["items"] = done
    state.save_batch(cache)
    return results


def main(argv=None):
    p = argparse.ArgumentParser(prog="jev_batch")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("process", "scan"):
        s = sub.add_parser(name)
        s.add_argument("path")
        s.add_argument("--state-dir", required=True)
        s.add_argument("--url", default=os.environ.get("JEV_BATCH_URL", DEFAULT_URL))
        s.add_argument("--token-file", default=os.environ.get("JEV_BATCH_TOKEN_FILE"))
        s.add_argument("--pace-seconds", type=float, default=DEFAULT_PACE_SECONDS)
        s.add_argument("--daily-slice", type=int, default=DEFAULT_DAILY_SLICE)
        if name == "process":
            s.add_argument("--out", required=True)
        else:
            s.add_argument("--out-dir", required=True)
    a = p.parse_args(argv)
    token = os.environ.get("JEV_BATCH_TOKEN")
    if not token and a.token_file:
        token = Path(a.token_file).read_text(encoding="utf-8").strip()
        # Accept env-file form KEY=value as well as a bare token.
        if "=" in token and "\n" not in token:
            token = token.split("=", 1)[1].strip()
    if not token:
        print("jev_batch: no token (JEV_BATCH_TOKEN or --token-file)", file=sys.stderr)
        return 2
    state = State(a.state_dir).lock()
    evaluate = http_evaluator(a.url, token)
    paths = [Path(a.path)] if a.cmd == "process" else sorted(Path(a.path).glob("*.json"))
    rc = 0
    for path in paths:
        if path.is_symlink():
            print(f"jev_batch: {path.name}: symlink refused", file=sys.stderr)
            rc = 1
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"jev_batch: {path.name}: unreadable ({type(e).__name__})",
                  file=sys.stderr)
            rc = 1
            continue
        results = process(doc, state=state, evaluate=evaluate,
                          pace_seconds=a.pace_seconds, daily_slice=a.daily_slice)
        if a.cmd == "process":
            out = Path(a.out)
        elif results.get("error") or not results.get("batch_id"):
            # Never overwrite a legitimate results file with a rejection.
            out = Path(a.out_dir) / f"{path.stem}.rejected.json"
        else:
            out = Path(a.out_dir) / f"{results['batch_id']}.results.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=out.parent, prefix=".jev-batch-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(results, ensure_ascii=False, indent=1))
        os.chmod(tmp_name, 0o640)
        os.replace(tmp_name, out)
        print(json.dumps({"batch_id": results.get("batch_id"),
                          "totals": results.get("totals"),
                          "error": results.get("error"),
                          "stopped": results.get("stopped")}, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
