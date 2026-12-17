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
import hashlib
import json
import os
import re
import sys
import time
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
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"\b(sk|pk|api|key|token|secret|password|passwd)[-_ ]?[:=]\s*\S{8,}", re.I),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
]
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
    if not isinstance(batch_id, str) or not ID_RE.fullmatch(batch_id):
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
        item = {"item_id": item_id if isinstance(item_id, str) else None}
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
        elif _tripwire_hit(text, previous or ""):
            item["error"] = "secret_tripwire"
        else:
            item.update(text=text, previous=previous, ref=ref)
        if item["item_id"]:
            seen.add(item["item_id"])
        items.append(item)
    return batch_id, items, None


class State:
    """Persisted per-batch item cache + daily research counter (JSON files)."""

    def __init__(self, state_dir):
        self.dir = Path(state_dir)
        (self.dir / "batches").mkdir(parents=True, exist_ok=True)

    def _batch_path(self, batch_id):
        return self.dir / "batches" / f"{batch_id}.json"

    def load_batch(self, batch_id):
        p = self._batch_path(batch_id)
        if p.exists():
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and isinstance(doc.get("items"), dict):
                    return doc
            except (OSError, ValueError):
                pass
        return {"batch_id": batch_id, "items": {}}

    def save_batch(self, doc):
        p = self._batch_path(doc["batch_id"])
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(p)

    def daily_used(self, day):
        p = self.dir / "daily.json"
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            return int(doc.get(day, 0)) if isinstance(doc, dict) else 0
        except (OSError, ValueError):
            return 0

    def daily_add(self, day, n=1):
        p = self.dir / "daily.json"
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                doc = {}
        except (OSError, ValueError):
            doc = {}
        doc = {k: v for k, v in doc.items() if k >= day}  # drop old days
        doc[day] = int(doc.get(day, 0)) + n
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(p)
        return doc[day]


def http_evaluator(url, token, timeout=30):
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
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                return json.loads(e.read().decode("utf-8"))
            except Exception:  # noqa: BLE001
                return {"status": "http_error", "code": e.code}
        except Exception as e:  # noqa: BLE001 - transport failure is a status
            return {"status": "transport_error", "error": type(e).__name__}
    return evaluate


def process(doc, *, state, evaluate, pace_seconds=DEFAULT_PACE_SECONDS,
            daily_slice=DEFAULT_DAILY_SLICE, sleep=time.sleep, now=None):
    """Process one request document; returns the results document."""
    now = now or datetime.now(timezone.utc)
    day = now.strftime("%Y-%m-%d")
    batch_id, items, fatal = validate_request(doc)
    results = {"schema": RESULTS_SCHEMA, "batch_id": batch_id,
               "processed_at": now.isoformat(), "shadow": SHADOW_NOTE,
               "items": [], "totals": {}}
    if fatal:
        results["error"] = fatal
        return results
    cache = state.load_batch(batch_id)
    done = cache["items"]
    request_hash = hashlib.sha256(json.dumps(
        doc, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    if cache.get("request_sha256") not in (None, request_hash):
        results["error"] = "batch_id_reused_with_different_content"
        return results
    cache["request_sha256"] = request_hash

    called = invalid = 0
    stopped = None
    for item in items:
        item_id = item["item_id"]
        if "error" in item:
            results["items"].append({"item_id": item_id, "status": "rejected",
                                     "error": item["error"]})
            continue
        if item_id in done:  # idempotent: never charge twice
            results["items"].append(done[item_id])
            continue
        if stopped:
            results["items"].append({"item_id": item_id, "status": "pending",
                                     "error": stopped})
            continue
        if state.daily_used(day) >= daily_slice:
            stopped = "daily_research_slice_exhausted"
            results["items"].append({"item_id": item_id, "status": "pending",
                                     "error": stopped})
            continue
        if called and pace_seconds:
            sleep(pace_seconds)
        state.daily_add(day)  # count before the call: a crash must not re-charge
        resp = evaluate(item)
        called += 1
        entry = {"item_id": item_id, "status": resp.get("status", "invalid_response")}
        for key in ("model", "answers", "latency_ms", "input_tokens", "code"):
            if key in resp:
                entry[key] = resp[key]
        if entry["status"] == "invalid_response":
            invalid += 1
        if entry["status"] in ("rate_limited", "daily_cap", "busy",
                               "transport_error", "timeout"):
            # Transient: leave pending for a later run, do not cache as final.
            entry = {"item_id": item_id, "status": "pending",
                     "error": entry["status"]}
            stopped = entry["error"]
        else:
            done[item_id] = entry
            cache["items"] = done
            state.save_batch(cache)
        results["items"].append(entry)
        if called >= 10 and invalid / called > INVALID_RATE_LIMIT:
            stopped = "invalid_rate_over_10pct"
    state.save_batch(cache)
    ok = [i for i in results["items"] if i["status"] == "ok"]
    results["totals"] = {
        "items": len(results["items"]), "ok": len(ok),
        "rejected": sum(i["status"] == "rejected" for i in results["items"]),
        "pending": sum(i["status"] == "pending" for i in results["items"]),
        "called_this_run": called,
        "input_tokens": sum(i.get("input_tokens", 0) for i in ok),
        "latency_ms_total": round(sum(i.get("latency_ms", 0) for i in ok), 1),
        "daily_research_used": state.daily_used(day),
        "daily_research_slice": daily_slice,
    }
    if stopped:
        results["stopped"] = stopped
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
    state = State(a.state_dir)
    evaluate = http_evaluator(a.url, token)
    paths = [Path(a.path)] if a.cmd == "process" else sorted(Path(a.path).glob("*.json"))
    rc = 0
    for path in paths:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"jev_batch: {path.name}: unreadable ({type(e).__name__})",
                  file=sys.stderr)
            rc = 1
            continue
        results = process(doc, state=state, evaluate=evaluate,
                          pace_seconds=a.pace_seconds, daily_slice=a.daily_slice)
        out = Path(a.out) if a.cmd == "process" else \
            Path(a.out_dir) / f"{results.get('batch_id') or path.stem}.results.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, ensure_ascii=False, indent=1),
                       encoding="utf-8")
        print(json.dumps({"batch_id": results.get("batch_id"),
                          "totals": results.get("totals"),
                          "error": results.get("error"),
                          "stopped": results.get("stopped")}, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
