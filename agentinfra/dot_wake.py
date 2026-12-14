"""dot wake adapter: turn new decision signals for ext:dot into one signal for Muse.

The external seat ext:dot does not subscribe, so nothing wakes it when a signal
addressed to it arrives. This adapter is the VPS half of the wake path: one run
(from a systemd timer) reads the internal database read-only, finds decision
signals visible to ext:dot that arrived after its cursor, and publishes a single
`review.requested` to `muse` through the internal API. Muse's hook then sends the
[DOT-WAKE] mail. No external credential (mail, GitHub) lives on the VPS.

One run = one round. Never a loop, never more than one publish per run.
See docs/dot-wake-adapter.md.
"""
import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEAT = "dot-wake-adapter"
DOT = "ext:dot"
TYPES = ("review.requested", "bundle.accepted", "bundle.rejected", "bundle.conflict",
         "bundle.quarantine", "dataset.registered", "job.done")
JST = timezone(timedelta(hours=9))
DAY_START, DAY_END = (6, 30), (21, 30)     # JST, [start, end)
RATE = (6, 3600)                           # at most 6 wakes per rolling hour
HISTORY_KEEP = 100
DEFAULT_API = "http://127.0.0.1:8765"
ACTION = "dot起動変換: [DOT-WAKE]メールを1通送る。手順docs/DOT-WAKE-ADAPTER-2026-12-14.md（bot-workspace）"
MAX_SUMMARY, MAX_ACTION, MAX_CONTEXT = 280, 140, 200


class PublishError(Exception):
    pass


def now_epoch():
    v = os.environ.get("DOT_WAKE_NOW")
    return float(v) if v else time.time()


def daytime(now):
    t = datetime.fromtimestamp(now, JST)
    return DAY_START <= (t.hour, t.minute) < DAY_END


def _clip(text, n):
    return text if len(text) <= n else text[:n - 1] + "…"


# -- database (read-only) --

_WANTED = f"""
SELECT s.seq, s.event_id, s.type, s.sender, s.ref FROM signals s
WHERE s.seq > ? AND s.seq <= ? AND s.expires_at > ?
  AND s.type IN ({",".join("?" * len(TYPES))})
  AND s.sender <> ? AND s.sender <> ? AND substr(s.sender, 1, ?) <> ?
  AND (s.recipient IS NULL OR EXISTS(
        SELECT 1 FROM signal_targets t WHERE t.seq = s.seq
        AND (t.target IN ('all', ?) OR substr(t.target, 1, ?) = ?)))
ORDER BY s.seq
"""


def scan(db_path, cursor, now):
    """(top, targets): the current max seq and the wanted signals in (cursor, top], one snapshot."""
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute("BEGIN")
        top = db.execute("SELECT COALESCE(MAX(seq), 0) FROM signals").fetchone()[0]
        prefix = DOT + ":"
        rows = db.execute(_WANTED, (cursor, top, now, *TYPES, DOT, SEAT, len(prefix), prefix,
                                    DOT, len(prefix), prefix)).fetchall()
        db.execute("COMMIT")
    finally:
        db.close()
    return top, [dict(r) for r in rows]


# -- state file --

def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def save_state(path, state):
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def new_state(cursor):
    return {"cursor": cursor, "last_wake_at": None, "history": []}


# -- wake signal --

def build_wake(targets):
    first, last = targets[0], targets[-1]
    listing = ", ".join(f"{t['event_id']}#{t['seq']}" for t in targets)
    return {
        "event_id": f"dot-wake-{first['seq']}-{last['seq']}",
        "type": "review.requested",
        "to": "muse",
        "ref": first.get("ref") or "dot-wake",
        "caused_by": first["event_id"],
        "summary": _clip(f"ext:dot宛て判断系合図 {len(targets)}件: {listing}", MAX_SUMMARY),
        "requested_action": _clip(ACTION, MAX_ACTION),
        "context_ref": _clip(" ".join(t["event_id"] for t in targets), MAX_CONTEXT),
    }


def api_publisher(url, token):
    """publish(body) -> response dict; raises PublishError. Retries once without caused_by
    when the parent is not readable by this seat (signals for ext:dot are not), expired or too deep."""
    from .client import APIError, Client

    client = Client(url, token)

    def publish(body):
        try:
            try:
                return client.call("/v1/signals", body)
            except APIError as e:
                if e.status == 400 and "caused_by" in str(e):
                    return client.call("/v1/signals", {k: v for k, v in body.items() if k != "caused_by"})
                raise
        except APIError as e:
            # Our own id already used with other content: a wake for this exact range already went out.
            if e.status == 409 and "reused" in str(e):
                return {"event_id": body["event_id"], "duplicate": True}
            raise PublishError(str(e)) from None
        except OSError as e:
            raise PublishError(f"{type(e).__name__}: {e}") from None

    return publish


# -- one round --

def run(db, state_path, publish=None, now=None, dry_run=False, init_cursor=False):
    """One round. Returns (exit_code, report dict). `publish(body)` is injected for tests."""
    now = now_epoch() if now is None else now
    state = load_state(state_path)

    if init_cursor or state is None:
        top, _ = scan(db, 0, now)
        if dry_run:
            return 0, {"action": "would_init", "cursor": top}
        save_state(state_path, new_state(top) if state is None else {**state, "cursor": top})
        return 0, {"action": "init", "cursor": top}

    cursor = int(state.get("cursor", 0))
    top, targets = scan(db, cursor, now)

    if dry_run:
        return 0, {"action": "dry_run", "cursor": cursor, "top": top, "daytime": daytime(now),
                   "targets": targets, "wake": build_wake(targets) if targets else None}

    if not daytime(now):
        return 0, {"action": "night", "cursor": cursor, "pending": len(targets)}

    if not targets:
        if top > cursor:
            state["cursor"] = top
            save_state(state_path, state)
        return 0, {"action": "idle", "cursor": state["cursor"]}

    recent = [h for h in state.get("history", []) if h.get("at", 0) > now - RATE[1]]
    if len(recent) >= RATE[0]:
        return 0, {"action": "rate_limited", "cursor": cursor, "pending": len(targets)}

    body = build_wake(targets)
    if publish is None:
        return 2, {"action": "error", "error": "no publisher"}
    try:
        res = publish(body)
    except PublishError as e:
        return 1, {"action": "publish_failed", "cursor": cursor, "event_id": body["event_id"], "error": str(e)}

    last = targets[-1]["seq"]
    state["cursor"] = last
    state["last_wake_at"] = now
    state["history"] = (state.get("history", []) + [{
        "event_id": body["event_id"], "at": now, "first_seq": targets[0]["seq"], "last_seq": last,
        "count": len(targets), "duplicate": bool(res.get("duplicate"))}])[-HISTORY_KEEP:]
    save_state(state_path, state)
    return 0, {"action": "woke", "cursor": last, "event_id": body["event_id"], "count": len(targets),
               "duplicate": bool(res.get("duplicate"))}


def main(argv=None):
    p = argparse.ArgumentParser(prog="agentinfra.dot_wake", description=__doc__.splitlines()[0])
    p.add_argument("--db", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--api-url", default=DEFAULT_API)
    p.add_argument("--dry-run", action="store_true", help="print the targets; no publish, no state change")
    p.add_argument("--init-cursor", action="store_true", help="set the cursor to the current max seq and exit")
    a = p.parse_args(argv)
    publish = None
    if not (a.dry_run or a.init_cursor):
        token = os.environ.get("DOT_WAKE_TOKEN", "")
        if token:
            publish = api_publisher(a.api_url, token)
        elif load_state(a.state) is not None:
            print(json.dumps({"action": "error", "error": "DOT_WAKE_TOKEN not set"}), file=sys.stderr)
            return 2
    code, report = run(a.db, a.state, publish, dry_run=a.dry_run, init_cursor=a.init_cursor)
    print(json.dumps(report, ensure_ascii=False), file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":
    sys.exit(main())
