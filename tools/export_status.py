"""Automated `status` export from the internal database, by field allowlist.

Reads the internal SQLite read-only and publishes only: service id, kind,
freshness, age; desired-state condition counts; job counts by status.
Never hosts, metrics, refs, results, workers, tokens or events.
Run from a timer more often than the export's freshness limit.
"""
import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.publish_export import publish  # noqa: E402


def build(db_path, now=None, only_kinds=None):
    now = time.time() if now is None else now
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        services = []
        for r in db.execute("SELECT id, kind, ttl, seen FROM services ORDER BY id LIMIT 1000"):
            if only_kinds and r["kind"] not in only_kinds:
                continue
            age = now - r["seen"]
            services.append({"id": r["id"], "kind": r["kind"], "fresh": age <= r["ttl"], "age_s": round(age)})
        conditions = {}
        try:
            for r in db.execute("""SELECT d.state, d.since, d.max_silence, s.seen, s.ttl
                                   FROM desired d LEFT JOIN services s ON s.id=d.id"""):
                if r["state"] != "active":
                    c = r["state"]
                elif r["seen"] is None:
                    c = "missing" if now - r["since"] > r["max_silence"] else "pending"
                else:
                    c = "ok" if now - r["seen"] <= r["ttl"] else "stale"
                conditions[c] = conditions.get(c, 0) + 1
        except sqlite3.OperationalError:
            pass  # pre-v3 database
        jobs = {r[0]: r[1] for r in db.execute("SELECT status, COUNT(*) FROM jobs GROUP BY status")}
    finally:
        db.close()
    return {"as_of": now, "services": services, "desired": conditions, "jobs": jobs}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    p.add_argument("--root", required=True)
    p.add_argument("--kinds", help="comma list of service kinds to include (default all)")
    p.add_argument("--max-age", type=int, default=900)
    a = p.parse_args()
    data = build(a.db, only_kinds=set(a.kinds.split(",")) if a.kinds else None)
    print(json.dumps({"published": "status", "bytes": publish(a.root, "status", data, a.max_age),
                      "services": len(data["services"])}))
