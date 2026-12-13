"""Build real-data Gateway exports from existing aggregates (allowlist only).

Sources are already-aggregated artifacts: data catalog, PAPER lane daily
aggregates, bot registry, FACT sheet aggregates, doc inventory. Raw ticks,
per-trade records, PnL, positions, gate values and secrets never enter:
every builder copies named fields only.
"""
import argparse
import json
import re
import time
from pathlib import Path

# Freshness: envelope generated_at is the *data* time where the source has
# one, so max_age must cover the source cadence plus pipeline slack.
MAX_AGE = {
    "catalog": 2 * 86400,      # catalog regenerated hourly; 2d slack
    "manifest": 2 * 86400,
    "experiments": 3 * 86400,  # daily replay aggregates
    "bots": 3 * 86400,
    "features": 4 * 86400,     # daily FACT sheet
    "artifacts": 2 * 86400,
}


def _ts(iso):
    if not iso:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _s(v):
    return v if isinstance(v, str) else None


def _i(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _str_list(v):
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _count_or_str_list(v):
    """data_catalog.py emits non-negative int counts for kinds_archived and
    kinds_without_local_dataset; accept either that int or a list of strings."""
    if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
        return v
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str)]
    return None


_ACCESS_KEYS = {"vm", "grok_hub", "dot_repo", "external_issue"}
_ACCESS_VALS = {"raw", "catalog+aggregate", "aggregate", "none"}


def _access(v):
    if not isinstance(v, dict):
        return {}
    return {k: val for k, val in v.items()
            if k in _ACCESS_KEYS and isinstance(val, str) and val in _ACCESS_VALS}


def _coverage(cov):
    if not isinstance(cov, dict):
        return {}
    rec = cov.get("records") if isinstance(cov.get("records"), dict) else {}
    return {
        "first_date": _s(cov.get("first_date")),
        "last_date": _s(cov.get("last_date")),
        "dates": _str_list(cov.get("dates")),
        "missing_dates": _str_list(cov.get("missing_dates")),
        "files": _i(cov.get("files")),
        "bytes": _i(cov.get("bytes")),
        "original_bytes": _i(cov.get("original_bytes")),
        "records": {"value": _i(rec.get("value")), "source": _s(rec.get("source")),
                    "scope": _s(rec.get("scope")),
                    "archived_dates": _str_list(rec.get("archived_dates"))},
    }


def _dataset(d):
    if not isinstance(d, dict):
        return None
    fresh = d.get("freshness") if isinstance(d.get("freshness"), dict) else {}
    age = fresh.get("age_hours")
    return {
        "id": _s(d.get("id")), "location_class": _s(d.get("location_class")),
        "venue": _s(d.get("venue")), "kind": _s(d.get("kind")),
        "symbol": _s(d.get("symbol")), "granularity": _s(d.get("granularity")),
        "format": _s(d.get("format")), "access": _access(d.get("access")),
        "coverage": _coverage(d.get("coverage")),
        "freshness": {"latest_mtime": _s(fresh.get("latest_mtime")),
                      "age_hours": age if isinstance(age, (int, float))
                      and not isinstance(age, bool) else None},
        "kinds_archived": _count_or_str_list(d.get("kinds_archived")),
        "kinds_without_local_dataset": _count_or_str_list(d.get("kinds_without_local_dataset")),
    }


def _datasets(catalog):
    raw = catalog.get("datasets")
    if not isinstance(raw, list):
        return []
    return [d for d in (_dataset(x) for x in raw) if d and d["id"]]


def build_catalog(catalog):
    summary = catalog.get("summary") if isinstance(catalog.get("summary"), dict) else {}
    data = {
        "schema_version": _i(catalog.get("schema_version")),
        "generated_at": _s(catalog.get("generated_at")),
        "boundary": _s(catalog.get("boundary")),
        "summary": {
            "datasets": _i(summary.get("datasets")),
            "total_bytes": _i(summary.get("total_bytes")),
            "archived_bytes": _i(summary.get("archived_bytes")),
            "venues": _str_list(summary.get("venues")),
            "symbols": _str_list(summary.get("symbols")),
            "date_range": _str_list(summary.get("date_range")),
        },
        "datasets": _datasets(catalog),
    }
    return data, (_ts(catalog.get("generated_at")) if data["datasets"] else None)


def build_manifest(catalog):
    items = []
    for d in _datasets(catalog):
        cov = d.get("coverage") or {}
        items.append({
            "id": d.get("id"),
            "location_class": d.get("location_class"),
            "venue": d.get("venue"),
            "kind": d.get("kind"),
            "symbol": d.get("symbol"),
            "granularity": d.get("granularity"),
            "format": d.get("format"),
            "access": d.get("access"),
            "first_date": cov.get("first_date"),
            "last_date": cov.get("last_date"),
            "missing_dates": cov.get("missing_dates", []),
            "files": cov.get("files"),
            "bytes": cov.get("bytes"),
            "retention_note": "local rolling window; older dates in drive archive where listed",
        })
    return ({"generated_at": _s(catalog.get("generated_at")), "datasets": items},
            _ts(catalog.get("generated_at")) if items else None)


def build_experiments(rows):
    lanes = {}
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("lane"), str):
            continue
        lane = lanes.setdefault(r.get("lane"), {
            "lane": r.get("lane"), "strategy": _s(r.get("strategy")),
            "version": _s(r.get("versionKey")), "days": 0, "trades": 0,
            "signals": 0, "episodes": 0, "last_day": None,
            "last_status": None, "partial_last": None,
        })
        lane["days"] += 1
        lane["trades"] += _i(r.get("trades")) or 0
        lane["signals"] += _i(r.get("signals")) or 0
        lane["episodes"] += _i(r.get("episodes")) or 0
        if lane["last_day"] is None or str(r.get("day")) >= lane["last_day"]:
            lane["last_day"] = _s(r.get("day"))
            lane["last_status"] = _s(r.get("status"))
            lane["partial_last"] = bool(r.get("partialDay"))
            lane["strategy"] = _s(r.get("strategy"))
            lane["version"] = _s(r.get("versionKey"))
    days = sorted({r.get("day") for r in rows
                   if isinstance(r, dict) and isinstance(r.get("day"), str)})
    data = {
        "kind": "paper-replay lane aggregates (counts only; no PnL/positions)",
        "days": days,
        "lanes": sorted(lanes.values(), key=lambda x: str(x["lane"])),
        "total_trades": sum(l["trades"] for l in lanes.values()),
    }
    cand = [_ts(r.get("generatedAt")) for r in rows
            if isinstance(r, dict) and isinstance(r.get("lane"), str)]
    cand = [t for t in cand if t]
    latest = max(cand) if cand and lanes else None
    return data, latest or None


def build_bots(bots_doc, rows):
    raw_bots = bots_doc.get("bots") if isinstance(bots_doc.get("bots"), list) else []
    bots = [{
        "id": _s(b.get("id")), "name": _s(b.get("name")), "role": _s(b.get("role")),
        "group": _s(b.get("group")), "state": _s(b.get("state")),
        "last_event": _s(b.get("last_event")),
    } for b in raw_bots if isinstance(b, dict)]
    latest = {}
    for r in rows:
        if (not isinstance(r, dict) or not isinstance(r.get("lane"), str)
                or not isinstance(r.get("day"), str)):
            continue
        cur = latest.get(r.get("lane"))
        if cur is None or str(r.get("day")) >= str(cur.get("day")):
            latest[r.get("lane")] = r
    if latest:
        newest_day = max(str(r.get("day")) for r in latest.values())
        latest = {k: r for k, r in latest.items() if str(r.get("day")) == newest_day}
    lanes = [{
        "lane": r.get("lane"), "last_day": _s(r.get("day")),
        "trades_last_day": _i(r.get("trades")), "status": _s(r.get("status")),
        "partial": bool(r.get("partialDay")),
    } for r in sorted(latest.values(), key=lambda x: str(x.get("lane")))]
    data = {"updated_at": _s(bots_doc.get("updated_at")), "bots": bots, "paper_lanes": lanes}
    reg_ts = _ts(bots_doc.get("updated_at"))
    # Freshness is the oldest exported source; both are required so neither
    # can mask a missing/stale other. Lane freshness is the oldest lane's
    # latest row, not the newest row overall.
    lane_latest = []
    for r in latest.values():
        t = _ts(r.get("generatedAt"))
        if not t:
            return data, None
        lane_latest.append(t)
    if not reg_ts or not lane_latest or not bots:
        return data, None
    return data, min(reg_ts, min(lane_latest))


_FACT_ROW = re.compile(
    r"^\|\s*(?P<venue>[^|]+?)\s*\|\s*(?P<symbol>[^|]+?)\s*\|"
    r"\s*(?P<valid>\d+)/(?P<expected>\d+)\s*\|"
    r"\s*(?P<spread>[^|]+?)\s*\|\s*(?P<age>[^|]+?)\s*\|"
    r"\s*(?P<stale>\d+)/(?P<missing>\d+)\s*\|\s*(?P<shock>[^|]+?)\s*\|"
    r"\s*(?P<daily>[^|]+?)\s*\|", re.M)


def _triple(s):
    parts = [p.strip() for p in str(s).split("/")]
    out = []
    for p in parts[:3]:
        try:
            v = float(p)
            out.append(v if v == v and abs(v) != float("inf") else None)
        except ValueError:
            out.append(None)
    return out


def build_features(fact_text, fact_day, now=None):
    rows = []
    for m in _FACT_ROW.finditer(fact_text):
        shock = [p.strip() for p in m.group("shock").split("/")]
        rows.append({
            "venue": m.group("venue").strip(),
            "symbol": m.group("symbol").strip(),
            "valid_quotes": int(m.group("valid")),
            "expected_quotes": int(m.group("expected")),
            "spread_bp_p50_p90_p99": _triple(m.group("spread")),
            "age_ms_p50_p90_p99": _triple(m.group("age")),
            "stale": int(m.group("stale")),
            "missing": int(m.group("missing")),
            "shocks_up_down": [int(s) if s.isdigit() else None for s in shock[:2]],
            "daily_valid": m.group("daily").strip(),
        })
    data = {
        "kind": "daily FACT sheet aggregates (1s grid quote quality; no raw ticks)",
        "day": fact_day,
        "series": rows,
    }
    if not (fact_day and rows):
        return data, None
    day_start = _ts(fact_day + "T00:00:00Z")
    day_end = _ts(fact_day + "T21:00:00Z")
    if day_start is None or day_end is None:
        return data, None
    cur = time.time() if now is None else now
    # Same-day JST evening publishes run before 21:00Z (06:00 JST next day):
    # clamp to cur within [day_start, day_end]. Before day_start the FACT day
    # has not begun (09:00 JST), so keep the nominal day_end stamp: it stays
    # in the future and publish_bundle rejects it, even seconds before
    # day_start. After day_end the stamp stays day_end, preserving expiry.
    stamp = min(day_end, cur) if cur >= day_start else day_end
    return data, stamp


def build_artifacts(dirs, limit=300):
    items = []
    for label, root in dirs:
        root = Path(root)
        if not root.is_dir():
            continue
        for p in sorted(root.glob("*.md")):
            st = p.stat()
            items.append({
                "collection": label, "name": p.name,
                "bytes": st.st_size,
                "modified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
            })
    items.sort(key=lambda x: x["modified_at"], reverse=True)
    return ({"artifacts": items[:limit], "total": len(items)},
            time.time() if items else None)


def build_bundle(catalog, rows, bots_doc, fact_text, fact_day, artifact_dirs):
    builders = {
        "catalog": lambda: build_catalog(catalog),
        "manifest": lambda: build_manifest(catalog),
        "experiments": lambda: build_experiments(rows),
        "bots": lambda: build_bots(bots_doc, rows),
        "features": lambda: build_features(fact_text, fact_day),
        "artifacts": lambda: build_artifacts(artifact_dirs),
    }
    bundle = {}
    for name, fn in builders.items():
        data, data_time = fn()
        if not data_time:
            raise ValueError(f"{name}: source timestamp missing; refusing to publish as fresh")
        bundle[name] = {"data": data, "max_age_s": MAX_AGE[name], "data_time": data_time}
    return bundle


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--catalog", required=True)
    p.add_argument("--lane-daily", required=True)
    p.add_argument("--bots", required=True)
    p.add_argument("--fact", required=True, help="FACT sheet markdown")
    p.add_argument("--fact-day", required=True)
    p.add_argument("--artifacts-dir", action="append", default=[],
                   help="label=path, repeatable")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    catalog = json.loads(Path(a.catalog).read_text())
    rows = [json.loads(l) for l in Path(a.lane_daily).read_text().splitlines() if l.strip()]
    bots_doc = json.loads(Path(a.bots).read_text())
    dirs = [tuple(x.split("=", 1)) for x in a.artifacts_dir]
    bundle = build_bundle(catalog, rows, bots_doc, Path(a.fact).read_text(), a.fact_day, dirs)
    Path(a.out).write_text(json.dumps(bundle))
    print(json.dumps({k: len(json.dumps(v["data"])) for k, v in bundle.items()}))


if __name__ == "__main__":
    main()
