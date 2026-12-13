"""Publish a bundle built by export_real.py into the Gateway export root.

Runs on the VPS. Every entry is validated (known name, dict payload,
tripwire, strict JSON, size) before any file is replaced, so a malformed
bundle never leaves a partially published set. Each entry then goes
through publish_export.publish (tripwire + atomic replace unchanged).
"""
import argparse
import json
import math
import re
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentinfra.gateway import EXPORTS as NAMES, MAX_BYTES  # noqa: E402
from publish_export import publish, tripwire  # noqa: E402


_FORBIDDEN_KEY = re.compile(
    r"(?i)(pnl|position|gate|secret|password|passwd|token|private|seed|"
    r"mnemonic|balance|equity|api[_-]?key)")


def _scan_keys(obj, name):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and _FORBIDDEN_KEY.search(k):
                raise ValueError(f"{name}: forbidden key {k!r}")
            _scan_keys(v, name)
    elif isinstance(obj, list):
        for v in obj:
            _scan_keys(v, name)


# Per-export top-level schema: a bundle that did not come from the
# allowlist builders does not publish.
SCHEMA_KEYS = {
    "catalog": {"schema_version", "generated_at", "boundary", "summary", "datasets"},
    "manifest": {"generated_at", "datasets"},
    "experiments": {"kind", "days", "lanes", "total_trades"},
    "bots": {"updated_at", "bots", "paper_lanes"},
    "features": {"kind", "day", "series"},
    "artifacts": {"artifacts", "total"},
}
MAX_AGE_CAP_S = 7 * 86400
# Recursive key allowlist per export (union of builder-emitted keys).
NESTED_KEYS = {
    "catalog": SCHEMA_KEYS["catalog"] | {
        "datasets", "total_bytes", "archived_bytes", "venues", "symbols",
        "date_range", "id", "location_class", "venue", "kind", "symbol",
        "granularity", "format", "access", "coverage", "freshness",
        "kinds_archived", "kinds_without_local_dataset", "vm", "grok_hub",
        "dot_repo", "external_issue", "first_date", "last_date", "dates",
        "missing_dates", "files", "bytes", "original_bytes", "records",
        "value", "source", "scope", "archived_dates", "latest_mtime",
        "age_hours"},
    "manifest": SCHEMA_KEYS["manifest"] | {
        "id", "location_class", "venue", "kind", "symbol", "granularity",
        "format", "access", "vm", "grok_hub", "dot_repo", "external_issue",
        "first_date", "last_date", "missing_dates", "files", "bytes",
        "retention_note"},
    "experiments": SCHEMA_KEYS["experiments"] | {
        "lane", "strategy", "version", "days", "trades", "signals",
        "episodes", "last_day", "last_status", "partial_last"},
    "bots": SCHEMA_KEYS["bots"] | {
        "id", "name", "role", "group", "state", "last_event", "lane",
        "last_day", "trades_last_day", "status", "partial"},
    "features": SCHEMA_KEYS["features"] | {
        "venue", "symbol", "valid_quotes", "expected_quotes",
        "spread_bp_p50_p90_p99", "age_ms_p50_p90_p99", "stale", "missing",
        "shocks_up_down", "daily_valid"},
    "artifacts": SCHEMA_KEYS["artifacts"] | {
        "collection", "name", "bytes", "modified_at"},
}


_SCALAR = (str, int, float, bool, type(None))

# Container fields by path ("*" = list element). A same-named scalar field
# elsewhere (e.g. summary.datasets count vs top-level datasets list)
# cannot smuggle an object.
_CONTAINER_PATHS = {
    ("summary",), ("summary", "venues"), ("summary", "symbols"),
    ("summary", "date_range"), ("datasets",), ("datasets", "*"),
    ("datasets", "*", "access"), ("datasets", "*", "coverage"),
    ("datasets", "*", "coverage", "dates"),
    ("datasets", "*", "coverage", "missing_dates"),
    ("datasets", "*", "coverage", "records"),
    ("datasets", "*", "coverage", "records", "archived_dates"),
    ("datasets", "*", "freshness"),
    ("datasets", "*", "kinds_archived"),
    ("datasets", "*", "kinds_without_local_dataset"),
    ("datasets", "*", "missing_dates"),
    ("days",), ("lanes",), ("lanes", "*"),
    ("bots",), ("bots", "*"), ("paper_lanes",), ("paper_lanes", "*"),
    ("series",), ("series", "*"),
    ("series", "*", "spread_bp_p50_p90_p99"),
    ("series", "*", "age_ms_p50_p90_p99"),
    ("series", "*", "shocks_up_down"),
    ("artifacts",), ("artifacts", "*"),
}


_LIST_ELEM = {
    ("summary", "venues"): "str", ("summary", "symbols"): "str",
    ("summary", "date_range"): "str", ("datasets",): "obj",
    ("datasets", "*", "coverage", "dates"): "str",
    ("datasets", "*", "coverage", "missing_dates"): "str",
    ("datasets", "*", "coverage", "records", "archived_dates"): "str",
    ("datasets", "*", "kinds_archived"): "str",
    ("datasets", "*", "kinds_without_local_dataset"): "str",
    ("datasets", "*", "missing_dates"): "str",
    ("days",): "str", ("lanes",): "obj", ("bots",): "obj",
    ("paper_lanes",): "obj", ("series",): "obj",
    ("series", "*", "spread_bp_p50_p90_p99"): "num",
    ("series", "*", "age_ms_p50_p90_p99"): "num",
    ("series", "*", "shocks_up_down"): "num",
    ("artifacts",): "obj",
}


_DICT_PATHS = {
    ("summary",), ("datasets", "*"), ("datasets", "*", "access"),
    ("datasets", "*", "coverage"), ("datasets", "*", "coverage", "records"),
    ("datasets", "*", "freshness"), ("lanes", "*"), ("bots", "*"),
    ("paper_lanes", "*"), ("series", "*"), ("artifacts", "*"),
}


_OPT_INT_OR_STR_LIST = {
    ("datasets", "*", "kinds_archived"),
    ("datasets", "*", "kinds_without_local_dataset"),
}


def _scan_allowed(obj, name, path=()):
    if path in _OPT_INT_OR_STR_LIST:
        if obj is None or (isinstance(obj, int) and not isinstance(obj, bool) and obj >= 0):
            return
        if not isinstance(obj, list) or any(not isinstance(v, str) for v in obj):
            raise ValueError(f"{name}: {'.'.join(path)} must be a non-negative int, list of strings, or null")
        return
    if path in _LIST_ELEM and not isinstance(obj, list):
        raise ValueError(f"{name}: {'.'.join(path)} must be a list")
    if path in _DICT_PATHS and not isinstance(obj, dict):
        raise ValueError(f"{name}: {'.'.join(path)} must be an object")
    if len(path) > 7:
        raise ValueError(f"{name}: nesting too deep")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k not in NESTED_KEYS[name]:
                raise ValueError(f"{name}: key {k!r} not in export allowlist")
            if path + (k,) not in _CONTAINER_PATHS and not isinstance(v, _SCALAR):
                raise ValueError(f"{name}: field {k!r} must be scalar")
            _scan_allowed(v, name, path + (k,))
    elif isinstance(obj, list):
        elem = _LIST_ELEM.get(path, "scalar")
        for v in obj:
            if elem == "str" and not isinstance(v, str):
                raise ValueError(f"{name}: {'.'.join(path)} must be a list of strings")
            if elem == "num" and not (isinstance(v, (int, float))
                                      and not isinstance(v, bool)) and v is not None:
                raise ValueError(f"{name}: {'.'.join(path)} must be a list of numbers")
            if elem == "obj" and not isinstance(v, dict):
                raise ValueError(f"{name}: {'.'.join(path)} must be a list of objects")
            if elem == "scalar" and not isinstance(v, _SCALAR):
                raise ValueError(f"{name}: {'.'.join(path)} must be a list of scalars")
            _scan_allowed(v, name, path + ("*",))
    elif not isinstance(obj, _SCALAR):
        raise ValueError(f"{name}: non-scalar leaf")


def validate(bundle):
    if not isinstance(bundle, dict) or not bundle:
        raise ValueError("bundle is not a non-empty object")
    for name, entry in bundle.items():
        if name not in SCHEMA_KEYS:
            raise ValueError(f"export not publishable via bundle: {name}")
        if not isinstance(entry, dict) or not isinstance(entry.get("data"), dict):
            raise ValueError(f"{name}: data must be an object")
        if set(entry["data"]) != SCHEMA_KEYS[name]:
            raise ValueError(f"{name}: data keys do not match export schema")
        max_age = entry.get("max_age_s")
        if max_age is None:
            raise ValueError(f"{name}: max_age_s required")
        if max_age is not None and (not isinstance(max_age, int)
                                    or isinstance(max_age, bool)
                                    or not 0 < max_age <= MAX_AGE_CAP_S):
            raise ValueError(f"{name}: bad max_age_s")
        data_time = entry.get("data_time")
        if (not isinstance(data_time, (int, float)) or isinstance(data_time, bool)
                or not math.isfinite(data_time)):
            raise ValueError(f"{name}: data_time required (no silent fresh publish)")
        if data_time > time.time() + 5:
            raise ValueError(f"{name}: data_time in the future")
        if time.time() - data_time > max_age:
            raise ValueError(f"{name}: already expired; refusing to replace")
        _scan_keys(entry["data"], name)
        _scan_allowed(entry["data"], name)
        # Measure the final envelope the publisher will write, not just data.
        envelope = {"schema": 1, "sensitivity": "external-approved",
                    "generated_at": float(data_time), "data": entry["data"]}
        if max_age is not None:
            envelope["max_age_s"] = int(max_age)
        raw = json.dumps(envelope, allow_nan=False)
        if len(raw.encode()) > MAX_BYTES:
            raise ValueError(f"{name}: export too large")
        hits = tripwire(raw)
        if hits:
            raise ValueError(f"{name}: tripwire: " + ", ".join(hits))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root", required=True)
    p.add_argument("--bundle", required=True)
    a = p.parse_args()
    bundle = json.loads(Path(a.bundle).read_text())
    validate(bundle)
    result = {}
    for name, entry in bundle.items():
        result[name] = publish(a.root, name, entry["data"],
                               max_age=entry.get("max_age_s"),
                               data_time=entry.get("data_time"))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
