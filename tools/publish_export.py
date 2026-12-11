"""Explicitly publish a reviewed JSON data export. Not an automatic sanitizer.

A pattern tripwire refuses obvious secrets and private addresses, but passing
it proves nothing: the operator's review (--reviewed) is the control.
"""
import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agentinfra.gateway import EXPORTS as NAMES, MAX_BYTES  # noqa: E402

TRIPWIRES = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("agent-infra token", re.compile(r"\bait_[A-Za-z0-9_-]{20,}")),
    ("bearer value", re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/-]{20,}")),
    ("aws key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("secret-like key", re.compile(r'(?i)"[^"]*(password|passwd|secret|api[_-]?key|private[_-]?key|seed[_-]?phrase|mnemonic)[^"]*"\s*:')),
    ("private ipv4", re.compile(r"\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}\b")),
    ("tailnet name", re.compile(r"\.ts\.net\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]


def tripwire(text):
    return [label for label, rx in TRIPWIRES if rx.search(text)]


def publish(root, name, source, max_age=None, data_time=None):
    if name not in NAMES:
        raise ValueError("unknown export")
    if isinstance(source, (str, os.PathLike)):
        with open(source, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("input too large")
        data = json.loads(raw)
    else:
        data = source  # already-built object (automated exporters)
    hits = tripwire(json.dumps(data))
    if hits:
        raise ValueError("tripwire: " + ", ".join(hits) + " (edit the input; there is no override)")
    envelope = {"schema": 1, "sensitivity": "external-approved",
                "generated_at": time.time() if data_time is None else float(data_time), "data": data}
    if max_age is not None:
        envelope["max_age_s"] = int(max_age)
    raw = json.dumps(envelope, allow_nan=False).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("export too large")
    fd, tmp = tempfile.mkstemp(dir=root, prefix=".export-")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o640)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, Path(root) / (name + ".json"))
        d = os.open(root, os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return len(raw)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--root", required=True)
    p.add_argument("--name", choices=NAMES, required=True)
    p.add_argument("--input", required=True)
    p.add_argument("--max-age", type=int, help="freshness for this export in seconds (e.g. 604800 for a catalog)")
    p.add_argument("--reviewed", action="store_true", required=True,
                   help="operator confirms input is approved for external access")
    a = p.parse_args()
    print(json.dumps({"published": a.name, "bytes": publish(a.root, a.name, a.input, a.max_age)}))
