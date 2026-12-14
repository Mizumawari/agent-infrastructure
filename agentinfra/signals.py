"""Signal layer rules: allowed types, size cap and secret tripwire.

This module is the single place that defines the signal protocol (schema
version, types, fields, limits, addressing rules, tripwire). The store applies
it and the gateway re-states only its own, stricter transport caps; nothing else
should hard-code a rule from here, so the layer can be lifted out as a unit.

A signal carries only a reference and a hash, never the artefact itself.
The tripwire is a refusal check, not a scanner of record: a hit rejects the
publish and records the reason, never the offending text.
"""
import re

SCHEMA = 1                       # returned as "schema" on every signal; bump on a breaking change
MAX_SIGNAL_BYTES = 2048          # serialized request; exceeding it is a 413
MAX_SUMMARY = 280
MAX_WAIT = 30                    # long-poll ceiling (seconds)
MAX_DEPTH = 3                    # caused_by chain depth, root = 0
RATE_LIMIT = (30, 60)            # publishes per seat per window (count, seconds)
MIN_TTL, MAX_TTL = 60, 7 * 86400
DAY = 86400
EXTERNAL = "ext"                 # gateway clients are seats named ext:<client>; no internal seat may use this namespace
ID_KEEP = 30 * DAY               # event_id idempotency record outlives the signal row by this long (prune)

# Allowed types. `hash` marks artefact/data types that must carry a sha256.
# Greeting/ack-only types are deliberately absent (loop prevention).
TYPES = {
    "bundle.accepted": {"ttl": 3 * DAY, "hash": True},
    "bundle.rejected": {"ttl": 3 * DAY, "hash": False},
    "bundle.conflict": {"ttl": 3 * DAY, "hash": False},
    "bundle.pending": {"ttl": DAY, "hash": False},
    "bundle.stale": {"ttl": DAY, "hash": False},
    "bundle.quarantine": {"ttl": 3 * DAY, "hash": False},
    "dataset.registered": {"ttl": 3 * DAY, "hash": True},
    "review.requested": {"ttl": 3 * DAY, "hash": False},
    "job.done": {"ttl": DAY, "hash": False},
    "note.posted": {"ttl": DAY, "hash": False},
}

FIELDS = {"event_id", "type", "from", "to", "ref", "sha256", "summary", "caused_by", "ttl_s",
          "requested_action", "context_ref", "deadline"}

# Addressing. `to` is one seat, a list of up to MAX_TARGETS seats/`topic:x`, or "all";
# an omitted `to` means "all" and is held to exactly the same rules.
# "all" interrupts every seat, so it is allowed only for types that change what
# a reader must decide (a bundle/dataset outcome), never for chatter or requests
# aimed at someone, and it has its own, much tighter rate on top of RATE_LIMIT.
MAX_TARGETS = 5
ALL_TYPES = frozenset({"bundle.accepted", "bundle.rejected", "bundle.conflict",
                       "bundle.quarantine", "dataset.registered"})
ALL_RATE = (5, 3600)             # "all"-addressed publishes per seat per window

# Context. One line saying what the reader should do, never the artefact itself.
MAX_ACTION = 140
MAX_CONTEXT_REF = 200
MAX_DEADLINE = 40
# Types whose reader has to act: without a requested_action they are refused (400).
ACTION_REQUIRED = frozenset({"review.requested", "bundle.rejected", "bundle.conflict", "bundle.quarantine"})

SECRET_PATTERNS = (
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("agent-infra token", re.compile(r"\bait_[A-Za-z0-9_-]{20,}")),
    ("bearer value", re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/-]{20,}")),
    ("aws key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("api key assignment", re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|private[_-]?key|seed[_-]?phrase|mnemonic)\b\s*[:=]\s*\S{6,}")),
)


def tripwire_text(value):
    """True when a single string value looks like a secret (used before an id is written to the audit)."""
    return tripwire([value]) is not None


def tripwire(values):
    """Return the name of the first secret pattern found in `values`, else None."""
    for v in values:
        if isinstance(v, str):
            for name, rx in SECRET_PATTERNS:
                if rx.search(v):
                    return name
    return None
