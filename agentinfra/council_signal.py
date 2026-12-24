"""Signal adapter for the council chair. Offline: builds and checks signal dicts, never sends.

Pure functions: request ids and request signals, reply verification, conversion to a
council command with a chair-issued ref. The only I/O is `SealedStore` (the chair-only
answer store) and `ingest`, which glues verify -> store -> council.step.

Trust model: the seat is taken from the signal's server-stamped `from` (bound to the
token, see docs/api.md), never from anything the seat writes. The council `ref` is
derived here from seat, phase and the body sha256, so no externally chosen ref ever
reaches the state machine (the "receipt already used" oracle cannot be probed).
"""
import hashlib
import os
import stat
import time

from . import council
from .council import ROUNDS, DECISIONS, identifier

PREFIX = "council/v1"
REQUEST_TYPE, REPLY_TYPE = "review.requested", "job.done"
FLAGS = ("no_objection", "declined")
KEYS = ("packet", "decision", "reply_to", "evidence_ref")


def request_event_id(meeting, phase, seat):
    """Deterministic id, so a resent request is a server-side duplicate. ':' cannot occur in parts."""
    if phase not in ROUNDS:
        raise ValueError("unknown round")
    eid = f"council:{identifier(meeting)}:{phase}:{identifier(seat)}"
    if len(eid) > 100:
        raise ValueError("request id too long; shorten meeting or seat")
    return eid


def request_signal(meeting, phase, seat, packet, deadline=None):
    """One root review.requested per seat and phase (to=<seat>, never topic/all)."""
    signal = dict(event_id=request_event_id(meeting, phase, seat), type=REQUEST_TYPE, to=seat,
                  ref=identifier(packet), requested_action=f"council {meeting} {phase}")
    if deadline is not None:
        signal["deadline"] = deadline
    return signal


def requests_for(state, deadline=None):
    """Requests for the seats still pending in the current round of a council view (none otherwise)."""
    if state["phase"] not in ROUNDS:
        return []
    return [request_signal(state["meeting"], state["phase"], s, state["packet"], deadline)
            for s in state["pending"]]


def issue_ref(seat, phase, digest):
    """Chair-issued answer id: <seat>-<phase>-<first 16 hex of sha256>."""
    return identifier(f"{identifier(seat)}-{phase}-{council._digest(digest)[:16]}")


def parse_summary(summary):
    """`council/v1 packet=<p> [decision=<d> [evidence_ref=<ref>]|reply_to=<seat>|no_objection|declined]`."""
    if not isinstance(summary, str):
        raise ValueError("expected council summary")
    head, *tokens = summary.split()
    if head != PREFIX:
        raise ValueError("expected council summary")
    out = {}
    for token in tokens:
        key, eq, value = token.partition("=")
        if key in out or (eq and key not in KEYS) or (not eq and key not in FLAGS):
            raise ValueError("malformed council summary")
        out[key] = identifier(value) if eq else True
    return out


def verify_reply(signal, *, chair, meeting, packet, seats, issued):
    """Check a reply signal and return its normalized content, or raise ValueError.

    sender in seats; addressed to the chair only; caused_by is this meeting's request to
    that same sender and one the chair actually issued (`issued` is mandatory); packet
    matches; an answer carries a sha256 and a locator for the chair-only drop. Whether the
    request is still the seat's pending round is checked by council.step (phase is kept).
    """
    if isinstance(issued, (str, bytes)) or not hasattr(issued, "__contains__"):
        raise ValueError("issued request ids are required")
    if not isinstance(signal, dict) or signal.get("type") != REPLY_TYPE:
        raise ValueError("expected a job.done reply")
    sender = signal.get("from")
    if sender not in seats:
        raise ValueError("sender is not a seat")
    if signal.get("to") not in (chair, [chair]):
        raise ValueError("reply must be addressed to the chair only")
    caused_by = signal.get("caused_by")
    phases = [p for p in ROUNDS if request_event_id(meeting, p, sender) == caused_by]
    if not phases or caused_by not in issued:
        raise ValueError("caused_by is not a request to this seat")
    fields = parse_summary(signal.get("summary"))
    if fields.get("packet") != packet:
        raise ValueError("wrong input version")
    reply = dict(seat=sender, phase=phases[0], source=signal.get("event_id"))
    if fields.get("declined"):
        if set(fields) != {"packet", "declined"}:
            raise ValueError("malformed council summary")
        return dict(reply, kind="declined")
    sha = signal.get("sha256")
    if not isinstance(sha, str) or not council.DIGEST.fullmatch(sha):
        raise ValueError("answer needs a sha256")
    locator = signal.get("ref")
    if not isinstance(locator, str) or not council.SOURCE.fullmatch(locator):
        raise ValueError("answer needs an opaque drop locator")
    extra = set(fields) - {"packet"}
    expected = {"initial": [set()], "challenge": [{"reply_to"}, {"no_objection"}],
                "final": [{"decision"}, {"decision", "evidence_ref"}]}[reply["phase"]]
    if extra not in expected:
        raise ValueError("fields do not match the round")
    if "decision" in fields and fields["decision"] not in DECISIONS:
        raise ValueError("unknown disposition")
    return dict(reply, kind="answer", sha256=sha, locator=locator,
                **{k: fields[k] for k in extra})


def to_council_event(reply, *, meeting, packet, state=None):
    """Council command for a verified reply. The ref is issued here, never taken from the signal."""
    if reply["kind"] == "declined":
        return dict(meeting=meeting, seat=reply["seat"], leave="declined", phase=reply["phase"],
                    source=reply["source"])
    event = dict(meeting=meeting, packet=packet, phase=reply["phase"], seat=reply["seat"],
                 ref=issue_ref(reply["seat"], reply["phase"], reply["sha256"]),
                 digest=reply["sha256"], source=reply["source"])
    for key in ("reply_to", "no_objection", "decision", "evidence_ref"):
        if key in reply:
            value = reply[key]
            if state and state.get("aliases") and (
                    reply["phase"] == state["phase"] or reply["phase"] in state.get("published", {})):
                if key == "reply_to":
                    value = council.resolve_alias(state, value)
                elif key == "evidence_ref":
                    value = council.resolve_participant_ref(state, value)
            event[key] = value
    return event


class SealedStore:
    """Chair-only answer bodies: directories 0700, files 0600, content addressed by sha256.

    A ref is written once; writing different content under an existing ref is refused,
    and every read re-checks the digest, so a body changed after submission is detected.
    """

    def __init__(self, root):
        self.root = os.fspath(root)
        self._ensure_dir(self.root)

    @staticmethod
    def _ensure_dir(path):
        try:
            os.mkdir(path, 0o700)
            os.chmod(path, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.getuid():
            raise ValueError("sealed store must be an owner-only directory")

    def _path(self, meeting, ref):
        directory = os.path.join(self.root, identifier(meeting))
        self._ensure_dir(directory)
        return os.path.join(directory, identifier(ref))

    def _read(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()

    def put(self, meeting, ref, body):
        if not isinstance(body, bytes):
            raise ValueError("expected bytes")
        digest = hashlib.sha256(body).hexdigest()
        path = self._path(meeting, ref)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            if hashlib.sha256(self._read(path)).hexdigest() != digest:
                raise ValueError("ref already holds different content") from None
            return digest
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        return digest

    def get(self, meeting, ref, digest):
        body = self._read(self._path(meeting, ref))
        if hashlib.sha256(body).hexdigest() != digest:
            raise ValueError("stored body does not match its digest")
        return body


def ingest(db, store, signal, fetch, *, chair, meeting, issued, clock=time.time):
    """Verify a reply signal, pre-check state transition, seal its body, and record it.

    `fetch(locator) -> bytes` reads the seat's private drop; it is the caller's I/O.
    Running `council.check` before `fetch`/`store.put` prevents rejected, expired,
    unbudgeted, or conflicting replies from leaving orphan files in `SealedStore`.
    """
    state = council.step(db, dict(meeting=meeting), clock=clock)
    reply = verify_reply(signal, chair=chair, meeting=meeting, packet=state["packet"],
                         seats=state["seats"], issued=issued)
    event = to_council_event(reply, meeting=meeting, packet=state["packet"], state=state)
    council.check(db, event, clock=clock)
    if reply["kind"] == "answer":
        body = fetch(reply["locator"])
        if not isinstance(body, bytes) or hashlib.sha256(body).hexdigest() != reply["sha256"]:
            raise ValueError("body does not match the signalled sha256")
        store.put(meeting, event["ref"], body)
    return council.step(db, event, clock=clock)
