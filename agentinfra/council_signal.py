"""Signal adapter for the council chair. Offline: builds and checks signal dicts, never sends.

Pure functions: request ids and request signals, reply verification, conversion to a
council command with a chair-issued ref. The only I/O is `SealedStore` (the chair-only
answer store) and `ingest`, which glues verify -> store -> council.step.

Trust model: the seat is taken from the signal's server-stamped `from` (bound to the
token, see docs/api.md), never from anything the seat writes. The council `ref` is
derived here from seat, phase and the body sha256, so no externally chosen ref ever
reaches the state machine (the "receipt already used" oracle cannot be probed).
"""
from contextlib import contextmanager
import hashlib
import os
import stat
import time

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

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


def issue_ref(seat, phase, digest, seats=()):
    """Chair-issued answer id: <seat>-<phase>-<first 16 hex of sha256>. Kept verbatim when it fits
    (old rows keep their refs); otherwise the seat part is unique among the meeting's `seats`
    (council.generated_ref)."""
    return council.generated_ref(identifier(seat), phase, council._digest(digest)[:16], seats)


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
                 ref=issue_ref(reply["seat"], reply["phase"], reply["sha256"],
                               state["seats"] if state else ()),
                 digest=reply["sha256"], source=reply["source"])
    for key in ("reply_to", "no_objection", "decision", "evidence_ref"):
        if key in reply:
            value = reply[key]
            # Aliases and published masked refs always resolve (also after the meeting ended, so
            # an idempotent resend of an anonymized answer still matches its stored entry).
            if state and state.get("aliases"):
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
        created = True
        try:
            os.mkdir(path, 0o700)
            os.chmod(path, 0o700)
        except FileExistsError:
            created = False
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.getuid():
            raise ValueError("sealed store must be an owner-only directory")
        return created

    def _path(self, meeting, ref):
        directory = os.path.join(self.root, identifier(meeting))
        self._ensure_dir(directory)
        return os.path.join(directory, identifier(ref))

    def _read(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()

    def put(self, meeting, ref, body):
        return self._put(meeting, ref, body)[0]

    def _put(self, meeting, ref, body):
        """Write once. Returns (digest, created) where created says what `_discard` may undo."""
        if not isinstance(body, bytes):
            raise ValueError("expected bytes")
        digest = hashlib.sha256(body).hexdigest()
        directory = os.path.join(self.root, identifier(meeting))
        new_dir = self._ensure_dir(directory)
        path = os.path.join(directory, identifier(ref))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            if hashlib.sha256(self._read(path)).hexdigest() != digest:
                raise ValueError("ref already holds different content") from None
            return digest, (False, new_dir)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(body)
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            self._discard(meeting, ref, (True, new_dir))
            raise
        return digest, (True, new_dir)

    def _discard(self, meeting, ref, created):
        """Undo only what `_put` itself created (never a body that was already sealed)."""
        new_file, new_dir = created
        directory = os.path.join(self.root, identifier(meeting))
        if new_file:
            try:
                os.unlink(os.path.join(directory, identifier(ref)))
            except FileNotFoundError:
                pass
        if new_dir:
            try:
                os.rmdir(directory)
            except OSError:                 # not empty: another answer was sealed meanwhile
                pass

    def get(self, meeting, ref, digest):
        body = self._read(self._path(meeting, ref))
        if hashlib.sha256(body).hexdigest() != digest:
            raise ValueError("stored body does not match its digest")
        return body


@contextmanager
def _ingest_lock(db):
    """Blocking per-DB lock that serializes the final check, sealing and registration of ingests.

    Separate from `council.chair_lock` (non-blocking, held by a long-lived chair) so a chair
    process can ingest while holding its own lock. `fetch` runs outside this lock.
    """
    fd = os.open(os.fspath(db) + ".ingest.lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a+b") as fh:
        if fcntl:
            fcntl.flock(fh, fcntl.LOCK_EX)
        else:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        yield


def ingest(db, store, signal, fetch, *, chair, meeting, issued, clock=time.time):
    """Verify a reply signal, pre-check state transition, seal its body, and record it.

    `fetch(locator) -> bytes` reads the seat's private drop; it is the caller's I/O.
    `council.check` runs before `fetch` so obviously rejected replies (expired, unbudgeted,
    conflicting) are never fetched. The state can still change between that check and the
    registration (deadline passing, a competing answer, a concurrent ingest, or `fetch` itself
    calling back into the chair), so sealing and `council.step` run under one per-DB lock and,
    if `step` raises, the body file (and meeting directory) this call created is removed only
    when the DB provably does not hold this answer (`council.recorded`). A body sealed earlier,
    or one whose answer is registered, is never removed.
    """
    state = council.step(db, dict(meeting=meeting), clock=clock)
    reply = verify_reply(signal, chair=chair, meeting=meeting, packet=state["packet"],
                         seats=state["seats"], issued=issued)
    event = to_council_event(reply, meeting=meeting, packet=state["packet"], state=state)
    council.check(db, event, clock=clock)
    if reply["kind"] != "answer":
        return council.step(db, event, clock=clock)
    body = fetch(reply["locator"])
    if not isinstance(body, bytes) or hashlib.sha256(body).hexdigest() != reply["sha256"]:
        raise ValueError("body does not match the signalled sha256")
    with _ingest_lock(db):
        _, created = store._put(meeting, event["ref"], body)
        try:
            return council.step(db, event, clock=clock)
        except Exception:
            # Remove the body only if the answer is provably not registered; if that cannot be
            # established (or it was registered), keep it: an orphan is safer than a lost body.
            try:
                registered = council.recorded(db, meeting, event["phase"], event["seat"],
                                              event["ref"])
            except Exception:
                registered = True
            if not registered:
                store._discard(meeting, event["ref"], created)
            raise
