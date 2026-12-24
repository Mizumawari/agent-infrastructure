"""Offline deliberation rehearsal. Trusted chair only. No network or execution.

State machine (one JSON row per meeting) plus an append-only audit table. The chair is
the only caller; seats never call this module (see council_signal.py for the adapter
that turns verified reply signals into chair commands with chair-issued refs).
"""
import argparse
from contextlib import closing, contextmanager
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time

from .client import _try_lock

ROUNDS = ("initial", "challenge", "final")
OPEN = (*ROUNDS, "gate")                     # phases that a deadline can interrupt
TERMINAL = ("closed", "async_closed", "expired", "aborted", "async_fallback", "halted_budget")
DECISIONS = ("keep", "revise", "withdraw", "defer")
VERDICTS = ("escalate", "async_close")
LEAVE = ("absent", "declined")               # absent: chair confirms; declined: the seat itself
COMMANDS = {"abort": ("aborted", "chair_abort"), "close": ("closed", "chair_close")}
BUDGET = ("max_calls", "max_input_tokens", "max_output_tokens")
TOKENS = ("input_tokens", "output_tokens")
CHAIR = "chair"                              # pseudo-seat for the chair's own (gate) calls in the budget
TABLE, LOG = "council_shadow_v1", "council_shadow_log"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
SOURCE = re.compile(r"[A-Za-z0-9_.:-]{1,100}")  # signal event_id shape (store.ident)
DIGEST = re.compile(r"[0-9a-f]{64}")
# Generated refs must stay within ID (80 chars): "<name>-<round>-<16 hex>" adds at most 27 chars,
# so names that feed a generated ref (aliases; seats of new meetings) are capped at 53.
NAME_MAX = 80 - len("-challenge-") - 16


def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("expected opaque identifier")
    return value


def _digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise ValueError("expected lowercase sha256 digest")
    return value


def _count(value, low=0):
    if type(value) is not int or not low <= value <= 10**9:
        raise ValueError("expected a bounded integer")
    return value


def _fields(event, required, optional=()):
    keys = set(event)
    if not set(required) <= keys or keys - set(required) - set(optional):
        raise ValueError("unexpected fields")


def _name(value):
    """A seat or alias name short enough that every ref generated from it is a valid identifier."""
    value = identifier(value)
    if len(value) > NAME_MAX:
        raise ValueError(f"name longer than {NAME_MAX} characters")
    return value


def _short_names(names):
    """Collision-free short name for every name longer than NAME_MAX in `names` (one meeting's
    seats or aliases, fixed at creation, so the result is stable). A short name is the 36-char
    prefix tagged with 16 hex of the name's sha256 (re-salted with a counter while it equals
    another name of the set or an earlier short name), so it never collides inside the meeting."""
    taken = set(names)
    out = {}
    for name in sorted(n for n in taken if len(n) > NAME_MAX):
        k = 0
        while True:
            salt = name if k == 0 else f"{name}\0{k}"
            short = f"{name[:NAME_MAX - 17]}.{hashlib.sha256(salt.encode()).hexdigest()[:16]}"
            if short not in taken:
                break
            k += 1
        taken.add(short)
        out[name] = short
    return out


def ref_name(name, names=()):
    """Name part of a generated ref whose full form would exceed 80 chars (only rows written before
    the 53-char limit). Unique among `names` (the meeting's seats or aliases) and their short names."""
    if len(name) <= NAME_MAX:
        return name
    return _short_names({name, *names})[name]


def generated_ref(name, rnd, tail, names=()):
    """`<name>-<round>-<tail>`. Kept verbatim whenever it fits in 80 chars (refs issued before the
    limit stay the same, so idempotent resends of old rows match); otherwise the name part is the
    meeting-unique `ref_name`, so distinct names in one meeting always give distinct refs."""
    ref = f"{name}-{rnd}-{tail}"
    if ID.fullmatch(ref):
        return ref
    return identifier(f"{ref_name(name, names)}-{rnd}-{tail}")


def _upgrade(room):
    """Rows written before the 4-condition version keep working (legacy = implicit gate)."""
    room.setdefault("done", [k for k, rows in room["rounds"].items()
                             if len(rows) == len(room["seats"])])
    for key, value in (("left", {}), ("required", []), ("gate", "implicit"), ("verdict", None),
                       ("ended", None), ("budget", None), ("aliases", {}),
                       ("require_evidence", False)):
        room.setdefault(key, value)
    if room["aliases"] and not room.get("mask_key"):
        # Pre-mask_key anonymized rows: participants may hold digest-derived refs. Keep resolving
        # those (resolve_participant_ref) but never publish them again (see docs, migration).
        room["mask_key"] = secrets.token_hex(16)   # persisted by the next step()
        room["legacy_refs"] = True
    b = room["budget"]
    if b and "seq" not in b:
        # Pre-reservation-id rows: give each open reservation a fresh id (see docs, migration).
        b["seq"] = 0
        b.setdefault("released", [])
        for r in b["open"]:
            b["seq"] += 1
            r["id"] = f"rsv-{b['seq']}"
    return room


def active(room):
    return [s for s in room["seats"] if s not in room["left"]]


def _masked_ref(key, alias, rnd, ref, aliases=()):
    """Meeting-local opaque participant ref: keyed HMAC of the chair ref, not derivable from the body."""
    tag = hmac.new(bytes.fromhex(key), f"{rnd}\0{ref}".encode(), hashlib.sha256).hexdigest()[:16]
    return generated_ref(alias, rnd, tag, aliases)


def _masked_refs(room):
    """Chair-ref -> participant-ref for published rounds of an anonymized meeting (key stays in the DB)."""
    if not room["aliases"]:
        return {}
    names = list(room["aliases"].values())
    return {entry["ref"]: _masked_ref(room["mask_key"], room["aliases"][seat], rnd, entry["ref"], names)
            for rnd in room["done"] for seat, entry in room["rounds"][rnd].items()}


def view(room):
    """Chair view. A round is published only once complete; `partial` exists only after the end."""
    phase = room["phase"]
    if phase in ROUNDS:
        pending = [s for s in active(room) if s not in room["rounds"][phase]]
    elif phase == "expired":
        pending = [s for s in room["seats"] if room["left"].get(s, {}).get("status") == "interrupted"]
    else:
        pending = []
    partial = None
    if phase in TERMINAL:
        partial = {k: rows for k, rows in room["rounds"].items() if k not in room["done"] and rows}
    budget = None
    if room["budget"]:
        b = room["budget"]
        budget = dict(limits=b["limits"], used=b["used"], over=b["over"],
                      open=[dict(seat=r["seat"], phase=r["phase"], reservation=r["id"])
                            for r in b["open"]])
    return dict(meeting=room["meeting"], packet=room["packet"], phase=phase,
                deadline=room["deadline"], seats=room["seats"], required=room["required"],
                published={k: room["rounds"][k] for k in room["done"]},
                pending=pending, interrupted=room.get("interrupted"), left=room["left"],
                gate=dict(mode=room["gate"], verdict=room["verdict"]), ended=room["ended"],
                budget=budget, partial=partial, aliases=room["aliases"],
                masked_refs=_masked_refs(room), require_evidence=room["require_evidence"],
                legacy_refs=room.get("legacy_refs", False))


def participant_view(state):
    """Seat-safe view of published rounds. Masks seat names and refs while an anonymized meeting is open.

    While open, refs are meeting-local opaque ids and digests are withheld, so a seat cannot match
    a known body to an alias by hashing it. See docs (residual risks) for what remains inferable.
    """
    aliases = state.get("aliases") or {}
    phase = state["phase"]
    out = dict(meeting=state["meeting"], packet=state["packet"], phase=phase,
               deadline=state["deadline"], published={})
    if not aliases or phase in TERMINAL:
        out["published"] = copy.deepcopy(state["published"])
        if aliases:
            out["aliases"] = dict(aliases)
        return out
    ref_map = state["masked_refs"]
    for rnd in ROUNDS:
        if rnd not in state["published"]:
            continue
        masked_round = {}
        for seat, entry in sorted(state["published"][rnd].items(), key=lambda item: aliases[item[0]]):
            alias = aliases[seat]
            item = {"ref": ref_map[entry["ref"]]}
            if "no_objection" in entry:
                item["no_objection"] = entry["no_objection"]
            if "reply_to" in entry:
                item["reply_to"] = aliases[entry["reply_to"]]
            if "decision" in entry:
                item["decision"] = entry["decision"]
            if "evidence_ref" in entry:
                item["evidence_ref"] = ref_map.get(entry["evidence_ref"], entry["evidence_ref"])
            masked_round[alias] = item
        out["published"][rnd] = masked_round
    return out


def resolve_alias(state, label):
    """Translate a participant alias back to the canonical seat name (identity when unmasked).

    After the meeting ends the participant view is unmasked, so a canonical name is passed
    through as well (the state machine still decides); an alias always resolves.
    """
    label = identifier(label)
    aliases = state.get("aliases") or {}
    if not aliases:
        return label
    reverse = {alias: seat for seat, alias in aliases.items()}
    if label in reverse:
        return reverse[label]
    if state["phase"] in TERMINAL:
        return label
    raise ValueError("unknown alias")


def resolve_participant_ref(state, ref):
    """Translate an anonymized participant ref back to the canonical chair ref (identity when unmasked).

    Masked refs of published rounds always resolve, also after the meeting ended (idempotent resend).
    """
    ref = identifier(ref)
    if not state.get("aliases"):
        return ref
    reverse = {masked: canonical for canonical, masked in state["masked_refs"].items()}
    if ref in reverse:
        return reverse[ref]
    if state.get("legacy_refs"):
        legacy = _legacy_refs(state)
        if ref in legacy:
            return legacy[ref]
    if state["phase"] in TERMINAL:
        return ref
    raise ValueError("unknown participant ref")


def _legacy_refs(state):
    """Participant refs as published before mask_key (`<alias>-<round>[-<digest16>]`), resolve-only.

    Only for rows migrated from that format (`legacy_refs`), so refs already handed to seats
    (and idempotent resends quoting them) keep working; new views never show this form.
    """
    aliases = state["aliases"]
    out = {}
    for rnd in ("initial", "challenge"):
        for seat, entry in state["published"].get(rnd, {}).items():
            tail = f"-{entry['digest'][:16]}" if "digest" in entry else ""
            out[f"{aliases[seat]}-{rnd}{tail}"] = entry["ref"]
    return out


def _end(room, phase, reason):
    room["phase"], room["ended"] = phase, reason


def _advance(room):
    """Move past the current round once every remaining seat has answered."""
    phase = room["phase"]
    if phase not in ROUNDS or any(s not in room["rounds"][phase] for s in active(room)):
        return
    room["done"].append(phase)
    rows = room["rounds"][phase]
    if phase == "initial":
        if room["gate"] == "required":
            room["phase"] = "gate"
            return
        nxt = "challenge"                       # legacy: implicit escalate
    elif phase == "challenge":
        if (set(rows) == set(room["rounds"]["initial"])
                and all(e.get("no_objection") for e in rows.values())):
            return _end(room, "closed", "no_objection")   # implicit keep, final skipped
        nxt = "final"
    else:
        return _end(room, "closed", "complete")
    room["phase"] = nxt
    room["rounds"][nxt] = {}


def _submit(room, event):
    """One durable slot per (meeting, phase, seat). Never overwrite a receipt."""
    phase = event.get("phase")
    seat = identifier(event.get("seat"))
    if phase not in ROUNDS or seat not in room["seats"]:
        raise ValueError("unknown round or participant")
    if event.get("packet") != room["packet"]:
        raise ValueError("wrong input version")
    previous = room["rounds"].get(phase, {}).get(seat)
    if previous is None and phase != room["phase"]:
        # Checked before any content (e.g. reply_to) so a rejected command never reveals
        # whether another seat has answered an unpublished round.
        raise ValueError("conflicting submission or inactive phase")
    entry = {"ref": identifier(event.get("ref"))}
    if "digest" in event:
        entry["digest"] = _digest(event["digest"])
    if phase == "challenge":
        if event.get("no_objection") is True and "reply_to" not in event:
            entry["no_objection"] = True
        else:
            target = identifier(event.get("reply_to"))
            if target == seat or target not in room["rounds"]["initial"]:
                raise ValueError("expected another initial respondent")
            entry["reply_to"] = target
    elif phase == "final":
        if event.get("decision") not in DECISIONS:
            raise ValueError("unknown disposition")
        entry["decision"] = event["decision"]
        if "evidence_ref" in event:
            ev_ref = identifier(event["evidence_ref"])
            known = {item["ref"]: (rnd, owner)
                     for rnd in ("initial", "challenge")
                     for owner, item in room["rounds"].get(rnd, {}).items()}
            if ev_ref not in known:
                raise ValueError("evidence_ref must reference a published initial or challenge entry")
            if room["require_evidence"] and event["decision"] in ("revise", "withdraw"):
                rnd, owner = known[ev_ref]
                if rnd == "initial" and owner == seat:
                    raise ValueError("revision evidence_ref cannot be the seat's own initial entry")
            entry["evidence_ref"] = ev_ref
        elif room["require_evidence"] and event["decision"] in ("revise", "withdraw"):
            raise ValueError("evidence_ref required for revise or withdraw")
    _fields(event, {"meeting", "packet", "phase", "seat", *entry}, {"source"})
    if previous == entry:
        return []
    if previous:
        raise ValueError("conflicting submission or inactive phase")
    if seat in room["left"]:
        raise ValueError("participant has left")
    if any(item["ref"] == entry["ref"] for group in room["rounds"].values()
           for item in group.values()):
        raise ValueError("receipt already used")
    b = room["budget"]
    if b:
        # The submission must match the seat's latest call: no reservation still open, and a
        # settled call not yet spent by an earlier submission.
        if any(r["seat"] == seat and r["phase"] == phase for r in b["open"]):
            raise ValueError("unsettled reservation pending")
        unspent = [r for r in b["settled"] if r["seat"] == seat and r["phase"] == phase
                   and "ref" not in r]
        if not unspent:
            raise ValueError("unbudgeted submission: reserve and settle the call first")
        unspent[-1]["ref"] = entry["ref"]
    room["rounds"][phase][seat] = entry
    _advance(room)
    return [(phase, seat, entry["ref"], "submit")]


def _verdict(room, event):
    _fields(event, {"meeting", "verdict", "reason"}, {"source"})
    if event["verdict"] not in VERDICTS:
        raise ValueError("unknown verdict")
    verdict = dict(verdict=event["verdict"], reason=identifier(event["reason"]))
    if room["verdict"] == verdict:
        return []
    if room["verdict"] is not None:
        raise ValueError("gate already decided")
    if room["phase"] != "gate":
        raise ValueError("no gate pending")
    b = room["budget"]
    if b and any(r["seat"] == CHAIR and r["phase"] == "gate" for r in b["open"]):
        raise ValueError("unsettled reservation pending")
    room["verdict"] = verdict
    if verdict["verdict"] == "async_close":
        _end(room, "async_closed", "async_close")
    else:
        room["phase"] = "challenge"
        room["rounds"]["challenge"] = {}
    return [("gate", CHAIR, verdict["reason"], "verdict:" + verdict["verdict"])]


def _leave(room, event):
    _fields(event, {"meeting", "seat", "leave"}, {"source", "phase"})
    seat = identifier(event["seat"])
    if seat not in room["seats"] or event["leave"] not in LEAVE:
        raise ValueError("unknown participant or departure")
    leave = event["leave"]
    if leave == "declined":
        # A seat's own decline must name the round it answers (direct API and signal alike).
        if event.get("phase") not in ROUNDS:
            raise ValueError("decline must name its round")
    elif "phase" in event:
        raise ValueError("absent is chair-confirmed and takes no round")
    previous = room["left"].get(seat)
    if previous:
        if previous["status"] == leave and (leave == "absent" or previous["phase"] == event["phase"]):
            return []
        raise ValueError("departure already recorded")
    if room["phase"] in TERMINAL:
        raise ValueError("meeting ended")
    if leave == "declined" and (event["phase"] != room["phase"]
                                or seat in room["rounds"][room["phase"]]):
        # Only the current round, and only while the seat still owes an answer there.
        raise ValueError("decline outside the seat's pending round")
    room["left"][seat] = dict(status=leave, phase=room["phase"])
    if seat in room["required"]:
        _end(room, "async_fallback", "required_left")
    elif len(active(room)) < 2:
        _end(room, "async_fallback", "quorum_lost")
    else:
        _advance(room)
    return [(room["left"][seat]["phase"], seat, None, event["leave"])]


def _command(room, event):
    _fields(event, {"meeting", "command"}, {"reason", "source"})
    if event["command"] not in COMMANDS:
        raise ValueError("unknown command")
    phase, tag = COMMANDS[event["command"]]
    reason = None if "reason" not in event else identifier(event["reason"])
    if room["phase"] in TERMINAL:
        if room["ended"] == tag:
            return []
        raise ValueError("meeting ended")
    _end(room, phase, tag)
    return [(phase, CHAIR, reason, event["command"])]


def _call(room, value, extra=()):
    if not isinstance(value, dict) or set(value) != {"seat", "phase", *TOKENS, *extra}:
        raise ValueError("expected seat, phase, input_tokens, output_tokens"
                         + "".join(", " + k for k in extra))
    seat = identifier(value["seat"])
    if seat != CHAIR and seat not in room["seats"]:
        raise ValueError("unknown participant")
    if value["phase"] not in OPEN:
        raise ValueError("unknown round")
    return dict(seat=seat, phase=value["phase"], **{k: _count(value[k]) for k in TOKENS})


def _reservation(b, seat, phase, rid):
    """Look a reservation up by its id; seat and phase must match the one it was issued for.

    Returns ("open", entry) | ("settled", entry) | ("released", None). An unknown id, or an id
    issued to another seat/round, is refused, so a stale or misrouted release/settle can never
    consume a newer reservation of the same (seat, phase).
    """
    rid = identifier(rid)
    for state, rows in (("open", b["open"]), ("settled", b["settled"])):
        for r in rows:
            if r.get("id") == rid:
                if (r["seat"], r["phase"]) != (seat, phase):
                    raise ValueError("reservation belongs to another seat or round")
                return state, r
    for r in b["released"]:
        if r["id"] == rid:
            if (r["seat"], r["phase"]) != (seat, phase):
                raise ValueError("reservation belongs to another seat or round")
            return "released", None
    raise ValueError("no matching reservation")


def _reserve(room, event):
    _fields(event, {"meeting", "reserve"}, {"source"})
    b = room["budget"]
    if not b:
        raise ValueError("no budget configured")
    call = _call(room, event["reserve"])
    if room["phase"] in TERMINAL:
        raise ValueError("meeting ended")
    if call["phase"] != room["phase"] or call["seat"] in room["left"] or call["seat"] in room[
            "rounds"].get(call["phase"], {}):
        raise ValueError("reservation outside the active round")
    if any(r["seat"] == call["seat"] and r["phase"] == call["phase"] for r in b["open"]):
        raise ValueError("already reserved")
    want = dict(max_calls=1, max_input_tokens=call["input_tokens"],
                max_output_tokens=call["output_tokens"])
    for limit, used in zip(BUDGET, ("calls", *TOKENS)):
        held = len(b["open"]) if limit == "max_calls" else sum(r[used] for r in b["open"])
        if b["used"][used] + held + want[limit] > b["limits"][limit]:
            raise ValueError("budget exceeded")
    b["seq"] += 1                      # monotonic per meeting: an id is never issued twice
    call["id"] = f"rsv-{b['seq']}"
    b["open"].append(call)
    return [(call["phase"], call["seat"], call["id"], "reserve")]


def _settle(room, event):
    _fields(event, {"meeting", "settle"}, {"source"})
    b = room["budget"]
    if not b:
        raise ValueError("no budget configured")
    call = _call(room, event["settle"], ("reservation",))
    state, entry = _reservation(b, call["seat"], call["phase"], event["settle"]["reservation"])
    if state == "settled":
        if all(entry[k] == call[k] for k in TOKENS):
            return []                  # resent settle of the same call
        raise ValueError("reservation already settled with different usage")
    if state == "released":
        raise ValueError("reservation was released")
    b["open"].remove(entry)
    b["used"]["calls"] += 1
    for k in TOKENS:
        b["used"][k] += call[k]
    b["settled"].append(dict(seat=call["seat"], phase=call["phase"], id=entry["id"],
                             **{k: call[k] for k in TOKENS}))
    if any(b["used"][u] > b["limits"][l] for l, u in zip(BUDGET, ("calls", *TOKENS))):
        b["over"] = True
        if room["phase"] not in TERMINAL:
            _end(room, "halted_budget", "budget")
    return [(call["phase"], call["seat"], entry["id"], "settle")]


def _release(room, event):
    """Cancel an unexecuted open reservation without charging max_calls or crediting settled."""
    _fields(event, {"meeting", "release"}, {"source"})
    b = room["budget"]
    if not b:
        raise ValueError("no budget configured")
    val = event["release"]
    if not isinstance(val, dict) or set(val) != {"seat", "phase", "reservation"}:
        raise ValueError("expected seat, phase, reservation")
    seat = identifier(val["seat"])
    phase = val["phase"]
    if (seat != CHAIR and seat not in room["seats"]) or phase not in OPEN:
        raise ValueError("unknown participant or round")
    state, entry = _reservation(b, seat, phase, val["reservation"])
    if state == "released":
        return []                      # resent release of the same reservation
    if state == "settled":
        raise ValueError("reservation already settled")
    b["open"].remove(entry)
    b["released"].append(dict(seat=seat, phase=phase, id=entry["id"]))
    return [(phase, seat, entry["id"], "release")]


def apply(room, event):
    """Apply one chair command; return audit rows (empty for an idempotent repeat)."""
    for key, handler in (("verdict", _verdict), ("leave", _leave), ("command", _command),
                         ("reserve", _reserve), ("settle", _settle), ("release", _release)):
        if key in event:
            return handler(room, event)
    return _submit(room, event)


def _build_aliases(seats, anonymize, explicit):
    if explicit is not None:
        if not isinstance(explicit, dict) or set(explicit) != set(seats):
            raise ValueError("aliases must map every seat")
        cleaned = {s: _name(explicit[s]) for s in seats}
        vals = set(cleaned.values())
        if len(vals) != len(seats) or CHAIR in vals or vals & set(seats):
            raise ValueError("aliases must be distinct identifiers disjoint from seats and chair")
        return cleaned
    if not anonymize:
        return {}
    for prefix in ("seat", "anon", "peer", "slot", "node", "p"):
        labels = [f"{prefix}-{i}" for i in range(1, len(seats) + 1)]
        if not (set(labels) & set(seats)):
            secrets.SystemRandom().shuffle(labels)
            return dict(zip(seats, labels))
    raise ValueError("could not generate disjoint aliases")


def _create(event, meeting, now):
    _fields(event, {"meeting", "packet", "seats", "seconds"},
            {"required", "budget", "gate", "source", "anonymize", "aliases", "require_evidence"})
    seats, seconds = event["seats"], event["seconds"]
    if not isinstance(seats, list) or not 2 <= len(seats) <= 5 or len(
            {_name(s) for s in seats}) != len(seats) or CHAIR in seats:
        raise ValueError("expected 2-5 distinct seats")
    if type(seconds) is not int or not 1 <= seconds <= 1800:
        raise ValueError("seconds outside 1..1800")
    required = event.get("required", [])
    if not isinstance(required, list) or len(set(required)) != len(required) or not set(
            required) <= set(seats):
        raise ValueError("required seats must be distinct members")
    gate = event.get("gate", False)
    if type(gate) is not bool:
        raise ValueError("gate must be true or false")
    anonymize = event.get("anonymize", False)
    if type(anonymize) is not bool:
        raise ValueError("anonymize must be true or false")
    require_evidence = event.get("require_evidence", False)
    if type(require_evidence) is not bool:
        raise ValueError("require_evidence must be true or false")
    aliases = _build_aliases(seats, anonymize, event.get("aliases"))
    budget = event.get("budget")
    if budget is not None:
        if not isinstance(budget, dict) or set(budget) != set(BUDGET):
            raise ValueError("budget needs max_calls, max_input_tokens, max_output_tokens")
        budget = dict(limits={k: _count(budget[k], 1) for k in BUDGET},
                      used=dict(calls=0, input_tokens=0, output_tokens=0),
                      open=[], settled=[], released=[], seq=0, over=False)
    room = dict(meeting=meeting, seats=seats, packet=identifier(event["packet"]),
                deadline=now + seconds, phase="initial", rounds={"initial": {}}, done=[],
                left={}, required=required, gate="required" if gate else "implicit",
                verdict=None, ended=None, budget=budget, aliases=aliases,
                require_evidence=require_evidence)
    if aliases:
        room["mask_key"] = secrets.token_hex(16)    # chair-only; never leaves the DB row
    return room


def _expire(room, now):
    """Lazy, terminal expiry. Unanswered remaining seats are recorded as interrupted."""
    phase = room["phase"]
    if phase not in OPEN or now < room["deadline"]:
        return []
    room["interrupted"] = phase
    missing = [s for s in active(room) if phase in ROUNDS and s not in room["rounds"][phase]]
    for seat in missing:
        room["left"][seat] = dict(status="interrupted", phase=phase)
    _end(room, "expired", "deadline")
    return [(phase, seat, None, "interrupted") for seat in missing] or [(phase, None, None, "expired")]


def check(db, event, *, clock=time.time):
    """Read-only dry-run validation of one chair command. Returns True if it would mutate state."""
    if not isinstance(event, dict):
        raise ValueError("expected object")
    meeting = identifier(event.get("meeting"))
    source = event.get("source")
    if source is not None and (not isinstance(source, str) or not SOURCE.fullmatch(source)):
        raise ValueError("expected source event id")
    if not os.path.exists(db):
        raise ValueError("meeting not found")
    with closing(sqlite3.connect(db)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables - {TABLE, LOG}:
            raise ValueError("use an isolated rehearsal database")
        if TABLE not in tables:
            raise ValueError("meeting not found")
        row = conn.execute(f"SELECT body FROM {TABLE} WHERE id=?", (meeting,)).fetchone()
    if not row:
        raise ValueError("meeting not found")
    room = _upgrade(json.loads(row[0]))
    _expire(room, int(clock()))
    if set(event) == {"meeting"}:
        return False
    ended = room["phase"] if room["phase"] in TERMINAL else None
    trial = copy.deepcopy(room)
    try:
        rows = apply(trial, event)
        if ended and any(r[3] not in ("settle", "release") for r in rows):
            raise ValueError("meeting ended")
    except (ValueError, KeyError, TypeError) as exc:
        err = exc if isinstance(exc, ValueError) else ValueError("malformed command")
        if ended and "settle" not in event and "release" not in event:
            err = ValueError(f"{ended}, input rejected")
        raise err from None
    return bool(rows)


def step(db, event, *, clock=time.time):
    """Run one chair command atomically. A rejected command still commits a due expiry."""
    if not isinstance(event, dict):
        raise ValueError("expected object")
    meeting = identifier(event.get("meeting"))
    source = event.get("source")
    if source is not None and (not isinstance(source, str) or not SOURCE.fullmatch(source)):
        raise ValueError("expected source event id")
    try:  # owner-only file, independent of the caller's umask (journals inherit the mode)
        os.close(os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass
    error = None
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables - {TABLE, LOG}:
            raise ValueError("use an isolated rehearsal database")
        conn.execute(f"CREATE TABLE IF NOT EXISTS {TABLE} (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        conn.execute(f"CREATE TABLE IF NOT EXISTS {LOG} (at INTEGER NOT NULL, meeting TEXT NOT NULL, "
                     "phase TEXT, seat TEXT, ref TEXT, kind TEXT NOT NULL, source_event_id TEXT)")
        for op in ("UPDATE", "DELETE"):
            conn.execute(f"CREATE TRIGGER IF NOT EXISTS {LOG}_no_{op.lower()} BEFORE {op} ON {LOG} "
                         "BEGIN SELECT RAISE(ABORT, 'append-only'); END")
        # INSERT OR REPLACE on an existing rowid deletes without firing DELETE triggers
        # (recursive_triggers is off by default), so refuse any insert onto a used rowid.
        # In BEFORE INSERT an auto-assigned rowid reads as -1, so the check only covers
        # positive rowids; rows at rowid <= 0 are refused after insert (which also undoes a
        # REPLACE onto one), so a planted row at -1 cannot block later normal appends.
        conn.execute(f"DROP TRIGGER IF EXISTS {LOG}_no_replace")   # v1 body matched rowid -1
        conn.execute(f"CREATE TRIGGER IF NOT EXISTS {LOG}_no_replace_v2 BEFORE INSERT ON {LOG} "
                     f"WHEN NEW.rowid > 0 AND EXISTS (SELECT 1 FROM {LOG} WHERE rowid = NEW.rowid) "
                     "BEGIN SELECT RAISE(ABORT, 'append-only'); END")
        conn.execute(f"CREATE TRIGGER IF NOT EXISTS {LOG}_no_nonpositive AFTER INSERT ON {LOG} "
                     "WHEN NEW.rowid <= 0 BEGIN SELECT RAISE(ABORT, 'append-only'); END")
        row = conn.execute(f"SELECT body FROM {TABLE} WHERE id=?", (meeting,)).fetchone()
        now = int(clock())
        if "seats" in event:
            if row:
                raise ValueError("meeting already exists")
            room = _create(event, meeting, now)
            audit = [("initial", None, None, "create")]
        else:
            if not row:
                raise ValueError("meeting not found")
            room = _upgrade(json.loads(row[0]))
            audit = _expire(room, now)
            if set(event) != {"meeting"}:
                ended = room["phase"] if room["phase"] in TERMINAL else None
                trial = copy.deepcopy(room)
                try:
                    rows = apply(trial, event)
                    if ended and any(r[3] not in ("settle", "release") for r in rows):
                        raise ValueError("meeting ended")
                    room, audit = trial, audit + rows
                except (ValueError, KeyError, TypeError) as exc:
                    error = exc if isinstance(exc, ValueError) else ValueError("malformed command")
                    if ended and "settle" not in event and "release" not in event:
                        error = ValueError(f"{ended}, input rejected")
        result = view(room)   # before committing: a view failure must not follow a commit
        conn.execute(f"INSERT INTO {TABLE} VALUES (?,?) "
                     "ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                     (meeting, json.dumps(room, sort_keys=True)))
        conn.executemany(f"INSERT INTO {LOG} VALUES (?,?,?,?,?,?,?)",
                         [(now, meeting, *r, source) for r in audit])
    if error:
        raise error
    return result


def recorded(db, meeting, phase, seat, ref):
    """Read-only: is `ref` the answer stored for (meeting, phase, seat)? Used to keep bodies of
    answers that a failing call may nevertheless have registered."""
    with closing(sqlite3.connect(db)) as conn:
        row = conn.execute(f"SELECT body FROM {TABLE} WHERE id=?", (identifier(meeting),)).fetchone()
    if not row:
        return False
    entry = json.loads(row[0])["rounds"].get(phase, {}).get(seat)
    return bool(entry) and entry.get("ref") == ref


def audit_log(db, meeting):
    """Chair-only read of the append-only audit rows for one meeting, oldest first."""
    with closing(sqlite3.connect(db)) as conn:
        rows = conn.execute(f"SELECT at, meeting, phase, seat, ref, kind, source_event_id FROM {LOG} "
                            "WHERE meeting=? ORDER BY rowid", (identifier(meeting),)).fetchall()
    keys = ("at", "meeting", "phase", "seat", "ref", "kind", "source_event_id")
    return [dict(zip(keys, r)) for r in rows]


@contextmanager
def chair_lock(db):
    """Single chair process per DB: non-blocking flock on `<db>.lock`."""
    fd = os.open(db + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a+b") as lock:
        if not _try_lock(lock):
            raise BlockingIOError("chair already running for this database")
        yield


def demo():
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as directory:
        db = directory + "/demo.db"
        base = dict(meeting="demo", packet="fixture-v1")
        seats = ["alpha", "beta", "gamma"]
        yield step(db, dict(base, seats=seats, seconds=300))
        for phase in ROUNDS:
            for i, seat in enumerate(seats):
                event = dict(base, phase=phase, seat=seat, ref=f"{phase}-{seat}")
                if phase == "challenge":
                    event["reply_to"] = seats[i - 1]
                if phase == "final":
                    event["decision"] = ("keep", "revise", "defer")[i]
                yield step(db, event)


def demo_staged():
    """Two-stage default: blind initial, chair gate, async close without waking seats again."""
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as directory:
        db = directory + "/demo.db"
        base = dict(meeting="demo", packet="fixture-v1")
        seats = ["alpha", "beta", "gamma"]
        yield step(db, dict(base, seats=seats, seconds=300, gate=True, required=["alpha"],
                            budget=dict(max_calls=4, max_input_tokens=9000, max_output_tokens=2000)))
        for seat in seats:
            call = dict(seat=seat, phase="initial", input_tokens=2000, output_tokens=500)
            held = step(db, dict(meeting="demo", reserve=call))["budget"]["open"]
            rid = next(r["reservation"] for r in held if r["seat"] == seat)
            step(db, dict(meeting="demo", settle=dict(call, input_tokens=1800, output_tokens=420,
                                                      reservation=rid)))
            yield step(db, dict(base, phase="initial", seat=seat, ref=f"initial-{seat}"))
        yield step(db, dict(meeting="demo", verdict="async_close", reason="agree-no-counterexample"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--demo-staged", action="store_true")
    mode.add_argument("--db")
    parser.add_argument("event", nargs="?", help="one JSON command with opaque refs only")
    args = parser.parse_args()
    if bool(args.db) != (args.event is not None):
        parser.error("use --demo, --demo-staged or --db PATH EVENT")
    try:
        runs = demo() if args.demo else demo_staged() if args.demo_staged else [
            step(args.db, json.loads(args.event))]
        for result in runs:
            print(json.dumps(result, sort_keys=True))
    except (ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        parser.error(str(exc))
