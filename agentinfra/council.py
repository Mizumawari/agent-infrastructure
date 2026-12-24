"""Offline deliberation rehearsal. Trusted chair only. No network or execution."""
import argparse
from contextlib import closing
import json
import os
import re
import sqlite3
import time

ROUNDS = ("initial", "challenge", "final")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")


def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("expected opaque identifier")
    return value


def view(room):
    phase = room["phase"]
    visible = {key: rows for key, rows in room["rounds"].items()
               if len(rows) == len(room["seats"])}
    pending = [s for s in room["seats"] if s not in room["rounds"].get(room.get("interrupted", phase), {})]
    return dict(meeting=room["meeting"], packet=room["packet"], phase=phase,
                deadline=room["deadline"], seats=room["seats"], published=visible,
                pending=[] if phase == "closed" else pending,
                interrupted=room.get("interrupted"))


def apply(room, event):
    """One durable slot per (meeting, phase, seat). Never overwrite a receipt."""
    phase = event["phase"]
    seat = identifier(event["seat"])
    if phase not in ROUNDS or seat not in room["seats"]:
        raise ValueError("unknown round or participant")
    if event["packet"] != room["packet"]:
        raise ValueError("wrong input version")
    entry = {"ref": identifier(event["ref"])}
    if phase == "challenge":
        target = identifier(event["reply_to"])
        if target not in room["seats"] or target == seat:
            raise ValueError("expected another initial respondent")
        entry["reply_to"] = target
    elif phase == "final":
        if event["decision"] not in ("keep", "revise", "withdraw", "defer"):
            raise ValueError("unknown disposition")
        entry["decision"] = event["decision"]
    if set(event) != {"meeting", "packet", "phase", "seat", *entry}:
        raise ValueError("unexpected fields")
    previous = room["rounds"].get(phase, {}).get(seat)
    if previous == entry:
        return
    if previous or phase != room["phase"]:
        raise ValueError("conflicting submission or inactive phase")
    if any(item["ref"] == entry["ref"] for group in room["rounds"].values()
           for item in group.values()):
        raise ValueError("receipt already used")
    rows = room["rounds"][phase]
    rows[seat] = entry
    if len(rows) == len(room["seats"]):
        room["phase"] = (*ROUNDS, "closed")[ROUNDS.index(phase) + 1]
        if room["phase"] != "closed":
            room["rounds"][room["phase"]] = {}


def recorded(room, event):
    """True when event repeats a receipt stored before expiry (idempotent retry, not new input)."""
    stored = room["rounds"].get(event.get("phase"), {}).get(event.get("seat"))
    rest = {k: v for k, v in event.items() if k not in ("meeting", "packet", "phase", "seat")}
    return stored is not None and event.get("packet") == room["packet"] and stored == rest


def step(db, event, *, clock=time.time):
    """Run one chair command atomically. Expiry is lazy and terminal."""
    if not isinstance(event, dict):
        raise ValueError("expected object")
    meeting = identifier(event["meeting"])
    try:  # owner-only file, independent of the caller's umask (journals inherit the mode)
        os.close(os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables - {"council_shadow_v1"}:
            raise ValueError("use an isolated rehearsal database")
        conn.execute("CREATE TABLE IF NOT EXISTS council_shadow_v1 "
                     "(id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        row = conn.execute("SELECT body FROM council_shadow_v1 WHERE id=?", (meeting,)).fetchone()
        now = int(clock())
        if set(event) == {"meeting", "packet", "seats", "seconds"}:
            seats = event["seats"]
            seconds = event["seconds"]
            if row:
                raise ValueError("meeting already exists")
            if not isinstance(seats, list) or not 2 <= len(seats) <= 5 or len(
                    {identifier(s) for s in seats}) != len(seats):
                raise ValueError("expected 2-5 distinct seats")
            if type(seconds) is not int or not 1 <= seconds <= 1800:
                raise ValueError("seconds outside 1..1800")
            room = dict(meeting=meeting, seats=seats, packet=identifier(event["packet"]),
                        deadline=now + seconds, phase="initial", rounds={"initial": {}})
        else:
            if not row:
                raise ValueError("meeting not found")
            room = json.loads(row[0])
            if room["phase"] in ROUNDS and now >= room["deadline"]:
                room["interrupted"] = room["phase"]
                room["phase"] = "expired"
            if set(event) != {"meeting"} and room["phase"] != "expired":
                apply(room, event)
        conn.execute("INSERT INTO council_shadow_v1 VALUES (?,?) "
                     "ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                     (meeting, json.dumps(room, sort_keys=True)))
    if room["phase"] == "expired" and len(event) > 1 and not recorded(room, event):
        raise ValueError("expired, input rejected")
    return view(room)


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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--db")
    parser.add_argument("event", nargs="?", help="one JSON command with opaque refs only")
    args = parser.parse_args()
    if bool(args.db) != (args.event is not None):
        parser.error("use --demo or --db PATH EVENT")
    try:
        for result in demo() if args.demo else [step(args.db, json.loads(args.event))]:
            print(json.dumps(result, sort_keys=True))
    except (ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        parser.error(str(exc))
