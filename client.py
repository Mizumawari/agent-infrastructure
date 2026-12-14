"""Command-line client. Uses INFRA_URL (default http://127.0.0.1:8765) and INFRA_TOKEN."""
import argparse
import json
import random
import socket
import time

from agentinfra.client import APIError, Client, consume_signals, host_metrics, probe_file, probe_url


def out(data):
    print(json.dumps(data, ensure_ascii=False), flush=True)


def heartbeat(c, a):
    failures = 0
    while True:
        ok, why = True, None
        if a.probe_file:
            ok, why = probe_file(a.probe_file, a.probe_max_age, a.probe_field)
        if ok and a.probe_url:
            ok, why = probe_url(a.probe_url)
        try:
            if ok:
                metrics = host_metrics() if a.kind == "host" else {}
                if why:
                    metrics["probe"] = why
                out(c.heartbeat(a.id, socket.gethostname(), a.kind, a.ttl, metrics))
            else:
                out({"skipped": a.id, "probe": why})  # let the service go stale on purpose
            failures = 0
        except Exception as e:  # noqa: BLE001
            if not a.loop:
                raise
            failures += 1
            out({"error": type(e).__name__, "failures": failures})
        if not a.loop:
            return
        delay = a.interval if failures == 0 else min(a.ttl / 2, a.interval * 2 ** min(failures, 4))
        time.sleep(delay * random.uniform(0.9, 1.1))


def events(c, a):
    after = a.after
    while True:
        page = c.events(after, a.limit)
        for e in page["events"]:
            out(e)
        after = page["next_after"]
        if not a.follow:
            return
        if not page["events"]:
            time.sleep(a.poll)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="action", required=True)

    h = sub.add_parser("heartbeat")
    h.add_argument("--id", default=socket.gethostname())
    h.add_argument("--kind", default="host")
    h.add_argument("--ttl", type=int, default=180)
    h.add_argument("--interval", type=float, default=60)
    h.add_argument("--loop", action="store_true")
    h.add_argument("--probe-file", help="only report fresh if this file is recent (e.g. a collector health file)")
    h.add_argument("--probe-max-age", type=float, default=180)
    h.add_argument("--probe-field", help="JSON timestamp field to age instead of mtime (e.g. last_success)")
    h.add_argument("--probe-url", help="only report fresh if this local URL answers 2xx")

    sub.add_parser("status")

    s = sub.add_parser("submit")
    s.add_argument("--id", required=True)
    s.add_argument("--kind", required=True)
    s.add_argument("--ref", required=True)
    s.add_argument("--priority", type=int, default=0)
    s.add_argument("--max-attempts", type=int, default=3)

    cl = sub.add_parser("claim")
    cl.add_argument("--worker", required=True)
    cl.add_argument("--kind", required=True)
    cl.add_argument("--seconds", type=int, default=300)
    cl.add_argument("--id", help="claim only this queued job (same kind)")

    for name in ("renew", "finish"):
        x = sub.add_parser(name)
        x.add_argument("--id", required=True)
        x.add_argument("--worker", required=True)
        x.add_argument("--lease", required=True)
        if name == "renew":
            x.add_argument("--seconds", type=int, default=300)
        else:
            x.add_argument("--status", choices=["done", "retry", "failed"], required=True)
            x.add_argument("--result", required=True)

    ca = sub.add_parser("cancel")
    ca.add_argument("--id", required=True)
    ca.add_argument("--reason", default="cancelled")

    j = sub.add_parser("job")
    j.add_argument("id")
    j.add_argument("--events", action="store_true")

    js = sub.add_parser("jobs")
    js.add_argument("--status")
    js.add_argument("--kind")
    js.add_argument("--limit", type=int, default=100)

    ev = sub.add_parser("events")
    ev.add_argument("--after", type=int, default=0)
    ev.add_argument("--limit", type=int, default=100)
    ev.add_argument("--follow", action="store_true")
    ev.add_argument("--poll", type=float, default=5)

    sg = sub.add_parser("signal", help="publish a signal (reference + hash only)")
    sg.add_argument("--event-id", required=True)
    sg.add_argument("--type", required=True)
    sg.add_argument("--ref", required=True)
    sg.add_argument("--to", action="append",
                    help="seat, topic:x or all; repeat for several seats (all must stand alone)")
    sg.add_argument("--requested-action", help="one line: what the reader should do (required for some types)")
    sg.add_argument("--context-ref", help="reference to the context (no content)")
    sg.add_argument("--deadline", help="ISO 8601 with timezone, e.g. 2026-12-15T09:00:00+09:00")
    sg.add_argument("--sha256")
    sg.add_argument("--summary")
    sg.add_argument("--caused-by")
    sg.add_argument("--ttl", type=int, help="seconds")

    sw = sub.add_parser("signals", help="long-poll signals once; prints new ones and exits (empty = no output)")
    sw.add_argument("--cursor-file", required=True, help="persists the cursor and handled event_ids")
    sw.add_argument("--wait", type=int, default=25)
    sw.add_argument("--topic")

    ak = sub.add_parser("ack", help="record the server-side ack cursor (processed up to seq)")
    ak.add_argument("--seq", type=int, required=True)
    ak.add_argument("--consumer", help="default: token name")

    sub.add_parser("cursors", help="list every consumer's ack cursor (patrol / backlog check)")

    a = p.parse_args()
    c = Client()
    try:
        if a.action == "heartbeat":
            heartbeat(c, a)
        elif a.action == "status":
            out(c.status())
        elif a.action == "submit":
            out(c.submit(a.id, a.kind, a.ref, a.priority, a.max_attempts))
        elif a.action == "claim":
            out({"job": c.claim(a.worker, a.kind, a.seconds, a.id)})
        elif a.action == "renew":
            out(c.renew(a.id, a.worker, a.lease, a.seconds))
        elif a.action == "finish":
            out(c.finish(a.id, a.worker, a.lease, a.status, a.result))
        elif a.action == "cancel":
            out(c.cancel(a.id, a.reason))
        elif a.action == "job":
            out({"id": a.id, "events": c.job_events(a.id)} if a.events else c.job(a.id))
        elif a.action == "jobs":
            out(c.jobs(a.status, a.kind, a.limit))
        elif a.action == "events":
            events(c, a)
        elif a.action == "signal":
            to = a.to[0] if a.to and len(a.to) == 1 else a.to
            out(c.publish(a.event_id, a.type, a.ref, to, a.sha256, a.summary, a.caused_by, a.ttl,
                          requested_action=a.requested_action, context_ref=a.context_ref, deadline=a.deadline))
        elif a.action == "signals":
            consume_signals(c, out, a.cursor_file, a.wait, a.topic)
        elif a.action == "ack":
            out(c.ack(a.seq, a.consumer))
        elif a.action == "cursors":
            out(c.cursors())
    except APIError as e:
        raise SystemExit(str(e))


if __name__ == "__main__":
    main()
