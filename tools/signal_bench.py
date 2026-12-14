"""Local benchmark for the signal layer: publish -> long-poll delivery latency and publish throughput.

Starts a throw-away server (temporary SQLite, loopback, random port) and measures
over real HTTP, so it includes the HTTP handler, SQLite and the long-poll loop.
Sized for the intended load (single-digit seats, low frequency). It measures; it
does not say where the time goes: the printed per-stage numbers are for that.

  python3 tools/signal_bench.py [--seats 4] [--events 100] [--interval 0.05] [--burst 300]
"""
import argparse
import json
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agentinfra.client import Client  # noqa: E402
from agentinfra.server import Server  # noqa: E402
from agentinfra.store import Store  # noqa: E402


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]


def summarize(ms):
    return {"n": len(ms), "p50_ms": round(pct(ms, 0.5), 1), "p95_ms": round(pct(ms, 0.95), 1),
            "max_ms": round(max(ms), 1), "mean_ms": round(statistics.fmean(ms), 1)} if ms else {"n": 0}


def latency(url, store, seats, events, interval):
    """One publisher, `seats` subscribers each long-polling; every event is addressed to every seat."""
    names = [f"bench-s{i}" for i in range(seats)]
    subs = [Client(url, store.create_token(n, ["subscribe"]), timeout=15) for n in names]
    pub = Client(url, store.create_token("bench-pub", ["signal"]))
    sent, got, stop = {}, [], threading.Event()
    lock = threading.Lock()

    def listen(c):
        after = 0
        while not stop.is_set():
            r = c.signals(after=after, wait=2)
            now = time.perf_counter()
            for s in r["signals"]:
                with lock:
                    if s["event_id"] in sent:
                        got.append((now - sent[s["event_id"]]) * 1000)
            after = r["next_after"]

    threads = [threading.Thread(target=listen, args=(c,), daemon=True) for c in subs]
    for t in threads:
        t.start()
    time.sleep(0.5)  # let every poller park
    for i in range(events):
        eid = f"lat-{i}"
        with lock:
            sent[eid] = time.perf_counter()
        pub.publish(eid, "note.posted", "bench", to=names)
        time.sleep(interval)
    deadline = time.time() + 5
    while len(got) < events * seats and time.time() < deadline:
        time.sleep(0.05)
    stop.set()
    return {"seats": seats, "expected": events * seats, **summarize(got)}


def throughput(url, store, burst, workers):
    pub_tokens = [store.create_token(f"bench-t{i}", ["signal"]) for i in range(workers)]
    done = [0] * workers
    per = burst // workers

    def run(i):
        c = Client(url, pub_tokens[i])
        for j in range(per):
            c.publish(f"thr-{i}-{j}", "note.posted", "bench", to="bench-sink")
            done[i] += 1

    t0 = time.perf_counter()
    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    dt = time.perf_counter() - t0
    return {"workers": workers, "published": sum(done), "seconds": round(dt, 2), "per_s": round(sum(done) / dt, 1)}


def direct(store, burst):
    """Store.publish without HTTP: separates SQLite/validation cost from the transport."""
    from agentinfra.store import Principal
    p = Principal("bench-d", frozenset({"signal"}), None)
    t0 = time.perf_counter()
    for j in range(burst):
        store.publish({"event_id": f"dir-{j}", "type": "note.posted", "ref": "bench", "to": "bench-sink"}, p)
    dt = time.perf_counter() - t0
    return {"published": burst, "seconds": round(dt, 2), "per_s": round(burst / dt, 1)}


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--seats", type=int, default=4)
    a.add_argument("--events", type=int, default=100)
    a.add_argument("--interval", type=float, default=0.05, help="seconds between publishes in the latency run")
    a.add_argument("--burst", type=int, default=300)
    a.add_argument("--workers", type=int, default=4)
    a.add_argument("--concurrency", type=int, default=16, help="server max_concurrency (long-poll slots = /4)")
    a = a.parse_args()
    if a.seats > max(1, a.concurrency // 4):
        sys.exit(f"--seats {a.seats} exceeds long-poll slots ({a.concurrency // 4}); raise --concurrency")
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "bench.db")
        store.signal_rate = (10 ** 9, 60)  # the per-seat rate limit would otherwise measure the limiter
        server = Server(("127.0.0.1", 0), store, "bench-admin", max_concurrency=a.concurrency, access_log=False)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            out = {"latency": latency(url, store, a.seats, a.events, a.interval),
                   "publish_http": throughput(url, store, a.burst, a.workers),
                   "publish_direct": direct(store, a.burst),
                   "note": "loopback, single process; latency includes the server's 0.2 s long-poll recheck"}
        finally:
            server.shutdown()
            server.server_close()
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
