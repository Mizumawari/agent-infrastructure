"""Deterministic Simulation Testing (DST) + Hurst-correlated burst fault harness.

Stdlib-only, deterministic-seed fault injector for exercising real `Store` and
`inbox.Journal` transitions under:
- i.i.d. Bernoulli faults (H ~= 0.5) vs Markov/Pareto correlated burst outages (H > 0.7)
- Gray failures: read timeouts / IncompleteRead, crash-after-destination-write,
  dropped ACK responses after server commit, duplicate publishes, and clock advance
  across signal TTL boundaries.
"""
from __future__ import annotations

import http.client
import math
import random
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable

from agentinfra.inbox import inbox
from agentinfra.store import ADMIN, Conflict, Principal, Store


class VirtualClock:
    """Deterministic virtual clock with safe monkeypatch of `time.time`."""

    def __init__(self, start: float = 1_760_000_000.0):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        if seconds < 0:
            raise ValueError("VirtualClock.advance requires non-negative seconds")
        self.now += float(seconds)
        return self.now

    @contextmanager
    def patched(self):
        orig_time = time.time
        time.time = self
        try:
            yield self
        finally:
            time.time = orig_time


def generate_fault_series(
    n: int,
    *,
    mode: str,
    target_rate: float = 0.25,
    seed: int = 20261225,
    mean_burst: float = 12.0,
) -> list[int]:
    """Generate a binary fault stream (0=healthy, 1=fault).

    - ``iid``: independent Bernoulli(target_rate), theoretical Hurst H = 0.50.
    - ``hurst_burst``: 2-state Markov burst process with persistent outage regimes
      calibrated to the same marginal fault rate ``target_rate``, producing long
      consecutive outage streaks and elevated R/S Hurst exponent (H > 0.70).
    """
    if n < 20:
        raise ValueError("n must be >= 20")
    if not 0.0 < target_rate < 1.0:
        raise ValueError("target_rate must be in (0, 1)")
    rng = random.Random(seed)
    if mode == "iid":
        return [1 if rng.random() < target_rate else 0 for _ in range(n)]
    if mode == "hurst_burst":
        # Stationary probability pi_1 = p01 / (p01 + p10) = target_rate,
        # expected outage duration = 1 / p10 = mean_burst.
        p10 = min(0.5, 1.0 / max(2.0, mean_burst))
        p01 = p10 * (target_rate / (1.0 - target_rate))
        state = 1 if rng.random() < target_rate else 0
        out: list[int] = []
        for _ in range(n):
            out.append(state)
            if state == 1:
                if rng.random() < p10:
                    state = 0
            else:
                if rng.random() < p01:
                    state = 1
        return out
    raise ValueError(f"unknown fault mode: {mode}")


def max_consecutive_ones(series: list[int]) -> int:
    best = cur = 0
    for v in series:
        if v:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def estimate_hurst_rs(series: list[int | float]) -> float:
    """Estimate empirical Hurst exponent via classic Rescaled Range (R/S) analysis."""
    n = len(series)
    if n < 64:
        raise ValueError("series length must be >= 64 for R/S estimation")
    vals = [float(x) for x in series]
    # Use dyadic block sizes from 8 up to n // 4
    sizes: list[int] = []
    w = 8
    while w <= n // 4:
        sizes.append(w)
        w *= 2
    if len(sizes) < 3:
        raise ValueError("not enough scales for R/S regression")

    xs: list[float] = []
    ys: list[float] = []
    for size in sizes:
        n_blocks = n // size
        rs_vals: list[float] = []
        for b in range(n_blocks):
            seg = vals[b * size:(b + 1) * size]
            mean = sum(seg) / size
            var = sum((v - mean) ** 2 for v in seg) / size
            if var <= 1e-12:
                continue
            std = math.sqrt(var)
            cum = 0.0
            lo = 0.0
            hi = 0.0
            for v in seg:
                cum += v - mean
                if cum < lo:
                    lo = cum
                if cum > hi:
                    hi = cum
            rs = (hi - lo) / std
            if rs > 0.0:
                rs_vals.append(rs)
        if rs_vals:
            xs.append(math.log(size))
            ys.append(math.log(sum(rs_vals) / len(rs_vals)))

    if len(xs) < 2:
        return 0.5
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    return 0.5 if den <= 0.0 else num / den


class FaultyStoreClient:
    """In-process adapter from `inbox.Journal` to real `Store` with deterministic gray faults."""

    def __init__(
        self,
        store: Store,
        principal: Principal,
        fault_stream: list[int],
        rng: random.Random,
    ):
        self.store = store
        self.principal = principal
        self.fault_stream = fault_stream
        self.rng = rng
        self.tick = 0
        self.read_faults = 0
        self.ack_drop_after_commit = 0
        self.in_recovery = False

    def _is_faulty(self) -> bool:
        if self.in_recovery or not self.fault_stream:
            return False
        v = self.fault_stream[self.tick % len(self.fault_stream)]
        self.tick += 1
        return bool(v)

    def signals(self, *, after=0, wait=0, limit=100, consumer=None):
        if self._is_faulty():
            self.read_faults += 1
            if self.rng.random() < 0.5:
                raise TimeoutError("injected read timeout")
            raise http.client.IncompleteRead(b"partial")
        return self.store.signals({"after": after, "limit": limit, "consumer": consumer}, p=self.principal)

    def ack(self, seq, *, consumer=None):
        # Gray failure: server commits ACK, then network drops the reply.
        if self._is_faulty():
            self.ack_drop_after_commit += 1
            self.store.ack({"seq": seq, "consumer": consumer}, p=self.principal)
            raise ConnectionError("injected ACK response drop after server commit")
        return self.store.ack({"seq": seq, "consumer": consumer}, p=self.principal)


@dataclass
class SimulationSummary:
    mode: str
    seed: int
    published: int
    duplicate_publishes: int
    conflict_rejected: int
    delivered_unique: int
    max_deliver_writes_per_event: int
    crash_after_write_count: int
    read_faults: int
    ack_drop_after_commit: int
    expired_before_delivery: int
    final_received: int
    final_acked: int
    final_pending: int
    final_gaps: int
    max_outage_streak: int
    hurst_rs: float
    invariant_violations: list[str] = field(default_factory=list)


def run_inbox_dst_simulation(
    tmp_dir,
    *,
    mode: str = "hurst_burst",
    seed: int = 20261225,
    steps: int = 120,
    target_rate: float = 0.25,
    mean_burst: float = 12.0,
    signal_ttl_s: int = 180,
    step_dt_s: float = 10.0,
) -> SimulationSummary:
    """Run an end-to-end deterministic simulation against real `Store` and `inbox.Journal`."""
    rng = random.Random(seed)
    faults = generate_fault_series(
        max(steps * 4, 512),
        mode=mode,
        target_rate=target_rate,
        seed=seed + 101,
        mean_burst=mean_burst,
    )
    hurst = estimate_hurst_rs(faults)
    max_streak = max_consecutive_ones(faults)

    clock = VirtualClock(start=1_760_000_000.0)
    violations: list[str] = []
    dest_receipts: dict[str, str] = {}
    dest_writes: dict[str, int] = {}
    crash_after_write = 0
    duplicate_publishes = 0
    conflict_rejected = 0
    published_ids: list[str] = []

    pub_principal = Principal("pub-a", frozenset({"signal"}), None)
    sub_principal = Principal("worker-a", frozenset({"subscribe"}), None)

    with clock.patched():
        store = Store(f"{tmp_dir}/hub_{mode}_{seed}.db")
        store.signal_rate = (10_000, 60)  # isolate delivery/fault invariants from rate limit
        client = FaultyStoreClient(store, sub_principal, faults, rng)

        def lookup(event_id: str) -> str | None:
            return dest_receipts.get(event_id)

        def deliver(item: dict) -> str | None:
            nonlocal crash_after_write
            eid = item["event_id"]
            if eid in dest_receipts:
                # Destination is put-if-absent; should have been caught by lookup() first.
                violations.append(f"deliver called after receipt already exists for {eid}")
                return dest_receipts[eid]
            # Simulate gray failure: write succeeds at destination, then worker crashes
            # before returning the receipt to Journal.finish().
            receipt = f"rcpt:{eid}"
            dest_receipts[eid] = receipt
            dest_writes[eid] = dest_writes.get(eid, 0) + 1
            if not client.in_recovery and rng.random() < 0.20:
                crash_after_write += 1
                raise RuntimeError("injected crash after destination write")
            return receipt

        prev_acked = 0
        journal_path = f"{tmp_dir}/inbox_{mode}_{seed}.db"
        with inbox(journal_path, "signals", consumer="worker-a") as j:
            for step in range(steps):
                clock.advance(step_dt_s)
                # Publish a new event on ~60% of steps
                if rng.random() < 0.60:
                    eid = f"evt-{seed}-{step:04d}"
                    payload = {
                        "event_id": eid,
                        "type": "note.posted",
                        "from": "pub-a",
                        "to": "worker-a",
                        "ref": f"dst://artifact/{eid}",
                        "ttl_s": signal_ttl_s,
                    }
                    res = store.publish(payload, p=pub_principal)
                    if res["duplicate"]:
                        violations.append(f"unexpected duplicate on first publish {eid}")
                    published_ids.append(eid)

                    # Occasionally replay identical publish (must be idempotent)
                    if rng.random() < 0.25:
                        dup = store.publish(payload, p=pub_principal)
                        if not dup["duplicate"] or dup["seq"] != res["seq"]:
                            violations.append(f"idempotent replay failed for {eid}")
                        duplicate_publishes += 1

                    # Occasionally attempt mutated-content reuse (must fail closed with Conflict)
                    if rng.random() < 0.10:
                        mutated = dict(payload, ref=f"dst://mutated/{eid}")
                        try:
                            store.publish(mutated, p=pub_principal)
                            violations.append(f"mutated event_id reuse not rejected for {eid}")
                        except Conflict:
                            conflict_rejected += 1

                # Consumer wake + flush_ack under injected faults
                try:
                    j.on_wake(client, lookup, deliver, limit=25)
                except (TimeoutError, ConnectionError, http.client.IncompleteRead, RuntimeError):
                    pass

                try:
                    j.flush_ack(client)
                except ConnectionError:
                    pass

                # Step-level invariants
                rec, acked = j.positions()
                if acked < prev_acked:
                    violations.append(f"step {step}: acked regressed {acked} < {prev_acked}")
                if acked > rec:
                    violations.append(f"step {step}: acked {acked} > received {rec}")
                if acked > j.ack_target():
                    violations.append(f"step {step}: acked {acked} > ack_target {j.ack_target()}")
                prev_acked = acked

            # Recovery phase: faults heal; drain all remaining non-expired items and reconcile expired ones.
            client.in_recovery = True
            for _ in range(10):
                j.on_wake(client, lookup, deliver, limit=100)
                # Explicitly resolve any items that expired during a long correlated outage
                expired_pending = [
                    it for it in j.pending() if it["expires_at"] <= clock.now and it["event_id"] not in dest_receipts
                ]
                for it in expired_pending:
                    j.finish(it["event_id"], "no_action", f"expired:{it['event_id']}")
                for first, last in j.gaps():
                    j.reconcile(first, last, f"dst-reconcile:{first}-{last}")
                j.flush_ack(client)
                rec, acked = j.positions()
                if acked == rec and not j.pending() and not j.gaps():
                    break

            final_received, final_acked = j.positions()
            final_pending = len(j.pending())
            final_gaps = len(j.gaps())
            if final_acked != final_received or final_pending != 0 or final_gaps != 0:
                violations.append(
                    f"failed to converge after recovery: rec={final_received} ack={final_acked} "
                    f"pending={final_pending} gaps={final_gaps}"
                )

    max_writes = max(dest_writes.values(), default=0)
    if max_writes > 1:
        violations.append(f"at-most-once delivery violated: max_writes={max_writes}")

    expired_count = len(published_ids) - len(dest_receipts)
    return SimulationSummary(
        mode=mode,
        seed=seed,
        published=len(published_ids),
        duplicate_publishes=duplicate_publishes,
        conflict_rejected=conflict_rejected,
        delivered_unique=len(dest_receipts),
        max_deliver_writes_per_event=max_writes,
        crash_after_write_count=crash_after_write,
        read_faults=client.read_faults,
        ack_drop_after_commit=client.ack_drop_after_commit,
        expired_before_delivery=expired_count,
        final_received=final_received,
        final_acked=final_acked,
        final_pending=final_pending,
        final_gaps=final_gaps,
        max_outage_streak=max_streak,
        hurst_rs=round(hurst, 4),
        invariant_violations=violations,
    )
