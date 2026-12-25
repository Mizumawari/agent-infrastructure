"""Deterministic Simulation Testing (DST) + correlated burst fault harness.

Stdlib-only, deterministic-seed fault injector for exercising real `Store` and
`inbox.Journal` transitions under:
- i.i.d. Bernoulli faults vs 2-state Markov correlated burst outages
- Gray failures: read timeouts / IncompleteRead, crash-after-destination-write,
  dropped ACK responses after server commit, duplicate publishes, and clock advance
  across signal TTL boundaries.
"""
from __future__ import annotations

import http.client
import math
import numbers
import random
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

from agentinfra.inbox import inbox
from agentinfra.store import Conflict, Principal, Store


class InjectedCrashAfterWrite(Exception):
    """Dedicated fault-injection exception so unexpected RuntimeErrors are never swallowed."""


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

    - ``iid``: independent Bernoulli(target_rate).
    - ``correlated_burst``: 2-state Markov correlated burst process with persistent
      outage regimes calibrated to the same stationary marginal rate ``target_rate``.
    """
    if n < 20:
        raise ValueError("n must be >= 20")
    if not 0.0 < target_rate < 1.0:
        raise ValueError("target_rate must be in (0, 1)")
    rng = random.Random(seed)
    if mode == "iid":
        return [1 if rng.random() < target_rate else 0 for _ in range(n)]
    if mode == "correlated_burst":
        if isinstance(mean_burst, bool) or not isinstance(mean_burst, numbers.Real):
            raise ValueError(f"mean_burst must be a finite real number > 0, got {mean_burst!r}")
        try:
            mean_burst_f = float(mean_burst)
        except OverflowError:
            raise ValueError(f"mean_burst must be a finite real number > 0, got {mean_burst!r}") from None
        if not math.isfinite(mean_burst_f) or mean_burst_f <= 0:
            raise ValueError(f"mean_burst must be a finite real number > 0, got {mean_burst!r}")
        p10 = min(0.5, 1.0 / max(2.0, mean_burst_f))
        p01 = p10 * (target_rate / (1.0 - target_rate))
        # Stationary rate p01/(p01+p10) cannot reach target_rate when p01 would exceed 1;
        # silently clamping would miscalibrate the marginal fault rate. Compare on the
        # target_rate side: for large mean_burst, p01-1 at the exact boundary is ~1e-11
        # of float noise, so a fixed tolerance on p01 would reject feasible boundaries.
        cap = 1.0 / (1.0 + p10)
        if target_rate > cap + max(1e-15, 1e-12 * (1.0 - cap)):
            raise ValueError(
                f"infeasible correlated_burst calibration: target_rate={target_rate}, "
                f"mean_burst={mean_burst} needs p01={p01:.17g} > 1; "
                f"feasible only for target_rate <= 1/(1+p10) = {cap:.17g} (p10={p10:.17g})"
            )
        p01 = min(p01, 1.0)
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


def lag1_autocorr(series: list[int | float]) -> float:
    """Empirical lag-1 autocorrelation of a fault sequence."""
    n = len(series)
    if n < 4:
        return 0.0
    xs = [float(v) for v in series[:-1]]
    ys = [float(v) for v in series[1:]]
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    sxx = sum((a - mx) ** 2 for a in xs)
    syy = sum((b - my) ** 2 for b in ys)
    if sxx <= 1e-12 or syy <= 1e-12:
        return 0.0
    return sum((a - mx) * (b - my) for a, b in zip(xs, ys)) / math.sqrt(sxx * syy)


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
        self.consumed_faults: list[int] = []
        self.read_faults = 0
        self.ack_drop_after_commit = 0
        self.in_recovery = False
        self.on_page = lambda after, page: None

    def _is_faulty(self) -> bool:
        if self.in_recovery or not self.fault_stream:
            return False
        v = self.fault_stream[self.tick % len(self.fault_stream)]
        self.tick += 1
        self.consumed_faults.append(v)
        return bool(v)

    def signals(self, *, after=0, wait=0, limit=100, consumer=None):
        if self._is_faulty():
            self.read_faults += 1
            if self.rng.random() < 0.5:
                raise TimeoutError("injected read timeout")
            raise http.client.IncompleteRead(b"partial")
        page = self.store.signals({"after": after, "limit": limit, "consumer": consumer}, p=self.principal)
        self.on_page(after, page)
        return page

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
    store_last_seq: int
    store_cursor_seq: int
    final_pending: int
    final_gaps: int
    realized_fault_rate: float
    lag1_autocorr: float
    max_outage_streak: int
    invariant_violations: list[str] = field(default_factory=list)


def run_inbox_dst_simulation(
    tmp_dir,
    *,
    mode: str = "correlated_burst",
    seed: int = 20261225,
    steps: int = 120,
    target_rate: float = 0.25,
    mean_burst: float = 12.0,
    signal_ttl_s: int = 180,
    step_dt_s: float = 10.0,
) -> SimulationSummary:
    """Run an end-to-end deterministic simulation against real `Store` and `inbox.Journal`."""
    # Separate RNG streams so iid vs correlated_burst execute the identical publish schedule.
    pub_rng = random.Random(seed)
    fault_rng = random.Random(seed + 7919)
    faults = generate_fault_series(
        max(steps * 4, 256),
        mode=mode,
        target_rate=target_rate,
        seed=seed + 101,
        mean_burst=mean_burst,
    )

    clock = VirtualClock(start=1_760_000_000.0)
    violations: list[str] = []
    # Independent harness ground truth: seq -> (event_id, expires_at)
    published_records: dict[int, tuple[str, float]] = {}
    dest_receipts: dict[str, str] = {}
    dest_writes: dict[str, int] = {}
    # Events that Journal actually finished (not crashed before Journal.finish) or verified expired
    journal_finished_ids: set[str] = set()
    verified_expired_seqs: set[int] = set()
    crash_after_write = 0
    duplicate_publishes = 0
    conflict_rejected = 0

    pub_principal = Principal("pub-a", frozenset({"signal"}), None)
    sub_principal = Principal("worker-a", frozenset({"subscribe"}), None)

    def _independent_ack_ceiling() -> int:
        """Compute highest safe ACK seq strictly from harness records (never calling Journal.ack_target)."""
        if not published_records:
            return 0
        for seq in sorted(published_records):
            eid, _ = published_records[seq]
            if eid in journal_finished_ids or seq in verified_expired_seqs:
                continue
            # Expired or not, an event that is not yet resolved blocks a safe ACK.
            return seq - 1
        return max(published_records)

    with clock.patched():
        store = Store(f"{tmp_dir}/hub_{mode}_{seed}.db")
        store.signal_rate = (10_000, 60)  # isolate delivery/fault invariants from rate limit
        client = FaultyStoreClient(store, sub_principal, faults, fault_rng)

        def check_page(after: int, page: dict) -> None:
            # Judge loss when the cursor passes a signal, not at the end of the run, when it has expired anyway.
            got = {item["seq"] for item in page["signals"]}
            lost = [seq for seq, (_, exp) in published_records.items()
                    if after < seq <= page["next_after"] and exp > clock.now and seq not in got]
            if lost:
                violations.append(f"silent loss: cursor passed unexpired seqs {lost}")

        client.on_page = check_page

        def lookup(event_id: str) -> str | None:
            rcpt = dest_receipts.get(event_id)
            if rcpt is not None:
                journal_finished_ids.add(event_id)
            return rcpt

        def deliver(item: dict) -> str | None:
            nonlocal crash_after_write
            eid = item["event_id"]
            if eid in dest_receipts:
                violations.append(f"deliver called after receipt already exists for {eid}")
                return dest_receipts[eid]
            receipt = f"rcpt:{eid}"
            dest_receipts[eid] = receipt
            dest_writes[eid] = dest_writes.get(eid, 0) + 1
            if not client.in_recovery and fault_rng.random() < 0.20:
                crash_after_write += 1
                raise InjectedCrashAfterWrite("injected crash after destination write")
            journal_finished_ids.add(eid)
            return receipt

        prev_acked = 0
        journal_path = f"{tmp_dir}/inbox_{mode}_{seed}.db"
        with inbox(journal_path, "signals", consumer="worker-a") as j:
            for step in range(steps):
                clock.advance(step_dt_s)
                if pub_rng.random() < 0.60:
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
                    published_records[int(res["seq"])] = (eid, float(res["expires_at"]))

                    if pub_rng.random() < 0.25:
                        dup = store.publish(payload, p=pub_principal)
                        if not dup["duplicate"] or dup["seq"] != res["seq"]:
                            violations.append(f"idempotent replay failed for {eid}")
                        duplicate_publishes += 1

                    if pub_rng.random() < 0.10:
                        mutated = dict(payload, ref=f"dst://mutated/{eid}")
                        try:
                            store.publish(mutated, p=pub_principal)
                            violations.append(f"mutated event_id reuse not rejected for {eid}")
                        except Conflict:
                            conflict_rejected += 1

                # Consumer wake + flush_ack under injected faults (only catch injected/transport faults)
                try:
                    j.on_wake(client, lookup, deliver, limit=25)
                except (TimeoutError, ConnectionError, http.client.IncompleteRead, InjectedCrashAfterWrite):
                    pass

                try:
                    j.flush_ack(client)
                except ConnectionError:
                    pass

                # Independent step-level invariants
                rec, acked = j.positions()
                if acked < prev_acked:
                    violations.append(f"step {step}: acked regressed {acked} < {prev_acked}")
                if acked > rec:
                    violations.append(f"step {step}: acked {acked} > received {rec}")
                safe_ceiling = _independent_ack_ceiling()
                if acked > safe_ceiling:
                    violations.append(
                        f"step {step}: acked {acked} exceeded independent unfinished ceiling {safe_ceiling}"
                    )
                prev_acked = acked

            # Recovery phase: faults heal; drain all remaining non-expired items.
            client.in_recovery = True
            for _ in range(10):
                j.on_wake(client, lookup, deliver, limit=100)
                # Finish only items that are genuinely expired at current virtual time
                for it in j.pending():
                    if it["expires_at"] <= clock.now and it["event_id"] not in dest_receipts:
                        j.finish(it["event_id"], "no_action", f"expired:{it['event_id']}")
                        journal_finished_ids.add(it["event_id"])
                # Reconcile a gap ONLY if every published seq inside it genuinely expired
                for first, last in j.gaps():
                    unexpired_in_gap = [
                        seq for seq in range(first, last + 1)
                        if seq in published_records and published_records[seq][1] > clock.now
                    ]
                    if unexpired_in_gap:
                        violations.append(
                            f"silent loss: non-expired published seqs {unexpired_in_gap} missing in gap [{first}, {last}]"
                        )
                    else:
                        for seq in range(first, last + 1):
                            if seq in published_records:
                                verified_expired_seqs.add(seq)
                        j.reconcile(first, last, f"dst-expired-gap:{first}-{last}")
                j.flush_ack(client)
                rec, acked = j.positions()
                if acked == rec and not j.pending() and not j.gaps():
                    break

            final_received, final_acked = j.positions()
            final_pending = len(j.pending())
            final_gaps = len(j.gaps())

        # Independent Store-side reconciliation (catches empty-read and unpersisted-ACK bugs)
        cursors_info = store.cursors(p=sub_principal)
        store_last_seq = int(cursors_info["last_seq"])
        cursor_map = {c["consumer"]: int(c["seq"]) for c in cursors_info["cursors"]}
        store_cursor_seq = cursor_map.get("worker-a", 0)

        if final_received != store_last_seq:
            violations.append(f"received {final_received} != store last_seq {store_last_seq}")
        if final_acked != store_cursor_seq:
            violations.append(f"journal acked {final_acked} != store persisted cursor {store_cursor_seq}")
        if final_acked != final_received or final_pending != 0 or final_gaps != 0:
            violations.append(
                f"failed to converge after recovery: rec={final_received} ack={final_acked} "
                f"pending={final_pending} gaps={final_gaps}"
            )

        # Verify every undelivered published event genuinely expired (zero silent loss)
        verified_expired_count = 0
        for seq, (eid, exp) in published_records.items():
            if eid not in dest_receipts:
                if exp <= clock.now:
                    verified_expired_count += 1
                else:
                    violations.append(f"silent loss: non-expired event {eid} (seq={seq}) was never delivered")

    max_writes = max(dest_writes.values(), default=0)
    if max_writes > 1:
        violations.append(f"at-most-once delivery violated: max_writes={max_writes}")

    consumed = client.consumed_faults
    realized_rate = round(sum(consumed) / len(consumed), 4) if consumed else 0.0
    ac1 = round(lag1_autocorr(consumed), 4) if len(consumed) >= 4 else 0.0
    max_streak = max_consecutive_ones(consumed)

    return SimulationSummary(
        mode=mode,
        seed=seed,
        published=len(published_records),
        duplicate_publishes=duplicate_publishes,
        conflict_rejected=conflict_rejected,
        delivered_unique=len(dest_receipts),
        max_deliver_writes_per_event=max_writes,
        crash_after_write_count=crash_after_write,
        read_faults=client.read_faults,
        ack_drop_after_commit=client.ack_drop_after_commit,
        expired_before_delivery=verified_expired_count,
        final_received=final_received,
        final_acked=final_acked,
        store_last_seq=store_last_seq,
        store_cursor_seq=store_cursor_seq,
        final_pending=final_pending,
        final_gaps=final_gaps,
        realized_fault_rate=realized_rate,
        lag1_autocorr=ac1,
        max_outage_streak=max_streak,
        invariant_violations=violations,
    )
