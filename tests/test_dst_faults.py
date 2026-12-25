"""Deterministic Simulation Testing (DST) + correlated burst fault tests for Store + inbox.Journal."""
import tempfile
import unittest
from unittest import mock

from agentinfra.inbox import Journal
from agentinfra.store import Store
from tests.dst_fault_harness import (
    generate_fault_series,
    lag1_autocorr,
    max_consecutive_ones,
    run_inbox_dst_simulation,
)


class DSTFaultHarnessTests(unittest.TestCase):
    def test_correlated_burst_has_higher_autocorr_and_longer_outages_than_iid(self):
        # Same stationary marginal fault rate (~25%), contrasting i.i.d. Bernoulli vs 2-state Markov burst.
        iid_ac = []
        burst_ac = []
        iid_streaks = []
        burst_streaks = []
        for s in range(10):
            s_iid = generate_fault_series(1024, mode="iid", target_rate=0.25, seed=100 + s)
            s_burst = generate_fault_series(
                1024, mode="correlated_burst", target_rate=0.25, mean_burst=14.0, seed=100 + s
            )
            iid_ac.append(lag1_autocorr(s_iid))
            burst_ac.append(lag1_autocorr(s_burst))
            iid_streaks.append(max_consecutive_ones(s_iid))
            burst_streaks.append(max_consecutive_ones(s_burst))

        self.assertLess(sum(iid_ac) / len(iid_ac), 0.10)
        self.assertGreater(sum(burst_ac) / len(burst_ac), 0.80)
        self.assertGreater(sum(burst_streaks) / len(burst_streaks), (sum(iid_streaks) / len(iid_streaks)) * 2.5)

    def test_inbox_and_store_invariants_hold_under_correlated_burst_and_gray_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            for seed in (20261225, 20261226):
                summary = run_inbox_dst_simulation(
                    tmp,
                    mode="correlated_burst",
                    seed=seed,
                    steps=55,
                    target_rate=0.30,
                    mean_burst=14.0,
                    signal_ttl_s=180,
                    step_dt_s=10.0,
                )
                self.assertEqual(summary.invariant_violations, [], f"seed={seed}: {summary}")
                self.assertLessEqual(summary.max_deliver_writes_per_event, 1)
                self.assertGreater(summary.published, 20)
                self.assertGreater(summary.read_faults + summary.ack_drop_after_commit, 0)
                self.assertGreater(summary.crash_after_write_count, 0)
                self.assertEqual(summary.final_received, summary.store_last_seq)
                self.assertEqual(summary.final_acked, summary.store_cursor_seq)
                self.assertEqual(summary.final_acked, summary.final_received)
                self.assertEqual(summary.final_pending, 0)
                self.assertEqual(summary.final_gaps, 0)

    def test_dst_simulation_is_bit_reproducible_for_same_seed(self):
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            a = run_inbox_dst_simulation(tmp1, mode="correlated_burst", seed=4242, steps=35)
            b = run_inbox_dst_simulation(tmp2, mode="correlated_burst", seed=4242, steps=35)
            self.assertEqual(a, b)

    def test_correlated_burst_exposes_ttl_expiry_edge_case_missed_by_iid_at_same_rate(self):
        # Identical publish schedule (separate RNG streams) with short TTL (60s = 4 ticks):
        # correlated bursts keep the consumer dark longer than TTL while all safety checks hold.
        with tempfile.TemporaryDirectory() as tmp:
            iid_expired = 0
            burst_expired = 0
            for seed in (7001, 7003):
                r_iid = run_inbox_dst_simulation(
                    tmp, mode="iid", seed=seed, steps=50, target_rate=0.25, signal_ttl_s=60, step_dt_s=15.0
                )
                r_burst = run_inbox_dst_simulation(
                    tmp, mode="correlated_burst", seed=seed, steps=50, target_rate=0.25,
                    mean_burst=16.0, signal_ttl_s=60, step_dt_s=15.0
                )
                self.assertEqual(r_iid.published, r_burst.published)
                self.assertEqual(r_iid.invariant_violations, [])
                self.assertEqual(r_burst.invariant_violations, [])
                iid_expired += r_iid.expired_before_delivery
                burst_expired += r_burst.expired_before_delivery
            self.assertGreater(burst_expired, iid_expired)

    # --- Counterexamples from independent review (all 5 failed to be detected on old code b27a6c0) ---

    def test_counterexample_harness_detects_silent_drop_and_ack_bugs(self):
        orig_signals = Store.signals

        def drop_one_in_five(self_store, q, p=None):
            res = orig_signals(self_store, q, p=p) if p is not None else orig_signals(self_store, q)
            res["signals"] = [s for s in res["signals"] if s["seq"] % 5 != 0]
            return res

        def return_nothing(self_store, q, p=None):
            after = int(q.get("after", 0))
            return {"signals": [], "next_after": after}

        def skip_all_advance_cursor(self_store, q, p=None):
            res = orig_signals(self_store, q, p=p) if p is not None else orig_signals(self_store, q)
            res["signals"] = []
            return res

        def ack_without_persist(self_store, b, p=None):
            return {"consumer": b.get("consumer") or "worker-a", "seq": int(b["seq"])}

        def ack_target_returns_received(self_journal):
            return self_journal.positions()[0]

        cases = [
            ("drop_1_in_5", mock.patch.object(Store, "signals", drop_one_in_five)),
            ("return_nothing", mock.patch.object(Store, "signals", return_nothing)),
            ("skip_all_advance", mock.patch.object(Store, "signals", skip_all_advance_cursor)),
            ("ack_no_persist", mock.patch.object(Store, "ack", ack_without_persist)),
            ("ack_target_received", mock.patch.object(Journal, "ack_target", ack_target_returns_received)),
        ]
        for label, patcher in cases:
            with self.subTest(bug=label):
                with tempfile.TemporaryDirectory() as tmp, patcher:
                    res = run_inbox_dst_simulation(
                        tmp, mode="iid", seed=9901, steps=35, target_rate=0.10, signal_ttl_s=86400, step_dt_s=10.0
                    )
                    self.assertTrue(res.invariant_violations, f"harness failed to detect injected bug: {label}")

    def test_a_single_loss_is_detected_even_if_the_signal_expires_before_the_run_ends(self):
        orig_signals = Store.signals

        def drop_seq_5(self_store, q, p=None):
            res = orig_signals(self_store, q, p=p)
            res["signals"] = [s for s in res["signals"] if s["seq"] != 5]
            return res

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(Store, "signals", drop_seq_5):
            res = run_inbox_dst_simulation(tmp, mode="iid", seed=0, steps=55, signal_ttl_s=180)
        self.assertTrue(any("silent loss" in v for v in res.invariant_violations), res)


    def test_correlated_burst_rejects_infeasible_high_target_rate(self):
        # p01 = p10 * r/(1-r) > 1 cannot be realised; previously it silently under-shot
        # the target (0.99/12 -> ~0.922, 0.9/2 -> ~0.666).
        for rate, burst in ((0.99, 12.0), (0.9, 2.0)):
            with self.subTest(rate=rate, mean_burst=burst):
                with self.assertRaises(ValueError) as cm:
                    generate_fault_series(1024, mode="correlated_burst", target_rate=rate, mean_burst=burst)
                msg = str(cm.exception)
                self.assertIn("target_rate=", msg)
                self.assertIn("mean_burst=", msg)
                self.assertIn("p01=", msg)
                self.assertIn("1/(1+p10)", msg)

    def test_correlated_burst_accepts_boundary_p01_equal_one(self):
        # target_rate=0.75, mean_burst=3 -> p10=1/3, p01=1 (within float error) is feasible.
        series = generate_fault_series(4000, mode="correlated_burst", target_rate=0.75, mean_burst=3.0, seed=7)
        self.assertEqual(len(series), 4000)
        self.assertAlmostEqual(sum(series) / len(series), 0.75, delta=0.03)

    def test_correlated_burst_rejects_invalid_mean_burst(self):
        for bad in (float("nan"), float("inf"), 0, -1, True, "12"):
            with self.subTest(mean_burst=bad):
                with self.assertRaises(ValueError):
                    generate_fault_series(1024, mode="correlated_burst", target_rate=0.25, mean_burst=bad)

    def test_correlated_burst_large_mean_burst_boundary(self):
        # mean_burst=1e6 -> p10=1e-6; at target_rate=cap the float p01-1 is ~6e-11, which an
        # absolute 1e-12 tolerance on p01 wrongly rejected. Judge on the target_rate side.
        cap = 1.0 / (1.0 + 1e-6)
        series = generate_fault_series(256, mode="correlated_burst", target_rate=cap, mean_burst=1e6, seed=5)
        self.assertEqual(len(series), 256)
        with self.assertRaises(ValueError) as cm:
            generate_fault_series(256, mode="correlated_burst", target_rate=cap + 1e-9, mean_burst=1e6)
        self.assertIn("1/(1+p10)", str(cm.exception))

    def test_correlated_burst_rejects_overflowing_mean_burst(self):
        # math.isfinite(10**400) raises OverflowError; it must surface as ValueError.
        with self.assertRaises(ValueError):
            generate_fault_series(64, mode="correlated_burst", target_rate=0.25, mean_burst=10**400)

    def test_correlated_burst_accepts_fraction_and_int_mean_burst(self):
        from fractions import Fraction

        ref = generate_fault_series(500, mode="correlated_burst", target_rate=0.25, mean_burst=12.0, seed=11)
        self.assertEqual(ref, generate_fault_series(500, mode="correlated_burst", target_rate=0.25, mean_burst=12, seed=11))
        self.assertEqual(
            ref, generate_fault_series(500, mode="correlated_burst", target_rate=0.25, mean_burst=Fraction(12), seed=11)
        )

    def test_iid_mode_ignores_mean_burst(self):
        a = generate_fault_series(200, mode="iid", target_rate=0.25, seed=3)
        b = generate_fault_series(200, mode="iid", target_rate=0.25, seed=3, mean_burst=float("nan"))
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
