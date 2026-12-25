"""Deterministic Simulation Testing (DST) + Hurst burst fault tests for Store + inbox.Journal."""
import tempfile
import unittest

from tests.dst_fault_harness import (
    estimate_hurst_rs,
    generate_fault_series,
    max_consecutive_ones,
    run_inbox_dst_simulation,
)


class DSTFaultHarnessTests(unittest.TestCase):
    def test_hurst_burst_has_higher_persistence_and_longer_outages_than_iid(self):
        # Same marginal fault rate (~25%), contrasting i.i.d. Bernoulli vs correlated burst.
        iid_h = []
        burst_h = []
        iid_streaks = []
        burst_streaks = []
        for s in range(10):
            s_iid = generate_fault_series(1024, mode="iid", target_rate=0.25, seed=100 + s)
            s_burst = generate_fault_series(1024, mode="hurst_burst", target_rate=0.25, mean_burst=14.0, seed=100 + s)
            iid_h.append(estimate_hurst_rs(s_iid))
            burst_h.append(estimate_hurst_rs(s_burst))
            iid_streaks.append(max_consecutive_ones(s_iid))
            burst_streaks.append(max_consecutive_ones(s_burst))

        mean_iid_h = sum(iid_h) / len(iid_h)
        mean_burst_h = sum(burst_h) / len(burst_h)
        mean_iid_streak = sum(iid_streaks) / len(iid_streaks)
        mean_burst_streak = sum(burst_streaks) / len(burst_streaks)

        self.assertLess(mean_iid_h, 0.62)
        self.assertGreater(mean_burst_h, 0.72)
        self.assertGreater(mean_burst_streak, mean_iid_streak * 2.5)

    def test_inbox_and_store_invariants_hold_under_hurst_burst_and_gray_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            for seed in (20261225, 20261226):
                summary = run_inbox_dst_simulation(
                    tmp,
                    mode="hurst_burst",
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
                self.assertEqual(summary.final_acked, summary.final_received)
                self.assertEqual(summary.final_pending, 0)
                self.assertEqual(summary.final_gaps, 0)

    def test_dst_simulation_is_bit_reproducible_for_same_seed(self):
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            a = run_inbox_dst_simulation(tmp1, mode="hurst_burst", seed=4242, steps=35)
            b = run_inbox_dst_simulation(tmp2, mode="hurst_burst", seed=4242, steps=35)
            self.assertEqual(a, b)

    def test_hurst_burst_exposes_ttl_expiry_edge_case_missed_by_iid_at_same_rate(self):
        # With short TTL (60s = 4 ticks) and 25% nominal fault rate, correlated bursts
        # keep the consumer dark longer than TTL, triggering expiry-before-delivery paths
        # while still preserving all Store/Journal safety invariants.
        with tempfile.TemporaryDirectory() as tmp:
            iid_expired = 0
            burst_expired = 0
            for seed in (7001, 7003):
                r_iid = run_inbox_dst_simulation(
                    tmp, mode="iid", seed=seed, steps=50, target_rate=0.25, signal_ttl_s=60, step_dt_s=15.0
                )
                r_burst = run_inbox_dst_simulation(
                    tmp, mode="hurst_burst", seed=seed, steps=50, target_rate=0.25,
                    mean_burst=16.0, signal_ttl_s=60, step_dt_s=15.0
                )
                self.assertEqual(r_iid.invariant_violations, [])
                self.assertEqual(r_burst.invariant_violations, [])
                iid_expired += r_iid.expired_before_delivery
                burst_expired += r_burst.expired_before_delivery
            self.assertGreater(burst_expired, iid_expired)


if __name__ == "__main__":
    unittest.main()
