import unittest

from .netsim import PathConfig, simulate_failover, simulate_multipath


class NetworkSimulatorTests(unittest.TestCase):
    def test_single_path_ten_percent_loss_is_visible(self):
        result = simulate_multipath(
            [PathConfig("primary", latency_ms=40, loss_percent=10)],
            packet_count=20_000,
            seed=44,
        )
        self.assertGreaterEqual(result.loss_percent, 8.5)
        self.assertLessEqual(result.loss_percent, 11.5)

    def test_two_independent_five_percent_paths_reduce_loss_below_half_percent(self):
        result = simulate_multipath(
            [
                PathConfig("fiber", latency_ms=38, jitter_ms=3, loss_percent=5),
                PathConfig("mobile", latency_ms=58, jitter_ms=5, loss_percent=5),
            ],
            packet_count=50_000,
            seed=17,
        )
        self.assertLess(result.loss_percent, 0.5)
        self.assertGreater(result.duplicate_copies, 0)

    def test_one_path_failure_switches_to_backup_within_one_second(self):
        result = simulate_failover(
            PathConfig("primary", latency_ms=24, jitter_ms=2, failure_at_ms=5_000),
            PathConfig("backup", latency_ms=36, jitter_ms=3),
            packet_count=1_000,
            interval_ms=20,
            detect_after_ms=300,
        )
        self.assertEqual(result["failure_detected_after_ms"], 300)
        self.assertLess(result["failure_detected_after_ms"], 1_000)
        self.assertGreaterEqual(result["backup_first_used_at_ms"], 5_300)

    def test_burst_loss_and_reordering_are_reproducible(self):
        paths = [
            PathConfig("unstable", 45, 12, loss_percent=1,
                       burst_start_percent=2, burst_length=5,
                       reorder_percent=15, reorder_extra_ms=30),
            PathConfig("steady", 55, 2, loss_percent=0.5),
        ]
        first = simulate_multipath(paths, packet_count=10_000, seed=5)
        second = simulate_multipath(paths, packet_count=10_000, seed=5)
        self.assertEqual(first.summary(), second.summary())
        self.assertGreater(first.duplicate_copies, 0)

    def test_validation_rejects_invalid_loss_probability(self):
        with self.assertRaises(ValueError):
            simulate_multipath([PathConfig("bad", 10, loss_percent=101)])


if __name__ == "__main__":
    unittest.main()
