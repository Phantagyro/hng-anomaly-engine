import unittest

from baseline import Baseline


def make_config(**overrides):
    config = {
        "baseline_window_minutes": 1,
        "baseline_recalc_interval_seconds": 1,
        "baseline_min_samples": 3,
        "baseline_floor_mean": 0.0,
        "baseline_floor_stddev": 0.0,
        "baseline_floor_error_rate": 0.0,
        "baseline_floor_error_stddev": 0.0,
        "baseline_max_tracked_ips": 100,
        "baseline_ip_ttl_seconds": 3600,
    }
    config.update(overrides)
    return config


class BaselineTests(unittest.TestCase):
    def test_quiet_seconds_are_included_as_zero_samples(self):
        baseline = Baseline(make_config())
        baseline.record_request(100, False, "198.51.100.10")
        baseline.record_request(103, False, "198.51.100.10")

        stats = baseline.get("198.51.100.10")

        self.assertEqual(
            list(baseline.per_second_counts),
            [(100, 1), (101, 0), (102, 0), (103, 1)],
        )
        self.assertEqual(stats["samples"], 4)
        self.assertAlmostEqual(stats["mean"], 0.5)
        self.assertAlmostEqual(stats["stddev"], 0.5)

    def test_error_baseline_is_error_responses_divided_by_requests(self):
        baseline = Baseline(make_config())
        baseline.record_request(100, False, "198.51.100.10")
        baseline.record_request(103, True, "198.51.100.10")

        stats = baseline.get()

        self.assertAlmostEqual(stats["error_mean"], 0.5)
        self.assertEqual(
            list(baseline.per_second_errors),
            [(100, 0), (101, 0), (102, 0), (103, 1)],
        )

    def test_ip_baselines_are_independent(self):
        baseline = Baseline(make_config())
        baseline.record_request(100, False, "198.51.100.10")
        baseline.record_request(100, False, "198.51.100.10")
        baseline.record_request(100, False, "203.0.113.20")
        for second in range(101, 110):
            baseline.record_request(second, False, "203.0.113.20")

        first_ip = baseline.get("198.51.100.10")
        second_ip = baseline.get("203.0.113.20")

        self.assertAlmostEqual(first_ip["ip_mean"], 0.2)
        self.assertIsNotNone(second_ip["ip_mean"])
        self.assertAlmostEqual(second_ip["ip_mean"], 1.0)

    def test_long_idle_gap_retains_only_the_configured_window(self):
        baseline = Baseline(make_config(baseline_min_samples=2))
        baseline.record_request(100, False, "198.51.100.10")
        baseline.record_request(200, False, "198.51.100.10")

        self.assertEqual(len(baseline.per_second_counts), 60)
        self.assertEqual(baseline.per_second_counts[0], (141, 0))
        self.assertEqual(baseline.per_second_counts[-1], (200, 1))

    def test_baseline_recalculates_as_soon_as_minimum_samples_exist(self):
        baseline = Baseline(make_config(baseline_recalc_interval_seconds=60))
        for second in (100, 101, 102):
            baseline.record_request(second, False, "198.51.100.10")

        self.assertEqual(baseline.last_recalc, 102)
        self.assertAlmostEqual(baseline.get()["mean"], 1.0)

    def test_ip_tracking_is_capped(self):
        baseline = Baseline(make_config(baseline_max_tracked_ips=1))
        baseline.record_request(100, False, "198.51.100.10")
        baseline.record_request(101, False, "203.0.113.20")

        self.assertNotIn("198.51.100.10", baseline.ip_counts)
        self.assertIn("203.0.113.20", baseline.ip_counts)


if __name__ == "__main__":
    unittest.main()
