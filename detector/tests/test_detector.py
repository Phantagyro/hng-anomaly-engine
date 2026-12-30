import unittest
from unittest.mock import patch

from detector import Detector


class FakeBaseline:
    def __init__(self, *, global_mean, global_stddev, ip_mean, ip_stddev, error_mean):
        self.values = {
            "mean": global_mean,
            "stddev": global_stddev,
            "ip_mean": ip_mean,
            "ip_stddev": ip_stddev,
            "ip_samples": 100,
            "error_mean": error_mean,
            "error_stddev": 0.01,
        }

    def get(self, ip=None):
        return dict(self.values)


def make_config(**overrides):
    config = {
        "sliding_window_seconds": 10,
        "zscore_threshold": 3.0,
        "rate_multiplier_threshold": 5.0,
        "error_surge_multiplier": 3.0,
        "error_surge_min_requests": 10,
        "error_tightened_zscore": 2.0,
        "error_tightened_multiplier": 3.0,
    }
    config.update(overrides)
    return config


class DetectorTests(unittest.TestCase):
    def test_ip_uses_its_own_baseline_not_the_global_mean(self):
        ip_alerts = []
        global_alerts = []
        baseline = FakeBaseline(
            global_mean=10.0,
            global_stddev=1.0,
            ip_mean=0.01,
            ip_stddev=0.01,
            error_mean=0.01,
        )
        detector = Detector(
            make_config(),
            baseline,
            lambda *args: ip_alerts.append(args),
            lambda *args: global_alerts.append(args),
        )

        with patch("detector.time.time", return_value=200.0):
            detector.record({"source_ip": "198.51.100.10", "status": 200})

        self.assertEqual(len(ip_alerts), 1)
        self.assertEqual(ip_alerts[0][0], "198.51.100.10")
        self.assertAlmostEqual(ip_alerts[0][2], 0.01)
        self.assertEqual(global_alerts, [])

    def test_per_ip_state_is_capped_and_oldest_ip_is_evicted(self):
        baseline = FakeBaseline(
            global_mean=10.0,
            global_stddev=1.0,
            ip_mean=None,
            ip_stddev=None,
            error_mean=0.1,
        )
        detector = Detector(
            make_config(max_tracked_ips=2),
            baseline,
            lambda *args: None,
            lambda *args: None,
        )
        with patch("detector.time.time", side_effect=[100.0, 101.0, 102.0]):
            for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
                detector.record({"source_ip": ip, "status": 200})

        self.assertEqual(set(detector.ip_windows), {"198.51.100.2", "198.51.100.3"})
        self.assertEqual(detector.get_stats()["tracked_ips"], 2)

    def test_callbacks_run_after_detector_lock_is_released(self):
        holder = {}
        callback_stats = []

        def callback(*args):
            callback_stats.append(holder["detector"].get_stats())

        baseline = FakeBaseline(
            global_mean=10.0,
            global_stddev=1.0,
            ip_mean=0.01,
            ip_stddev=0.01,
            error_mean=0.01,
        )
        detector = Detector(
            make_config(),
            baseline,
            callback,
            lambda *args: None,
        )
        holder["detector"] = detector

        with patch("detector.time.time", return_value=200.0):
            detector.record({"source_ip": "198.51.100.10", "status": 200})

        self.assertEqual(len(callback_stats), 1)

    def test_error_surge_uses_error_fraction_and_waits_for_minimum_requests(self):
        ip_alerts = []
        baseline = FakeBaseline(
            global_mean=10.0,
            global_stddev=1.0,
            ip_mean=0.5,
            ip_stddev=0.2,
            error_mean=0.1,
        )
        detector = Detector(
            make_config(),
            baseline,
            lambda *args: ip_alerts.append(args),
            lambda *args: None,
        )

        with patch("detector.time.time", return_value=200.0):
            for index in range(10):
                status = 500 if index < 5 else 200
                detector.record({"source_ip": "198.51.100.10", "status": status})

        self.assertEqual(len(ip_alerts), 1)
        self.assertIn(">2.0", ip_alerts[0][3])


if __name__ == "__main__":
    unittest.main()
