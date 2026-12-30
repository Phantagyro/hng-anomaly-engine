"""
detector.py - Anomaly detection using rolling request windows and baselines.

Global traffic is compared with the global baseline. Each source IP is
compared with its own baseline so a busy server-wide traffic pattern is not
mistaken for abnormal behavior from every individual client.
"""

import time
from collections import deque, defaultdict
from threading import Lock


class Detector:
    def __init__(self, config: dict, baseline, on_ip_anomaly, on_global_anomaly):
        self.window_seconds = config["sliding_window_seconds"]
        self.zscore_threshold = config["zscore_threshold"]
        self.rate_multiplier = config["rate_multiplier_threshold"]
        self.error_surge_multiplier = config["error_surge_multiplier"]
        self.error_surge_min_requests = config.get("error_surge_min_requests", 10)
        self.tightened_zscore = config["error_tightened_zscore"]
        self.tightened_multiplier = config["error_tightened_multiplier"]

        self.baseline = baseline
        self.on_ip_anomaly = on_ip_anomaly
        self.on_global_anomaly = on_global_anomaly

        self.global_window = deque()
        self.ip_windows = defaultdict(deque)
        self.ip_error_windows = defaultdict(deque)
        self.flagged_ips = set()

        self.last_global_alert = 0
        self.global_alert_cooldown = 60
        self.lock = Lock()

    def record(self, entry: dict):
        """Record one access-log entry and check for anomalies."""
        with self.lock:
            now = time.time()
            ip = entry["source_ip"]
            is_error = entry["status"] >= 400
            cutoff = now - self.window_seconds

            while self.global_window and self.global_window[0] < cutoff:
                self.global_window.popleft()
            self.global_window.append(now)

            while self.ip_windows[ip] and self.ip_windows[ip][0] < cutoff:
                self.ip_windows[ip].popleft()
            self.ip_windows[ip].append(now)

            while self.ip_error_windows[ip] and self.ip_error_windows[ip][0] < cutoff:
                self.ip_error_windows[ip].popleft()
            if is_error:
                self.ip_error_windows[ip].append(now)

            global_rate = len(self.global_window) / self.window_seconds
            ip_rate = len(self.ip_windows[ip]) / self.window_seconds
            ip_request_count = len(self.ip_windows[ip])
            ip_error_count = len(self.ip_error_windows[ip])
            ip_error_ratio = (
                ip_error_count / ip_request_count if ip_request_count else 0.0
            )

            # Baseline.get(ip) returns the global and source-specific baselines.
            bl = self.baseline.get(ip)
            global_mean = bl["mean"]
            global_stddev = bl["stddev"]
            ip_mean = bl.get("ip_mean")
            ip_stddev = bl.get("ip_stddev")
            error_mean = bl["error_mean"]

            # An error surge is a ratio of error responses to this IP's
            # requests, compared with the global error-response ratio.
            zscore_thresh = self.zscore_threshold
            rate_thresh = self.rate_multiplier
            if (
                ip_request_count >= self.error_surge_min_requests
                and error_mean > 0
                and ip_error_ratio >= self.error_surge_multiplier * error_mean
            ):
                zscore_thresh = self.tightened_zscore
                rate_thresh = self.tightened_multiplier

            # A source-specific baseline must be warm before we classify an IP.
            if (
                ip not in self.flagged_ips
                and ip_mean is not None
                and ip_stddev is not None
                and ip_stddev > 0
            ):
                ip_zscore = (ip_rate - ip_mean) / ip_stddev
                if ip_zscore > zscore_thresh or ip_rate > rate_thresh * ip_mean:
                    condition = (
                        f"zscore={ip_zscore:.2f}>{zscore_thresh}"
                        if ip_zscore > zscore_thresh
                        else f"rate={ip_rate:.4f}>{rate_thresh}x ip_mean={ip_mean:.4f}"
                    )
                    self.flagged_ips.add(ip)
                    self.on_ip_anomaly(ip, ip_rate, ip_mean, condition)

            # Global anomalies always use the global request-rate baseline
            # and the normal thresholds; one client's error ratio does not
            # change the server-wide threshold.
            if global_stddev > 0:
                global_zscore = (global_rate - global_mean) / global_stddev
                if (
                    global_zscore > self.zscore_threshold
                    or global_rate > self.rate_multiplier * global_mean
                ):
                    if now - self.last_global_alert >= self.global_alert_cooldown:
                        self.last_global_alert = now
                        condition = (
                            f"zscore={global_zscore:.2f}>{self.zscore_threshold}"
                            if global_zscore > self.zscore_threshold
                            else f"rate={global_rate:.4f}>{self.rate_multiplier}x "
                                 f"global_mean={global_mean:.4f}"
                        )
                        self.on_global_anomaly(global_rate, global_mean, condition)

    def clear_flagged(self, ip: str):
        """Remove an IP from the flagged set when unbanned."""
        with self.lock:
            self.flagged_ips.discard(ip)

    def get_stats(self) -> dict:
        """Return current window stats for the dashboard."""
        with self.lock:
            now = time.time()
            cutoff = now - self.window_seconds

            for ip in list(self.ip_windows.keys()):
                while self.ip_windows[ip] and self.ip_windows[ip][0] < cutoff:
                    self.ip_windows[ip].popleft()

            global_rate = len(self.global_window) / self.window_seconds
            ip_rates = {
                ip: len(window) / self.window_seconds
                for ip, window in self.ip_windows.items()
                if window
            }
            top_10 = sorted(ip_rates.items(), key=lambda item: item[1], reverse=True)[:10]

            return {
                "global_rate": global_rate,
                "top_ips": top_10,
            }
