"""
detector.py - Bounded rolling request windows with callbacks outside the lock.

Global traffic is compared with the global baseline. Each source IP is
compared with its own baseline. Per-IP state expires after inactivity and is
capped to prevent unbounded growth from high-cardinality source addresses.
"""

import time
from collections import OrderedDict, deque
from threading import Lock


class Detector:
    def __init__(self, config: dict, baseline, on_ip_anomaly, on_global_anomaly):
        self.window_seconds = max(1, int(config["sliding_window_seconds"]))
        self.zscore_threshold = float(config["zscore_threshold"])
        self.rate_multiplier = float(config["rate_multiplier_threshold"])
        self.error_surge_multiplier = float(config["error_surge_multiplier"])
        self.error_surge_min_requests = max(
            1, int(config.get("error_surge_min_requests", 10))
        )
        self.tightened_zscore = float(config["error_tightened_zscore"])
        self.tightened_multiplier = float(config["error_tightened_multiplier"])

        self.max_tracked_ips = max(1, int(config.get("max_tracked_ips", 10000)))
        self.ip_state_ttl_seconds = max(
            self.window_seconds,
            int(config.get("ip_state_ttl_seconds", 3600)),
        )

        self.baseline = baseline
        self.on_ip_anomaly = on_ip_anomaly
        self.on_global_anomaly = on_global_anomaly

        self.global_window = deque()
        self.ip_windows = {}
        self.ip_error_windows = {}
        self.ip_last_seen = OrderedDict()
        self.flagged_ips = set()

        self.last_global_alert = 0
        self.global_alert_cooldown = 60
        self.lock = Lock()

    def _prune_ip_state(self, now: float):
        """Drop inactive per-IP windows and their associated dedupe state."""
        expiry = now - self.ip_state_ttl_seconds
        while self.ip_last_seen:
            ip, last_seen = next(iter(self.ip_last_seen.items()))
            if last_seen >= expiry:
                break
            self.ip_last_seen.pop(ip, None)
            self.ip_windows.pop(ip, None)
            self.ip_error_windows.pop(ip, None)
            self.flagged_ips.discard(ip)

    def _touch_ip(self, ip: str, now: float):
        """Refresh an IP's LRU position, creating state within the configured cap."""
        if ip not in self.ip_windows:
            while len(self.ip_windows) >= self.max_tracked_ips:
                oldest_ip, _ = self.ip_last_seen.popitem(last=False)
                self.ip_windows.pop(oldest_ip, None)
                self.ip_error_windows.pop(oldest_ip, None)
                self.flagged_ips.discard(oldest_ip)
            self.ip_windows[ip] = deque()
            self.ip_error_windows[ip] = deque()
            self.ip_last_seen[ip] = now
        else:
            self.ip_last_seen[ip] = now
            self.ip_last_seen.move_to_end(ip)

    def record(self, entry: dict):
        """Record an access-log entry and dispatch anomaly callbacks after unlocking."""
        ip_callback = None
        global_callback = None

        with self.lock:
            now = time.time()
            ip = entry["source_ip"]
            is_error = entry["status"] >= 400
            cutoff = now - self.window_seconds

            self._prune_ip_state(now)
            self._touch_ip(ip, now)

            while self.global_window and self.global_window[0] < cutoff:
                self.global_window.popleft()
            self.global_window.append(now)

            ip_window = self.ip_windows[ip]
            error_window = self.ip_error_windows[ip]

            while ip_window and ip_window[0] < cutoff:
                ip_window.popleft()
            ip_window.append(now)

            while error_window and error_window[0] < cutoff:
                error_window.popleft()
            if is_error:
                error_window.append(now)

            global_rate = len(self.global_window) / self.window_seconds
            ip_rate = len(ip_window) / self.window_seconds
            ip_request_count = len(ip_window)
            ip_error_count = len(error_window)
            ip_error_ratio = (
                ip_error_count / ip_request_count if ip_request_count else 0.0
            )

            bl = self.baseline.get(ip)
            global_mean = bl["mean"]
            global_stddev = bl["stddev"]
            ip_mean = bl.get("ip_mean")
            ip_stddev = bl.get("ip_stddev")
            error_mean = bl["error_mean"]

            zscore_thresh = self.zscore_threshold
            rate_thresh = self.rate_multiplier
            if (
                ip_request_count >= self.error_surge_min_requests
                and error_mean > 0
                and ip_error_ratio >= self.error_surge_multiplier * error_mean
            ):
                zscore_thresh = self.tightened_zscore
                rate_thresh = self.tightened_multiplier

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
                    ip_callback = (ip, ip_rate, ip_mean, condition)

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
                        global_callback = (global_rate, global_mean, condition)

        # Slow work such as firewall commands, audit writes and queue dispatch
        # must never execute while the request-state lock is held.
        if ip_callback:
            try:
                self.on_ip_anomaly(*ip_callback)
            except Exception as error:
                with self.lock:
                    self.flagged_ips.discard(ip_callback[0])
                print(f"[detector] IP anomaly callback failed: {error}")

        if global_callback:
            try:
                self.on_global_anomaly(*global_callback)
            except Exception as error:
                with self.lock:
                    self.last_global_alert = 0
                print(f"[detector] Global anomaly callback failed: {error}")

    def clear_flagged(self, ip: str):
        """Remove an IP from the anomaly deduplication set when unbanned."""
        with self.lock:
            self.flagged_ips.discard(ip)

    def get_stats(self) -> dict:
        """Return current global rate and the ten busiest active source IPs."""
        with self.lock:
            now = time.time()
            cutoff = now - self.window_seconds
            self._prune_ip_state(now)

            while self.global_window and self.global_window[0] < cutoff:
                self.global_window.popleft()

            ip_rates = {}
            for ip, window in self.ip_windows.items():
                while window and window[0] < cutoff:
                    window.popleft()
                if window:
                    ip_rates[ip] = len(window) / self.window_seconds

            top_10 = sorted(
                ip_rates.items(), key=lambda item: item[1], reverse=True
            )[:10]

            return {
                "global_rate": len(self.global_window) / self.window_seconds,
                "top_ips": top_10,
                "tracked_ips": len(self.ip_windows),
                "flagged_ips": len(self.flagged_ips),
            }
