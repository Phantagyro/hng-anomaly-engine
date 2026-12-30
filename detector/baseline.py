"""
baseline.py - Rolling per-second traffic baselines.

Global request samples contain one bucket for every observed second, including
seconds with zero requests. Per-IP samples store non-zero seconds sparsely and
include quiet seconds in their statistical denominator.
"""

import math
from bisect import bisect_left
from collections import deque, OrderedDict
from threading import Lock


class Baseline:
    def __init__(self, config: dict):
        self.window_seconds = max(1, int(config["baseline_window_minutes"] * 60))
        self.recalc_interval = max(1, int(config["baseline_recalc_interval_seconds"]))
        self.min_samples = max(2, int(config["baseline_min_samples"]))
        self.floor_mean = float(config["baseline_floor_mean"])
        self.floor_stddev = float(config["baseline_floor_stddev"])
        self.floor_error_rate = float(config.get("baseline_floor_error_rate", 0.01))
        self.floor_error_stddev = float(
            config.get("baseline_floor_error_stddev", 0.01)
        )

        # These deques contain every second from the start of observation
        # (up to the configured window), including zero-count seconds.
        self.per_second_counts = deque()
        self.per_second_errors = deque()

        # Per-IP history is sparse: only seconds with requests are stored.
        # Mean and variance still use all elapsed seconds, including zeros.
        self.max_tracked_ips = max(1, int(config.get("baseline_max_tracked_ips", 1000)))
        self.ip_ttl_seconds = max(
            self.window_seconds,
            int(config.get("baseline_ip_ttl_seconds", 3600)),
        )
        self.ip_counts = OrderedDict()

        self.first_second = None
        self.last_second = None
        self.last_recalc = None

        self.effective_mean = self.floor_mean
        self.effective_stddev = self.floor_stddev
        self.error_mean = self.floor_error_rate
        self.error_stddev = self.floor_error_stddev

        self.lock = Lock()

    def _advance_to(self, second: int):
        """Append zero buckets for every elapsed second up to second."""
        if self.first_second is None:
            self.first_second = second

        if self.last_second is None:
            self.per_second_counts.append((second, 0))
            self.per_second_errors.append((second, 0))
            self.last_second = second
            return

        if second <= self.last_second:
            return

        # If the log stream was idle for longer than the window, retain only
        # the most recent window of zero buckets before counting this request.
        first_new_second = max(
            self.last_second + 1,
            second - self.window_seconds + 1,
        )
        if first_new_second > self.last_second + 1:
            self.per_second_counts.clear()
            self.per_second_errors.clear()

        for sample_second in range(first_new_second, second + 1):
            self.per_second_counts.append((sample_second, 0))
            self.per_second_errors.append((sample_second, 0))

        self.last_second = second
        self._prune_global_samples()

    def _prune_global_samples(self):
        cutoff = self.last_second - self.window_seconds + 1
        while self.per_second_counts and self.per_second_counts[0][0] < cutoff:
            self.per_second_counts.popleft()
        while self.per_second_errors and self.per_second_errors[0][0] < cutoff:
            self.per_second_errors.popleft()

    @staticmethod
    def _increment_bucket(samples: deque, second: int):
        """Increment a bucket, supporting occasional out-of-order log lines."""
        for index in range(len(samples) - 1, -1, -1):
            sample_second, count = samples[index]
            if sample_second == second:
                samples[index] = (second, count + 1)
                return True
            if sample_second < second:
                break
        return False

    def _prune_ip_samples(self, state: dict):
        cutoff = self.last_second - self.window_seconds + 1
        samples = state["samples"]
        while samples and samples[0][0] < cutoff:
            _, count = samples.popleft()
            state["count_sum"] -= count
            state["count_square_sum"] -= count * count

    @staticmethod
    def _add_ip_sample(state: dict, second: int):
        """Add one request to a sparse, second-indexed per-IP history."""
        samples = state["samples"]

        # The log tail is normally chronological. Keep the hot path O(1) for
        # repeated requests in the same second and for each new second.
        if samples and samples[-1][0] == second:
            sample_second, old_count = samples[-1]
            new_count = old_count + 1
            samples[-1] = (sample_second, new_count)
            state["count_sum"] += 1
            state["count_square_sum"] += new_count * new_count - old_count * old_count
            return

        if not samples or samples[-1][0] < second:
            samples.append((second, 1))
            state["count_sum"] += 1
            state["count_square_sum"] += 1
            return

        # Rare out-of-order log entry: insert into its chronological position.
        positions = [sample_second for sample_second, _ in samples]
        index = bisect_left(positions, second)
        if index < len(samples) and samples[index][0] == second:
            sample_second, old_count = samples[index]
            new_count = old_count + 1
            samples[index] = (sample_second, new_count)
            state["count_sum"] += 1
            state["count_square_sum"] += new_count * new_count - old_count * old_count
        else:
            samples.insert(index, (second, 1))
            state["count_sum"] += 1
            state["count_square_sum"] += 1

    def _get_ip_stats(self, ip: str):
        state = self.ip_counts.get(ip)
        if state is None or self.last_second is None:
            return None

        self._prune_ip_samples(state)
        observed_seconds = min(
            self.window_seconds,
            self.last_second - state["first_second"] + 1,
        )
        if observed_seconds < self.min_samples:
            return None

        mean = state["count_sum"] / observed_seconds
        variance = max(
            0.0,
            state["count_square_sum"] / observed_seconds - mean * mean,
        )
        stddev = math.sqrt(variance)

        return {
            "mean": max(mean, self.floor_mean),
            "stddev": max(stddev, self.floor_stddev),
            "samples": observed_seconds,
        }

    def _record_ip_request(self, ip: str, second: int):
        if not ip:
            return

        # Expire old IP state in least-recently-seen order.
        expiry_cutoff = self.last_second - self.ip_ttl_seconds
        while self.ip_counts:
            oldest_ip, oldest_state = next(iter(self.ip_counts.items()))
            if oldest_state["last_seen"] >= expiry_cutoff:
                break
            self.ip_counts.pop(oldest_ip)

        state = self.ip_counts.get(ip)
        if state is None:
            while len(self.ip_counts) >= self.max_tracked_ips:
                self.ip_counts.popitem(last=False)
            state = {
                "first_second": second,
                "last_seen": second,
                "samples": deque(),
                "count_sum": 0,
                "count_square_sum": 0,
            }
            self.ip_counts[ip] = state
        else:
            state["first_second"] = min(state["first_second"], second)
            state["last_seen"] = max(state["last_seen"], second)
            self.ip_counts.move_to_end(ip)

        self._add_ip_sample(state, second)
        self._prune_ip_samples(state)

    def record_request(self, timestamp: float, is_error: bool, source_ip: str = None):
        """Record one request and its status for the given event timestamp."""
        second = int(timestamp)
        with self.lock:
            self._advance_to(second)
            cutoff = self.last_second - self.window_seconds + 1

            # Ignore baseline updates for events older than the retained window.
            if second < cutoff:
                return False

            if not self._increment_bucket(self.per_second_counts, second):
                return False
            if is_error:
                self._increment_bucket(self.per_second_errors, second)

            self._record_ip_request(source_ip, second)

            has_enough_samples = len(self.per_second_counts) >= self.min_samples
            is_due = (
                self.last_recalc is None
                or second - self.last_recalc >= self.recalc_interval
            )
            if has_enough_samples and is_due:
                self.last_recalc = second
                self._recalculate()

            return True

    def _recalculate(self):
        """Recalculate global request-rate and error-ratio baselines."""
        counts = [count for _, count in self.per_second_counts]
        errors = [count for _, count in self.per_second_errors]

        if len(counts) < self.min_samples:
            print(
                f"[baseline] Not enough complete seconds yet "
                f"({len(counts)}/{self.min_samples})"
            )
            return

        mean = sum(counts) / len(counts)
        variance = sum((value - mean) ** 2 for value in counts) / len(counts)
        self.effective_mean = max(mean, self.floor_mean)
        self.effective_stddev = max(math.sqrt(variance), self.floor_stddev)

        total_requests = sum(counts)
        total_errors = sum(errors)
        if total_requests:
            self.error_mean = max(
                total_errors / total_requests,
                self.floor_error_rate,
            )

            # Per-second error fractions are used for the error variability
            # estimate; seconds with no requests contribute zero.
            error_fractions = [
                error_count / request_count if request_count else 0.0
                for request_count, error_count in zip(counts, errors)
            ]
            error_mean = sum(error_fractions) / len(error_fractions)
            error_variance = sum(
                (value - error_mean) ** 2 for value in error_fractions
            ) / len(error_fractions)
            self.error_stddev = max(
                math.sqrt(error_variance),
                self.floor_error_stddev,
            )

        print(
            f"[baseline] Recalculated: mean={self.effective_mean:.4f} "
            f"stddev={self.effective_stddev:.4f} "
            f"error_ratio={self.error_mean:.4f} samples={len(counts)}"
        )

    def get(self, ip: str = None) -> dict:
        """Return the global baseline and, when requested, an IP baseline."""
        with self.lock:
            result = {
                "mean": self.effective_mean,
                "stddev": self.effective_stddev,
                "error_mean": self.error_mean,
                "error_stddev": self.error_stddev,
                "samples": len(self.per_second_counts),
            }

            if ip is not None:
                ip_stats = self._get_ip_stats(ip)
                result["ip_mean"] = ip_stats["mean"] if ip_stats else None
                result["ip_stddev"] = ip_stats["stddev"] if ip_stats else None
                result["ip_samples"] = ip_stats["samples"] if ip_stats else 0

            return result
