"""
unbanner.py - Persists ban history and retries scheduled unbans.

State is written atomically to a mounted data volume. Active firewall rules
are re-applied after restart when they are missing.
"""

import ipaddress
import json
import math
import os
import tempfile
import time
from collections import OrderedDict
from threading import Event, Lock, Thread


class Unbanner:
    def __init__(self, config: dict, blocker, detector, notifier, audit_logger):
        self.schedule = config["unban_schedule"]
        self.blocker = blocker
        self.detector = detector
        self.notifier = notifier
        self.audit_logger = audit_logger

        self.state_file = config.get(
            "ban_state_file", "/var/lib/detector/ban_state.json"
        )
        self.max_history_entries = max(
            1, int(config.get("ban_history_max_entries", 10000))
        )
        self.history_ttl_seconds = max(
            60, int(config.get("ban_history_ttl_seconds", 2592000))
        )
        self.check_interval = max(
            1, int(config.get("unban_check_interval_seconds", 5))
        )

        # Keep ban counts after successful unban so backoff survives restart.
        self.ban_counts = OrderedDict()
        self.last_seen = {}
        self.active_bans = OrderedDict()

        self.lock = Lock()
        self.persist_lock = Lock()
        self.stop_event = Event()
        self.thread = None
        self._load_state()

    @staticmethod
    def _valid_ip(ip: str) -> str:
        address = ipaddress.ip_address(ip)
        if address.version != 4:
            raise ValueError("Only IPv4 addresses are supported by the firewall backend")
        return str(address)

    def _load_state(self):
        """Load history, then restore active firewall rules."""
        try:
            with open(self.state_file, "r", encoding="utf-8") as state_file:
                payload = json.load(state_file)
        except FileNotFoundError:
            return
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            print(f"[unbanner] Could not read persisted state: {error}")
            return

        if not isinstance(payload, dict) or payload.get("version") != 1:
            print("[unbanner] Ignoring unsupported ban-state file version")
            return

        entries = payload.get("entries", {})
        if not isinstance(entries, dict):
            print("[unbanner] Ignoring invalid ban-state entries")
            return

        now = time.time()
        for raw_ip, record in entries.items():
            if not isinstance(record, dict):
                continue
            try:
                ip = self._valid_ip(raw_ip)
                count = max(0, int(record.get("count", 0)))
                last_seen = float(record.get("last_seen", now))
                if not math.isfinite(last_seen):
                    continue
            except (ValueError, TypeError, OverflowError):
                continue

            if count:
                self.ban_counts[ip] = count
                self.last_seen[ip] = last_seen

            if record.get("active") and count:
                try:
                    banned_at = float(record.get("banned_at", last_seen))
                    unban_at_value = record.get("unban_at")
                    unban_at = (
                        None if unban_at_value is None else float(unban_at_value)
                    )
                    duration = int(record.get("duration", -1 if unban_at is None else 0))
                    if (
                        not math.isfinite(banned_at)
                        or (unban_at is not None and not math.isfinite(unban_at))
                        or (unban_at is None and duration != -1)
                        or (unban_at is not None and duration < 0)
                    ):
                        continue
                except (ValueError, TypeError, OverflowError):
                    continue

                active = {
                    "banned_at": banned_at,
                    "unban_at": unban_at,
                    "duration": duration,
                }
                self.active_bans[ip] = active
                if not self.blocker.restore_ban(ip, banned_at):
                    print(f"[unbanner] Will retry restoring firewall rule for {ip}")

        self.ban_counts = OrderedDict(
            sorted(
                self.ban_counts.items(),
                key=lambda item: self.last_seen.get(item[0], 0),
            )
        )
        self._prune_history()
        print(
            f"[unbanner] Restored {len(self.active_bans)} active bans "
            f"and {len(self.ban_counts)} history entries"
        )

    def _prune_history(self):
        """Expire inactive history and cap stored recurrence records."""
        now = time.time()
        expiry = now - self.history_ttl_seconds

        for ip in list(self.ban_counts.keys()):
            if ip not in self.active_bans and self.last_seen.get(ip, 0) < expiry:
                self.ban_counts.pop(ip, None)
                self.last_seen.pop(ip, None)

        while len(self.ban_counts) > self.max_history_entries:
            removable = next(
                (ip for ip in self.ban_counts if ip not in self.active_bans),
                None,
            )
            if removable is None:
                # Never discard active-ban recovery data to satisfy the
                # historical-entry cap.
                break
            self.ban_counts.pop(removable, None)
            self.last_seen.pop(removable, None)

    def _persist_state(self):
        """Atomically persist history and active-ban schedules."""
        with self.persist_lock:
            with self.lock:
                self._prune_history()
                entries = {}
                for ip, count in self.ban_counts.items():
                    active = self.active_bans.get(ip)
                    entries[ip] = {
                        "count": count,
                        "last_seen": self.last_seen.get(ip, 0),
                        "active": active is not None,
                        "banned_at": active["banned_at"] if active else None,
                        "unban_at": active["unban_at"] if active else None,
                        "duration": active["duration"] if active else None,
                    }
                payload = {"version": 1, "entries": entries}

            directory = os.path.dirname(self.state_file) or "."
            temp_path = None
            try:
                os.makedirs(directory, exist_ok=True)
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=directory,
                    prefix=".ban-state-",
                    suffix=".tmp",
                    delete=False,
                ) as temp_file:
                    temp_path = temp_file.name
                    os.chmod(temp_path, 0o600)
                    json.dump(payload, temp_file, separators=(",", ":"), sort_keys=True)
                    temp_file.flush()
                    os.fsync(temp_file.fileno())
                os.replace(temp_path, self.state_file)
                return True
            except OSError as error:
                print(f"[unbanner] Failed to persist ban state: {error}")
                if temp_path and os.path.exists(temp_path):
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
                return False

    def get_next_duration(self, ip: str) -> int:
        """Return the next backoff duration without changing stored history."""
        ip = self._valid_ip(ip)
        with self.lock:
            count = self.ban_counts.get(ip, 0)
            return self.schedule[count] if count < len(self.schedule) else self.schedule[-1]

    def register_ban(self, ip: str) -> int:
        """Persist a successful new ban and return its scheduled duration."""
        ip = self._valid_ip(ip)
        now = time.time()
        with self.lock:
            previous_count = self.ban_counts.get(ip)
            previous_last_seen = self.last_seen.get(ip)
            previous_active = self.active_bans.get(ip)

            count = previous_count or 0
            self.ban_counts[ip] = count + 1
            self.ban_counts.move_to_end(ip)
            self.last_seen[ip] = now

            duration = (
                self.schedule[count]
                if count < len(self.schedule)
                else self.schedule[-1]
            )
            unban_at = None if duration == -1 else now + duration
            active_state = {
                "banned_at": now,
                "unban_at": unban_at,
                "duration": duration,
            }
            self.active_bans[ip] = active_state
            self.active_bans.move_to_end(ip)

        if not self._persist_state():
            # A firewall ban without a durable expiry record can become
            # permanent after a restart. Roll the in-memory registration back
            # and let the caller remove the just-created firewall rule.
            with self.lock:
                if self.active_bans.get(ip) == active_state:
                    if previous_active is None:
                        self.active_bans.pop(ip, None)
                    else:
                        self.active_bans[ip] = previous_active
                if previous_count is None:
                    self.ban_counts.pop(ip, None)
                else:
                    self.ban_counts[ip] = previous_count
                if previous_last_seen is None:
                    self.last_seen.pop(ip, None)
                else:
                    self.last_seen[ip] = previous_last_seen
            raise RuntimeError(
                f"Could not persist ban schedule for {ip}; firewall ban must be rolled back"
            )

        if duration == -1:
            print(f"[unbanner] {ip} is permanently banned (ban #{count + 1})")
            self.audit_logger.log(
                "BAN_PERMANENT", ip,
                condition="exceeded backoff schedule",
                rate=0, baseline=0, duration="permanent",
            )
        else:
            print(
                f"[unbanner] {ip} will be unbanned in {duration}s "
                f"(ban #{count + 1})"
            )
        return duration

    def start(self):
        """Start one background unban worker."""
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = Thread(target=self._run, daemon=True, name="unbanner")
        self.thread.start()

    def stop(self):
        """Signal the background worker to stop."""
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=self.check_interval + 1)

    def process_active_bans(self, now: float = None):
        """Reconcile active rules and perform due unbans; exposed for testing."""
        now = time.time() if now is None else now
        with self.lock:
            active_snapshot = list(self.active_bans.items())

        for ip, state in active_snapshot:
            if not self.blocker.is_banned(ip):
                if not self.blocker.restore_ban(ip, state["banned_at"]):
                    print(f"[unbanner] Firewall restore will be retried for {ip}")

            unban_at = state["unban_at"]
            if unban_at is None or unban_at > now:
                continue

            # Keep the persisted active entry and flagged state until the
            # firewall confirms that the rule has been removed.
            if not self.blocker.unban(ip):
                print(f"[unbanner] Unban failed for {ip}; will retry")
                continue

            if self.detector is not None:
                with self.lock:
                current = self.active_bans.get(ip)
                if current != state:
                    continue
                self.active_bans.pop(ip, None)
                self.last_seen[ip] = now
                if ip in self.ban_counts:
                    self.ban_counts.move_to_end(ip)

            if not self._persist_state():
                # Disk still says the IP is banned. Reinstate the runtime
                # record and firewall rule so a restart cannot diverge.
                with self.lock:
                    self.active_bans[ip] = state
                    self.active_bans.move_to_end(ip)
                if not self.blocker.restore_ban(ip, state["banned_at"]):
                    print(
                        f"[unbanner] CRITICAL: state write and firewall restore "
                        f"failed for {ip}; manual inspection is required"
                    )
                continue

            if self.detector is not None:
                self.detector.clear_flagged(ip)

            duration = state["duration"]
            self.notifier.send_unban_alert(ip, duration)
            self.audit_logger.log(
                "UNBAN", ip,
                condition="backoff schedule",
                rate=0, baseline=0, duration=f"{duration}s",
            )

    def _run(self):
        """Continuously reconcile active rules and scheduled unbans."""
        while not self.stop_event.is_set():
            try:
                self.process_active_bans()
            except Exception as error:
                print(f"[unbanner] Worker error: {error}")
            self.stop_event.wait(self.check_interval)
