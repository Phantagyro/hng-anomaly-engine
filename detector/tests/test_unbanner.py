import json
import os
import tempfile
import unittest

from unbanner import Unbanner


class FakeBlocker:
    def __init__(self):
        self.banned = {}
        self.fail_unban = False

    def restore_ban(self, ip, banned_at):
        self.banned[ip] = banned_at
        return True

    def is_banned(self, ip):
        return ip in self.banned

    def unban(self, ip):
        if self.fail_unban:
            return False
        self.banned.pop(ip, None)
        return True


class FakeDetector:
    def __init__(self):
        self.cleared = []

    def clear_flagged(self, ip):
        self.cleared.append(ip)


class FakeNotifier:
    def __init__(self):
        self.unbans = []

    def send_unban_alert(self, ip, duration):
        self.unbans.append((ip, duration))


class FakeAudit:
    def __init__(self):
        self.entries = []

    def log(self, *args, **kwargs):
        self.entries.append((args, kwargs))


def make_config(path):
    return {
        "unban_schedule": [10, 20, -1],
        "ban_state_file": path,
        "ban_history_max_entries": 100,
        "ban_history_ttl_seconds": 3600,
        "unban_check_interval_seconds": 1,
    }


class UnbannerTests(unittest.TestCase):
    def test_active_ban_and_recurrence_count_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = os.path.join(directory, "ban_state.json")
            blocker1 = FakeBlocker()
            detector1 = FakeDetector()
            first = Unbanner(
                make_config(state_path), blocker1, detector1, FakeNotifier(), FakeAudit()
            )
            self.assertEqual(first.register_ban("192.0.2.10"), 10)

            with open(state_path, encoding="utf-8") as state_file:
                saved = json.load(state_file)
            self.assertTrue(saved["entries"]["192.0.2.10"]["active"])
            self.assertEqual(saved["entries"]["192.0.2.10"]["count"], 1)

            blocker2 = FakeBlocker()
            detector2 = FakeDetector()
            notifier2 = FakeNotifier()
            second = Unbanner(
                make_config(state_path), blocker2, detector2, notifier2, FakeAudit()
            )

            self.assertEqual(second.ban_counts["192.0.2.10"], 1)
            self.assertIn("192.0.2.10", blocker2.banned)
            self.assertEqual(second.get_next_duration("192.0.2.10"), 20)

            active = second.active_bans["192.0.2.10"]
            second.process_active_bans(now=active["unban_at"] + 1)

            self.assertNotIn("192.0.2.10", second.active_bans)
            self.assertEqual(second.ban_counts["192.0.2.10"], 1)
            self.assertEqual(detector2.cleared, ["192.0.2.10"])
            self.assertEqual(notifier2.unbans, [("192.0.2.10", 10)])

    def test_failed_unban_keeps_persisted_active_schedule_for_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = os.path.join(directory, "ban_state.json")
            blocker = FakeBlocker()
            detector = FakeDetector()
            first = Unbanner(
                make_config(state_path), blocker, detector, FakeNotifier(), FakeAudit()
            )
            first.register_ban("192.0.2.20")
            blocker.fail_unban = True

            active = first.active_bans["192.0.2.20"]
            first.process_active_bans(now=active["unban_at"] + 1)

            self.assertIn("192.0.2.20", first.active_bans)
            self.assertEqual(detector.cleared, [])

            with open(state_path, encoding="utf-8") as state_file:
                saved = json.load(state_file)
            self.assertTrue(saved["entries"]["192.0.2.20"]["active"])

    def test_persistence_failure_rolls_back_new_ban_registration(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = os.path.join(directory, "ban_state.json")
            unbanner = Unbanner(
                make_config(state_path),
                FakeBlocker(),
                FakeDetector(),
                FakeNotifier(),
                FakeAudit(),
            )
            from unittest.mock import patch
            with patch("unbanner.os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(RuntimeError):
                    unbanner.register_ban("192.0.2.40")

            self.assertNotIn("192.0.2.40", unbanner.active_bans)
            self.assertNotIn("192.0.2.40", unbanner.ban_counts)
            self.assertFalse(os.path.exists(state_path))

    def test_persistence_failure_does_not_complete_firewall_unban(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = os.path.join(directory, "ban_state.json")
            blocker = FakeBlocker()
            detector = FakeDetector()
            unbanner = Unbanner(
                make_config(state_path), blocker, detector, FakeNotifier(), FakeAudit()
            )
            unbanner.register_ban("192.0.2.50")
            blocker.fail_unban = False
            active = unbanner.active_bans["192.0.2.50"]
            from unittest.mock import patch
            with patch.object(unbanner, "_persist_state", return_value=False):
                unbanner.process_active_bans(now=active["unban_at"] + 1)

            self.assertIn("192.0.2.50", unbanner.active_bans)
            self.assertIn("192.0.2.50", blocker.banned)
            self.assertEqual(detector.cleared, [])

    def test_permanent_ban_has_no_unban_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = os.path.join(directory, "ban_state.json")
            blocker = FakeBlocker()
            first = Unbanner(
                make_config(state_path), blocker, FakeDetector(), FakeNotifier(), FakeAudit()
            )
            first.register_ban("192.0.2.30")
            first.register_ban("192.0.2.30")
            duration = first.register_ban("192.0.2.30")

            self.assertEqual(duration, -1)
            self.assertIsNone(first.active_bans["192.0.2.30"]["unban_at"])


if __name__ == "__main__":
    unittest.main()
