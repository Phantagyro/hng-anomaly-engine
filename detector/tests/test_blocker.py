import unittest
from unittest.mock import call, patch
import subprocess

from blocker import Blocker


class BlockerTests(unittest.TestCase):
    def setUp(self):
        self.blocker = Blocker()

    def test_rejects_invalid_and_non_ipv4_inputs_without_firewall_calls(self):
        with patch.object(self.blocker, "_run") as run:
            self.assertFalse(self.blocker.ban("not-an-ip"))
            self.assertFalse(self.blocker.ban("192.0.2.0/24"))
            self.assertFalse(self.blocker.ban("2001:db8::1"))
            run.assert_not_called()

    def test_ban_uses_dedicated_chain_and_validated_address(self):
        with patch.object(self.blocker, "_run") as run:
            run.side_effect = [
                subprocess.CompletedProcess([], 0, "", ""),  # chain created
                subprocess.CompletedProcess([], 0, "", ""),  # INPUT jump exists
                subprocess.CompletedProcess([], 1, "", "missing rule"),  # no ban yet
                subprocess.CompletedProcess([], 0, "", ""),  # append rule
            ]
            self.assertTrue(self.blocker.ban("192.0.2.10"))
            self.assertTrue(self.blocker.is_banned("192.0.2.10"))
            self.assertEqual(
                run.call_args_list[-1],
                call(["iptables", "-A", "HNG_ANOMALY", "-s", "192.0.2.10", "-j", "DROP"]),
            )

    def test_restore_recreates_missing_rule_and_restores_timestamp(self):
        with patch.object(self.blocker, "_run") as run:
            run.side_effect = [
                subprocess.CompletedProcess([], 0, "", ""),  # chain exists
                subprocess.CompletedProcess([], 0, "", ""),  # INPUT jump exists
                subprocess.CompletedProcess([], 1, "", "missing rule"),
                subprocess.CompletedProcess([], 0, "", ""),  # restored
            ]
            self.assertTrue(self.blocker.restore_ban("192.0.2.10", 123.0))
            self.assertEqual(self.blocker.get_banned()["192.0.2.10"], 123.0)

    def test_active_ban_limit_rejects_new_firewall_rule(self):
        blocker = Blocker({"max_active_bans": 1})
        blocker.banned_ips["192.0.2.10"] = 123.0
        with patch.object(blocker, "_run") as run:
            self.assertFalse(blocker.ban("192.0.2.20"))
            run.assert_not_called()

    def test_unban_does_not_treat_iptables_errors_as_success(self):
        with patch.object(self.blocker, "_run") as run:
            run.return_value = subprocess.CompletedProcess(
                [], 4, "", "permission denied"
            )
            self.blocker.banned_ips["192.0.2.10"] = 123.0
            self.assertFalse(self.blocker.unban("192.0.2.10"))
            self.assertTrue(self.blocker.is_banned("192.0.2.10"))

    def test_missing_iptables_executable_fails_without_crashing(self):
        with patch.object(self.blocker, "_run", side_effect=FileNotFoundError("iptables")):
            self.assertFalse(self.blocker.ban("192.0.2.30"))
            self.assertFalse(self.blocker.restore_ban("192.0.2.30", 123.0))
            self.blocker.banned_ips["192.0.2.30"] = 123.0
            self.assertFalse(self.blocker.unban("192.0.2.30"))
            self.assertTrue(self.blocker.is_banned("192.0.2.30"))

    def test_unban_deletes_only_from_dedicated_chain(self):
        with patch.object(self.blocker, "_run") as run:
            run.side_effect = [
                subprocess.CompletedProcess([], 0, "", ""),  # rule exists
                subprocess.CompletedProcess([], 0, "", ""),  # delete rule
            ]
            self.blocker.banned_ips["192.0.2.10"] = 123.0
            self.assertTrue(self.blocker.unban("192.0.2.10"))
            self.assertFalse(self.blocker.is_banned("192.0.2.10"))
            self.assertEqual(
                run.call_args_list[-1],
                call(["iptables", "-D", "HNG_ANOMALY", "-s", "192.0.2.10", "-j", "DROP"]),
            )


if __name__ == "__main__":
    unittest.main()
