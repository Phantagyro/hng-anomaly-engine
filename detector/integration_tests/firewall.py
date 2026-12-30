"""
Real iptables integration check for GitHub's disposable Ubuntu runner.

This test creates only the project's dedicated HNG_ANOMALY chain and uses
RFC 5737 documentation addresses. It refuses to run if that chain already
exists, and removes only the chain and INPUT jump that this test creates.
Run as root: sudo python integration_tests/firewall.py
"""

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blocker import Blocker, CHAIN


TEST_IP = "192.0.2.123"
RESTORE_IP = "198.51.100.123"


def iptables(*args, check=True):
    return subprocess.run(
        ["iptables", *args],
        check=check,
        capture_output=True,
        text=True,
    )


class FirewallIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        existing = iptables("-S", CHAIN, check=False)
        if existing.returncode == 0:
            raise RuntimeError(
                f"{CHAIN} already exists; refusing to alter an existing firewall chain"
            )
        if existing.returncode != 1:
            raise RuntimeError(
                f"Could not inspect iptables chain state: {existing.stderr.strip()}"
            )
        cls.blocker = Blocker({"max_active_bans": 5})
        cls.created_chain = False

    @classmethod
    def tearDownClass(cls):
        if not cls.created_chain:
            return

        # Remove only the jump installed by Blocker._ensure_chain and the
        # dedicated chain created by this integration test.
        while iptables("-C", "INPUT", "-j", CHAIN, check=False).returncode == 0:
            if iptables("-D", "INPUT", "-j", CHAIN, check=False).returncode != 0:
                break
        iptables("-F", CHAIN, check=False)
        iptables("-X", CHAIN, check=False)

    def test_ban_creates_drop_rule_and_unban_removes_it(self):
        self.assertTrue(self.blocker.ban(TEST_IP))
        self.__class__.created_chain = True

        rule = iptables("-C", CHAIN, "-s", TEST_IP, "-j", "DROP", check=False)
        self.assertEqual(rule.returncode, 0, rule.stderr)

        self.assertTrue(self.blocker.unban(TEST_IP))
        missing = iptables("-C", CHAIN, "-s", TEST_IP, "-j", "DROP", check=False)
        self.assertEqual(missing.returncode, 1)

    def test_restore_recreates_a_missing_rule(self):
        self.assertTrue(self.blocker.restore_ban(RESTORE_IP, 123.0))
        self.__class__.created_chain = True

        rule = iptables("-C", CHAIN, "-s", RESTORE_IP, "-j", "DROP", check=False)
        self.assertEqual(rule.returncode, 0, rule.stderr)

        self.assertTrue(self.blocker.unban(RESTORE_IP))
        missing = iptables("-C", CHAIN, "-s", RESTORE_IP, "-j", "DROP", check=False)
        self.assertEqual(missing.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
