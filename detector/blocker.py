"""
blocker.py - Manages HNG_ANOMALY iptables rules.

The detector owns only its dedicated chain. It never inserts or deletes
per-IP rules directly in INPUT, so unban operations cannot remove unrelated
administrator or application firewall rules.
"""

import ipaddress
import subprocess
import time
from threading import Lock


CHAIN = "HNG_ANOMALY"
COMMAND_TIMEOUT_SECONDS = 5


class Blocker:
    def __init__(self, config: dict = None):
        config = config or {}
        self.max_banned_ips = max(1, int(config.get("max_active_bans", 1000)))
        self.banned_ips = {}
        self.lock = Lock()

    @staticmethod
    def _run(args, *, check=True):
        return subprocess.run(
            args,
            check=check,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )

    @staticmethod
    def _validate_ip(ip: str) -> str:
        # This implementation uses iptables, not ip6tables. Reject IPv6 and
        # CIDR ranges rather than silently failing or applying a partial policy.
        address = ipaddress.ip_address(ip)
        if address.version != 4:
            raise ValueError("Only IPv4 addresses are supported by iptables blocker")
        return str(address)

    def _ensure_chain(self):
        # Creating an existing chain returns non-zero; inspect the result
        # rather than treating that expected case as a fatal error.
        result = self._run(["iptables", "-N", CHAIN], check=False)
        if result.returncode != 0:
            existing = self._run(["iptables", "-S", CHAIN], check=False)
            if existing.returncode != 0:
                raise RuntimeError(
                    f"Unable to create or inspect {CHAIN}: "
                    f"{result.stderr.strip() or existing.stderr.strip()}"
                )

        jump = self._run(["iptables", "-C", "INPUT", "-j", CHAIN], check=False)
        if jump.returncode == 1:
            self._run(["iptables", "-I", "INPUT", "1", "-j", CHAIN])
        elif jump.returncode != 0:
            raise RuntimeError(
                f"Unable to inspect INPUT jump for {CHAIN}: {jump.stderr.strip()}"
            )

    def restore_ban(self, ip: str, banned_at: float) -> bool:
        """Restore an active persisted ban, recreating its rule if necessary."""
        try:
            address = self._validate_ip(ip)
        except ValueError:
            return False

        with self.lock:
            try:
                self._ensure_chain()
                exists = self._run(
                    ["iptables", "-C", CHAIN, "-s", address, "-j", "DROP"],
                    check=False,
                )
                if exists.returncode == 1:
                    self._run(
                        ["iptables", "-A", CHAIN, "-s", address, "-j", "DROP"]
                    )
                elif exists.returncode != 0:
                    raise RuntimeError(
                        f"Unable to inspect firewall rule for {address}: "
                        f"{exists.stderr.strip()}"
                    )
                self.banned_ips[address] = float(banned_at)
                return True
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError) as e:
                print(f"[blocker] Failed to restore ban for {address}: {e}")
                return False

    def ban(self, ip: str):
        """Add a DROP rule for one validated address to the dedicated chain."""
        try:
            address = self._validate_ip(ip)
        except ValueError:
            return False

        with self.lock:
            if address in self.banned_ips:
                return False
            if len(self.banned_ips) >= self.max_banned_ips:
                print(f"[blocker] Active ban limit reached; refusing {address}")
                return False
            try:
                self._ensure_chain()
                exists = self._run(
                    ["iptables", "-C", CHAIN, "-s", address, "-j", "DROP"],
                    check=False,
                )
                if exists.returncode == 1:
                    self._run(
                        ["iptables", "-A", CHAIN, "-s", address, "-j", "DROP"]
                    )
                elif exists.returncode != 0:
                    raise RuntimeError(
                        f"Unable to inspect firewall rule for {address}: "
                        f"{exists.stderr.strip()}"
                    )
                self.banned_ips[address] = time.time()
                print(f"[blocker] Banned IP: {address}")
                return True
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError) as e:
                print(f"[blocker] Failed to ban {address}: {e}")
                return False

    def unban(self, ip: str):
        """Remove only this address's rule from the dedicated chain."""
        try:
            address = self._validate_ip(ip)
        except ValueError:
            return False

        with self.lock:
            try:
                exists = self._run(
                    ["iptables", "-C", CHAIN, "-s", address, "-j", "DROP"],
                    check=False,
                )
                if exists.returncode == 1:
                    self.banned_ips.pop(address, None)
                    return True
                if exists.returncode != 0:
                    print(
                        f"[blocker] Unable to verify rule before unban for "
                        f"{address}: {exists.stderr.strip()}"
                    )
                    return False

                self._run(["iptables", "-D", CHAIN, "-s", address, "-j", "DROP"])
                self.banned_ips.pop(address, None)
                print(f"[blocker] Unbanned IP: {address}")
                return True
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
                print(f"[blocker] Failed to unban {address}: {e}")
                return False

    def is_banned(self, ip: str) -> bool:
        try:
            address = self._validate_ip(ip)
        except ValueError:
            return False
        with self.lock:
            return address in self.banned_ips

    def get_banned(self) -> dict:
        with self.lock:
            return dict(self.banned_ips)
