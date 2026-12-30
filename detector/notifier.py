"""
notifier.py - Queues Slack notifications so network I/O does not block
the detector or firewall event worker.
"""

import os
import queue
import threading
import time

import requests


class Notifier:
    def __init__(self, config: dict):
        self.webhook_url = os.getenv(
            "SLACK_WEBHOOK_URL", config.get("slack_webhook_url", "")
        )
        self.outbox = queue.Queue(
            maxsize=max(1, int(config.get("notification_queue_size", 1000)))
        )
        self.stop_event = threading.Event()
        self.worker = threading.Thread(
            target=self._run,
            daemon=True,
            name="slack-notifier",
        )
        self.worker.start()

    def _send(self, message: str):
        """Queue a notification without performing network I/O inline."""
        if not self.webhook_url or "${" in self.webhook_url:
            return
        try:
            self.outbox.put_nowait(message)
        except queue.Full:
            print("[notifier] Notification queue full; dropping alert")

    def _deliver(self, message: str):
        try:
            response = requests.post(
                self.webhook_url,
                json={"text": message},
                timeout=(2, 5),
            )
            if response.status_code != 200:
                print(
                    f"[notifier] Slack error: {response.status_code} "
                    f"{response.text[:500]}"
                )
        except requests.RequestException as error:
            print(f"[notifier] Failed to send Slack alert: {error}")

    def _run(self):
        while not self.stop_event.is_set() or not self.outbox.empty():
            try:
                message = self.outbox.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._deliver(message)
            finally:
                self.outbox.task_done()

    def close(self, timeout=2):
        """Stop the worker after queued messages drain or the timeout expires."""
        self.stop_event.set()
        self.worker.join(timeout=timeout)

    def send_ban_alert(self, ip: str, rate: float, baseline: float,
                       condition: str, duration: str):
        """Queue a ban notification."""
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._send(
            f":rotating_light: *IP BANNED*\n"
            f"*IP:* `{ip}`\n"
            f"*Condition:* {condition}\n"
            f"*Current Rate:* {rate:.4f} req/s\n"
            f"*Baseline Mean:* {baseline:.4f} req/s\n"
            f"*Ban Duration:* {duration}\n"
            f"*Timestamp:* {timestamp}"
        )

    def send_unban_alert(self, ip: str, duration: int):
        """Queue an unban notification."""
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._send(
            f":white_check_mark: *IP UNBANNED*\n"
            f"*IP:* `{ip}`\n"
            f"*Previous Ban Duration:* {duration}s\n"
            f"*Timestamp:* {timestamp}"
        )

    def send_global_alert(self, rate: float, baseline: float, condition: str):
        """Queue a global anomaly notification."""
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._send(
            f":warning: *GLOBAL TRAFFIC ANOMALY*\n"
            f"*Condition:* {condition}\n"
            f"*Current Global Rate:* {rate:.4f} req/s\n"
            f"*Baseline Mean:* {baseline:.4f} req/s\n"
            f"*Action:* Alert only (no block)\n"
            f"*Timestamp:* {timestamp}"
        )
