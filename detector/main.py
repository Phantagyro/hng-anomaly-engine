"""
main.py - Entry point for the anomaly detection daemon.

Detector callbacks only enqueue work. Firewall operations and audit writes
run in a dedicated worker, while Slack delivery uses the notifier's own queue.
"""

import queue
import threading
import time

import yaml

from monitor import tail_log
from baseline import Baseline
from detector import Detector
from blocker import Blocker
from unbanner import Unbanner
from notifier import Notifier
from dashboard import Dashboard
from audit import AuditLogger


def load_config(path: str = "/app/config.yaml") -> dict:
    with open(path, "r", encoding="utf-8") as config_file:
        return yaml.safe_load(config_file)


def main():
    print("[main] Starting anomaly detection daemon...")
    config = load_config()

    audit_logger = AuditLogger(config["audit_log_file"])
    baseline = Baseline(config)
    blocker = Blocker(config)
    notifier = Notifier(config)
    unbanner = Unbanner(config, blocker, None, notifier, audit_logger)

    event_queue = queue.Queue(
        maxsize=max(1, int(config.get("event_queue_size", 1000)))
    )

    def process_ip_anomaly(ip: str, rate: float, mean: float, condition: str):
        print(f"[main] IP anomaly: {ip} | {condition}")
        if not blocker.ban(ip):
            return

        try:
            duration = unbanner.register_ban(ip)
        except Exception as error:
            # Never leave a firewall rule active without a durable unban record.
            if not blocker.unban(ip):
                print(
                    f"[main] CRITICAL: could not roll back firewall ban for {ip} "
                    f"after persistence failure: {error}"
                )
            raise

        duration_text = "permanent" if duration == -1 else f"{duration}s"
        notifier.send_ban_alert(ip, rate, mean, condition, duration_text)
        audit_logger.log(
            "BAN", ip,
            condition=condition,
            rate=rate,
            baseline=mean,
            duration=duration_text,
        )

    def process_global_anomaly(rate: float, mean: float, condition: str):
        print(f"[main] Global anomaly: {condition}")
        notifier.send_global_alert(rate, mean, condition)
        audit_logger.log(
            "GLOBAL_ANOMALY", "global",
            condition=condition,
            rate=rate,
            baseline=mean,
            duration="N/A",
        )

    def enqueue_event(kind: str, args: tuple):
        # Bounded queue provides backpressure instead of unbounded memory growth.
        # This callback is invoked after Detector releases its state lock.
        event_queue.put((kind, args))

    def event_worker():
        while True:
            kind, args = event_queue.get()
            try:
                if kind == "ip":
                    process_ip_anomaly(*args)
                elif kind == "global":
                    process_global_anomaly(*args)
                else:
                    print(f"[main] Unknown event type: {kind}")
            except Exception as error:
                print(f"[main] Event worker failed ({kind}): {error}")
            finally:
                event_queue.task_done()

    threading.Thread(
        target=event_worker,
        daemon=True,
        name="anomaly-event-worker",
    ).start()

    detector = Detector(
        config,
        baseline,
        lambda *args: enqueue_event("ip", args),
        lambda *args: enqueue_event("global", args),
    )
    unbanner.detector = detector
    unbanner.start()

    dashboard = Dashboard(config, blocker, detector, baseline)
    dashboard.start()

    log_file = config["log_file"]

    def handle_entry(entry: dict):
        now = time.time()
        is_error = entry["status"] >= 400
        baseline.record_request(now, is_error, entry["source_ip"])
        detector.record(entry)

    print(f"[main] Monitoring: {log_file}")
    tail_log(log_file, handle_entry)


if __name__ == "__main__":
    main()
