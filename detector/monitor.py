"""
monitor.py - Resiliently tails Nginx JSON logs.

The monitor restarts tail -F iteratively, never recursively. A malformed log
record or a processing callback exception is logged and skipped.
"""

import ipaddress
import json
import os
import subprocess
import time


MAX_LOG_LINE_BYTES = 65536


def tail_log(log_file, callback, retry_delay=1, stop_event=None):
    """Tail a log file and restart the child process after unexpected exit."""
    while stop_event is None or not stop_event.is_set():
        if not os.path.exists(log_file):
            print(f"[monitor] Waiting for log file: {log_file}", flush=True)
            if stop_event and stop_event.wait(2):
                break
            if not stop_event:
                time.sleep(2)
            continue

        process = None
        try:
            print(f"[monitor] Tailing log file: {log_file}", flush=True)
            process = subprocess.Popen(
                ["tail", "-F", "-n", "0", log_file],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )

            while stop_event is None or not stop_event.is_set():
                # Bound each read instead of loading an arbitrarily large line
                # into memory before checking its size.
                line = process.stdout.readline(MAX_LOG_LINE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_LOG_LINE_BYTES:
                    while line and not line.endswith("\\n"):
                        line = process.stdout.readline(MAX_LOG_LINE_BYTES + 1)
                    print("[monitor] Skipping oversized log entry", flush=True)
                    continue

                parsed = parse_line(line)
                if parsed is None:
                    continue

                try:
                    callback(parsed)
                except Exception as error:
                    print(f"[monitor] Entry callback failed: {error}", flush=True)

            if not (stop_event and stop_event.is_set()):
                return_code = process.poll()
                print(
                    f"[monitor] tail process exited ({return_code}); restarting",
                    flush=True,
                )

        except (OSError, subprocess.SubprocessError) as error:
            print(f"[monitor] Tail process error: {error}", flush=True)
        finally:
            if process is not None:
                try:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        process.kill()
                        process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                if process.stdout:
                    process.stdout.close()

        if stop_event and stop_event.wait(retry_delay):
            break
        if not stop_event:
            time.sleep(retry_delay)


def parse_line(line):
    """Parse and validate one JSON access-log record."""
    if not isinstance(line, str) or not line.strip():
        return None

    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            return None

        raw_ip = data.get("source_ip")
        if not isinstance(raw_ip, str) or not raw_ip.strip():
            return None
        source_ip = raw_ip.split(",")[0].strip()
        ipaddress.ip_address(source_ip)

        timestamp = data.get("timestamp")
        method = data.get("method", "")
        path = data.get("path", "")
        if not isinstance(timestamp, str) or not timestamp.strip():
            return None
        if not isinstance(method, str) or not isinstance(path, str):
            return None

        status = int(data.get("status"))
        response_size = int(data.get("response_size", 0))
        if not 100 <= status <= 599 or response_size < 0:
            return None

        return {
            "source_ip": source_ip,
            "timestamp": timestamp,
            "method": method,
            "path": path,
            "status": status,
            "response_size": response_size,
        }

    except (json.JSONDecodeError, ValueError, TypeError, OverflowError):
        return None
