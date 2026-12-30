import unittest
from unittest.mock import patch

from monitor import parse_line, tail_log


VALID = (
    '{"source_ip":"192.0.2.10","timestamp":"2026-12-31T10:00:00Z",'
    '"method":"GET","path":"/","status":200,"response_size":128}\\n'
)


class FakeStream:
    def __init__(self, lines):
        self.buffer = "".join(lines)
        self.closed = False

    def readline(self, size=-1):
        if not self.buffer:
            return ""
        if size is None or size < 0:
            size = len(self.buffer)
        boundary = min(size, len(self.buffer))
        newline = self.buffer.find("\\n", 0, boundary)
        end = newline + 1 if newline >= 0 else boundary
        result = self.buffer[:end]
        self.buffer = self.buffer[end:]
        return result

    def close(self):
        self.closed = True


class FakeProcess:
    def __init__(self, lines, return_code):
        self.stdout = FakeStream(lines)
        self.return_code = return_code

    def poll(self):
        return self.return_code


class StopAfterRetries:
    def __init__(self, stop_after):
        self.wait_calls = 0
        self.stop_after = stop_after
        self.stopped = False

    def is_set(self):
        return self.stopped

    def wait(self, _timeout):
        self.wait_calls += 1
        if self.wait_calls >= self.stop_after:
            self.stopped = True
            return True
        return False


class MonitorParseTests(unittest.TestCase):
    def test_parses_valid_access_log_entry(self):
        entry = parse_line(VALID)
        self.assertEqual(entry["source_ip"], "192.0.2.10")
        self.assertEqual(entry["status"], 200)
        self.assertEqual(entry["response_size"], 128)

    def test_rejects_malformed_json_and_non_object_json(self):
        self.assertIsNone(parse_line("{bad json"))
        self.assertIsNone(parse_line("[]"))

    def test_rejects_invalid_addresses_and_status_codes(self):
        invalid_ip = (
            '{"source_ip":"not-an-ip","timestamp":"now","method":"GET",'
            '"path":"/","status":200,"response_size":1}'
        )
        invalid_status = (
            '{"source_ip":"192.0.2.10","timestamp":"now","method":"GET",'
            '"path":"/","status":700,"response_size":1}'
        )
        self.assertIsNone(parse_line(invalid_ip))
        self.assertIsNone(parse_line(invalid_status))

    def test_monitor_restarts_tail_process_without_recursive_calls(self):
        processes = [
            FakeProcess([], 1),
            FakeProcess([VALID], 0),
        ]
        stop_event = StopAfterRetries(stop_after=2)
        parsed_entries = []

        with patch("monitor.os.path.exists", return_value=True), patch(
            "monitor.subprocess.Popen", side_effect=processes
        ) as popen:
            tail_log(
                "/tmp/test-access.log",
                parsed_entries.append,
                retry_delay=0,
                stop_event=stop_event,
            )

        self.assertEqual(popen.call_count, 2)
        self.assertEqual(len(parsed_entries), 1)
        self.assertEqual(parsed_entries[0]["source_ip"], "192.0.2.10")
        self.assertTrue(all(process.stdout.closed for process in processes))

    def test_monitor_skips_oversized_line_without_parsing_it(self):
        processes = [FakeProcess([VALID, "x" * 70000 + "\\n"], 0)]
        stop_event = StopAfterRetries(stop_after=1)
        parsed_entries = []

        with patch("monitor.os.path.exists", return_value=True), patch(
            "monitor.subprocess.Popen", side_effect=processes
        ):
            tail_log(
                "/tmp/test-access.log",
                parsed_entries.append,
                retry_delay=0,
                stop_event=stop_event,
            )

        self.assertEqual(len(parsed_entries), 1)


if __name__ == "__main__":
    unittest.main()
