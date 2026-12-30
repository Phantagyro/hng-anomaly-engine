import unittest

from monitor import parse_line


class MonitorParseTests(unittest.TestCase):
    def test_parses_valid_access_log_entry(self):
        entry = parse_line(
            '{"source_ip":"192.0.2.10","timestamp":"2026-12-31T10:00:00Z",'
            '"method":"GET","path":"/","status":200,"response_size":128}'
        )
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


if __name__ == "__main__":
    unittest.main()
