import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from log_analyzer import analyze_records


class TestLogAnalyzer(unittest.TestCase):
    def test_repeated_failures_are_suspicious(self):
        records = [
            {"ip_address": "10.0.0.5", "event": "LOGIN_FAILED"},
            {"ip_address": "10.0.0.5", "event": "LOGIN_FAILED"},
            {"ip_address": "10.0.0.5", "event": "LOGIN_FAILED"},
        ]

        result = analyze_records(records)[0]

        self.assertTrue(result["suspicious"])

    def test_one_failure_is_not_suspicious(self):
        records = [
            {"ip_address": "10.0.0.8", "event": "LOGIN_FAILED"},
        ]

        result = analyze_records(records)[0]

        self.assertFalse(result["suspicious"])

    def test_successful_login_is_counted(self):
        records = [
            {"ip_address": "10.0.0.9", "event": "LOGIN_SUCCESS"},
        ]

        result = analyze_records(records)[0]

        self.assertEqual(result["successful_attempts"], 1)


if __name__ == "__main__":
    unittest.main()
