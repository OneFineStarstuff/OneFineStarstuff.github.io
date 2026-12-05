"""Regression tests for safe G-SRI risk-band input handling."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "telemetry" / "gsri_monitor.py"
BANDS = ROOT / "webapp" / "src" / "data" / "bands.json"


class RiskMonitorSafetyTests(unittest.TestCase):
    def run_monitor(self, *args):
        result = subprocess.run(
            [sys.executable, str(MONITOR), "--bands", str(BANDS), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode, json.loads(result.stdout)

    def test_missing_readings_are_error_not_green(self):
        code, report = self.run_monitor()
        self.assertEqual(code, 3)
        self.assertEqual(report["event"], "no_readings")

    def test_nonfinite_readings_are_rejected(self):
        for value in ("nan", "inf", "-inf"):
            with self.subTest(value=value):
                code, report = self.run_monitor("--reading", f"g_sri={value}")
                self.assertEqual(code, 3)
                self.assertEqual(report["event"], "bad_reading")

    def test_valid_readings_preserve_existing_bands(self):
        cases = (
            ("26", 0, "GREEN"),
            ("30", 1, "AMBER"),
            ("40", 2, "RED"),
        )
        for value, expected_code, expected_level in cases:
            with self.subTest(value=value):
                code, report = self.run_monitor("--reading", f"g_sri={value}")
                self.assertEqual(
                    (code, report["level"]), (expected_code, expected_level)
                )

    def test_invalid_numeric_readings_are_rejected(self):
        code, report = self.run_monitor("--reading", "g_sri=not-a-number")
        self.assertEqual(code, 3)
        self.assertEqual(report["event"], "bad_reading")

    def test_unknown_index_is_rejected(self):
        code, report = self.run_monitor("--reading", "unknown_index=1")
        self.assertEqual(code, 3)
        self.assertEqual(report["event"], "unknown_index")


if __name__ == "__main__":
    unittest.main()
