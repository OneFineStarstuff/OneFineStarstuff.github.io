import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "telemetry" / "gsri_monitor.py"
BANDS = ROOT / "webapp" / "src" / "data" / "bands.json"


class RiskMonitorSafetyTests(unittest.TestCase):
    """Check fail-closed handling of missing and invalid risk readings."""

    @staticmethod
    def run_monitor(*args):
        """Run the risk monitor and decode its JSON output."""
        result = subprocess.run(
            [sys.executable, str(MONITOR), "--bands", str(BANDS), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode, json.loads(result.stdout)

    def test_missing_readings_are_error_not_green(self):
        """Missing readings cannot produce a green result."""
        code, report = self.run_monitor()
        self.assertEqual(code, 3)
        self.assertEqual(report["event"], "no_readings")

    def test_nonfinite_readings_are_rejected(self):
        """Reject non-finite input values."""
        for value in ("nan", "inf", "-inf"):
            with self.subTest(value=value):
                code, report = self.run_monitor("--reading", f"g_sri={value}")
                self.assertEqual(code, 3)
                self.assertEqual(report["event"], "bad_reading")

    def test_valid_readings_preserve_bands(self):
        """Keep valid readings mapped to their configured bands."""
        for value, expected_code, expected_level in (
            ("26", 0, "GREEN"),
            ("30", 1, "AMBER"),
            ("40", 2, "RED"),
        ):
            with self.subTest(value=value):
                code, report = self.run_monitor("--reading", f"g_sri={value}")
                self.assertEqual(
                    (code, report["level"]), (expected_code, expected_level)
                )


if __name__ == "__main__":
    unittest.main()
