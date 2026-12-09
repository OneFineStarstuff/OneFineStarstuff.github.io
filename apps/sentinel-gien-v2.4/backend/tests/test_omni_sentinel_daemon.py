"""Regression tests for the Omni-Sentinel simulation monitor."""

from __future__ import annotations

import unittest
from io import StringIO
from typing import Any
from unittest.mock import patch

from omni_sentinel_daemon import build_report, load_telemetry, main


class OmniSentinelDaemonTest(unittest.TestCase):
    def setUp(self) -> None:
        self.telemetry: dict[str, Any] = load_telemetry()
        self.report: dict[str, Any] = build_report(self.telemetry)

    def test_report_declares_simulation_mode(self) -> None:
        self.assertTrue(self.report["is_simulated"])
        self.assertEqual(self.report["mode"], "SIMULATION")
        self.assertIn("SIMULATED", self.report["boundary"])

    def test_report_lists_seven_evidence_gaps(self) -> None:
        self.assertEqual(self.report["evidence_gap_count"], 7)
        self.assertEqual(len(self.report["evidence_gaps"]), 7)

    def test_report_reports_no_remediation_or_actuation(self) -> None:
        self.assertFalse(self.report["remediation_executed"])
        self.assertEqual(self.report["actuators_connected"], [])

    def test_single_pass_exits_zero_and_prints_report(self) -> None:
        with patch("sys.stdout", new=StringIO()) as fake_out:
            exit_code = main(["--once"])
        output = fake_out.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("mode=SIMULATION", output)
        self.assertIn("single_pass=true", output)
        self.assertIn("actuators_connected=NONE", output)


if __name__ == "__main__":
    unittest.main()
