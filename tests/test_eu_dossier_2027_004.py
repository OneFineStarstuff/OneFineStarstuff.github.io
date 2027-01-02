"""Guards for the 2027-01-01 daily-close dossier, GIEN-EU-2027-004.

The dossier states a 24-hour CI posture and a simulated composite. Both are
arithmetic over numbers a reader can recompute, so the guard recomputes them
from the same script the dossier cites and fails if the prose drifts away from
the model. It also fails if the evidence-label legend is dropped, because a
dossier without the labels cannot be read as evidence-qualified.

Text and arithmetic checks only; nothing here contacts GitHub or runs the app.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.eu_dossier_risk_model import ci_posture, composite, DEFAULT_WEIGHTS

DOSSIER = ROOT / "GIEN_Daily_Dossier_EU_Compliance_2027-01-01_R4_Independent.md"

# Measured in the collection window ending 2027-01-01T16:21Z. Completed runs
# only: 1 run was still in progress and 1 was pending at collection time, so
# they are excluded from the shares rather than counted as non-success.
MEASURED = {
    "success": 500,
    "action_required": 90,
    "failure": 50,
    "cancelled": 8,
    "startup_failure": 33,
}


class Dossier2027004Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = DOSSIER.read_text(encoding="utf-8")

    def test_dossier_identifies_itself_and_its_window(self) -> None:
        self.assertIn("GIEN-EU-2027-004", self.text)
        self.assertIn("2026-12-31 16:20 UTC", self.text)
        self.assertIn("2027-01-01 16:21 UTC", self.text)

    def test_evidence_label_legend_is_present(self) -> None:
        for label in ("**REAL**", "**SIMULATED**", "**NOT EVALUATED**", "**UNKNOWN**"):
            self.assertIn(label, self.text, label)

    def test_ci_shares_match_the_risk_model(self) -> None:
        posture = ci_posture(**MEASURED)
        self.assertEqual(posture["total_runs"], 681)
        for key in (
            "success_pct",
            "action_required_pct",
            "failure_pct",
            "cancelled_pct",
            "startup_failure_pct",
        ):
            self.assertIn(f"{posture[key]:.2f}", self.text, key)

    def test_simulated_composite_is_stated_and_badged(self) -> None:
        value = composite(DEFAULT_WEIGHTS)["value"]
        self.assertEqual(value, 15.0833)
        self.assertIn(f"{value}", self.text)
        self.assertIn("SIMULATED", self.text)


if __name__ == "__main__":
    unittest.main()
