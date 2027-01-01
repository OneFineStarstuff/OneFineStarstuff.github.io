"""Tests for the deterministic simulated systemic-risk composite."""

from __future__ import annotations

import unittest
from pathlib import Path

from scripts import eu_dossier_risk_model as risk_model

ROOT = Path(__file__).resolve().parents[1]
DOSSIER_365 = ROOT / "GIEN_Daily_Dossier_2026-12-31.md"


class RiskModelTests(unittest.TestCase):
    def test_composite_is_deterministic_and_bounded(self) -> None:
        a = risk_model.composite(risk_model.DEFAULT_WEIGHTS)
        b = risk_model.composite(risk_model.DEFAULT_WEIGHTS)
        self.assertEqual(a, b)
        self.assertTrue(a["is_simulated"])
        self.assertGreater(a["value"], 0)
        self.assertLess(a["value"], 30)
        self.assertEqual(a["band"], "GREEN")

    def test_composite_matches_hand_calculation(self) -> None:
        # Equal weights: mean of 12.0, 24.2, 15.2, 10.5, 15.0, 13.6 = 15.0833...
        result = risk_model.composite(risk_model.DEFAULT_WEIGHTS)
        self.assertAlmostEqual(result["value"], 15.0833, places=4)
        self.assertAlmostEqual(result["delta"], -0.1, places=6)

    def test_weights_must_sum_to_one(self) -> None:
        with self.assertRaises(ValueError):
            risk_model.composite({"C-SRI": 0.5})
        with self.assertRaises(KeyError):
            risk_model.composite({"NOT_AN_INDEX": 1.0})

    def test_negative_weights_are_rejected(self) -> None:
        weights = dict(risk_model.DEFAULT_WEIGHTS)
        weights["C-SRI"] = -0.5
        weights["G-SRI-VII"] = 1 / 6 + 0.5 + 1 / 6
        self.assertAlmostEqual(sum(weights.values()), 1.0)
        with self.assertRaises(ValueError):
            risk_model.composite(weights)

    def test_partial_weighting_is_rejected(self) -> None:
        weights = {"C-SRI": 0.5, "G-SRI-VII": 0.5}
        with self.assertRaises(KeyError) as ctx:
            risk_model.composite(weights)
        self.assertIn("missing sub-index weights", str(ctx.exception))

    def test_returned_values_are_copies_of_the_fixture(self) -> None:
        result = risk_model.composite(risk_model.DEFAULT_WEIGHTS)
        result["components"]["C-SRI"]["value"] = 999.0
        result["headline"]["G-SRI"]["value"] = 999.0
        fresh = risk_model.composite(risk_model.DEFAULT_WEIGHTS)
        self.assertEqual(fresh["components"]["C-SRI"]["value"], 12.0)
        self.assertEqual(fresh["headline"]["G-SRI"]["value"], 21.6)

    def test_fixture_values_match_sealed_dossier_365(self) -> None:
        text = DOSSIER_365.read_text(encoding="utf-8")
        headline = risk_model.FIXTURE_365["headline"]
        sub_indices = risk_model.FIXTURE_365["sub_indices"]
        self.assertIn(f"G-SRI {headline['G-SRI']['value']}", text)
        self.assertIn(f"S_sys {headline['S_sys']['value']}", text)
        self.assertIn(f"p(doom) {headline['p_doom_pct']}%", text)
        self.assertIn(f"{risk_model.FIXTURE_365['dossier_id']}", text)
        for name, item in sub_indices.items():
            self.assertIn(f"{name} {item['value']}", text)

    def test_ci_posture_percentages_are_exact(self) -> None:
        # Non-100 total so returning raw counts cannot pass as percentages.
        p = risk_model.ci_posture(
            success=3, action_required=5, failure=1, cancelled=1, startup_failure=0
        )
        self.assertEqual(p["total_runs"], 10)
        self.assertEqual(p["success_pct"], 30.0)
        self.assertEqual(p["action_required_pct"], 50.0)
        self.assertEqual(p["failure_pct"], 10.0)
        self.assertEqual(p["cancelled_pct"], 10.0)
        self.assertEqual(p["startup_failure_pct"], 0.0)

    def test_ci_posture_window_figures(self) -> None:
        p = risk_model.ci_posture(
            success=13, action_required=65, failure=17, cancelled=4, startup_failure=1
        )
        self.assertEqual(p["total_runs"], 100)
        self.assertEqual(p["action_required_pct"], 65.0)
        self.assertEqual(p["success_pct"], 13.0)
        with self.assertRaises(ValueError):
            risk_model.ci_posture(
                success=0, action_required=0, failure=0, cancelled=0, startup_failure=0
            )


if __name__ == "__main__":
    unittest.main()
