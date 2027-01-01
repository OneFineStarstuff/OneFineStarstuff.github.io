"""Tests for the deterministic simulated systemic-risk composite."""

from __future__ import annotations

import unittest

from scripts import eu_dossier_risk_model as risk_model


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
        self.assertAlmostEqual(
            risk_model.composite(risk_model.DEFAULT_WEIGHTS)["value"], 15.0833, places=4
        )
        self.assertAlmostEqual(
            risk_model.composite(risk_model.DEFAULT_WEIGHTS)["delta"], -0.1, places=6
        )

    def test_weights_must_sum_to_one(self) -> None:
        with self.assertRaises(ValueError):
            risk_model.composite({"C-SRI": 0.5})
        with self.assertRaises(KeyError):
            risk_model.composite({"NOT_AN_INDEX": 1.0})

    def test_fixture_values_match_sealed_dossier_365(self) -> None:
        self.assertEqual(risk_model.FIXTURE_365["headline"]["G-SRI"]["value"], 21.6)
        self.assertEqual(risk_model.FIXTURE_365["headline"]["S_sys"]["value"], 0.133)
        self.assertEqual(risk_model.FIXTURE_365["headline"]["p_doom_pct"], 0.05)
        self.assertEqual(risk_model.FIXTURE_365["sub_indices"]["CCR-I"]["value"], 13.6)

    def test_ci_posture_percentages_sum_to_100(self) -> None:
        p = risk_model.ci_posture(
            success=13, action_required=65, failure=17, cancelled=4, startup_failure=1
        )
        self.assertEqual(p["total_runs"], 100)
        total = sum(
            p[k]
            for k in (
                "success_pct",
                "action_required_pct",
                "failure_pct",
                "cancelled_pct",
                "startup_failure_pct",
            )
        )
        self.assertAlmostEqual(total, 100.0, places=1)


if __name__ == "__main__":
    unittest.main()
