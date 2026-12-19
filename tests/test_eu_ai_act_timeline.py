import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / "scripts" / "validate_eu_ai_act_timeline.py"
SPEC = importlib.util.spec_from_file_location(
    "validate_eu_ai_act_timeline", VALIDATOR_PATH
)
if SPEC is None or SPEC.loader is None:
    raise ImportError(f"Cannot load timeline validator from {VALIDATOR_PATH}")
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

BEGIN_MARKER = VALIDATOR.BEGIN_MARKER
END_MARKER = VALIDATOR.END_MARKER
load_registry = VALIDATOR.load_registry
render_block = VALIDATOR.render_block
validate_marked_block = VALIDATOR.validate_marked_block


class EuAiActTimelineTests(unittest.TestCase):
    def setUp(self):
        self.registry_path = ROOT / "compliance/legal_milestones/eu_ai_act.json"
        self.registry = load_registry(self.registry_path)

    def test_registry_has_the_amended_application_dates(self):
        dates = {item["id"]: item["date"] for item in self.registry["milestones"]}
        self.assertEqual(
            dates,
            {
                "general_application": "2026-08-02",
                "article_5_amendments": "2026-12-02",
                "article_50_2_transition": "2026-12-02",
                "annex_iii_high_risk": "2027-12-02",
                "annex_i_high_risk": "2028-08-02",
                "public_authority_high_risk": "2030-08-02",
            },
        )

    def test_rendered_block_disambiguates_annex_iii_and_annex_i(self):
        block = render_block(self.registry)
        self.assertIn("| 2 December 2027 |", block)
        self.assertIn("| 2 August 2028 |", block)
        # Equal-date milestones must retain the registry's explicit order.
        self.assertLess(
            block.index("Specified amended Article 5 provisions apply"),
            block.index(
                "Transition for certain pre-existing synthetic-content systems"
            ),
        )
        self.assertIn("not the application date for every high-risk obligation", block)
        self.assertIn(BEGIN_MARKER, block)
        self.assertIn(END_MARKER, block)

    def test_marked_block_validation_rejects_stale_content(self):
        expected = render_block(self.registry)
        valid_document = f"Intro\n{expected}\nRemainder\n"
        self.assertEqual(
            validate_marked_block(valid_document, expected, "fixture.md"),
            [],
        )
        stale_document = valid_document.replace("2 August 2028", "2 August 2027")
        errors = validate_marked_block(stale_document, expected, "fixture.md")
        self.assertTrue(
            any("generated milestone block is stale" in error for error in errors)
        )

    def test_marked_block_validation_rejects_missing_or_duplicate_markers(self):
        expected = render_block(self.registry)
        missing_errors = validate_marked_block("no block", expected, "fixture.md")
        self.assertTrue(
            any(
                "expected exactly one generated milestone block" in error
                for error in missing_errors
            )
        )
        duplicate_errors = validate_marked_block(
            f"{expected}\n{expected}", expected, "fixture.md"
        )
        self.assertTrue(
            any(
                "expected exactly one generated milestone block" in error
                for error in duplicate_errors
            )
        )


if __name__ == "__main__":
    unittest.main()
