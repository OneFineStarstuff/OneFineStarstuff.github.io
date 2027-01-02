"""Static regression checks for the 2027-01-01 EU dossier labelling fixes.

These checks guard against regressions that were found in the rev 2 review:
static pages without a simulated-data notice, dashboard cards hard-coded to an
older dossier, stale regime counts, and export names not derived from the
dossier fixture. They are text checks only and do not run the webapp.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SimulatedDataLabelTests(unittest.TestCase):
    def test_static_pages_carry_prominent_simulated_data_notice(self) -> None:
        for rel in ("index.html", "rag-agentic-dashboard/public/index.html"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("FICTIONAL GOVERNANCE SIMULATION", text, rel)
            self.assertIn("SIMULATED DATA, NOT EVIDENCE", text, rel)
            self.assertIn('aria-label="Simulated data notice"', text, rel)

    def test_dashboard_has_no_stale_hardcoded_dossier_364_values(self) -> None:
        text = (ROOT / "webapp/src/pages/Dashboard.tsx").read_text(encoding="utf-8")
        for stale in (
            "75th improving",
            "45th window",
            "ZTAI-02 76th",
            "Stage C day 63",
            "DI 0.952",
            "17 regimes",
        ):
            self.assertNotIn(stale, text)
        # WP-224 moved the dashboard onto the sealed 2027-002 fixture. The guard
        # must track the current fixture, and must also fail if the dashboard
        # falls back to the superseded Friday fixture.
        self.assertIn("DOSSIER_2027_002_HEADLINES", text)
        self.assertIn("DOSSIER_2027_002_PROVENANCE", text)
        self.assertNotIn("DOSSIER_2027_001_HEADLINES", text)
        self.assertNotIn("DOSSIER_2027_001_PROVENANCE", text)
        self.assertNotIn("DOSSIER_365_HEADLINES", text)
        self.assertNotIn("DOSSIER_365_PROVENANCE", text)
        self.assertIn("REGIMES.length", text)
        # The notice must be rendered from the fixture provenance label, not a
        # literal that can drift away from the sealed dossier.
        self.assertIn("p.label", text)

    def test_fixture_headlines_match_dossier_365(self) -> None:
        text = (ROOT / "webapp/src/data/dossier-2026-365.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn("76th improving window of the last 77", text)
        self.assertIn("Stage C build day 64", text)
        self.assertIn("DI 0.953", text)
        self.assertIn("SIMULATED FIXTURE - NOT LIVE TELEMETRY", text)
        dossier = (ROOT / "GIEN_Daily_Dossier_2026-12-31.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("76th improving of last 77", dossier)
        self.assertIn("Stage C build day", dossier)

    def test_fixture_headlines_match_dossier_2027_002(self) -> None:
        text = (ROOT / "webapp/src/data/dossier-2027-002.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn("78th improving window of the last 79", text)
        self.assertIn("Stage C build day 66", text)
        self.assertIn("DI 0.955", text)
        self.assertIn("prints delta -0.1", text)
        self.assertIn("SIMULATED FIXTURE - NOT LIVE TELEMETRY", text)
        dossier = (ROOT / "GIEN_Daily_Dossier_2027-01-02.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("78th improving of last 79", dossier)
        self.assertIn("0.131", dossier)

    def test_regime_data_is_honest_about_kind_and_count(self) -> None:
        text = (ROOT / "webapp/src/data/regimes.ts").read_text(encoding="utf-8")
        entries = re.findall(r"^\s*\{ name: '", text, flags=re.MULTILINE)
        self.assertEqual(len(entries), 18)
        self.assertIn("SIMULATED FIXTURE", text)
        icgc = [ln for ln in text.splitlines() if "'ICGC/GASO'" in ln][0]
        self.assertIn("kind: 'fictional-treaty'", icgc)
        for framework in ("NIST AI RMF 1.0", "ISO/IEC 42001"):
            line = [ln for ln in text.splitlines() if framework in ln][0]
            self.assertIn("kind: 'standard'", line)

    def test_compliance_views_do_not_claim_live_validation(self) -> None:
        table = (ROOT / "webapp/src/components/ComplianceMatrixTable.tsx").read_text(
            encoding="utf-8"
        )
        self.assertIn("Simulated fixture status only", table)
        self.assertIn("validated (fixture)", table)
        self.assertNotIn("JSON: validated.", table)
        for rel in (
            "webapp/src/pages/Compliance.tsx",
            "webapp/src/components/ComplianceMatrixTable.tsx",
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("17 regimes", text)

    def test_export_names_derive_from_fixture_not_literals(self) -> None:
        text = (ROOT / "webapp/src/lib/export.ts").read_text(encoding="utf-8")
        self.assertNotIn("'gien-compliance-2026-365'", text)
        self.assertNotIn("'gien-drills-2026-365'", text)
        self.assertIn("SOURCE_DOSSIER_SUFFIX", text)
        self.assertIn("SIMULATED FIXTURE - NOT LIVE TELEMETRY - NOT EVIDENCE", text)
        self.assertIn("PDF_WATERMARK", text)


if __name__ == "__main__":
    unittest.main()
