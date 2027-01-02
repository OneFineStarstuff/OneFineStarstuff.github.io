"""Contract test for the daily EU dossier rule in the governance validator.

The validator entry for the 2027-01-02 daily EU dossier lists all seventeen
section headings. This test fails if the entry loses a heading or if the
validator stops rejecting a document that omits one of them.
"""

from tools.validate_governance_reports import REPORT_RULES, validate_file

DAILY_DOSSIER = "docs/reports/GIEN_EU_PQC_RSI_DOSSIER_2027-01-02_DAILY.md"


def _document(headings):
    """Return a minimal tagged document that carries the given headings."""
    parts = [
        "<title>",
        "Daily dossier validation fixture",
        "</title>",
        "<abstract>",
        "Fixture abstract.",
        "</abstract>",
        "<content>",
    ]
    parts.extend(headings)
    parts.append("</content>")
    return "\n".join(parts) + "\n"


def test_daily_dossier_rule_lists_seventeen_sections():
    """The daily dossier rule requires exactly seventeen section headings."""
    assert len(REPORT_RULES[DAILY_DOSSIER]) == 17


def test_daily_dossier_rule_passes_with_every_section(tmp_path):
    """A document that carries all seventeen headings validates cleanly."""
    headings = REPORT_RULES[DAILY_DOSSIER]
    path = tmp_path / "doc.md"
    path.write_text(_document(headings), encoding="utf-8")
    assert validate_file(path, headings) == []


def test_daily_dossier_rule_fails_when_any_section_is_removed(tmp_path):
    """Removing any single required heading makes validation report it."""
    headings = REPORT_RULES[DAILY_DOSSIER]
    path = tmp_path / "doc.md"
    for omitted in headings:
        kept = [heading for heading in headings if heading != omitted]
        path.write_text(_document(kept), encoding="utf-8")
        errors = validate_file(path, headings)
        assert any(omitted in error for error in errors), omitted
