# Governance Report Pack (2026–2030)

This folder includes a multi-audience governance documentation pack:

- `INSTITUTIONAL_GRADE_AGI_ASI_GOVERNANCE_2026_2030.md` (master reference)
- `BOARD_BRIEF_AGI_ASI_GOVERNANCE_2026_2030.md` (board package)
- `REGULATOR_EXAM_PACK_AI_GOVERNANCE_2026_2030.md` (regulator packet template)
- `ENGINEERING_IMPLEMENTATION_PLAYBOOK_AI_GOVERNANCE_2026_2030.md` (engineering playbook)
<<<<<<< HEAD
- `DAILY_GIEN_DEVSECOPS_DOSSIER_V2.4.md` (historical fictional dossier)
- `../specifications/SENTINEL_EDITION_1_GOVERNANCE_SPEC.md` (historical fictional specification)
- `GIEN_PHASE_VI_DELTA_PLANETARY_GOVERNANCE_DOSSIER.md` (historical fictional dossier)
- `../specifications/GIEN_PHASE_VI_DELTA_TECHNICAL_SPECIFICATION.md` (historical fictional specification)
- `SENTINEL_SUPERVISORY_MONOGRAPH_V1.md` (historical fictional monograph)
- `GIEN_GALACTIC_SUPERVISORY_CORPUS_V1.md` (historical fictional corpus)
- `DAILY_GIEN_DOSSIER_2026-07-18_PHASE_VI_DELTA.md` (historical fictional dossier)
- `NAVIGATING_AI_SAFETY_GLOBAL_GOVERNANCE_SENTINEL_V24.md` (multi-audience report, Sentinel/GIEN v2.4 Edition 2)
=======
- `DAILY_GIEN_DEVSECOPS_DOSSIER_V2.4.md` (daily DevSecOps verification dossier)
- `DAILY_GIEN_DOSSIER_2026-07-18_PHASE_VI_DELTA.md` (daily Phase VI-δ dossier)
- `GIEN_GALACTIC_SUPERVISORY_CORPUS_V1.md` (galactic supervisory corpus)
- `GIEN_PHASE_VI_DELTA_PLANETARY_GOVERNANCE_DOSSIER.md` (planetary governance dossier)
- `SENTINEL_SUPERVISORY_MONOGRAPH_V1.md` (supervisory monograph)
- `NAVIGATING_AI_SAFETY_GLOBAL_GOVERNANCE_SENTINEL_V24.md` (unified three-layer multi-audience report, Sentinel/GIEN v2.4 Edition 2)
- `SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035.md` (master blueprint and reference architecture 2026-2035, Sentinel/GIEN v2.4)
- `SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035_EDITION_2.md` (master blueprint Edition 2, deep component contracts and refreshed baselines, Sentinel/GIEN v2.4)
- `../specifications/GIEN_PHASE_VI_DELTA_TECHNICAL_SPECIFICATION.md` (Phase VI-δ technical specification)
- `../specifications/SENTINEL_EDITION_1_GOVERNANCE_SPEC.md` (Edition 1 governance specification)
>>>>>>> origin/main
- `governance_reports_manifest.json` (machine-readable report inventory)
- `../schemas/governance_reports_manifest.schema.json` (manifest reference schema)

## Validation

Run the structural validator:

```bash
python3 -m unittest discover tool_tests
python3 tools/validate_governance_reports.py
python3 tools/validate_governance_reports.py --json
make governance-validate-json-check
make governance-check
```

The validator checks:
- required `<title>`, `<abstract>`, `<content>` wrappers
- required section anchors per audience artifact
- basic title-content sanity
- report index consistency in `README_GOVERNANCE_REPORTS.md`
- report inventory consistency in `governance_reports_manifest.json`
- manifest entries must map exactly to the governed report set (no missing or unexpected entries)
- manifest report paths must exist in the repository
- manifest schema integrity for required root/item fields

## Optional local git hook

A local pre-commit configuration is available at repository root:

```bash
pre-commit install
pre-commit run --all-files
```

The hook configuration in `.pre-commit-config.yaml` runs:
- `make governance-validate` on pre-commit (fast local check)
- `make governance-check` on pre-push (full suite)
