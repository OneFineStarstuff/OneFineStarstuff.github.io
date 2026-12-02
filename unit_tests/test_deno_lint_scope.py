"""Guard Deno lint source discovery against accidental allow-list narrowing."""

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_deno_lint_does_not_use_an_allow_list():
    """deno.json must lint every source file instead of a curated allow-list."""
    config = json.loads((REPO_ROOT / "deno.json").read_text(encoding="utf-8"))
    assert "include" not in config.get("lint", {})


def test_deno_lint_excludes_only_node_tooling_paths_from_lint():
    """Only node tooling directories may be excluded from Deno lint."""
    config = json.loads((REPO_ROOT / "deno.json").read_text(encoding="utf-8"))
    lint_excludes = set(config.get("lint", {}).get("exclude", []))
    assert {"scripts/", "lint/"} <= lint_excludes
