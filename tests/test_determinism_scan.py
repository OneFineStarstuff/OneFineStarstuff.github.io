"""Regression tests for the fail-closed determinism source scanner."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "scripts" / "determinism_scan.sh"


def run_scanner(source_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(SCANNER), str(source_root)],
        check=False,
        capture_output=True,
        text=True,
    )


def test_scanner_ignores_comment_only_mentions(tmp_path: Path) -> None:
    source_root = tmp_path / "src"
    source_root.mkdir()
    (source_root / "comment.ts").write_text(
        "\n".join(
            [
                "// Math.random is prohibited in executable code",
                "/** Do not use Math.random in this module. */",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    result = run_scanner(source_root)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "DETERMINISTIC" in result.stdout


def test_scanner_rejects_executable_math_random(tmp_path: Path) -> None:
    source_root = tmp_path / "src"
    source_root.mkdir()
    (source_root / "unsafe.ts").write_text(
        "export const value = Math.random();\n", encoding="utf-8"
    )

    result = run_scanner(source_root)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "NODETERMINISM" in result.stdout
