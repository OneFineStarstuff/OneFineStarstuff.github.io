import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCANNER = Path(__file__).resolve().parents[1] / "scripts" / "determinism_scan.sh"


class DeterminismScanTests(unittest.TestCase):
    """Exercise the scanner against isolated source trees."""

    def setUp(self):
        """Create an isolated copy of the scanner."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        (self.root / "scripts").mkdir()
        shutil.copy(SCANNER, self.root / "scripts" / SCANNER.name)

    def scan(self):
        """Run the copied scanner and capture its result."""
        return subprocess.run(
            ["sh", str(self.root / "scripts" / SCANNER.name)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_clean_governed_sources_pass(self):
        """Accept governed source files without random calls."""
        source = self.root / "webapp" / "src"
        source.mkdir(parents=True)
        (source / "clean.ts").write_text("export const value = 42;\n")
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("DETERMINISTIC", result.stdout)

    def test_random_call_fails_for_each_governed_extension(self):
        """Reject random calls in every governed file extension."""
        source = self.root / "webapp" / "src"
        source.mkdir(parents=True)
        for extension in ("ts", "tsx", "js", "jsx"):
            with self.subTest(extension=extension):
                fixture = source / f"random.{extension}"
                fixture.write_text("const value = Math.random();\n")
                result = self.scan()
                self.assertEqual(result.returncode, 1)
                self.assertIn(fixture.name, result.stdout)
                fixture.unlink()

    def test_missing_source_directory_fails_closed(self):
        """Fail rather than report success when the source tree is missing."""
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not inspect", result.stderr)
        self.assertNotIn("DETERMINISTIC:", result.stdout)


if __name__ == "__main__":
    unittest.main()
