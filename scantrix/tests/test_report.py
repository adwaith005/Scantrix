"""Unit tests for Scantrix CSV report generation."""

from __future__ import annotations

import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from scantrix.report import default_report_path, export_scan_to_csv
from scantrix.scanner import ObservationType, ScanResult, run_simulated_scan


class TestCSVReport(unittest.TestCase):
    """Verify CSV export structure, naming, observation labels, and error handling."""

    def test_export_scan_to_csv(self) -> None:
        scan = run_simulated_scan(profile_id="beginner_home", step_delay=0.0)
        scan.session_id = 42

        default_name = default_report_path(scan).name
        self.assertTrue(default_name.startswith("scantrix_"))

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "report.csv"
            saved = export_scan_to_csv(scan, output_path=out_file)
            self.assertTrue(saved.exists())

            with saved.open("r", newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))

            self.assertEqual(len(rows), scan.total_ports)
            self.assertEqual(rows[0]["session_id"], "42")
            self.assertEqual(rows[0]["observation_type"], ObservationType.SIMULATED)
            self.assertIn("Simulated Lab Profile", rows[0]["observation_label"])

    def test_rejects_empty_scan(self) -> None:
        empty = ScanResult(
            target="lab://empty",
            mode="Simulated Lab",
            observation_type=ObservationType.SIMULATED,
            profile_name="Empty",
            timestamp="2026-01-01 00:00:00 UTC",
            duration_seconds=0.0,
            results=[],
            recommendations=[],
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                export_scan_to_csv(empty, output_path=Path(tmp) / "empty.csv")


if __name__ == "__main__":
    unittest.main()
