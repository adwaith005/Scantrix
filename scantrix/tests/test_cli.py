"""Unit tests for Scantrix Nmap-inspired Rich CLI and console entrypoint."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from rich.console import Console

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from scantrix import __tagline__, __version__, main
from scantrix.cli import ScantrixCLI
from scantrix.database import ScanDatabase


class TestScantrixCLI(unittest.TestCase):
    """Verify Nmap-inspired CLI rendering, flags, and CSV export integration."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "cli_test.db"
        self.db = ScanDatabase(db_path=self.db_path)
        self.console = Console(record=True, width=120)
        self.cli = ScantrixCLI(db=self.db, console=self.console)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_simulated_scan_and_export(self) -> None:
        scan = self.cli.execute_simulated_scan(profile_id="beginner_home", step_delay=0.0)
        self.assertIsNotNone(scan.session_id)

        out_csv = Path(self.temp_dir.name) / "cli_out.csv"
        exported = self.cli.export_last_scan(output_path=out_csv)
        self.assertEqual(exported, out_csv)
        self.assertTrue(out_csv.exists())

        output_text = self.console.export_text()
        self.assertIn("Scantrix", output_text)
        self.assertIn("SIMULATED", output_text)
        self.assertIn("open", output_text)
        self.assertIn("closed", output_text)

    def test_socket_demo_and_guides(self) -> None:
        self.cli.show_banner()
        self.cli.run_socket_demo_view(message="CLI_ECHO")
        self.cli.show_services_guide()
        self.cli.show_ethics_notice()

        output_text = self.console.export_text()
        self.assertIn(__tagline__, output_text)
        self.assertIn("CLI_ECHO", output_text)
        self.assertIn("127.0.0.1", output_text)
        self.assertIn("SSH", output_text)
        self.assertIn("Authorized Use Only", output_text)

    def test_nmap_style_target_and_flags(self) -> None:
        csv_file = Path(self.temp_dir.name) / "nmap_flag_export.csv"
        rc = main.main(
            [
                "lab://web-server-01",
                "-p",
                "22,80,443,3306",
                "-q",
                "--db-path",
                str(self.db_path),
                "-oC",
                str(csv_file),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(csv_file.exists())

        self.assertEqual(main.main(["--history", "-q", "--db-path", str(self.db_path)]), 0)
        self.assertEqual(main.main(["--inspect", "1", "-q", "--db-path", str(self.db_path)]), 0)
        self.assertEqual(main.main(["--services", "-q", "--db-path", str(self.db_path)]), 0)
        self.assertEqual(main.main(["--ethics", "-q", "--db-path", str(self.db_path)]), 0)
        self.assertEqual(main.main(["--demo", "-q", "--db-path", str(self.db_path)]), 0)

    def test_external_target_is_blocked(self) -> None:
        rc = main.main(["8.8.8.8", "-q", "--db-path", str(self.db_path)])
        self.assertEqual(rc, 2)

    def test_version_flag(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                main.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, buf.getvalue())
        self.assertIn("Scantrix", buf.getvalue())
        self.assertIn(__tagline__, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
