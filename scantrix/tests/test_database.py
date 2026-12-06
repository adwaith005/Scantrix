"""Unit tests for Scantrix SQLite persistence and XDG path resolution."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from scantrix.database import ScanDatabase, get_default_db_path
from scantrix.scanner import ObservationType, run_simulated_scan


class TestScanDatabase(unittest.TestCase):
    """Verify SQLite schema, CRUD operations, XDG paths, and cascade deletes."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_history.db"
        self.db = ScanDatabase(db_path=self.db_path)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_save_list_and_get_session(self) -> None:
        scan = run_simulated_scan(profile_id="web_server", step_delay=0.0)
        session_id = self.db.save_scan(scan)
        self.assertEqual(session_id, 1)
        self.assertEqual(scan.session_id, 1)

        sessions = self.db.list_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["target"], "lab://web-server-01")
        self.assertEqual(sessions[0]["observation_type"], ObservationType.SIMULATED)
        self.assertEqual(sessions[0]["open_ports"], scan.open_count)

        loaded = self.db.get_session(session_id)
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.total_ports, scan.total_ports)
        self.assertEqual(loaded.open_count, scan.open_count)
        self.assertEqual(loaded.recommendations, scan.recommendations)

    def test_delete_and_clear_history(self) -> None:
        s1 = run_simulated_scan(profile_id="beginner_home", step_delay=0.0)
        s2 = run_simulated_scan(profile_id="legacy_audit", step_delay=0.0)
        id1 = self.db.save_scan(s1)
        id2 = self.db.save_scan(s2)

        self.assertTrue(self.db.delete_session(id1))
        self.assertIsNone(self.db.get_session(id1))
        self.assertIsNotNone(self.db.get_session(id2))

        removed = self.db.clear_history()
        self.assertEqual(removed, 1)
        self.assertEqual(self.db.list_sessions(), [])

    def test_xdg_default_db_path(self) -> None:
        with patch.dict(os.environ, {"XDG_DATA_HOME": "/tmp/custom_xdg"}):
            with patch("scantrix.database.platform.system", return_value="Linux"):
                self.assertEqual(
                    get_default_db_path(),
                    Path("/tmp/custom_xdg/scantrix/scantrix_history.db"),
                )


if __name__ == "__main__":
    unittest.main()
