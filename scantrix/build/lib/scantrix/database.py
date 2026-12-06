"""SQLite persistence layer for Scantrix scan history (XDG-compliant)."""

from __future__ import annotations

import json
import os
import platform
import sqlite3
from pathlib import Path
from typing import Any

from scantrix.scanner import PortResult, ScanResult


def get_default_db_path() -> Path:
    """Return a writable, OS-appropriate user data path for SQLite history."""
    if platform.system() == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "Scantrix" / "scantrix_history.db"
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")
    return base / "scantrix" / "scantrix_history.db"


class ScanDatabase:
    """Manages local SQLite storage of Scantrix scan sessions and port results."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is None:
            self.db_path: str | Path = get_default_db_path()
        else:
            self.db_path = db_path

        if str(self.db_path) != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self._memory_conn: sqlite3.Connection | None = None
        if str(self.db_path) == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)

        self._initialize_schema()

    def _connect(self) -> sqlite3.Connection:
        if self._memory_conn is not None:
            conn = self._memory_conn
        else:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def close(self) -> None:
        """Close persistent in-memory database connection if used."""
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def _initialize_schema(self) -> None:
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_sessions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        observation_type TEXT NOT NULL,
                        profile_name TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        duration_seconds REAL NOT NULL,
                        total_ports INTEGER NOT NULL,
                        open_ports INTEGER NOT NULL,
                        closed_ports INTEGER NOT NULL,
                        recommendations_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS port_findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id INTEGER NOT NULL,
                        port INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        service_name TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        observation_type TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        recommendation TEXT NOT NULL,
                        FOREIGN KEY (session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
                    )
                    """
                )
        finally:
            if self._memory_conn is None:
                conn.close()

    def save_scan(self, scan: ScanResult) -> int:
        """Persist a ScanResult and all its PortResult rows. Returns the new session ID."""
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO scan_sessions (
                        target, mode, observation_type, profile_name, timestamp,
                        duration_seconds, total_ports, open_ports, closed_ports,
                        recommendations_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan.target,
                        scan.mode,
                        scan.observation_type,
                        scan.profile_name,
                        scan.timestamp,
                        scan.duration_seconds,
                        scan.total_ports,
                        scan.open_count,
                        scan.closed_count,
                        json.dumps(scan.recommendations),
                    ),
                )
                session_id = int(cursor.lastrowid)

                rows = [
                    (
                        session_id,
                        item.port,
                        item.status,
                        item.service_name,
                        item.protocol,
                        item.risk_level,
                        item.observation_type,
                        item.detail,
                        item.recommendation,
                    )
                    for item in scan.results
                ]
                conn.executemany(
                    """
                    INSERT INTO port_findings (
                        session_id, port, status, service_name, protocol,
                        risk_level, observation_type, detail, recommendation
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
            scan.session_id = session_id
            return session_id
        finally:
            if self._memory_conn is None:
                conn.close()

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent scan session summaries ordered newest-first."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, target, mode, observation_type, profile_name, timestamp,
                       duration_seconds, total_ports, open_ports, closed_ports
                FROM scan_sessions
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            if self._memory_conn is None:
                conn.close()

    def get_session(self, session_id: int) -> ScanResult | None:
        """Load a complete ScanResult (including all port findings) by session ID."""
        conn = self._connect()
        try:
            session_row = conn.execute(
                "SELECT * FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            if session_row is None:
                return None

            finding_rows = conn.execute(
                """
                SELECT port, status, service_name, protocol, risk_level,
                       observation_type, detail, recommendation
                FROM port_findings
                WHERE session_id = ?
                ORDER BY port ASC
                """,
                (session_id,),
            ).fetchall()

            results = [
                PortResult(
                    port=int(row["port"]),
                    status=str(row["status"]),
                    service_name=str(row["service_name"]),
                    protocol=str(row["protocol"]),
                    risk_level=str(row["risk_level"]),
                    observation_type=str(row["observation_type"]),
                    detail=str(row["detail"]),
                    recommendation=str(row["recommendation"]),
                )
                for row in finding_rows
            ]

            return ScanResult(
                session_id=int(session_row["id"]),
                target=str(session_row["target"]),
                mode=str(session_row["mode"]),
                observation_type=str(session_row["observation_type"]),
                profile_name=str(session_row["profile_name"]),
                timestamp=str(session_row["timestamp"]),
                duration_seconds=float(session_row["duration_seconds"]),
                results=results,
                recommendations=json.loads(str(session_row["recommendations_json"])),
            )
        finally:
            if self._memory_conn is None:
                conn.close()

    def delete_session(self, session_id: int) -> bool:
        """Delete a single scan session and its port findings. Returns True if removed."""
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute("DELETE FROM scan_sessions WHERE id = ?", (session_id,))
                return cursor.rowcount > 0
        finally:
            if self._memory_conn is None:
                conn.close()

    def clear_history(self) -> int:
        """Delete all saved scan sessions and return the count of removed sessions."""
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute("DELETE FROM scan_sessions")
                return int(cursor.rowcount)
        finally:
            if self._memory_conn is None:
                conn.close()
