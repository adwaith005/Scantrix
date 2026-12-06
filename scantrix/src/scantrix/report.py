"""CSV report exporter for Scantrix scan sessions."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path

from scantrix.scanner import ObservationType, ScanResult


def default_report_path(scan: ScanResult, reports_dir: str | Path | None = None) -> Path:
    """Build a safe, cross-platform default CSV filename in the user's working directory."""
    base_dir = Path(reports_dir) if reports_dir is not None else Path.cwd()
    mode_slug = scan.mode.lower().replace(" ", "_")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    session_part = f"session{scan.session_id}_" if scan.session_id is not None else ""
    return base_dir / f"scantrix_{mode_slug}_{session_part}{stamp}.csv"


def export_scan_to_csv(scan: ScanResult, output_path: str | Path | None = None) -> Path:
    """Write a ScanResult to a structured CSV file and return the resulting Path."""
    if not scan.results:
        raise ValueError("Cannot export an empty scan result. Run a lab scan first.")

    destination = Path(output_path) if output_path is not None else default_report_path(scan)
    destination.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "session_id",
        "timestamp",
        "target",
        "mode",
        "observation_type",
        "observation_label",
        "profile_name",
        "port",
        "protocol",
        "status",
        "service_name",
        "risk_level",
        "detail",
        "recommendation",
    ]

    with destination.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for item in scan.results:
            writer.writerow(
                {
                    "session_id": scan.session_id if scan.session_id is not None else "unsaved",
                    "timestamp": scan.timestamp,
                    "target": scan.target,
                    "mode": scan.mode,
                    "observation_type": item.observation_type,
                    "observation_label": ObservationType.label(item.observation_type),
                    "profile_name": scan.profile_name,
                    "port": item.port,
                    "protocol": item.protocol,
                    "status": item.status,
                    "service_name": item.service_name,
                    "risk_level": item.risk_level,
                    "detail": item.detail,
                    "recommendation": item.recommendation,
                }
            )

    return destination
