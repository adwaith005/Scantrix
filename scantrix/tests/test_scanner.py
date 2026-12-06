"""Unit tests for Scantrix scanner backend, socket demo, and policy guards."""

from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from scantrix.scanner import (
    ObservationType,
    PortSpecificationError,
    TargetValidationError,
    get_service_info,
    parse_ports,
    resolve_profile_for_target,
    run_local_socket_demo,
    run_local_socket_lab_scan,
    run_simulated_scan,
    validate_target,
)


class TestTargetValidation(unittest.TestCase):
    """Ensure external hosts are strictly blocked while localhost/lab targets are allowed."""

    def test_allows_localhost_and_virtual_lab(self) -> None:
        self.assertEqual(validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_target("localhost"), "127.0.0.1")
        self.assertEqual(validate_target("::1"), "::1")
        self.assertEqual(validate_target("lab://home-router"), "lab://home-router")
        self.assertEqual(resolve_profile_for_target("lab://web-server-01"), "web_server")

    def test_blocks_external_ips_and_domains(self) -> None:
        for external in ("8.8.8.8", "192.168.1.1", "10.0.0.5", "example.com", "scanme.nmap.org"):
            with self.assertRaises(TargetValidationError):
                validate_target(external)

    def test_blocks_virtual_lab_when_real_socket_required(self) -> None:
        with self.assertRaises(TargetValidationError):
            validate_target("lab://home-router", allow_virtual_lab=False)


class TestPortParser(unittest.TestCase):
    """Verify safe port parsing and validation."""

    def test_parses_ports_and_ranges(self) -> None:
        self.assertEqual(parse_ports("443, 22, 80, 20-22"), [20, 21, 22, 80, 443])

    def test_rejects_invalid_specs(self) -> None:
        for bad in ("", "   ", "abc", "0", "65536", "100-50", "1-600"):
            with self.assertRaises(PortSpecificationError):
                parse_ports(bad)


class TestSimulatedScanner(unittest.TestCase):
    """Verify deterministic educational simulated lab scans."""

    def test_simulated_profile_results_and_labels(self) -> None:
        progress_calls: list[tuple[int, int, int]] = []

        def _cb(done: int, total: int, result) -> None:
            progress_calls.append((done, total, result.port))

        scan = run_simulated_scan(profile_id="beginner_home", step_delay=0.0, progress_callback=_cb)
        self.assertEqual(scan.observation_type, ObservationType.SIMULATED)
        self.assertEqual(scan.total_ports, 9)
        self.assertEqual(scan.open_count, 4)
        self.assertEqual(scan.closed_count, 5)
        self.assertEqual(len(progress_calls), 9)
        self.assertTrue(all(r.observation_type == ObservationType.SIMULATED for r in scan.results))
        self.assertTrue(len(scan.recommendations) >= 1)

    def test_cancel_event_stops_simulated_scan_early(self) -> None:
        cancel = threading.Event()

        def _cb(done: int, _total: int, _res) -> None:
            if done == 2:
                cancel.set()

        scan = run_simulated_scan(
            profile_id="custom",
            custom_ports=[21, 22, 23, 80, 443],
            step_delay=0.0,
            progress_callback=_cb,
            cancel_event=cancel,
        )
        self.assertEqual(scan.total_ports, 2)


class TestLocalSocketLab(unittest.TestCase):
    """Verify real 127.0.0.1 TCP socket demo and local loopback scanner."""

    def test_controlled_local_socket_demo(self) -> None:
        report = run_local_socket_demo(message="HELLO_TEST")
        self.assertEqual(report.host, "127.0.0.1")
        self.assertEqual(report.open_probe_status, "OPEN")
        self.assertEqual(report.closed_probe_status, "CLOSED")
        self.assertIn("HELLO_TEST", report.server_response)
        self.assertIn("SCANTRIX-LAB-SERVER", report.server_response)
        self.assertGreater(report.open_port, 0)
        self.assertNotEqual(report.open_port, report.closed_port)
        self.assertGreaterEqual(len(report.steps), 5)

    def test_local_socket_lab_scan_observes_open_and_closed(self) -> None:
        scan = run_local_socket_lab_scan(target="127.0.0.1", spawn_demo_listeners=True)
        self.assertEqual(scan.observation_type, ObservationType.ACTUAL_LOCALHOST)
        self.assertEqual(scan.target, "127.0.0.1")
        self.assertGreaterEqual(scan.open_count, 2)
        self.assertGreaterEqual(scan.closed_count, 1)
        self.assertTrue(all(r.observation_type == ObservationType.ACTUAL_LOCALHOST for r in scan.results))

    def test_local_socket_lab_blocks_external_ip(self) -> None:
        with self.assertRaises(TargetValidationError):
            run_local_socket_lab_scan(target="8.8.8.8", ports=[80])


class TestServiceKnowledgeBase(unittest.TestCase):
    """Verify service encyclopedia lookup and fallback."""

    def test_known_and_unknown_ports(self) -> None:
        ssh = get_service_info(22)
        self.assertEqual(ssh.name, "SSH")
        self.assertEqual(ssh.risk_level, "Low")

        telnet = get_service_info(23)
        self.assertEqual(telnet.name, "Telnet")
        self.assertEqual(telnet.risk_level, "High")

        custom = get_service_info(49152)
        self.assertEqual(custom.name, "TCP-49152")
        self.assertEqual(custom.risk_level, "Info")


if __name__ == "__main__":
    unittest.main()
