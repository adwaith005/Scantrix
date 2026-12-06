"""Scantrix core backend: ethical lab scanner, local TCP socket demo, and service knowledge base.

All real socket operations are strictly restricted to localhost (127.0.0.1 / ::1)
and controlled local lab demonstrations. External network scanning is blocked.
"""

from __future__ import annotations

import errno
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable


class TargetValidationError(ValueError):
    """Raised when a target violates Scantrix's localhost/lab-only policy."""


class PortSpecificationError(ValueError):
    """Raised when a port string or port list cannot be parsed safely."""


class ObservationType:
    """Explicit tags separating virtual simulations from real local socket probes."""

    SIMULATED = "SIMULATED"
    ACTUAL_LOCALHOST = "ACTUAL_LOCALHOST"

    LABELS = {
        SIMULATED: "Simulated Lab Profile",
        ACTUAL_LOCALHOST: "Actual Localhost Socket (127.0.0.1)",
    }

    @classmethod
    def label(cls, value: str) -> str:
        """Return a human-readable label for an observation type."""
        return cls.LABELS.get(value, value)


ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_PORTS_PER_SCAN = 512

ETHICAL_GUIDELINES = [
    (
        "Authorized Use Only",
        "Only test systems, labs, or loopback services you explicitly own or have written permission to assess.",
    ),
    (
        "Loopback & Simulation Boundary",
        "Scantrix blocks external IPs and domains at the backend level. Real sockets only connect to 127.0.0.1.",
    ),
    (
        "Defensive Mindset",
        "Identifying open ports helps administrators reduce attack surface, disable legacy services, and apply firewalls.",
    ),
    (
        "Clear Evidence Labeling",
        "Scantrix tags every finding as either SIMULATED or ACTUAL_LOCALHOST so lab exercises are never confused with live audits.",
    ),
]


@dataclass(frozen=True)
class ServiceInfo:
    """Educational metadata and hardening guidance for a TCP port/service."""

    port: int
    name: str
    protocol: str
    summary: str
    risk_level: str
    recommendation: str


COMMON_SERVICES: dict[int, ServiceInfo] = {
    20: ServiceInfo(
        20,
        "FTP-Data",
        "TCP",
        "File Transfer Protocol data channel; transfers files without encryption.",
        "High",
        "Replace plain FTP with SFTP (port 22) or FTPS to protect credentials and data in transit.",
    ),
    21: ServiceInfo(
        21,
        "FTP",
        "TCP",
        "File Transfer Protocol control channel; transmits usernames and passwords in plaintext.",
        "High",
        "Disable plain FTP if unused, or migrate to SFTP/SCP over SSH.",
    ),
    22: ServiceInfo(
        22,
        "SSH",
        "TCP",
        "Secure Shell for encrypted remote administration and tunneling.",
        "Low",
        "Enforce key-based authentication, disable root login, and restrict access with firewall rules.",
    ),
    23: ServiceInfo(
        23,
        "Telnet",
        "TCP",
        "Legacy unencrypted remote terminal protocol; all keystrokes are sent in plaintext.",
        "High",
        "Disable Telnet immediately and use SSH (port 22) instead.",
    ),
    25: ServiceInfo(
        25,
        "SMTP",
        "TCP",
        "Simple Mail Transfer Protocol for routing email between servers.",
        "Medium",
        "Require TLS encryption, configure SPF/DKIM/DMARC, and prevent open mail relays.",
    ),
    53: ServiceInfo(
        53,
        "DNS",
        "TCP",
        "Domain Name System used for zone transfers and large DNS responses.",
        "Medium",
        "Restrict TCP zone transfers (AXFR) to authorized secondary DNS servers only.",
    ),
    80: ServiceInfo(
        80,
        "HTTP",
        "TCP",
        "Unencrypted Hypertext Transfer Protocol for web traffic.",
        "Medium",
        "Redirect HTTP traffic to HTTPS (port 443) using HSTS and modern TLS certificates.",
    ),
    110: ServiceInfo(
        110,
        "POP3",
        "TCP",
        "Post Office Protocol v3 for retrieving email without built-in encryption.",
        "High",
        "Use POP3S (port 995) with TLS or migrate to encrypted IMAP.",
    ),
    135: ServiceInfo(
        135,
        "MSRPC",
        "TCP",
        "Microsoft Remote Procedure Call endpoint mapper used by Windows services.",
        "Medium",
        "Block external access at the firewall; expose RPC only on trusted internal segments.",
    ),
    139: ServiceInfo(
        139,
        "NetBIOS-SSN",
        "TCP",
        "Legacy NetBIOS Session Service used for older Windows file sharing.",
        "High",
        "Disable NetBIOS over TCP/IP when not needed and block at perimeter firewalls.",
    ),
    143: ServiceInfo(
        143,
        "IMAP",
        "TCP",
        "Internet Message Access Protocol for email retrieval (plaintext without STARTTLS).",
        "Medium",
        "Enforce IMAPS (port 993) or mandatory STARTTLS.",
    ),
    443: ServiceInfo(
        443,
        "HTTPS",
        "TCP",
        "HTTP over TLS/SSL providing encrypted, authenticated web communication.",
        "Low",
        "Keep TLS 1.2/1.3 enabled, disable weak ciphers, and renew certificates automatically.",
    ),
    445: ServiceInfo(
        445,
        "SMB",
        "TCP",
        "Server Message Block for file/printer sharing; frequent target for lateral movement.",
        "High",
        "Disable SMBv1, require SMB signing, and never expose port 445 to untrusted networks.",
    ),
    3306: ServiceInfo(
        3306,
        "MySQL",
        "TCP",
        "MySQL / MariaDB relational database listener.",
        "High",
        "Bind database to 127.0.0.1 or a private VLAN, enforce strong auth, and use TLS.",
    ),
    3389: ServiceInfo(
        3389,
        "RDP",
        "TCP",
        "Remote Desktop Protocol for graphical remote Windows access.",
        "High",
        "Place RDP behind a VPN, enable Network Level Authentication (NLA), and require MFA.",
    ),
    5432: ServiceInfo(
        5432,
        "PostgreSQL",
        "TCP",
        "PostgreSQL database server port.",
        "High",
        "Restrict pg_hba.conf to trusted local/app hosts and require SSL connections.",
    ),
    6379: ServiceInfo(
        6379,
        "Redis",
        "TCP",
        "In-memory key-value store often deployed without authentication by default.",
        "High",
        "Bind Redis to localhost, configure ACL passwords, and rename dangerous commands.",
    ),
    8080: ServiceInfo(
        8080,
        "HTTP-Alt",
        "TCP",
        "Alternate HTTP port commonly used by dev servers, proxies, and admin consoles.",
        "Medium",
        "Verify no debug/admin panels are exposed unintentionally and front with HTTPS.",
    ),
    8443: ServiceInfo(
        8443,
        "HTTPS-Alt",
        "TCP",
        "Alternate HTTPS port for web consoles and APIs.",
        "Low",
        "Maintain strong TLS settings and restrict management UIs by IP or authentication.",
    ),
}


@dataclass(frozen=True)
class SimulatedLabProfile:
    """Predefined educational lab scenario with deterministic virtual port states."""

    profile_id: str
    name: str
    virtual_target: str
    description: str
    ports: tuple[int, ...]
    open_ports: frozenset[int]
    banners: dict[int, str] = field(default_factory=dict)


SIMULATED_PROFILES: dict[str, SimulatedLabProfile] = {
    "beginner_home": SimulatedLabProfile(
        profile_id="beginner_home",
        name="Beginner Home Router Lab",
        virtual_target="lab://home-router",
        description="Simulates a typical home gateway with web admin, DNS, and an alternate proxy port open.",
        ports=(21, 22, 23, 53, 80, 443, 445, 3389, 8080),
        open_ports=frozenset({53, 80, 443, 8080}),
        banners={
            53: "dnsmasq-lab 2.89",
            80: "lighttpd-lab/1.4 (Router HTTP UI)",
            443: "TLS 1.3 Gateway Admin",
            8080: "Dev Proxy Console",
        },
    ),
    "web_server": SimulatedLabProfile(
        profile_id="web_server",
        name="Web Server Hardening Lab",
        virtual_target="lab://web-server-01",
        description="Simulates a cloud web host where an internal MySQL database port was accidentally left open.",
        ports=(21, 22, 25, 80, 443, 3306, 5432, 6379, 8080),
        open_ports=frozenset({22, 80, 443, 3306}),
        banners={
            22: "OpenSSH_9.6_lab",
            80: "nginx-lab/1.24 (Redirect to HTTPS recommended)",
            443: "nginx-lab/1.24 (TLS 1.3)",
            3306: "MySQL_lab 8.0 (Exposed DB Warning)",
        },
    ),
    "legacy_audit": SimulatedLabProfile(
        profile_id="legacy_audit",
        name="Legacy Host Audit Lab",
        virtual_target="lab://legacy-workstation",
        description="Simulates an unhardened workstation running insecure legacy protocols (FTP, Telnet, SMB, RDP).",
        ports=(21, 22, 23, 80, 110, 139, 443, 445, 3389),
        open_ports=frozenset({21, 23, 80, 139, 445, 3389}),
        banners={
            21: "vsftpd-lab 2.3 (Plaintext FTP)",
            23: "telnetd-lab (Unencrypted)",
            80: "Apache-lab/2.4",
            139: "NetBIOS Session Service",
            445: "Samba-lab SMB",
            3389: "xrdp-lab Remote Desktop",
        },
    ),
    "custom": SimulatedLabProfile(
        profile_id="custom",
        name="Custom Virtual Lab",
        virtual_target="lab://custom-sandbox",
        description="Simulates a virtual sandbox over any custom port range or list you specify.",
        ports=(21, 22, 23, 80, 443, 3306, 8080),
        open_ports=frozenset({22, 80, 443, 8080}),
        banners={
            22: "OpenSSH_lab",
            80: "HTTP_lab",
            443: "HTTPS_lab",
            8080: "HTTP-Alt_lab",
        },
    ),
}

TARGET_TO_PROFILE: dict[str, str] = {
    profile.virtual_target: profile_id for profile_id, profile in SIMULATED_PROFILES.items()
}


@dataclass
class PortResult:
    """Single port evaluation result (either simulated or actual localhost socket)."""

    port: int
    status: str
    service_name: str
    protocol: str
    risk_level: str
    observation_type: str
    detail: str
    recommendation: str


@dataclass
class ScanResult:
    """Complete result bundle for one Scantrix lab scan session."""

    target: str
    mode: str
    observation_type: str
    profile_name: str
    timestamp: str
    duration_seconds: float
    results: list[PortResult]
    recommendations: list[str]
    session_id: int | None = None

    @property
    def total_ports(self) -> int:
        return len(self.results)

    @property
    def open_ports(self) -> list[PortResult]:
        return [item for item in self.results if item.status == "OPEN"]

    @property
    def closed_ports(self) -> list[PortResult]:
        return [item for item in self.results if item.status == "CLOSED"]

    @property
    def open_count(self) -> int:
        return len(self.open_ports)

    @property
    def closed_count(self) -> int:
        return len(self.closed_ports)


@dataclass
class LocalSocketDemoReport:
    """Structured output of the controlled 127.0.0.1 TCP client-server lab demo."""

    host: str
    open_port: int
    closed_port: int
    client_message: str
    server_response: str
    open_probe_status: str
    closed_probe_status: str
    closed_error_detail: str
    round_trip_ms: float
    steps: list[str]


ProgressCallback = Callable[[int, int, PortResult], None]


def get_service_info(port: int) -> ServiceInfo:
    """Look up educational metadata for a TCP port."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    return ServiceInfo(
        port=port,
        name=f"TCP-{port}",
        protocol="TCP",
        summary="Unregistered or custom TCP application port.",
        risk_level="Info",
        recommendation=(
            f"Confirm whether a local application intentionally listens on TCP/{port}; "
            "close unused listeners and restrict access with a host firewall."
        ),
    )


def validate_target(target: str, allow_virtual_lab: bool = True) -> str:
    """Ensure the target is strictly a virtual lab identifier or localhost loopback.

    Raises TargetValidationError for any external IP address or domain name.
    """
    cleaned = target.strip()
    if not cleaned:
        raise TargetValidationError("Target cannot be empty. Use '127.0.0.1' or a 'lab://' profile.")

    lowered = cleaned.lower()
    if allow_virtual_lab and lowered.startswith("lab://"):
        if len(lowered) <= len("lab://"):
            raise TargetValidationError("Virtual lab target must include a lab name, e.g. 'lab://home-router'.")
        return lowered

    if lowered in ALLOWED_LOCAL_HOSTS:
        return "127.0.0.1" if lowered == "localhost" else lowered

    raise TargetValidationError(
        f"Blocked target '{target}': Scantrix strictly prohibits scanning external hosts or networks. "
        "Only simulated 'lab://' targets or '127.0.0.1' / 'localhost' are permitted."
    )


def resolve_profile_for_target(target: str) -> str:
    """Map a validated 'lab://...' target string to a simulated lab profile ID."""
    normalized = validate_target(target, allow_virtual_lab=True)
    if normalized in TARGET_TO_PROFILE:
        return TARGET_TO_PROFILE[normalized]
    if normalized.startswith("lab://"):
        return "custom"
    raise TargetValidationError(
        f"Target '{target}' is not a virtual 'lab://' target. Use '--local' for 127.0.0.1 socket probes."
    )


def parse_ports(port_spec: str) -> list[int]:
    """Parse a comma-separated port list and/or ranges (e.g., '22,80,443,8000-8005')."""
    if not port_spec or not port_spec.strip():
        raise PortSpecificationError("Port specification cannot be empty.")

    ports: set[int] = set()
    tokens = [token.strip() for token in port_spec.split(",") if token.strip()]
    if not tokens:
        raise PortSpecificationError("Provide at least one valid port number (1-65535).")

    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
                raise PortSpecificationError(f"Invalid port range '{token}'. Use start-end (e.g. 20-25).")
            start, end = int(parts[0].strip()), int(parts[1].strip())
            if start > end:
                raise PortSpecificationError(f"Invalid port range '{token}': start port exceeds end port.")
            if start < 1 or end > 65535:
                raise PortSpecificationError(f"Port range '{token}' must stay within 1-65535.")
            if (len(ports) + (end - start + 1)) > MAX_PORTS_PER_SCAN:
                raise PortSpecificationError(
                    f"Too many ports requested (limit: {MAX_PORTS_PER_SCAN} per lab scan)."
                )
            ports.update(range(start, end + 1))
        else:
            if not token.isdigit():
                raise PortSpecificationError(f"Invalid port '{token}'. Ports must be integers 1-65535.")
            port_num = int(token)
            if port_num < 1 or port_num > 65535:
                raise PortSpecificationError(f"Port {port_num} is out of range (must be 1-65535).")
            if len(ports) + 1 > MAX_PORTS_PER_SCAN:
                raise PortSpecificationError(
                    f"Too many ports requested (limit: {MAX_PORTS_PER_SCAN} per lab scan)."
                )
            ports.add(port_num)

    return sorted(ports)


def build_security_recommendations(results: Iterable[PortResult]) -> list[str]:
    """Generate prioritized, beginner-friendly security recommendations from scan results."""
    open_items = [item for item in results if item.status == "OPEN"]
    if not open_items:
        return [
            "No open ports detected in this test set — minimal exposed attack surface.",
            "Keep host firewall rules active and re-verify after installing new services.",
        ]

    recommendations: list[str] = []
    seen: set[str] = set()

    high_risk = [item for item in open_items if item.risk_level == "High"]
    if high_risk:
        port_list = ", ".join(f"{item.port}/{item.service_name}" for item in high_risk)
        msg = f"High-priority review: {port_list} open. Disable legacy plaintext protocols or restrict DB/admin ports."
        recommendations.append(msg)
        seen.add(msg)

    for item in open_items:
        if item.recommendation not in seen:
            recommendations.append(f"Port {item.port} ({item.service_name}): {item.recommendation}")
            seen.add(item.recommendation)

    return recommendations


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def run_simulated_scan(
    profile_id: str = "beginner_home",
    custom_ports: list[int] | None = None,
    custom_open_ports: set[int] | None = None,
    target_override: str | None = None,
    step_delay: float = 0.02,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> ScanResult:
    """Run an educational simulated port scan using a deterministic virtual lab profile."""
    if profile_id not in SIMULATED_PROFILES:
        raise ValueError(f"Unknown simulated lab profile '{profile_id}'.")

    profile = SIMULATED_PROFILES[profile_id]
    target = validate_target(target_override or profile.virtual_target, allow_virtual_lab=True)
    ports = sorted(set(custom_ports)) if custom_ports else list(profile.ports)
    if not ports:
        raise PortSpecificationError("At least one port is required to run a scan.")
    if len(ports) > MAX_PORTS_PER_SCAN:
        raise PortSpecificationError(f"Port count exceeds lab limit of {MAX_PORTS_PER_SCAN}.")

    open_set = set(custom_open_ports) if custom_open_ports is not None else set(profile.open_ports)
    if profile_id == "custom" and custom_open_ports is None and custom_ports:
        open_set = {p for p in ports if p in {22, 80, 443, 8080}}

    start_time = time.perf_counter()
    results: list[PortResult] = []
    total = len(ports)

    for idx, port in enumerate(ports, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break

        if step_delay > 0:
            time.sleep(step_delay)

        info = get_service_info(port)
        is_open = port in open_set
        status = "OPEN" if is_open else "CLOSED"
        if is_open:
            banner = profile.banners.get(port, f"{info.name} virtual service")
            detail = f"[SIMULATED] syn-ack — {banner}"
            risk = info.risk_level
            rec = info.recommendation
        else:
            detail = "[SIMULATED] conn-refused / firewall-reset"
            risk = "None"
            rec = "Port is closed; no exposed service on this port."

        port_result = PortResult(
            port=port,
            status=status,
            service_name=info.name,
            protocol=info.protocol,
            risk_level=risk,
            observation_type=ObservationType.SIMULATED,
            detail=detail,
            recommendation=rec,
        )
        results.append(port_result)
        if progress_callback is not None:
            progress_callback(idx, total, port_result)

    elapsed = round(time.perf_counter() - start_time, 3)
    return ScanResult(
        target=target,
        mode="Simulated Lab",
        observation_type=ObservationType.SIMULATED,
        profile_name=profile.name,
        timestamp=_utc_timestamp(),
        duration_seconds=elapsed,
        results=results,
        recommendations=build_security_recommendations(results),
    )


def _find_unused_loopback_port() -> int:
    """Ask the OS for a free ephemeral port on 127.0.0.1 and release it immediately."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", 0))
        return int(probe_sock.getsockname()[1])


def _probe_localhost_port(port: int, timeout: float = 0.15) -> tuple[bool, int, str]:
    """Perform a real TCP connect_ex probe strictly against 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        err_code = client.connect_ex(("127.0.0.1", port))
        if err_code == 0:
            return True, 0, "syn-ack (TCP 3-way handshake completed)"
        err_name = errno.errorcode.get(err_code, f"ERRNO_{err_code}")
        return False, err_code, f"conn-refused ({err_name})"


def run_local_socket_demo(message: str = "SCANTRIX_HELLO") -> LocalSocketDemoReport:
    """Demonstrate TCP/IP socket programming with a controlled 127.0.0.1 client & server."""
    payload = (message or "SCANTRIX_HELLO").strip()[:128]
    server_response = ""
    steps: list[str] = []

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_ready = threading.Event()
    server_error: list[str] = []

    try:
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(1)
        server_sock.settimeout(2.0)
        open_port = int(server_sock.getsockname()[1])
        steps.append(f"1. Local lab server bound socket to 127.0.0.1:{open_port} and entered LISTEN state.")

        def _serve_once() -> None:
            server_ready.set()
            try:
                conn, addr = server_sock.accept()
                with conn:
                    data = conn.recv(1024).decode("utf-8", errors="replace")
                    reply = f"SCANTRIX-LAB-SERVER/1.0 ACK [{addr[0]}:{addr[1]}] -> {data}"
                    conn.sendall(reply.encode("utf-8"))
            except OSError as exc:
                server_error.append(str(exc))

        thread = threading.Thread(target=_serve_once, daemon=True)
        thread.start()
        server_ready.wait(timeout=1.0)

        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_sock:
            client_sock.settimeout(1.5)
            client_sock.connect(("127.0.0.1", open_port))
            steps.append(f"2. Client socket completed TCP 3-way handshake with 127.0.0.1:{open_port} (OPEN).")
            client_sock.sendall(payload.encode("utf-8"))
            steps.append(f"3. Client sent TCP payload: '{payload}'.")
            server_response = client_sock.recv(1024).decode("utf-8", errors="replace")
            steps.append(f"4. Server responded over stream socket: '{server_response}'.")
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        thread.join(timeout=1.0)
        if server_error:
            raise RuntimeError(f"Local demo server error: {server_error[0]}")

        closed_port = _find_unused_loopback_port()
        while closed_port == open_port:
            closed_port = _find_unused_loopback_port()

        is_open, _err_code, closed_detail = _probe_localhost_port(closed_port, timeout=0.25)
        closed_status = "OPEN" if is_open else "CLOSED"
        steps.append(
            f"5. Client probed unbound port 127.0.0.1:{closed_port} -> {closed_status} ({closed_detail})."
        )
        steps.append("6. Both server and client sockets closed cleanly.")

        return LocalSocketDemoReport(
            host="127.0.0.1",
            open_port=open_port,
            closed_port=closed_port,
            client_message=payload,
            server_response=server_response,
            open_probe_status="OPEN",
            closed_probe_status=closed_status,
            closed_error_detail=closed_detail,
            round_trip_ms=rtt_ms,
            steps=steps,
        )
    finally:
        try:
            server_sock.close()
        except OSError:
            pass


def run_local_socket_lab_scan(
    target: str = "127.0.0.1",
    ports: list[int] | None = None,
    spawn_demo_listeners: bool = True,
    timeout: float = 0.15,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> ScanResult:
    """Run a real TCP socket scan strictly against 127.0.0.1 (localhost)."""
    validated_host = validate_target(target, allow_virtual_lab=False)
    demo_servers: list[socket.socket] = []
    stop_flag = threading.Event()

    try:
        scan_ports: list[int]
        demo_open_ports: set[int] = set()

        if ports is None:
            base_ports = [21, 22, 23, 80, 443, 3306, 8080]
            if spawn_demo_listeners:
                for _ in range(2):
                    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(4)
                    srv.settimeout(0.2)
                    demo_port = int(srv.getsockname()[1])
                    demo_servers.append(srv)
                    demo_open_ports.add(demo_port)
                closed_ephemeral = _find_unused_loopback_port()
                base_ports.extend(sorted(demo_open_ports))
                base_ports.append(closed_ephemeral)
            scan_ports = sorted(set(base_ports))
        else:
            if len(ports) > MAX_PORTS_PER_SCAN:
                raise PortSpecificationError(f"Port count exceeds lab limit of {MAX_PORTS_PER_SCAN}.")
            scan_ports = sorted(set(ports))

        if demo_servers:
            def _accept_loop(sock: socket.socket) -> None:
                while not stop_flag.is_set():
                    try:
                        conn, _ = sock.accept()
                        conn.close()
                    except socket.timeout:
                        continue
                    except OSError:
                        break

            for srv in demo_servers:
                threading.Thread(target=_accept_loop, args=(srv,), daemon=True).start()

        start_time = time.perf_counter()
        results: list[PortResult] = []
        total = len(scan_ports)

        for idx, port in enumerate(scan_ports, start=1):
            if cancel_event is not None and cancel_event.is_set():
                break

            is_open, _err_code, socket_detail = _probe_localhost_port(port, timeout=timeout)
            info = get_service_info(port)
            status = "OPEN" if is_open else "CLOSED"
            if port in demo_open_ports:
                service_name = "Local-Lab-Listener"
                detail = f"[ACTUAL SOCKET] {socket_detail} (Scantrix local demo listener)"
                risk = "Low"
                rec = "Temporary Scantrix demo socket; automatically closed after scan completes."
            elif is_open:
                service_name = info.name
                detail = f"[ACTUAL SOCKET] {socket_detail} on 127.0.0.1:{port}"
                risk = info.risk_level
                rec = info.recommendation
            else:
                service_name = info.name
                detail = f"[ACTUAL SOCKET] {socket_detail}"
                risk = "None"
                rec = "No active local listener detected on this loopback port."

            port_result = PortResult(
                port=port,
                status=status,
                service_name=service_name,
                protocol=info.protocol,
                risk_level=risk,
                observation_type=ObservationType.ACTUAL_LOCALHOST,
                detail=detail,
                recommendation=rec,
            )
            results.append(port_result)
            if progress_callback is not None:
                progress_callback(idx, total, port_result)

        elapsed = round(time.perf_counter() - start_time, 3)
        return ScanResult(
            target=validated_host,
            mode="Local Socket Lab",
            observation_type=ObservationType.ACTUAL_LOCALHOST,
            profile_name="Loopback 127.0.0.1 Socket Probe",
            timestamp=_utc_timestamp(),
            duration_seconds=elapsed,
            results=results,
            recommendations=build_security_recommendations(results),
        )
    finally:
        stop_flag.set()
        for srv in demo_servers:
            try:
                srv.close()
            except OSError:
                pass
