"""Rich-powered Nmap-inspired terminal interface for Scantrix."""

from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from scantrix import __tagline__, __version__
from scantrix.database import ScanDatabase
from scantrix.report import export_scan_to_csv
from scantrix.scanner import (
    COMMON_SERVICES,
    ETHICAL_GUIDELINES,
    SIMULATED_PROFILES,
    ObservationType,
    PortSpecificationError,
    ScanResult,
    TargetValidationError,
    parse_ports,
    resolve_profile_for_target,
    run_local_socket_demo,
    run_local_socket_lab_scan,
    run_simulated_scan,
)

ASCII_LOGO = r"""
 ____   ____    _    _   _ _____ ____  _____  __
/ ___| / ___|  / \  | \ | |_   _|  _ \|_ _\ \/ /
\___ \| |     / _ \ |  \| | | | | |_) || | \  /
 ___) | |___ / ___ \| |\  | | | |  _ < | | /  \
|____/ \____/_/   \_\_| \_| |_| |_| \_\___/_/\_\
"""


class ScantrixCLI:
    """Nmap-inspired Rich terminal interface sharing the Scantrix backend."""

    def __init__(
        self,
        db: ScanDatabase | None = None,
        console: Console | None = None,
    ) -> None:
        self.db = db if db is not None else ScanDatabase()
        self.console = console if console is not None else Console()
        self.last_scan: ScanResult | None = None

    def show_banner(self) -> None:
        """Display the Scantrix ASCII logo, tagline, and ethical boundary notice."""
        logo_text = Text(ASCII_LOGO.strip("\n"), style="bold #38BDF8")
        subtitle = Text(
            f"\nScantrix v{__version__}  —  {__tagline__}  |  Linux Cybersecurity & TCP/IP Lab",
            style="bold white",
        )
        ethics = Text(
            "\n[ETHICAL BOUNDARY] Simulated Lab & Localhost (127.0.0.1) Only — External Scanning Disabled",
            style="#F59E0B",
        )
        combined = Text.assemble(logo_text, subtitle, ethics)
        self.console.print(
            Panel(
                combined,
                border_style="#2563EB",
                box=box.ROUNDED,
                padding=(1, 2),
            )
        )

    def render_scan_result(self, scan: ScanResult) -> None:
        """Render Nmap-inspired scan header, port state table, recommendations, and footer."""
        obs_label = ObservationType.label(scan.observation_type)
        badge_style = "bold #F59E0B" if scan.observation_type == ObservationType.SIMULATED else "bold #38BDF8"

        self.console.print(f"[dim]Starting Scantrix {__version__} at {scan.timestamp}[/dim]")
        header_line = Text.assemble(
            ("Scantrix scan report for ", "bold white"),
            (scan.target, "bold #38BDF8"),
            (f"  [{scan.observation_type}]", badge_style),
        )
        self.console.print(header_line)
        self.console.print(
            f"[dim]Mode: {scan.mode} ({scan.profile_name}) | Source: {obs_label}[/dim]"
        )

        results_table = Table(
            box=box.ROUNDED,
            border_style="#2563EB",
            header_style="bold #38BDF8",
            show_lines=False,
            expand=True,
        )
        results_table.add_column("PORT", justify="right", style="bold white", width=9, no_wrap=True)
        results_table.add_column("STATE", justify="center", width=10, no_wrap=True)
        results_table.add_column("SERVICE", style="white", width=14, overflow="fold")
        results_table.add_column("RISK", justify="center", width=6, no_wrap=True)
        results_table.add_column("SOURCE", justify="center", width=16, no_wrap=True)
        results_table.add_column("REASON / DETAIL", style="dim white", min_width=18, overflow="fold")

        for item in scan.results:
            is_open = item.status == "OPEN"
            state_text = Text("open", style="bold #22C55E") if is_open else Text("closed", style="bold #EF4444")
            risk_style = {
                "High": "bold #EF4444",
                "Medium": "bold #F59E0B",
                "Low": "bold #22C55E",
                "Info": "#38BDF8",
                "None": "dim white",
            }.get(item.risk_level, "white")
            source_style = "#F59E0B" if item.observation_type == ObservationType.SIMULATED else "#38BDF8"
            results_table.add_row(
                f"{item.port}/{item.protocol.lower()}",
                state_text,
                item.service_name.lower(),
                Text(item.risk_level, style=risk_style),
                Text(item.observation_type, style=source_style),
                item.detail,
            )

        self.console.print(results_table)

        rec_lines = "\n".join(f"• {rec}" for rec in scan.recommendations)
        self.console.print(
            Panel(
                rec_lines,
                title="[bold #38BDF8]Security Recommendations[/bold #38BDF8]",
                border_style="#22C55E" if scan.open_count == 0 else "#F59E0B",
                box=box.ROUNDED,
            )
        )

        session_info = f" | History Session #{scan.session_id}" if scan.session_id is not None else ""
        summary_footer = Text.assemble(
            ("Scantrix done: ", "bold white"),
            (f"{scan.total_ports} ports checked (", "white"),
            (f"{scan.open_count} open", "bold #22C55E"),
            (", ", "white"),
            (f"{scan.closed_count} closed", "bold #EF4444"),
            (f") in {scan.duration_seconds:.3f}s{session_info}", "white"),
        )
        self.console.print(summary_footer)

    def execute_simulated_scan(
        self,
        profile_id: str = "beginner_home",
        port_spec: str | None = None,
        target_override: str | None = None,
        step_delay: float = 0.02,
    ) -> ScanResult:
        """Run a simulated lab scan with a live Rich progress bar and save to SQLite."""
        if target_override and profile_id == "beginner_home":
            profile_id = resolve_profile_for_target(target_override)
        custom_ports = parse_ports(port_spec) if port_spec else None
        profile = SIMULATED_PROFILES[profile_id]
        total_ports = len(custom_ports) if custom_ports else len(profile.ports)

        with Progress(
            SpinnerColumn(style="#38BDF8"),
            TextColumn("[bold #38BDF8]{task.description}"),
            BarColumn(bar_width=30, complete_style="#2563EB", finished_style="#22C55E"),
            TaskProgressColumn(),
            TextColumn("[dim]{task.fields[current_port]}[/dim]"),
            console=self.console,
        ) as progress:
            task_id = progress.add_task(
                f"Simulating {profile.name}...",
                total=total_ports,
                current_port="initializing",
            )

            def _on_progress(done: int, _total: int, port_res) -> None:
                state_color = "#22C55E" if port_res.status == "OPEN" else "#EF4444"
                progress.update(
                    task_id,
                    completed=done,
                    current_port=f"[{state_color}]{port_res.port}/tcp ({port_res.status.lower()})[/{state_color}]",
                )

            scan = run_simulated_scan(
                profile_id=profile_id,
                custom_ports=custom_ports,
                target_override=target_override,
                step_delay=step_delay,
                progress_callback=_on_progress,
            )

        self.db.save_scan(scan)
        self.last_scan = scan
        self.render_scan_result(scan)
        return scan

    def execute_local_socket_scan(
        self,
        target: str = "127.0.0.1",
        port_spec: str | None = None,
    ) -> ScanResult:
        """Run a real localhost (127.0.0.1) socket scan with a Rich progress bar."""
        custom_ports = parse_ports(port_spec) if port_spec else None
        total_estimate = len(custom_ports) if custom_ports else 10

        with Progress(
            SpinnerColumn(style="#38BDF8"),
            TextColumn("[bold #38BDF8]{task.description}"),
            BarColumn(bar_width=30, complete_style="#2563EB", finished_style="#22C55E"),
            TaskProgressColumn(),
            TextColumn("[dim]{task.fields[current_port]}[/dim]"),
            console=self.console,
        ) as progress:
            task_id = progress.add_task(
                "Probing 127.0.0.1 sockets...",
                total=total_estimate,
                current_port="binding demo listeners",
            )

            def _on_progress(done: int, total: int, port_res) -> None:
                state_color = "#22C55E" if port_res.status == "OPEN" else "#EF4444"
                progress.update(
                    task_id,
                    total=total,
                    completed=done,
                    current_port=f"[{state_color}]127.0.0.1:{port_res.port} ({port_res.status.lower()})[/{state_color}]",
                )

            scan = run_local_socket_lab_scan(
                target=target,
                ports=custom_ports,
                spawn_demo_listeners=(custom_ports is None),
                progress_callback=_on_progress,
            )

        self.db.save_scan(scan)
        self.last_scan = scan
        self.render_scan_result(scan)
        return scan

    def run_socket_demo_view(self, message: str = "SCANTRIX_HELLO") -> None:
        """Execute and display the controlled local TCP client-server socket demo."""
        report = run_local_socket_demo(message=message)

        table = Table(
            title="Controlled Local TCP/IP Socket Lab (127.0.0.1)",
            box=box.ROUNDED,
            border_style="#2563EB",
            header_style="bold #38BDF8",
            expand=True,
        )
        table.add_column("CHECK", style="bold white")
        table.add_column("ENDPOINT", style="#38BDF8")
        table.add_column("STATE", justify="center")
        table.add_column("DETAILS", style="white", overflow="fold")

        table.add_row(
            "Active Lab Server",
            f"{report.host}:{report.open_port}",
            Text("open", style="bold #22C55E"),
            f"Echoed '{report.server_response}' in {report.round_trip_ms} ms",
        )
        table.add_row(
            "Unbound Port Probe",
            f"{report.host}:{report.closed_port}",
            Text("closed", style="bold #EF4444"),
            report.closed_error_detail,
        )
        self.console.print(table)

        step_lines = "\n".join(report.steps)
        self.console.print(
            Panel(
                step_lines,
                title="[bold #38BDF8]TCP/IP Socket Lifecycle Walkthrough[/bold #38BDF8]",
                border_style="#22C55E",
                box=box.ROUNDED,
            )
        )

    def show_services_guide(self) -> None:
        """Display educational explanations of common TCP services and risks."""
        table = Table(
            title="Common Network Services & Hardening Guide",
            box=box.ROUNDED,
            border_style="#2563EB",
            header_style="bold #38BDF8",
            expand=True,
        )
        table.add_column("PORT", justify="right", style="bold white", width=6, no_wrap=True)
        table.add_column("SERVICE", style="bold #38BDF8", width=13, no_wrap=True)
        table.add_column("RISK", justify="center", width=8, no_wrap=True)
        table.add_column("PURPOSE", style="white", overflow="fold")
        table.add_column("SECURITY RECOMMENDATION", style="dim white", overflow="fold")

        for port in sorted(COMMON_SERVICES):
            info = COMMON_SERVICES[port]
            risk_style = {
                "High": "bold #EF4444",
                "Medium": "bold #F59E0B",
                "Low": "bold #22C55E",
            }.get(info.risk_level, "white")
            table.add_row(
                str(info.port),
                info.name,
                Text(info.risk_level, style=risk_style),
                info.summary,
                info.recommendation,
            )
        self.console.print(table)

    def show_ethics_notice(self) -> None:
        """Display Scantrix ethical cybersecurity principles."""
        body = "\n\n".join(f"[bold #38BDF8]{title}[/bold #38BDF8]\n{desc}" for title, desc in ETHICAL_GUIDELINES)
        self.console.print(
            Panel(
                body,
                title="[bold #F59E0B]Ethical Cybersecurity Practices[/bold #F59E0B]",
                border_style="#F59E0B",
                box=box.ROUNDED,
                padding=(1, 2),
            )
        )

    def show_history(self, limit: int = 20) -> list[dict]:
        """Display saved SQLite scan sessions without prompting."""
        sessions = self.db.list_sessions(limit=limit)
        if not sessions:
            self.console.print("[#F59E0B]No saved scan sessions found yet. Run a lab scan first.[/#F59E0B]")
            return []

        table = Table(
            title=f"Saved Local Test History ({self.db.db_path})",
            box=box.ROUNDED,
            border_style="#2563EB",
            header_style="bold #38BDF8",
            expand=True,
        )
        table.add_column("ID", justify="right", style="bold white", width=5, no_wrap=True)
        table.add_column("TIMESTAMP", style="dim white", width=20, no_wrap=True)
        table.add_column("MODE", width=16)
        table.add_column("TARGET", style="#38BDF8")
        table.add_column("SOURCE", width=16)
        table.add_column("TOTAL", justify="right")
        table.add_column("OPEN", justify="right", style="#22C55E")
        table.add_column("CLOSED", justify="right", style="#EF4444")

        for row in sessions:
            table.add_row(
                str(row["id"]),
                str(row["timestamp"]),
                str(row["mode"]),
                str(row["target"]),
                str(row["observation_type"]),
                str(row["total_ports"]),
                str(row["open_ports"]),
                str(row["closed_ports"]),
            )
        self.console.print(table)
        return sessions

    def inspect_history_session(self, session_id: int) -> ScanResult | None:
        """Load and display a single saved session by ID."""
        loaded = self.db.get_session(session_id)
        if loaded is None:
            self.console.print(f"[#EF4444]Session #{session_id} not found.[/#EF4444]")
            return None
        self.last_scan = loaded
        self.render_scan_result(loaded)
        return loaded

    def show_history_menu(self) -> None:
        """Interactive history viewer with optional inspect and CSV export."""
        sessions = self.show_history(limit=20)
        if not sessions:
            return

        choice = Prompt.ask(
            "Enter a Session ID to inspect/export (or press Enter to go back)",
            default="",
            console=self.console,
        ).strip()
        if not choice:
            return
        if not choice.isdigit():
            self.console.print("[#EF4444]Invalid session ID.[/#EF4444]")
            return

        loaded = self.inspect_history_session(int(choice))
        if loaded is not None and Confirm.ask("Export this session to CSV?", default=False, console=self.console):
            path = export_scan_to_csv(loaded)
            self.console.print(f"[bold #22C55E]CSV report saved to:[/bold #22C55E] {path}")

    def export_last_scan(self, output_path: str | Path | None = None) -> Path | None:
        """Export the most recent scan to CSV."""
        if self.last_scan is None:
            self.console.print("[#F59E0B]No active scan in memory. Run or load a scan first.[/#F59E0B]")
            return None
        path = export_scan_to_csv(self.last_scan, output_path=output_path)
        self.console.print(f"[bold #22C55E]CSV report exported:[/bold #22C55E] {path}")
        return path

    def run_interactive(self) -> None:
        """Run the interactive Rich terminal menu loop."""
        self.show_banner()

        while True:
            menu = Table.grid(padding=(0, 2))
            menu.add_column(style="bold #38BDF8", width=4)
            menu.add_column(style="white")
            menu.add_row("[1]", "Run Simulated Network Lab Scan (Virtual Profiles)")
            menu.add_row("[2]", "Run Localhost Socket Lab Scan (Real 127.0.0.1 Sockets)")
            menu.add_row("[3]", "Run TCP/IP Client-Server Socket Demo")
            menu.add_row("[4]", "View Common Network Services & Security Guide")
            menu.add_row("[5]", "View Scan History & Export CSV")
            menu.add_row("[6]", "Export Latest Scan to CSV")
            menu.add_row("[7]", "Read Ethical Use Policy")
            menu.add_row("[0]", "Exit Scantrix")

            self.console.print(
                Panel(
                    menu,
                    title="[bold white]Scantrix Interactive Lab Console[/bold white]",
                    border_style="#2563EB",
                    box=box.ROUNDED,
                )
            )

            choice = Prompt.ask(
                "Select an option",
                choices=["0", "1", "2", "3", "4", "5", "6", "7"],
                default="1",
                console=self.console,
            )

            try:
                if choice == "0":
                    self.console.print("[bold #38BDF8]Exiting Scantrix. Scan. Analyze. Understand.[/bold #38BDF8]")
                    break
                elif choice == "1":
                    self._interactive_simulated_flow()
                elif choice == "2":
                    self._interactive_local_scan_flow()
                elif choice == "3":
                    msg = Prompt.ask("Payload message for local echo test", default="SCANTRIX_HELLO", console=self.console)
                    self.run_socket_demo_view(message=msg)
                elif choice == "4":
                    self.show_services_guide()
                elif choice == "5":
                    self.show_history_menu()
                elif choice == "6":
                    self.export_last_scan()
                elif choice == "7":
                    self.show_ethics_notice()
            except (TargetValidationError, PortSpecificationError, ValueError) as exc:
                self.console.print(Panel(str(exc), title="[bold #EF4444]Input / Policy Error[/bold #EF4444]", border_style="#EF4444"))
            except OSError as exc:
                self.console.print(Panel(f"Socket or file I/O error: {exc}", title="[bold #EF4444]System Error[/bold #EF4444]", border_style="#EF4444"))

    def _interactive_simulated_flow(self) -> None:
        profile_keys = list(SIMULATED_PROFILES.keys())
        table = Table(title="Available Simulated Lab Profiles", box=box.ROUNDED, border_style="#2563EB", expand=True)
        table.add_column("#", style="bold #38BDF8", width=4)
        table.add_column("Profile", style="bold white")
        table.add_column("Virtual Target", style="#38BDF8")
        table.add_column("Description", style="dim white", overflow="fold")
        for idx, key in enumerate(profile_keys, start=1):
            prof = SIMULATED_PROFILES[key]
            table.add_row(str(idx), prof.name, prof.virtual_target, prof.description)
        self.console.print(table)

        idx_choice = Prompt.ask(
            "Choose profile number",
            choices=[str(i) for i in range(1, len(profile_keys) + 1)],
            default="1",
            console=self.console,
        )
        profile_id = profile_keys[int(idx_choice) - 1]
        port_spec = None
        if profile_id == "custom" or Confirm.ask("Override default profile ports?", default=False, console=self.console):
            port_spec = Prompt.ask(
                "Enter ports or ranges (e.g. 21,22,80,443,3306,8000-8005)",
                default="21,22,23,80,443,3306,8080",
                console=self.console,
            )

        self.execute_simulated_scan(profile_id=profile_id, port_spec=port_spec)

    def _interactive_local_scan_flow(self) -> None:
        target = Prompt.ask(
            "Localhost target (external targets are blocked)",
            default="127.0.0.1",
            console=self.console,
        )
        use_custom = Confirm.ask(
            "Specify custom ports on localhost? (No = auto-run safe demo listeners + common ports)",
            default=False,
            console=self.console,
        )
        port_spec = None
        if use_custom:
            port_spec = Prompt.ask(
                "Enter localhost ports or ranges",
                default="21,22,80,443,3306,8080",
                console=self.console,
            )
        self.execute_local_socket_scan(target=target, port_spec=port_spec)
