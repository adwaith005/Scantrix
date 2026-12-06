"""Console script entrypoint for the `scantrix` Linux cybersecurity utility."""

from __future__ import annotations

import argparse
import sys
from textwrap import dedent

from scantrix import __app_name__, __tagline__, __version__
from scantrix.cli import ScantrixCLI
from scantrix.database import ScanDatabase
from scantrix.scanner import (
    PortSpecificationError,
    SIMULATED_PROFILES,
    TargetValidationError,
    validate_target,
)


def build_parser() -> argparse.ArgumentParser:
    """Create Nmap-inspired argparse parser for the `scantrix` CLI command."""
    examples = dedent(
        """\
        EXAMPLES:
          scantrix                                       Launch interactive lab environment
          scantrix lab://web-server-01                   Run simulated Web Server Hardening lab
          scantrix lab://home-router -p 21,22,80,443     Scan custom ports on a virtual lab target
          scantrix --profile legacy_audit -oC audit.csv  Run simulated audit and export CSV
          scantrix 127.0.0.1 --local                     Run real loopback socket probe on 127.0.0.1
          scantrix --demo                                Run controlled 127.0.0.1 TCP client-server demo
          scantrix --history                             View locally stored SQLite scan history
          scantrix --gui                                 Launch optional dark-themed GUI dashboard

        ETHICAL NOTICE:
          Scantrix restricts real sockets strictly to 127.0.0.1 / localhost.
          External network targets are blocked at the backend level.
        """
    )

    parser = argparse.ArgumentParser(
        prog="scantrix",
        description=f"Scantrix — {__tagline__} Nmap-inspired Linux cybersecurity CLI & controlled TCP/IP lab.",
        epilog=examples,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target to inspect: virtual lab ('lab://home-router', 'lab://web-server-01', 'lab://legacy-workstation') or '127.0.0.1' / 'localhost'.",
    )

    scan_group = parser.add_argument_group("Scan & Lab Modes")
    scan_group.add_argument(
        "-p",
        "--ports",
        type=str,
        default=None,
        metavar="PORTS",
        help="Comma-separated ports or ranges (e.g. '22,80,443' or '20-25').",
    )
    scan_group.add_argument(
        "--profile",
        choices=list(SIMULATED_PROFILES.keys()),
        default=None,
        help="Simulated lab profile to run.",
    )
    scan_group.add_argument(
        "-L",
        "--local",
        "--local-scan",
        dest="local_scan",
        action="store_true",
        help="Run a real TCP socket probe strictly against 127.0.0.1 (actual localhost observation).",
    )
    scan_group.add_argument(
        "-D",
        "--demo",
        action="store_true",
        help="Demonstrate TCP/IP socket fundamentals using a controlled 127.0.0.1 client-server exchange.",
    )
    scan_group.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Launch the interactive simulated port-testing terminal menu.",
    )
    scan_group.add_argument(
        "--gui",
        action="store_true",
        help="Launch the optional dark-themed CustomTkinter dashboard.",
    )

    output_group = parser.add_argument_group("Output, History & Educational Guides")
    output_group.add_argument(
        "-oC",
        "--export-csv",
        type=str,
        default=None,
        metavar="FILE",
        help="Export scan results to a CSV report file.",
    )
    output_group.add_argument(
        "--history",
        action="store_true",
        help="List locally saved SQLite scan history sessions.",
    )
    output_group.add_argument(
        "--inspect",
        type=int,
        default=None,
        metavar="SESSION_ID",
        help="Inspect a saved scan session from local history (combine with -oC to export).",
    )
    output_group.add_argument(
        "--services",
        action="store_true",
        help="Show common TCP network services, risks, and hardening recommendations.",
    )
    output_group.add_argument(
        "--ethics",
        action="store_true",
        help="Display Scantrix's ethical cybersecurity guidelines.",
    )
    output_group.add_argument(
        "--db-path",
        type=str,
        default=None,
        metavar="PATH",
        help="Override the default SQLite history database path.",
    )
    output_group.add_argument(
        "-q",
        "--no-banner",
        action="store_true",
        help="Suppress the ASCII banner for compact terminal output.",
    )
    output_group.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"{__app_name__} {__version__} — {__tagline__}",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """Primary console entry point for `scantrix`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    db = ScanDatabase(db_path=args.db_path)

    if args.gui:
        try:
            from scantrix.gui import launch_gui
        except ImportError as exc:
            print(
                f"Unable to launch GUI: {exc}\n"
                "On Debian/Ubuntu, ensure system Tkinter support is installed:\n"
                "  sudo apt update && sudo apt install -y python3-tk\n"
                "Run `scantrix` without --gui to use the terminal interface.",
                file=sys.stderr,
            )
            return 1
        launch_gui(db=db)
        return 0

    cli = ScantrixCLI(db=db)

    try:
        if args.interactive:
            cli.run_interactive()
            return 0

        if args.services:
            if not args.no_banner:
                cli.show_banner()
            cli.show_services_guide()
            return 0

        if args.ethics:
            if not args.no_banner:
                cli.show_banner()
            cli.show_ethics_notice()
            return 0

        if args.history:
            if not args.no_banner:
                cli.show_banner()
            cli.show_history()
            return 0

        if args.inspect is not None:
            if not args.no_banner:
                cli.show_banner()
            loaded = cli.inspect_history_session(args.inspect)
            if loaded is None:
                return 2
            if args.export_csv:
                cli.export_last_scan(args.export_csv)
            return 0

        if args.demo:
            if not args.no_banner:
                cli.show_banner()
            cli.run_socket_demo_view()
            return 0

        if args.local_scan:
            if not args.no_banner:
                cli.show_banner()
            scan_target = args.target or "127.0.0.1"
            cli.execute_local_socket_scan(target=scan_target, port_spec=args.ports)
            if args.export_csv:
                cli.export_last_scan(args.export_csv)
            return 0

        if args.profile:
            if not args.no_banner:
                cli.show_banner()
            cli.execute_simulated_scan(
                profile_id=args.profile,
                port_spec=args.ports,
                target_override=args.target,
            )
            if args.export_csv:
                cli.export_last_scan(args.export_csv)
            return 0

        if args.target:
            if not args.no_banner:
                cli.show_banner()
            normalized = validate_target(args.target, allow_virtual_lab=True)
            if normalized in {"127.0.0.1", "::1"}:
                cli.execute_local_socket_scan(target=normalized, port_spec=args.ports)
            else:
                cli.execute_simulated_scan(
                    profile_id="beginner_home",
                    port_spec=args.ports,
                    target_override=normalized,
                )
            if args.export_csv:
                cli.export_last_scan(args.export_csv)
            return 0

        cli.run_interactive()
        return 0

    except (TargetValidationError, PortSpecificationError, ValueError) as exc:
        cli.console.print(f"[bold #EF4444]Error:[/bold #EF4444] {exc}")
        return 2
    except KeyboardInterrupt:
        cli.console.print("\n[bold #F59E0B]Interrupted by user.[/bold #F59E0B]")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
