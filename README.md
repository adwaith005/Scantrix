# Scantrix — Scan. Analyze. Understand.

![Python](https://img.shields.io/badge/Python-3.10%2B-38BDF8?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-2563EB?style=flat-square)
![CLI](https://img.shields.io/badge/Interface-Nmap--Inspired%20CLI%20%2B%20Optional%20GUI-22C55E?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)

**Scantrix** (*Scan. Analyze. Understand.*) is a lightweight, Nmap-inspired Linux cybersecurity command-line utility built in Python. Packaged with `pyproject.toml` and registered as a global `scantrix` terminal command via `pipx`, it runs from any directory without virtual environment setup or executing Python files manually.

Designed for students, aspiring SOC analysts, and Linux learners on low-spec hardware, Scantrix teaches **TCP/IP socket fundamentals**, **open vs. closed port identification**, **service risk assessment**, and **ethical security hygiene** using a controlled local lab and clearly labeled simulated environments.

---

## Ethical Boundary & Safety Policy

Scantrix is strictly an educational and defensive lab tool:

- **External Network Scanning Blocked:** `validate_target()` in `scantrix.scanner` rejects external IP addresses and domains (for example, `8.8.8.8` or `example.com`) with exit code `2`.
- **Loopback Only for Real Sockets:** Real `socket.connect_ex()` calls are restricted strictly to `127.0.0.1` / `localhost` / `::1`.
- **Explicit Observation Labeling:** Every output row, SQLite record, and CSV report clearly labels findings as either:
  - `SIMULATED` — deterministic virtual lab profile (`lab://...`)
  - `ACTUAL_LOCALHOST` — real TCP socket probe on `127.0.0.1`

---

## Screenshots

### Nmap-Inspired CLI Scan (`scantrix lab://web-server-01`)
![Scantrix CLI Scan](docs/screenshots/cli_scan.svg)

### Controlled TCP/IP Socket Lab (`scantrix --demo`)
![Scantrix TCP Socket Demo](docs/screenshots/cli_demo.svg)

### Optional Dark Cybersecurity GUI (`scantrix --gui`)
![Scantrix GUI Dashboard](docs/screenshots/gui_dashboard.svg)

---

## Prerequisites

- **Python 3.10+**
- **pipx** (for isolated global CLI installation):
  ```bash
  sudo apt update && sudo apt install -y pipx && pipx ensurepath
  ```
  *(Open a new terminal after running `pipx ensurepath` if `pipx` was just installed.)*
- **Optional GUI prerequisite (Debian/Ubuntu only):** If you plan to use `scantrix --gui`, install Tkinter system support:
  ```bash
  sudo apt install -y python3-tk
  ```

---

## Installation

Install Scantrix globally along with all required dependencies (`rich`, `customtkinter`, `matplotlib`) using a single command:

```bash
pipx install git+https://github.com/adwaith005/Scantrix.git
```

Verify that `scantrix` is available from any terminal directory:

```bash
scantrix --version
scantrix --help
```

### Uninstall

```bash
pipx uninstall scantrix
```

---

## Usage

Run `scantrix` directly from any directory:

```bash
# Launch the interactive simulated port-testing & lab environment
scantrix

# Run a simulated lab target scan
scantrix lab://web-server-01

# Scan custom ports on a virtual lab target and export CSV
scantrix lab://home-router -p 21,22,80,443 -oC report.csv

# Run a named simulated profile
scantrix --profile legacy_audit

# Run a real TCP loopback socket probe on 127.0.0.1
scantrix 127.0.0.1 --local

# Demonstrate TCP/IP client-server socket fundamentals locally
scantrix --demo

# View saved SQLite scan history
scantrix --history

# Launch the optional dark-themed GUI dashboard
scantrix --gui
```

### Command & Flag Reference

| Command / Flag | Description |
| --- | --- |
| `scantrix` | Launch the interactive simulated port-testing environment |
| `scantrix <target>` | Inspect a virtual lab (`lab://home-router`, `lab://web-server-01`, `lab://legacy-workstation`) or `127.0.0.1` |
| `-p`, `--ports PORTS` | Comma-separated ports or ranges (e.g., `-p 22,80,443` or `-p 20-25`) |
| `--profile NAME` | Select simulated profile (`beginner_home`, `web_server`, `legacy_audit`, `custom`) |
| `-L`, `--local` | Run a real TCP socket probe strictly against `127.0.0.1` (`ACTUAL_LOCALHOST`) |
| `-D`, `--demo` | Run the controlled `127.0.0.1` TCP client-server socket demonstration |
| `-i`, `--interactive` | Explicitly open the interactive terminal menu |
| `-oC`, `--export-csv FILE` | Export scan results to a CSV file |
| `--history` | List locally saved SQLite scan sessions |
| `--inspect SESSION_ID` | Load and display a saved session from history |
| `--services` | Show common TCP services, risks, and hardening recommendations |
| `--ethics` | Display ethical cybersecurity guidelines |
| `--gui` | Launch the optional dark-themed CustomTkinter dashboard |
| `--db-path PATH` | Override the default SQLite history path |
| `-q`, `--no-banner` | Suppress the ASCII banner for compact output |
| `-V`, `--version` | Show installed Scantrix version and tagline |
| `-h`, `--help` | Show CLI help and examples |

### Default Local Storage (XDG-Compliant)

Scantrix stores scan history in standard writable user directories:
- **Linux / macOS:** `$XDG_DATA_HOME/scantrix/scantrix_history.db` (defaults to `~/.local/share/scantrix/scantrix_history.db`)
- **Windows:** `%LOCALAPPDATA%\Scantrix\scantrix_history.db`

---

## Repository Structure

```text
scantrix/
├── pyproject.toml                  # Package config, dependencies & `scantrix` console script
├── requirements.txt                # Dependency reference
├── LICENSE                         # MIT License
├── .gitignore
├── README.md
├── docs/
│   └── screenshots/
│       ├── cli_scan.svg
│       ├── cli_demo.svg
│       └── gui_dashboard.svg
├── src/
│   └── scantrix/
│       ├── __init__.py             # Version & tagline metadata
│       ├── main.py                 # `scantrix` CLI entrypoint & argparse definitions
│       ├── scanner.py              # Target policy guard, simulated profiles, local TCP lab
│       ├── cli.py                  # Rich Nmap-inspired terminal UI
│       ├── gui.py                  # Optional CustomTkinter + Matplotlib dark dashboard
│       ├── database.py             # SQLite scan history persistence
│       └── report.py               # CSV report exporter
└── tests/
    ├── __init__.py
    ├── test_scanner.py
    ├── test_database.py
    ├── test_report.py
    └── test_cli.py
```

---

## Testing

Run the unit test suite:

```bash
python3 -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](LICENSE).
