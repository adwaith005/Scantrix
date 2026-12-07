<div align="center">SCANTRIX

Scan. Analyze. Understand.

A lightweight Python-based network security toolkit.

"Python" (https://img.shields.io/badge/Python-3.10+-0D1117?style=for-the-badge&logo=python&logoColor=38BDF8)
"Linux" (https://img.shields.io/badge/Linux-Supported-0D1117?style=for-the-badge&logo=linux&logoColor=38BDF8)
"Windows" (https://img.shields.io/badge/Windows-Supported-0D1117?style=for-the-badge&logo=windows&logoColor=38BDF8)
"License" (https://img.shields.io/badge/License-MIT-0D1117?style=for-the-badge&logoColor=38BDF8)

</div>---

Overview

Scantrix is an Nmap-inspired cybersecurity toolkit designed for learning networking, TCP/IP communication and port analysis in a controlled local environment.

Built with Python, it provides a professional terminal interface and an optional dark-themed GUI.

Features

- Interactive terminal interface
- Simulated network analysis
- Real localhost port testing
- TCP/IP socket demonstration
- Network service and security guide
- SQLite scan history
- CSV report export
- Dark-themed GUI
- Lightweight and easy to install

Installation

Requirements: Python 3.10+, Git and pipx.

Install pipx on Ubuntu/Debian if required:

sudo apt install pipx
pipx ensurepath

Restart your terminal if needed.

Install Scantrix:

pipx install git+https://github.com/adwaith005/Scantrix.git

Launch:

scantrix

Commands

Command| Description
"scantrix"| Interactive console
"scantrix --help"| Available commands
"scantrix --version"| Version information
"scantrix --demo"| TCP/IP demonstration
"scantrix --history"| Scan history
"scantrix --services"| Network service guide
"scantrix --ethics"| Ethical use policy
"scantrix --gui"| Graphical interface

Graphical Interface

For Ubuntu/Debian, install Tkinter if required:

sudo apt install python3-tk

Launch the dashboard:

scantrix --gui

Tech Stack

"Python" (https://img.shields.io/badge/Python-0D1117?style=flat-square&logo=python&logoColor=38BDF8)
"SQLite" (https://img.shields.io/badge/SQLite-0D1117?style=flat-square&logo=sqlite&logoColor=38BDF8)
"Rich" (https://img.shields.io/badge/Rich-0D1117?style=flat-square)
"CustomTkinter" (https://img.shields.io/badge/CustomTkinter-0D1117?style=flat-square)
"Matplotlib" (https://img.shields.io/badge/Matplotlib-0D1117?style=flat-square)

Security & Ethics

Scantrix is designed for educational and defensive cybersecurity purposes.

- External network scanning is blocked.
- Real socket testing is restricted to localhost.
- Simulated and actual observations are clearly distinguished.

Testing

python3 -m unittest discover -s tests -v

Uninstall

pipx uninstall scantrix

License

Released under the "MIT License" (LICENSE).

---

<div align="center">SCANTRIX

Built for learning. Designed for security.

Developed by "Adwaith" (https://github.com/adwaith005)

⭐ Star this repository if you find it useful.

</div>