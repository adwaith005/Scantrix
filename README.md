  ____   ____    _    _   _ _____ ____  _____  __
 / ___| / ___|  / \  | \ | |_   _|  _ \|_ _\ \/ /
 \___ \| |     / _ \ |  \| | | | | |_) || | \  /
  ___) | |___ / ___ \| |\  | | | |  _ < | | /  \
 |____/ \____/_/   \_\_| \_| |_| |_| \_\___/_/\_\

🔍 Scan. Analyze. Understand.

A lightweight Python-based network security toolkit — built to teach, safe by design.

Quick Start · Commands · GUI · Ethics · Testing

🧭 Overview

Scantrix is an Nmap-inspired cybersecurity toolkit for learning networking, TCP/IP communication and port analysis in a controlled local environment.

Built with Python, it gives you a polished terminal interface and an optional dark-themed GUI, so you can see how networks behave without touching anything you don't own.

✨ Features

Feature
What it does
💻
Interactive terminal
A clean, professional console experience
🧪
Simulated analysis
Practice network analysis with no real traffic
🎯
Localhost port testing
Real socket tests, restricted to your own machine
🔌
TCP/IP demo
Watch socket communication happen step by step
📚
Service & security guide
Learn what common network services are and why they matter
🗂️
SQLite scan history
Every scan is stored so you can look back
📄
CSV export
Turn results into shareable reports
🌑
Dark-themed GUI
A graphical dashboard when you want one
🪶
Lightweight
Small footprint, easy to install

🚀 Quick Start

Requirements: Python 3.10+, Git and pipx.

Need pipx? (Ubuntu / Debian)
sudo apt install pipx
pipx ensurepath

Restart your terminal afterwards if needed.

Install Scantrix:

pipx install git+https://github.com/adwaith005/Scantrix.git

Launch:

scantrix

🎮 Commands

Command
Description
scantrix
Interactive console
scantrix --help
Available commands
scantrix --version
Version information
scantrix --demo
TCP/IP demonstration
scantrix --history
Scan history
scantrix --services
Network service guide
scantrix --ethics
Ethical use policy
scantrix --gui
Graphical interface

🖥️ Graphical Interface

On Ubuntu/Debian, install Tkinter first if it's missing:

sudo apt install python3-tk

Then launch the dashboard:

scantrix --gui

🧰 Tech Stack

🛡️ Security & Ethics

Scantrix exists for educational and defensive cybersecurity.

• 🚫 External network scanning is blocked.
• 🏠 Real socket testing is restricted to localhost.
• 🏷️ Simulated and actual observations are clearly labeled, so you always know what's real.

Run scantrix --ethics to read the full policy.

🧪 Testing

python3 -m unittest discover -s tests -v

🧹 Uninstall

pipx uninstall scantrix

📜 License

Released under the MIT License.

SCANTRIX — Built for learning. Designed for security.

Developed by Adwaith

⭐ Star this repository if you find it useful!