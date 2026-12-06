"""CustomTkinter + Matplotlib dark cybersecurity dashboard for Scantrix."""

from __future__ import annotations

import platform
import threading
from tkinter import filedialog, messagebox

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from scantrix.database import ScanDatabase
from scantrix.report import default_report_path, export_scan_to_csv
from scantrix.scanner import (
    COMMON_SERVICES,
    ETHICAL_GUIDELINES,
    SIMULATED_PROFILES,
    LocalSocketDemoReport,
    ObservationType,
    PortResult,
    PortSpecificationError,
    ScanResult,
    TargetValidationError,
    parse_ports,
    run_local_socket_demo,
    run_local_socket_lab_scan,
    run_simulated_scan,
)

# Exact Scantrix design palette
BG_DARK = "#0B1120"
SURFACE_SIDEBAR = "#0F172A"
SURFACE_CARD = "#111A2E"
SURFACE_ELEVATED = "#17223B"
BORDER_SUBTLE = "#1E293B"
PRIMARY_BLUE = "#2563EB"
PRIMARY_HOVER = "#1D4ED8"
ACCENT_CYAN = "#38BDF8"
SUCCESS_GREEN = "#22C55E"
WARNING_AMBER = "#F59E0B"
ERROR_RED = "#EF4444"
TEXT_PRIMARY = "#F8FAFC"
TEXT_MUTED = "#94A3B8"


def _ui_font(size: int = 13, weight: str = "normal") -> tuple[str, int, str]:
    family = "Segoe UI" if platform.system() == "Windows" else "DejaVu Sans"
    return (family, size, weight)


def _mono_font(size: int = 12, weight: str = "normal") -> tuple[str, int, str]:
    family = "Consolas" if platform.system() == "Windows" else "DejaVu Sans Mono"
    return (family, size, weight)


class ScantrixDashboard(ctk.CTk):
    """Main CustomTkinter window implementing the Scantrix cybersecurity dashboard."""

    def __init__(self, db: ScanDatabase | None = None) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.db = db if db is not None else ScanDatabase()
        self.current_scan: ScanResult | None = None
        self.scan_thread: threading.Thread | None = None
        self.cancel_event = threading.Event()
        self.is_scanning = False

        self.title("Scantrix – Scan. Analyze. Understand.")
        self.geometry("1220x780")
        self.minsize(1020, 660)
        self.configure(fg_color=BG_DARK)

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        self.pages: dict[str, ctk.CTkFrame] = {}

        self._build_sidebar()
        self._build_content_area()
        self._show_page("scanner")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(
            self,
            width=230,
            corner_radius=0,
            fg_color=SURFACE_SIDEBAR,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)

        brand_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand_frame.pack(fill="x", padx=18, pady=(22, 16))

        ctk.CTkLabel(
            brand_frame,
            text="SCANTRIX",
            font=_ui_font(21, "bold"),
            text_color=ACCENT_CYAN,
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            brand_frame,
            text="Scan. Analyze. Understand.",
            font=_ui_font(11),
            text_color=TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        nav_items = [
            ("scanner", "Scanner Dashboard"),
            ("socket_demo", "TCP Socket Demo"),
            ("services", "Service Guide"),
            ("history", "Test History"),
            ("ethics", "Ethics & Lab Scope"),
        ]

        for key, label in nav_items:
            btn = ctk.CTkButton(
                sidebar,
                text=label,
                anchor="w",
                height=40,
                corner_radius=10,
                font=_ui_font(13, "bold"),
                fg_color="transparent",
                hover_color=SURFACE_ELEVATED,
                text_color=TEXT_PRIMARY,
                command=lambda k=key: self._show_page(k),
            )
            btn.pack(fill="x", padx=14, pady=5)
            self.nav_buttons[key] = btn

        spacer = ctk.CTkFrame(sidebar, fg_color="transparent")
        spacer.pack(fill="both", expand=True)

        badge = ctk.CTkFrame(
            sidebar,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        badge.pack(fill="x", padx=14, pady=16)
        ctk.CTkLabel(
            badge,
            text="SAFE LAB MODE",
            font=_ui_font(11, "bold"),
            text_color=WARNING_AMBER,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(10, 2))
        ctk.CTkLabel(
            badge,
            text="Simulated profiles & 127.0.0.1 loopback only. External targets blocked.",
            font=_ui_font(11),
            text_color=TEXT_MUTED,
            wraplength=180,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=12, pady=(0, 10))

    def _build_content_area(self) -> None:
        self.content_container = ctk.CTkFrame(self, fg_color=BG_DARK, corner_radius=0)
        self.content_container.grid(row=0, column=1, sticky="nsew", padx=18, pady=16)
        self.content_container.grid_columnconfigure(0, weight=1)
        self.content_container.grid_rowconfigure(0, weight=1)

        self._build_scanner_page()
        self._build_socket_demo_page()
        self._build_services_page()
        self._build_history_page()
        self._build_ethics_page()

    def _show_page(self, page_key: str) -> None:
        for key, frame in self.pages.items():
            if key == page_key:
                frame.grid(row=0, column=0, sticky="nsew")
            else:
                frame.grid_forget()

        for key, btn in self.nav_buttons.items():
            if key == page_key:
                btn.configure(fg_color=PRIMARY_BLUE, text_color=TEXT_PRIMARY)
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_MUTED)

        if page_key == "history":
            self._refresh_history_list()

    def _build_scanner_page(self) -> None:
        page = ctk.CTkFrame(self.content_container, fg_color="transparent")
        page.grid_columnconfigure(0, weight=3)
        page.grid_columnconfigure(1, weight=2)
        page.grid_rowconfigure(3, weight=1)
        self.pages["scanner"] = page

        header = ctk.CTkFrame(page, fg_color="transparent")
        header.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="Security Lab Dashboard",
            font=_ui_font(22, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.observation_badge = ctk.CTkLabel(
            header,
            text="READY  |  SIMULATED OR 127.0.0.1 ONLY",
            font=_ui_font(11, "bold"),
            text_color=ACCENT_CYAN,
            fg_color=SURFACE_CARD,
            corner_radius=8,
            padx=12,
            pady=5,
        )
        self.observation_badge.grid(row=0, column=1, sticky="e")

        controls = ctk.CTkFrame(
            page,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        controls.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        controls.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(controls, text="Scan Mode", font=_ui_font(12, "bold"), text_color=TEXT_MUTED).grid(
            row=0, column=0, sticky="w", padx=(14, 8), pady=(12, 2)
        )
        ctk.CTkLabel(controls, text="Lab Profile / Target", font=_ui_font(12, "bold"), text_color=TEXT_MUTED).grid(
            row=0, column=1, sticky="w", padx=8, pady=(12, 2)
        )
        ctk.CTkLabel(controls, text="Custom Ports (optional)", font=_ui_font(12, "bold"), text_color=TEXT_MUTED).grid(
            row=0, column=2, columnspan=2, sticky="w", padx=8, pady=(12, 2)
        )

        self.mode_var = ctk.StringVar(value="Simulated Lab")
        self.mode_menu = ctk.CTkOptionMenu(
            controls,
            values=["Simulated Lab", "Local Socket Lab (127.0.0.1)"],
            variable=self.mode_var,
            command=self._on_mode_change,
            fg_color=SURFACE_ELEVATED,
            button_color=PRIMARY_BLUE,
            button_hover_color=PRIMARY_HOVER,
            width=210,
            corner_radius=8,
        )
        self.mode_menu.grid(row=1, column=0, sticky="w", padx=(14, 8), pady=(0, 10))

        self.profile_names = {p.name: pid for pid, p in SIMULATED_PROFILES.items()}
        self.profile_var = ctk.StringVar(value=SIMULATED_PROFILES["beginner_home"].name)
        self.profile_menu = ctk.CTkOptionMenu(
            controls,
            values=list(self.profile_names.keys()),
            variable=self.profile_var,
            fg_color=SURFACE_ELEVATED,
            button_color=PRIMARY_BLUE,
            button_hover_color=PRIMARY_HOVER,
            width=230,
            corner_radius=8,
        )
        self.profile_menu.grid(row=1, column=1, sticky="w", padx=8, pady=(0, 10))

        self.ports_entry = ctk.CTkEntry(
            controls,
            placeholder_text="Default profile ports (or e.g. 21,22,80,443,3306)",
            fg_color=BG_DARK,
            border_color=BORDER_SUBTLE,
            text_color=TEXT_PRIMARY,
            corner_radius=8,
        )
        self.ports_entry.grid(row=1, column=2, columnspan=2, sticky="ew", padx=8, pady=(0, 10))

        btn_row = ctk.CTkFrame(controls, fg_color="transparent")
        btn_row.grid(row=1, column=4, sticky="e", padx=(8, 14), pady=(0, 10))

        self.start_btn = ctk.CTkButton(
            btn_row,
            text="Start Scan",
            width=110,
            height=34,
            corner_radius=8,
            fg_color=PRIMARY_BLUE,
            hover_color=PRIMARY_HOVER,
            font=_ui_font(13, "bold"),
            command=self._start_scan,
        )
        self.start_btn.pack(side="left", padx=(0, 8))

        self.reset_btn = ctk.CTkButton(
            btn_row,
            text="Reset",
            width=82,
            height=34,
            corner_radius=8,
            fg_color=SURFACE_ELEVATED,
            hover_color="#233252",
            font=_ui_font(13, "bold"),
            command=self._reset_dashboard,
        )
        self.reset_btn.pack(side="left", padx=(0, 8))

        self.export_btn = ctk.CTkButton(
            btn_row,
            text="Export CSV",
            width=105,
            height=34,
            corner_radius=8,
            fg_color="#0F766E",
            hover_color="#0D9488",
            font=_ui_font(13, "bold"),
            command=self._export_current_csv,
        )
        self.export_btn.pack(side="left")

        progress_row = ctk.CTkFrame(controls, fg_color="transparent")
        progress_row.grid(row=2, column=0, columnspan=5, sticky="ew", padx=14, pady=(0, 12))
        progress_row.grid_columnconfigure(0, weight=1)

        self.progress_bar = ctk.CTkProgressBar(
            progress_row,
            height=10,
            corner_radius=5,
            fg_color=BG_DARK,
            progress_color=PRIMARY_BLUE,
        )
        self.progress_bar.set(0.0)
        self.progress_bar.grid(row=0, column=0, sticky="ew", padx=(0, 12))

        self.status_label = ctk.CTkLabel(
            progress_row,
            text="Idle — select a simulated lab or 127.0.0.1 socket scan and click Start Scan.",
            font=_ui_font(12),
            text_color=TEXT_MUTED,
            anchor="e",
        )
        self.status_label.grid(row=0, column=1, sticky="e")

        stats_row = ctk.CTkFrame(page, fg_color="transparent")
        stats_row.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        for col in range(3):
            stats_row.grid_columnconfigure(col, weight=1)

        self.total_val_label = self._create_stat_card(stats_row, 0, "Total Ports Checked", "0", ACCENT_CYAN)
        self.open_val_label = self._create_stat_card(stats_row, 1, "Open Ports", "0", SUCCESS_GREEN)
        self.closed_val_label = self._create_stat_card(stats_row, 2, "Closed Ports", "0", ERROR_RED)

        table_card = ctk.CTkFrame(
            page,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        table_card.grid(row=3, column=0, sticky="nsew", padx=(0, 10))
        table_card.grid_columnconfigure(0, weight=1)
        table_card.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            table_card,
            text="Port Inspection Results",
            font=_ui_font(15, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))

        header_bar = ctk.CTkFrame(table_card, fg_color=SURFACE_ELEVATED, corner_radius=8, height=32)
        header_bar.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 4))
        for idx, (col_title, weight) in enumerate(
            [("Port", 1), ("Status", 2), ("Service", 2), ("Risk", 2), ("Source", 2), ("Detail", 5)]
        ):
            header_bar.grid_columnconfigure(idx, weight=weight)
            ctk.CTkLabel(
                header_bar,
                text=col_title,
                font=_ui_font(11, "bold"),
                text_color=ACCENT_CYAN,
                anchor="w",
            ).grid(row=0, column=idx, sticky="ew", padx=8, pady=5)

        self.results_scroll = ctk.CTkScrollableFrame(table_card, fg_color="transparent")
        self.results_scroll.grid(row=2, column=0, sticky="nsew", padx=10, pady=(0, 10))
        self.results_scroll.grid_columnconfigure(0, weight=1)

        right_col = ctk.CTkFrame(page, fg_color="transparent")
        right_col.grid(row=3, column=1, sticky="nsew")
        right_col.grid_columnconfigure(0, weight=1)
        right_col.grid_rowconfigure(0, weight=3)
        right_col.grid_rowconfigure(1, weight=2)

        chart_card = ctk.CTkFrame(
            right_col,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        chart_card.grid(row=0, column=0, sticky="nsew", pady=(0, 10))
        chart_card.grid_columnconfigure(0, weight=1)
        chart_card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            chart_card,
            text="Port Distribution Overview",
            font=_ui_font(15, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 4))

        self.figure = Figure(figsize=(4.2, 2.5), dpi=96, facecolor=SURFACE_CARD)
        self.ax = self.figure.add_subplot(111)
        self.canvas = FigureCanvasTkAgg(self.figure, master=chart_card)
        self.canvas.get_tk_widget().configure(bg=SURFACE_CARD, highlightthickness=0)
        self.canvas.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self._draw_chart(0, 0)

        rec_card = ctk.CTkFrame(
            right_col,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        rec_card.grid(row=1, column=0, sticky="nsew")
        rec_card.grid_columnconfigure(0, weight=1)
        rec_card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            rec_card,
            text="Security Recommendations",
            font=_ui_font(15, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 4))

        self.rec_textbox = ctk.CTkTextbox(
            rec_card,
            fg_color=BG_DARK,
            text_color=TEXT_PRIMARY,
            border_width=1,
            border_color=BORDER_SUBTLE,
            corner_radius=8,
            font=_ui_font(12),
            wrap="word",
        )
        self.rec_textbox.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        self._set_recommendations(["Run a Simulated Lab or Localhost Socket scan to see hardening guidance."])

    def _create_stat_card(self, parent: ctk.CTkFrame, col: int, title: str, initial: str, color: str) -> ctk.CTkLabel:
        card = ctk.CTkFrame(
            parent,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        pad_right = 0 if col == 2 else 10
        card.grid(row=0, column=col, sticky="ew", padx=(0, pad_right))

        ctk.CTkLabel(card, text=title, font=_ui_font(12, "bold"), text_color=TEXT_MUTED, anchor="w").pack(
            fill="x", padx=16, pady=(12, 2)
        )
        val_lbl = ctk.CTkLabel(card, text=initial, font=_ui_font(28, "bold"), text_color=color, anchor="w")
        val_lbl.pack(fill="x", padx=16, pady=(0, 12))
        return val_lbl

    def _on_mode_change(self, selected: str) -> None:
        if selected.startswith("Local Socket"):
            self.profile_menu.configure(state="disabled")
            self.observation_badge.configure(
                text="MODE: ACTUAL LOCALHOST SOCKET (127.0.0.1)",
                text_color=ACCENT_CYAN,
            )
        else:
            self.profile_menu.configure(state="normal")
            self.observation_badge.configure(
                text="MODE: SIMULATED LAB PROFILE",
                text_color=WARNING_AMBER,
            )

    def _start_scan(self) -> None:
        if self.is_scanning:
            return

        mode = self.mode_var.get()
        port_text = self.ports_entry.get().strip()
        try:
            custom_ports = parse_ports(port_text) if port_text else None
        except PortSpecificationError as exc:
            messagebox.showerror("Invalid Port Specification", str(exc))
            return

        self.cancel_event.clear()
        self.is_scanning = True
        self.start_btn.configure(state="disabled")
        self.progress_bar.set(0.0)
        self._clear_results_table()
        self.total_val_label.configure(text="0")
        self.open_val_label.configure(text="0")
        self.closed_val_label.configure(text="0")
        self._draw_chart(0, 0)
        self.status_label.configure(text="Starting scan...", text_color=ACCENT_CYAN)

        is_local_mode = mode.startswith("Local Socket")
        profile_id = self.profile_names[self.profile_var.get()]

        def _worker() -> None:
            try:
                def _on_progress(done: int, total: int, item: PortResult) -> None:
                    self.after(0, lambda d=done, t=total, r=item: self._handle_progress(d, t, r))

                if is_local_mode:
                    scan = run_local_socket_lab_scan(
                        target="127.0.0.1",
                        ports=custom_ports,
                        spawn_demo_listeners=(custom_ports is None),
                        progress_callback=_on_progress,
                        cancel_event=self.cancel_event,
                    )
                else:
                    scan = run_simulated_scan(
                        profile_id=profile_id,
                        custom_ports=custom_ports,
                        step_delay=0.04,
                        progress_callback=_on_progress,
                        cancel_event=self.cancel_event,
                    )

                if not self.cancel_event.is_set() and scan.results:
                    self.db.save_scan(scan)
                self.after(0, lambda s=scan: self._handle_scan_complete(s))
            except (TargetValidationError, PortSpecificationError, ValueError, OSError) as exc:
                self.after(0, lambda msg=str(exc): self._handle_scan_error(msg))

        self.scan_thread = threading.Thread(target=_worker, daemon=True)
        self.scan_thread.start()

    def _handle_progress(self, done: int, total: int, item: PortResult) -> None:
        if self.cancel_event.is_set():
            return
        fraction = done / max(total, 1)
        self.progress_bar.set(fraction)
        self.status_label.configure(
            text=f"Checked {done}/{total} — Port {item.port} ({item.status})",
            text_color=ACCENT_CYAN,
        )
        self._append_result_row(item)

        current_total = int(self.total_val_label.cget("text")) + 1
        current_open = int(self.open_val_label.cget("text")) + (1 if item.status == "OPEN" else 0)
        current_closed = int(self.closed_val_label.cget("text")) + (1 if item.status == "CLOSED" else 0)
        self.total_val_label.configure(text=str(current_total))
        self.open_val_label.configure(text=str(current_open))
        self.closed_val_label.configure(text=str(current_closed))

    def _handle_scan_complete(self, scan: ScanResult) -> None:
        self.is_scanning = False
        self.start_btn.configure(state="normal")
        if self.cancel_event.is_set():
            return

        self.current_scan = scan
        self.progress_bar.set(1.0)
        self.total_val_label.configure(text=str(scan.total_ports))
        self.open_val_label.configure(text=str(scan.open_count))
        self.closed_val_label.configure(text=str(scan.closed_count))
        self._draw_chart(scan.open_count, scan.closed_count)
        self._set_recommendations(scan.recommendations)

        obs_label = ObservationType.label(scan.observation_type)
        badge_color = WARNING_AMBER if scan.observation_type == ObservationType.SIMULATED else ACCENT_CYAN
        self.observation_badge.configure(text=f"{scan.observation_type}  |  {obs_label}", text_color=badge_color)
        self.status_label.configure(
            text=f"Completed {scan.total_ports} ports in {scan.duration_seconds:.3f}s (Session #{scan.session_id})",
            text_color=SUCCESS_GREEN,
        )

    def _handle_scan_error(self, message: str) -> None:
        self.is_scanning = False
        self.start_btn.configure(state="normal")
        self.status_label.configure(text=f"Error: {message}", text_color=ERROR_RED)
        messagebox.showerror("Scantrix Scan Error", message)

    def _reset_dashboard(self) -> None:
        self.cancel_event.set()
        self.is_scanning = False
        self.start_btn.configure(state="normal")
        self.current_scan = None
        self.progress_bar.set(0.0)
        self.total_val_label.configure(text="0")
        self.open_val_label.configure(text="0")
        self.closed_val_label.configure(text="0")
        self._clear_results_table()
        self._draw_chart(0, 0)
        self._set_recommendations(["Dashboard reset. Ready for a new Simulated Lab or 127.0.0.1 Socket scan."])
        self.status_label.configure(text="Reset complete.", text_color=TEXT_MUTED)

    def _clear_results_table(self) -> None:
        for child in self.results_scroll.winfo_children():
            child.destroy()

    def _append_result_row(self, item: PortResult) -> None:
        row = ctk.CTkFrame(self.results_scroll, fg_color=BG_DARK, corner_radius=8)
        row.pack(fill="x", pady=3)
        weights = [1, 2, 2, 2, 2, 5]
        for idx, w in enumerate(weights):
            row.grid_columnconfigure(idx, weight=w)

        status_color = SUCCESS_GREEN if item.status == "OPEN" else ERROR_RED
        risk_color = {
            "High": ERROR_RED,
            "Medium": WARNING_AMBER,
            "Low": SUCCESS_GREEN,
            "Info": ACCENT_CYAN,
            "None": TEXT_MUTED,
        }.get(item.risk_level, TEXT_PRIMARY)
        src_color = WARNING_AMBER if item.observation_type == ObservationType.SIMULATED else ACCENT_CYAN

        ctk.CTkLabel(row, text=str(item.port), font=_mono_font(12, "bold"), text_color=TEXT_PRIMARY, anchor="w").grid(
            row=0, column=0, sticky="ew", padx=8, pady=6
        )
        ctk.CTkLabel(row, text=item.status, font=_ui_font(12, "bold"), text_color=status_color, anchor="w").grid(
            row=0, column=1, sticky="ew", padx=8, pady=6
        )
        ctk.CTkLabel(row, text=item.service_name, font=_ui_font(12), text_color=TEXT_PRIMARY, anchor="w").grid(
            row=0, column=2, sticky="ew", padx=8, pady=6
        )
        ctk.CTkLabel(row, text=item.risk_level, font=_ui_font(12, "bold"), text_color=risk_color, anchor="w").grid(
            row=0, column=3, sticky="ew", padx=8, pady=6
        )
        ctk.CTkLabel(
            row,
            text="SIMULATED" if item.observation_type == ObservationType.SIMULATED else "LOCALHOST",
            font=_ui_font(11, "bold"),
            text_color=src_color,
            anchor="w",
        ).grid(row=0, column=4, sticky="ew", padx=8, pady=6)
        ctk.CTkLabel(row, text=item.detail, font=_ui_font(11), text_color=TEXT_MUTED, anchor="w").grid(
            row=0, column=5, sticky="ew", padx=8, pady=6
        )

    def _draw_chart(self, open_count: int, closed_count: int) -> None:
        self.ax.clear()
        self.ax.set_facecolor(SURFACE_CARD)

        total = open_count + closed_count
        if total == 0:
            self.ax.text(
                0.5,
                0.5,
                "No scan data yet\nRun a lab scan to visualize",
                ha="center",
                va="center",
                color=TEXT_MUTED,
                fontsize=10,
                transform=self.ax.transAxes,
            )
            self.ax.set_xticks([])
            self.ax.set_yticks([])
            for spine in self.ax.spines.values():
                spine.set_visible(False)
        else:
            categories = ["Open", "Closed"]
            values = [open_count, closed_count]
            colors = [SUCCESS_GREEN, ERROR_RED]
            bars = self.ax.bar(categories, values, color=colors, width=0.45, edgecolor=BG_DARK)
            self.ax.set_ylim(0, max(values) * 1.28 + 1)
            self.ax.tick_params(colors=TEXT_PRIMARY, labelsize=10)
            self.ax.set_ylabel("Port Count", color=TEXT_MUTED, fontsize=9)
            self.ax.grid(axis="y", color=BORDER_SUBTLE, linestyle="--", linewidth=0.6, alpha=0.8)
            self.ax.set_axisbelow(True)
            for spine_name in ("top", "right"):
                self.ax.spines[spine_name].set_visible(False)
            for spine_name in ("left", "bottom"):
                self.ax.spines[spine_name].set_color(BORDER_SUBTLE)

            for bar, val in zip(bars, values):
                self.ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + max(values) * 0.04 + 0.1,
                    str(val),
                    ha="center",
                    va="bottom",
                    color=TEXT_PRIMARY,
                    fontsize=11,
                    fontweight="bold",
                )

        self.figure.tight_layout(pad=1.2)
        self.canvas.draw_idle()

    def _set_recommendations(self, items: list[str]) -> None:
        self.rec_textbox.configure(state="normal")
        self.rec_textbox.delete("1.0", "end")
        self.rec_textbox.insert("1.0", "\n\n".join(f"• {line}" for line in items))
        self.rec_textbox.configure(state="disabled")

    def _load_scan_into_dashboard(self, scan: ScanResult) -> None:
        self.current_scan = scan
        self._clear_results_table()
        for item in scan.results:
            self._append_result_row(item)
        self.total_val_label.configure(text=str(scan.total_ports))
        self.open_val_label.configure(text=str(scan.open_count))
        self.closed_val_label.configure(text=str(scan.closed_count))
        self._draw_chart(scan.open_count, scan.closed_count)
        self._set_recommendations(scan.recommendations)
        self.progress_bar.set(1.0)
        self.status_label.configure(
            text=f"Loaded Session #{scan.session_id} ({scan.timestamp})",
            text_color=ACCENT_CYAN,
        )
        self._show_page("scanner")

    def _export_current_csv(self) -> None:
        if self.current_scan is None or not self.current_scan.results:
            messagebox.showinfo("No Scan Data", "Run or load a scan before exporting a CSV report.")
            return

        suggested = default_report_path(self.current_scan)
        chosen = filedialog.asksaveasfilename(
            title="Save Scantrix CSV Report",
            defaultextension=".csv",
            initialdir=str(suggested.parent),
            initialfile=suggested.name,
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not chosen:
            return
        try:
            saved_path = export_scan_to_csv(self.current_scan, output_path=chosen)
            self.status_label.configure(text=f"Exported CSV: {saved_path.name}", text_color=SUCCESS_GREEN)
            messagebox.showinfo("Export Complete", f"CSV report saved to:\n{saved_path}")
        except OSError as exc:
            messagebox.showerror("Export Error", f"Failed to write CSV report:\n{exc}")

    def _build_socket_demo_page(self) -> None:
        page = ctk.CTkFrame(self.content_container, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)
        self.pages["socket_demo"] = page

        ctk.CTkLabel(
            page,
            text="Controlled TCP/IP Client-Server Socket Lab (127.0.0.1)",
            font=_ui_font(22, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", pady=(0, 10))

        ctrl = ctk.CTkFrame(
            page,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        ctrl.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(ctrl, text="Client Payload:", font=_ui_font(13, "bold"), text_color=TEXT_MUTED).grid(
            row=0, column=0, padx=14, pady=14
        )
        self.demo_payload_entry = ctk.CTkEntry(
            ctrl,
            fg_color=BG_DARK,
            border_color=BORDER_SUBTLE,
            text_color=TEXT_PRIMARY,
            corner_radius=8,
        )
        self.demo_payload_entry.insert(0, "SCANTRIX_HELLO")
        self.demo_payload_entry.grid(row=0, column=1, sticky="ew", padx=8, pady=14)

        ctk.CTkButton(
            ctrl,
            text="Run Local Socket Demo",
            height=36,
            corner_radius=8,
            fg_color=PRIMARY_BLUE,
            hover_color=PRIMARY_HOVER,
            font=_ui_font(13, "bold"),
            command=self._execute_socket_demo,
        ).grid(row=0, column=2, padx=14, pady=14)

        out_card = ctk.CTkFrame(
            page,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        out_card.grid(row=2, column=0, sticky="nsew")
        out_card.grid_columnconfigure(0, weight=1)
        out_card.grid_rowconfigure(1, weight=1)

        self.demo_summary_label = ctk.CTkLabel(
            out_card,
            text="Click 'Run Local Socket Demo' to observe real TCP handshake, echo exchange, and closed-port refusal on 127.0.0.1.",
            font=_ui_font(13),
            text_color=ACCENT_CYAN,
            anchor="w",
        )
        self.demo_summary_label.grid(row=0, column=0, sticky="w", padx=16, pady=(14, 6))

        self.demo_log = ctk.CTkTextbox(
            out_card,
            fg_color=BG_DARK,
            text_color=TEXT_PRIMARY,
            border_width=1,
            border_color=BORDER_SUBTLE,
            corner_radius=8,
            font=_mono_font(12),
            wrap="word",
        )
        self.demo_log.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))

    def _execute_socket_demo(self) -> None:
        payload = self.demo_payload_entry.get().strip() or "SCANTRIX_HELLO"
        try:
            report: LocalSocketDemoReport = run_local_socket_demo(message=payload)
        except OSError as exc:
            messagebox.showerror("Socket Demo Error", str(exc))
            return

        self.demo_summary_label.configure(
            text=(
                f"ACTUAL_LOCALHOST  |  Open Port: 127.0.0.1:{report.open_port} (OPEN)  |  "
                f"Closed Port: 127.0.0.1:{report.closed_port} (CLOSED)  |  RTT: {report.round_trip_ms} ms"
            ),
            text_color=SUCCESS_GREEN,
        )
        self.demo_log.configure(state="normal")
        self.demo_log.delete("1.0", "end")
        lines = [
            "=== Scantrix Controlled Local Socket Lab ===",
            f"Host:            {report.host} (Loopback Only)",
            f"Open Listener:   {report.host}:{report.open_port} -> {report.open_probe_status}",
            f"Unbound Probe:   {report.host}:{report.closed_port} -> {report.closed_probe_status}",
            f"Client Sent:     {report.client_message}",
            f"Server Replied:  {report.server_response}",
            f"Round-Trip Time: {report.round_trip_ms} ms",
            "",
            "Step-by-Step TCP/IP Lifecycle:",
            *report.steps,
        ]
        self.demo_log.insert("1.0", "\n".join(lines))
        self.demo_log.configure(state="disabled")

    def _build_services_page(self) -> None:
        page = ctk.CTkFrame(self.content_container, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)
        self.pages["services"] = page

        ctk.CTkLabel(
            page,
            text="Common Network Services & Hardening Reference",
            font=_ui_font(22, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", pady=(0, 10))

        scroll = ctk.CTkScrollableFrame(
            page,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        scroll.grid(row=1, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        for port in sorted(COMMON_SERVICES):
            info = COMMON_SERVICES[port]
            card = ctk.CTkFrame(scroll, fg_color=BG_DARK, corner_radius=10)
            card.pack(fill="x", padx=10, pady=5)

            top = ctk.CTkFrame(card, fg_color="transparent")
            top.pack(fill="x", padx=12, pady=(8, 2))
            ctk.CTkLabel(
                top,
                text=f"Port {info.port}/{info.protocol}  —  {info.name}",
                font=_ui_font(14, "bold"),
                text_color=ACCENT_CYAN,
                anchor="w",
            ).pack(side="left")

            risk_color = {"High": ERROR_RED, "Medium": WARNING_AMBER, "Low": SUCCESS_GREEN}.get(
                info.risk_level, TEXT_MUTED
            )
            ctk.CTkLabel(
                top,
                text=f"Risk: {info.risk_level}",
                font=_ui_font(12, "bold"),
                text_color=risk_color,
            ).pack(side="right")

            ctk.CTkLabel(
                card,
                text=info.summary,
                font=_ui_font(12),
                text_color=TEXT_PRIMARY,
                anchor="w",
                wraplength=880,
                justify="left",
            ).pack(fill="x", padx=12, pady=2)

            ctk.CTkLabel(
                card,
                text=f"Recommendation: {info.recommendation}",
                font=_ui_font(12),
                text_color=TEXT_MUTED,
                anchor="w",
                wraplength=880,
                justify="left",
            ).pack(fill="x", padx=12, pady=(0, 8))

    def _build_history_page(self) -> None:
        page = ctk.CTkFrame(self.content_container, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)
        self.pages["history"] = page

        top = ctk.CTkFrame(page, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top,
            text="Local Scan History (SQLite)",
            font=_ui_font(22, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        actions = ctk.CTkFrame(top, fg_color="transparent")
        actions.grid(row=0, column=1, sticky="e")

        ctk.CTkButton(
            actions,
            text="Refresh",
            width=90,
            corner_radius=8,
            fg_color=SURFACE_ELEVATED,
            command=self._refresh_history_list,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            actions,
            text="Clear History",
            width=110,
            corner_radius=8,
            fg_color="#7F1D1D",
            hover_color=ERROR_RED,
            command=self._clear_all_history,
        ).pack(side="left")

        self.history_scroll = ctk.CTkScrollableFrame(
            page,
            fg_color=SURFACE_CARD,
            corner_radius=12,
            border_width=1,
            border_color=BORDER_SUBTLE,
        )
        self.history_scroll.grid(row=1, column=0, sticky="nsew")
        self.history_scroll.grid_columnconfigure(0, weight=1)

    def _refresh_history_list(self) -> None:
        for child in self.history_scroll.winfo_children():
            child.destroy()

        sessions = self.db.list_sessions(limit=50)
        if not sessions:
            ctk.CTkLabel(
                self.history_scroll,
                text="No saved scans yet. Run a scan from the Scanner Dashboard.",
                font=_ui_font(13),
                text_color=TEXT_MUTED,
            ).pack(pady=30)
            return

        for row in sessions:
            card = ctk.CTkFrame(self.history_scroll, fg_color=BG_DARK, corner_radius=10)
            card.pack(fill="x", padx=10, pady=5)
            card.grid_columnconfigure(1, weight=1)

            sid = int(row["id"])
            obs = str(row["observation_type"])
            badge_color = WARNING_AMBER if obs == ObservationType.SIMULATED else ACCENT_CYAN

            ctk.CTkLabel(
                card,
                text=f"#{sid}",
                font=_mono_font(13, "bold"),
                text_color=ACCENT_CYAN,
                width=45,
                anchor="w",
            ).grid(row=0, column=0, padx=(12, 6), pady=10)

            info_text = (
                f"{row['mode']} ({row['target']})  •  {row['timestamp']}\n"
                f"Total: {row['total_ports']}  |  Open: {row['open_ports']}  |  Closed: {row['closed_ports']}"
            )
            ctk.CTkLabel(card, text=info_text, font=_ui_font(12), text_color=TEXT_PRIMARY, justify="left", anchor="w").grid(
                row=0, column=1, sticky="w", padx=6, pady=8
            )

            ctk.CTkLabel(card, text=obs, font=_ui_font(11, "bold"), text_color=badge_color).grid(
                row=0, column=2, padx=10, pady=8
            )

            btn_box = ctk.CTkFrame(card, fg_color="transparent")
            btn_box.grid(row=0, column=3, padx=12, pady=8)

            ctk.CTkButton(
                btn_box,
                text="Inspect",
                width=74,
                height=30,
                corner_radius=8,
                fg_color=PRIMARY_BLUE,
                hover_color=PRIMARY_HOVER,
                command=lambda s=sid: self._inspect_history_session(s),
            ).pack(side="left", padx=(0, 6))

            ctk.CTkButton(
                btn_box,
                text="CSV",
                width=58,
                height=30,
                corner_radius=8,
                fg_color="#0F766E",
                hover_color="#0D9488",
                command=lambda s=sid: self._export_history_session(s),
            ).pack(side="left", padx=(0, 6))

            ctk.CTkButton(
                btn_box,
                text="Delete",
                width=64,
                height=30,
                corner_radius=8,
                fg_color=SURFACE_ELEVATED,
                hover_color=ERROR_RED,
                command=lambda s=sid: self._delete_history_session(s),
            ).pack(side="left")

    def _inspect_history_session(self, session_id: int) -> None:
        loaded = self.db.get_session(session_id)
        if loaded is None:
            messagebox.showwarning("Missing Session", f"Session #{session_id} no longer exists.")
            self._refresh_history_list()
            return
        self._load_scan_into_dashboard(loaded)

    def _export_history_session(self, session_id: int) -> None:
        loaded = self.db.get_session(session_id)
        if loaded is None:
            return
        suggested = default_report_path(loaded)
        chosen = filedialog.asksaveasfilename(
            title=f"Export Session #{session_id} CSV",
            defaultextension=".csv",
            initialdir=str(suggested.parent),
            initialfile=suggested.name,
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if chosen:
            path = export_scan_to_csv(loaded, output_path=chosen)
            messagebox.showinfo("Export Complete", f"Session #{session_id} saved to:\n{path}")

    def _delete_history_session(self, session_id: int) -> None:
        self.db.delete_session(session_id)
        self._refresh_history_list()

    def _clear_all_history(self) -> None:
        if messagebox.askyesno("Clear Scan History", "Delete all locally saved Scantrix scan sessions?"):
            self.db.clear_history()
            self._refresh_history_list()

    def _build_ethics_page(self) -> None:
        page = ctk.CTkFrame(self.content_container, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        self.pages["ethics"] = page

        ctk.CTkLabel(
            page,
            text="Ethical Cybersecurity & Lab Boundaries",
            font=_ui_font(22, "bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w", pady=(0, 12))

        for idx, (title, description) in enumerate(ETHICAL_GUIDELINES, start=1):
            card = ctk.CTkFrame(
                page,
                fg_color=SURFACE_CARD,
                corner_radius=12,
                border_width=1,
                border_color=BORDER_SUBTLE,
            )
            card.grid(row=idx, column=0, sticky="ew", pady=6)
            ctk.CTkLabel(card, text=title, font=_ui_font(15, "bold"), text_color=ACCENT_CYAN, anchor="w").pack(
                fill="x", padx=16, pady=(12, 4)
            )
            ctk.CTkLabel(
                card,
                text=description,
                font=_ui_font(13),
                text_color=TEXT_PRIMARY,
                anchor="w",
                wraplength=880,
                justify="left",
            ).pack(fill="x", padx=16, pady=(0, 12))

    def _on_close(self) -> None:
        self.cancel_event.set()
        self.destroy()


def launch_gui(db: ScanDatabase | None = None) -> None:
    """Start the CustomTkinter Scantrix dashboard."""
    app = ScantrixDashboard(db=db)
    app.mainloop()
