"""
gui.py
======

NetScan graphical dashboard -- "dark pink hacker terminal" edition.

A light, dependency-free Tkinter front-end over the same ``run_scan`` engine the
CLI uses. Styling is done by hand (custom dark theme, monospace/code font,
blinking cursor, movie-style loading log) rather than with third-party UI
toolkits, so nothing extra needs installing and it packages cleanly with
PyInstaller.

Everything visual lives in this one file. The scanning logic is untouched --
the "Scan" button simply calls :func:`netscan.core.run_scan` on a background
thread and streams results back to the widgets through a queue.

Launch with:  python -m netscan --gui
"""

from __future__ import annotations

import queue
import threading
from typing import Optional

try:
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
    import tkinter.font as tkfont
except ImportError:  # headless environment without Tk
    tk = None  # type: ignore

from .core import run_scan
from .utils import logger
from .utils.output import ScanResult, plain_scan


# ===========================================================================
# Theme -- colours, fonts and toggles
# ===========================================================================
class Theme:
    """Central place for the dark-pink hacker look."""

    # Core palette (near-black base, hot-pink accents)
    BG = "#0d0710"          # window background, deep pink-black
    BG_PANEL = "#160b18"    # slightly lifted panels
    BG_INPUT = "#1e0f22"    # entry / text backgrounds
    PINK = "#ff2d78"        # primary hot pink
    PINK_BRIGHT = "#ff6bb0" # highlights / open ports
    PINK_DIM = "#8a1f4a"    # borders, dim accents
    MAGENTA = "#c724b1"     # secondary accent
    TEXT = "#f2d9e8"        # soft pink-white body text
    GREY = "#7a6472"        # muted / closed / hints
    RED = "#ff4d5e"         # errors
    GREEN = "#38e0a0"       # "up" / success

    # Monospace / code-font preference order (first available wins)
    FONT_PREFS = (
        "JetBrains Mono", "Cascadia Code", "Cascadia Mono", "Fira Code",
        "Hack", "Source Code Pro", "DejaVu Sans Mono", "Consolas",
        "Liberation Mono", "Courier New", "monospace",
    )
    mono = "Courier New"  # resolved at startup by _resolve_font()


def _resolve_font() -> str:
    """Pick the first installed font from the preference list."""
    try:
        available = {f.lower() for f in tkfont.families()}
    except Exception:
        return "Courier New"
    for name in Theme.FONT_PREFS:
        if name.lower() in available:
            return name
    return "Courier New"


# ===========================================================================
# Main application window
# ===========================================================================
class NetScanGUI:
    HEADER_H = 120

    def __init__(self, root: "tk.Tk") -> None:
        self.root = root
        Theme.mono = _resolve_font()

        self.root.title("NetScan // recon terminal")
        self.root.geometry("900x640")
        self.root.minsize(780, 560)
        self.root.configure(bg=Theme.BG)

        self._events: "queue.Queue" = queue.Queue()
        self._last_result: Optional[ScanResult] = None
        self._scanning = False
        self._cursor_on = True
        self._dots = 0

        self._configure_ttk()
        self._build_header()
        self._build_controls()
        self._build_log()
        self._build_table()
        self._build_footer()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._drain_events)
        self._blink_cursor()
        self._boot_sequence()

    # -- ttk styling (Treeview / progressbar) --------------------------------
    def _configure_ttk(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")  # most customisable base theme
        except tk.TclError:
            pass
        style.configure(
            "Hacker.Treeview",
            background=Theme.BG_PANEL, fieldbackground=Theme.BG_PANEL,
            foreground=Theme.TEXT, rowheight=24, borderwidth=0,
            font=(Theme.mono, 10),
        )
        style.configure(
            "Hacker.Treeview.Heading",
            background=Theme.BG_INPUT, foreground=Theme.PINK,
            font=(Theme.mono, 10, "bold"), borderwidth=0, relief="flat",
        )
        style.map(
            "Hacker.Treeview",
            background=[("selected", Theme.PINK_DIM)],
            foreground=[("selected", "#ffffff")],
        )
        style.map("Hacker.Treeview.Heading",
                  background=[("active", Theme.BG_PANEL)])
        style.configure(
            "Hacker.Horizontal.TProgressbar",
            troughcolor=Theme.BG_INPUT, background=Theme.PINK,
            bordercolor=Theme.BG, lightcolor=Theme.PINK,
            darkcolor=Theme.PINK_DIM,
        )

    # -- header banner + title -----------------------------------------------
    def _build_header(self) -> None:
        self.header = tk.Canvas(self.root, height=self.HEADER_H, bg=Theme.BG,
                                highlightthickness=0)
        self.header.pack(fill="x")

        # Static title + subtitle with a blinking cursor (no background effect)
        self.header.create_text(
            24, 42, anchor="w", text="NetScan",
            fill=Theme.PINK_BRIGHT, font=(Theme.mono, 30, "bold"), tags="title",
        )
        self.header.create_text(
            26, 78, anchor="w",
            text="// network recon terminal  ::  nmap-style scanner",
            fill=Theme.PINK, font=(Theme.mono, 11), tags="title",
        )
        self._cursor_item = self.header.create_text(
            215, 42, anchor="w", text="_",
            fill=Theme.PINK_BRIGHT, font=(Theme.mono, 30, "bold"), tags="title",
        )

    # -- input controls ------------------------------------------------------
    def _build_controls(self) -> None:
        bar = tk.Frame(self.root, bg=Theme.BG_PANEL)
        bar.pack(fill="x", padx=12, pady=(10, 4))

        def label(parent, text):
            return tk.Label(parent, text=text, bg=Theme.BG_PANEL,
                            fg=Theme.PINK, font=(Theme.mono, 10, "bold"))

        def entry(parent, var, width):
            return tk.Entry(
                parent, textvariable=var, width=width, bg=Theme.BG_INPUT,
                fg=Theme.TEXT, insertbackground=Theme.PINK_BRIGHT,
                relief="flat", font=(Theme.mono, 11),
                highlightthickness=1, highlightbackground=Theme.PINK_DIM,
                highlightcolor=Theme.PINK,
            )

        label(bar, "target>").grid(row=0, column=0, padx=(10, 4), pady=10)
        self.target_var = tk.StringVar(value="192.168.56.0/24")
        entry(bar, self.target_var, 26).grid(row=0, column=1, pady=10)

        label(bar, "ports>").grid(row=0, column=2, padx=(16, 4))
        self.ports_var = tk.StringVar(value="")
        entry(bar, self.ports_var, 14).grid(row=0, column=3)
        tk.Label(bar, text="(blank = common)", bg=Theme.BG_PANEL,
                 fg=Theme.GREY, font=(Theme.mono, 9)).grid(row=0, column=4,
                                                           padx=(6, 0))

        # scan-type toggles
        opts = tk.Frame(self.root, bg=Theme.BG)
        opts.pack(fill="x", padx=12)
        self.syn_var = tk.BooleanVar(value=True)
        self.ver_var = tk.BooleanVar(value=True)
        self.os_var = tk.BooleanVar(value=True)

        def check(parent, text, var):
            return tk.Checkbutton(
                parent, text=text, variable=var, bg=Theme.BG, fg=Theme.TEXT,
                selectcolor=Theme.BG_INPUT, activebackground=Theme.BG,
                activeforeground=Theme.PINK_BRIGHT,
                font=(Theme.mono, 10), highlightthickness=0, bd=0,
            )

        check(opts, "[SYN scan]", self.syn_var).grid(row=0, column=0,
                                                     sticky="w", pady=6)
        check(opts, "[service/version -sV]", self.ver_var).grid(
            row=0, column=1, sticky="w", padx=14)
        check(opts, "[OS detect -O]", self.os_var).grid(row=0, column=2,
                                                        sticky="w")

        # action buttons
        actions = tk.Frame(self.root, bg=Theme.BG)
        actions.pack(fill="x", padx=12, pady=(4, 6))
        self.scan_btn = self._make_button(actions, ">> RUN SCAN",
                                          self._on_scan, primary=True)
        self.scan_btn.grid(row=0, column=0)
        self.save_btn = self._make_button(actions, "save results",
                                          self._on_save)
        self.save_btn.grid(row=0, column=1, padx=8)
        self.save_btn.config(state="disabled")

    def _make_button(self, parent, text, command, primary=False):
        bg = Theme.PINK if primary else Theme.BG_INPUT
        fg = "#12060f" if primary else Theme.PINK
        btn = tk.Button(
            parent, text=text, command=command, bg=bg, fg=fg,
            activebackground=Theme.PINK_BRIGHT, activeforeground="#12060f",
            relief="flat", font=(Theme.mono, 10, "bold"), bd=0,
            padx=14, pady=6, cursor="hand2",
        )
        hover = Theme.PINK_BRIGHT if primary else Theme.PINK_DIM
        btn.bind("<Enter>", lambda e: btn.config(
            bg=hover, fg="#12060f" if primary else Theme.TEXT))
        btn.bind("<Leave>", lambda e: btn.config(bg=bg, fg=fg))
        return btn

    # -- scan log (movie-style streaming terminal) ---------------------------
    def _build_log(self) -> None:
        wrap = tk.Frame(self.root, bg=Theme.PINK_DIM)
        wrap.pack(fill="x", padx=12, pady=(2, 6))
        self.log = tk.Text(
            wrap, height=6, bg="#0a0409", fg=Theme.PINK, bd=0,
            font=(Theme.mono, 10), insertbackground=Theme.PINK_BRIGHT,
            padx=10, pady=6, wrap="word", state="disabled",
        )
        self.log.pack(fill="x", padx=1, pady=1)
        self.log.tag_config("info", foreground=Theme.PINK)
        self.log.tag_config("hit", foreground=Theme.PINK_BRIGHT)
        self.log.tag_config("ok", foreground=Theme.GREEN)
        self.log.tag_config("err", foreground=Theme.RED)
        self.log.tag_config("dim", foreground=Theme.GREY)

    def _log_line(self, text: str, tag: str = "info") -> None:
        self.log.config(state="normal")
        self.log.insert("end", text + "\n", tag)
        self.log.see("end")
        self.log.config(state="disabled")

    # -- results table -------------------------------------------------------
    def _build_table(self) -> None:
        frame = tk.Frame(self.root, bg=Theme.BG)
        frame.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        columns = ("host", "port", "state", "service", "version", "os")
        self.tree = ttk.Treeview(frame, columns=columns, show="headings",
                                 style="Hacker.Treeview")
        headings = {
            "host": ("HOST", 130), "port": ("PORT", 72),
            "state": ("STATE", 74), "service": ("SERVICE", 130),
            "version": ("VERSION", 210), "os": ("OS GUESS", 150),
        }
        for col, (lbl, w) in headings.items():
            self.tree.heading(col, text=lbl)
            self.tree.column(col, width=w, anchor="w")
        self.tree.tag_configure("open", foreground=Theme.PINK_BRIGHT)
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")

    # -- footer: progress + status -------------------------------------------
    def _build_footer(self) -> None:
        foot = tk.Frame(self.root, bg=Theme.BG)
        foot.pack(fill="x", padx=12, pady=(0, 10))
        self.progress = ttk.Progressbar(
            foot, mode="determinate", style="Hacker.Horizontal.TProgressbar")
        self.progress.pack(fill="x", side="top", pady=(0, 4))
        self.status_var = tk.StringVar(value="[ idle ]  awaiting target")
        tk.Label(foot, textvariable=self.status_var, bg=Theme.BG,
                 fg=Theme.GREY, font=(Theme.mono, 10), anchor="w").pack(
            fill="x")

    # -- little animations ---------------------------------------------------
    def _blink_cursor(self) -> None:
        try:
            if not self.header.winfo_exists():
                return
        except tk.TclError:
            return
        self._cursor_on = not self._cursor_on
        self.header.itemconfig(
            self._cursor_item,
            fill=Theme.PINK_BRIGHT if self._cursor_on else Theme.BG)
        self.root.after(500, self._blink_cursor)

    def _boot_sequence(self) -> None:
        """Type a few flavour lines into the log on startup."""
        lines = [
            ("> netscan recon terminal v1.0.0", "hit"),
            ("> loading modules: discovery / portscan / services / os", "dim"),
            ("> raw-socket engine ready  (sudo on kali for full power)", "dim"),
            ("> awaiting target ...", "info"),
        ]

        def emit(i=0):
            if i >= len(lines):
                return
            text, tag = lines[i]
            self._log_line(text, tag)
            self.root.after(220, lambda: emit(i + 1))

        emit()

    def _animate_dots(self) -> None:
        if not self._scanning:
            return
        self._dots = (self._dots + 1) % 4
        self.status_var.set(f"[ busy ]  scanning{'.' * self._dots}"
                            f"{' ' * (3 - self._dots)}")
        self.root.after(300, self._animate_dots)

    # -- scan orchestration --------------------------------------------------
    def _on_scan(self) -> None:
        if self._scanning:
            return
        self._scanning = True
        self.scan_btn.config(state="disabled")
        self.save_btn.config(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.progress.config(value=0)
        self._dots = 0
        self._animate_dots()

        target = self.target_var.get().strip()
        ports_spec = self.ports_var.get().strip()
        method = "auto" if self.syn_var.get() else "connect"
        do_services = self.ver_var.get()
        do_os = self.os_var.get()

        self._log_line(f"> initializing scan :: target={target or '?'} "
                       f"mode={'SYN' if method == 'auto' else 'CONNECT'}", "hit")

        threading.Thread(
            target=self._worker,
            args=(target, ports_spec, method, do_services, do_os),
            daemon=True,
        ).start()

    def _worker(self, target, ports_spec, method, do_services, do_os) -> None:
        from .cli import parse_ports
        try:
            ports = parse_ports(ports_spec)

            def on_stage(stage: str, done: int, total: int) -> None:
                pct = int(100 * done / total) if total else 100
                self._events.put(("progress", stage, pct))

            result = run_scan(
                target, ports=ports, do_discovery=True, do_ports=True,
                do_services=do_services, do_os=do_os,
                method=method, on_stage=on_stage,
            )
            self._events.put(("result", result))
        except PermissionError:
            self._events.put(("error",
                              "raw-socket access denied -- run as admin+Npcap "
                              "(win) or sudo (kali), or untick [SYN scan]."))
        except Exception as exc:
            self._events.put(("error", f"scan failed: {exc}"))

    def _drain_events(self) -> None:
        try:
            while True:
                event = self._events.get_nowait()
                kind = event[0]
                if kind == "progress":
                    _, stage, pct = event
                    self.progress.config(value=pct)
                    self.status_var.set(f"[ busy ]  {stage}")
                elif kind == "result":
                    self._show_result(event[1])
                elif kind == "error":
                    self._finish()
                    self._log_line("! " + event[1], "err")
                    messagebox.showerror("NetScan", event[1])
        except queue.Empty:
            pass
        try:
            self.root.after(100, self._drain_events)
        except tk.TclError:
            pass

    def _show_result(self, result: ScanResult) -> None:
        self._last_result = result
        up = 0
        total_open = 0
        for host in result.hosts:
            if not host.is_up:
                continue
            up += 1
            os_label = (f"{host.os_guess} ({host.os_confidence}%)"
                        if host.os_guess else "")
            open_ports = host.open_ports()
            total_open += len(open_ports)
            extra = ""
            if host.latency_ms is not None:
                extra += f"  ({host.latency_ms:.2f}ms)"
            if host.vendor:
                extra += f"  <{host.vendor}>"
            if os_label:
                extra += f"  [{os_label}]"
            self._log_line(f"  + host up: {host.ip}{extra}", "hit")
            if not open_ports:
                self.tree.insert("", "end",
                                 values=(host.ip, "-", "up", "", "", os_label))
                continue
            for i, p in enumerate(sorted(open_ports, key=lambda x: x.port)):
                self.tree.insert("", "end", tags=("open",), values=(
                    host.ip if i == 0 else "",
                    f"{p.port}/tcp", p.state, p.service, p.version,
                    os_label if i == 0 else "",
                ))
                self._log_line(f"      {p.port}/tcp open  {p.service} "
                               f"{p.version}".rstrip(), "info")
        self._finish()
        self._log_line(f"> done :: {up} host(s) up, {total_open} open port(s)",
                       "ok")
        self.status_var.set(f"[ done ]  {up} host(s) up  ::  "
                            f"{total_open} open port(s)")
        if up:
            self.save_btn.config(state="normal")

    def _finish(self) -> None:
        self._scanning = False
        self.scan_btn.config(state="normal")
        self.progress.config(value=100)

    def _on_save(self) -> None:
        if not self._last_result:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(plain_scan(self._last_result))
            self._log_line(f"> saved -> {path}", "ok")
            messagebox.showinfo("NetScan", f"Saved to {path}")
        except OSError as exc:
            messagebox.showerror("NetScan", f"Could not save: {exc}")

    def _on_close(self) -> None:
        self.root.destroy()


def launch() -> None:
    """Create the Tk root and start the GUI event loop."""
    if tk is None:
        print("Tkinter is not available in this Python environment. "
              "Install it (e.g. 'sudo apt install python3-tk') or use the CLI.")
        return
    logger.configure(verbose=False)
    root = tk.Tk()
    NetScanGUI(root)
    root.mainloop()


if __name__ == "__main__":
    launch()
