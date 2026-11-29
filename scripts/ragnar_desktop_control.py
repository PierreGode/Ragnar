#!/usr/bin/env python3
"""ragnar_desktop_control.py - the small window behind the "Ragnar" entry in the
desktop application menu.

For a Pi that is also somebody's desktop (a Hackberry Pi cyberdeck, a Pi 4/5 on
a monitor), scripts/install_desktop_launcher.sh turns Ragnar off at boot and
puts this window in the menu. It shows whether ragnar.service is running and
starts or stops it with one click, so the Pi works as a normal computer until
Ragnar is wanted.

What it does:
  * Status: running / starting / stopping / stopped / stopped after an error,
    when it started, and whether it starts at boot.
  * One button that starts or stops ragnar.service.
  * "Open dashboard" once the web UI answers on its port.
  * A "Start Ragnar at boot" checkbox (systemctl enable / disable).

Privileges: ragnar.service runs as root, so every change goes through
`sudo -n systemctl <verb> ragnar.service`, which the installer allows for the
desktop user with a sudoers rule scoped to exactly those commands. If that rule
is missing, plain `systemctl` is tried next; on a desktop with a polkit agent
that shows the system's own password prompt.

Installed as /usr/local/bin/ragnar-control (a copy, refreshed by the updaters),
so it runs whatever the permissions on the Ragnar checkout's home directory.

Usage:
  ragnar-control            open the window
  ragnar-control --status   print the status line and exit
"""

import datetime
import getpass
import os
import shutil
import socket
import subprocess
import sys
import threading
from urllib.parse import urlparse

UNIT = "ragnar.service"
REPO = os.environ.get("RAGNAR_REPO", "/home/ragnar/Ragnar")
DASHBOARD_URL = os.environ.get("RAGNAR_DASHBOARD_URL", "http://localhost:8000")
SYSTEMCTL = shutil.which("systemctl") or "/usr/bin/systemctl"
POLL_MS = 2000
# Stopping Ragnar waits for its scans to wind down (systemd allows 90 s by
# default before it kills them), so give the call room before calling it hung.
ACTION_TIMEOUT_S = 180
ICON_CANDIDATES = (
    "/usr/share/icons/hicolor/128x128/apps/ragnar.png",
    os.path.join(REPO, "web", "images", "icon-128x128.png"),
)

# Colours: a dark panel like the web UI, with one accent per state.
BG = "#15171c"
PANEL = "#1f232b"
FG = "#e8e8e8"
MUTED = "#9aa0a8"
GREEN = "#2e9d4f"
GREEN_ACTIVE = "#36b85c"
RED = "#c0392b"
RED_ACTIVE = "#d9493a"
AMBER = "#e0a526"
GREY = "#6b7280"
BUTTON = "#2b313b"
BUTTON_ACTIVE = "#39414e"

SHOW_PROPS = ("LoadState", "ActiveState", "SubState", "Result", "UnitFileState",
              "ActiveEnterTimestamp")


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------

def parse_show(text):
    """Parse `systemctl show -p A -p B` output (Key=Value lines) into a dict."""
    out = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


def read_status(run=subprocess.run):
    """Return the unit's properties, or {'error': '...'} if systemctl failed."""
    cmd = [SYSTEMCTL, "show", UNIT]
    for prop in SHOW_PROPS:
        cmd += ["-p", prop]
    try:
        proc = run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": str(exc)}
    if proc.returncode != 0:
        return {"error": (proc.stderr or proc.stdout or "systemctl failed").strip()}
    return parse_show(proc.stdout)


def _since(timestamp, now=None):
    """'Sun 2026-11-29 14:02:11 CET' -> 'since 14:02' (or 'since 28 Nov 14:02')."""
    parts = (timestamp or "").split()
    if len(parts) < 3:
        return ""
    try:
        started = datetime.datetime.strptime(parts[1] + " " + parts[2], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ""
    now = now or datetime.datetime.now()
    if started.date() == now.date():
        return "since " + started.strftime("%H:%M")
    return "since " + started.strftime("%d %b %H:%M").lstrip("0")


def describe(status, now=None):
    """Turn unit properties into (headline, colour, detail, state).

    state is one of: missing, error, running, starting, stopping, failed, stopped.
    """
    if "error" in status:
        return ("Status unavailable", GREY, status["error"], "error")
    if status.get("LoadState") == "not-found":
        return ("Ragnar is not installed", GREY,
                UNIT + " was not found on this system.", "missing")

    active = status.get("ActiveState", "")
    boot_state = status.get("UnitFileState", "")
    if boot_state == "enabled":
        boot = "Starts at boot"
    elif boot_state == "masked":
        boot = "Blocked (masked)"
    else:
        boot = "Off at boot"

    if active in ("active", "reloading"):
        since = _since(status.get("ActiveEnterTimestamp", ""), now)
        detail = (since[0].upper() + since[1:] + " · " + boot) if since else boot
        return ("Running", GREEN, detail, "running")
    if active == "activating":
        return ("Starting…", AMBER, boot, "starting")
    if active == "deactivating":
        return ("Stopping…", AMBER, boot, "stopping")
    # ragnar.service stops with TimeoutStopSec=5: Ragnar's workers rarely exit
    # within 5 s of SIGTERM, so systemd SIGKILLs the rest and records the stop
    # as failed with result 'timeout'. That is an ordinary stop, not an error.
    if active == "failed" and status.get("Result") != "timeout":
        return ("Stopped after an error", RED,
                "Details: journalctl -u " + UNIT + " · " + boot, "failed")
    return ("Stopped", GREY, boot, "stopped")


def dashboard_ready(url=DASHBOARD_URL, timeout=0.3):
    """True when something accepts connections on the dashboard's port."""
    parsed = urlparse(url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

VERB_WORDS = {"start": "start", "stop": "stop", "enable": "turn on start-at-boot for",
              "disable": "turn off start-at-boot for"}


def action_commands(verb):
    """Commands to try, in order: the scoped sudoers rule, then polkit."""
    return [
        ["sudo", "-n", SYSTEMCTL, verb, UNIT],
        [SYSTEMCTL, verb, UNIT],
    ]


def install_hint(user=None):
    user = user or getpass.getuser()
    # Two short lines instead of one long absolute path, so the window wraps
    # them at spaces rather than mid-word.
    return ("To allow it, run in a terminal:\n"
            "cd " + REPO + "\n"
            "sudo bash scripts/install_desktop_launcher.sh --user " + user)


def run_action(verb, run=subprocess.run, user=None):
    """Run `systemctl <verb> ragnar.service` with the right privileges.

    Returns (ok, message). message is '' on success.
    """
    if verb not in VERB_WORDS:
        raise ValueError("unknown action: " + verb)
    last_error = ""
    for cmd in action_commands(verb):
        try:
            proc = run(cmd, capture_output=True, text=True, timeout=ACTION_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return False, "Ragnar did not finish its " + verb + " within " \
                + str(ACTION_TIMEOUT_S) + " seconds."
        except OSError as exc:
            last_error = str(exc)
            continue
        if proc.returncode == 0:
            return True, ""
        last_error = (proc.stderr or proc.stdout or "").strip()
    user = user or getpass.getuser()
    msg = "Could not " + VERB_WORDS[verb] + " Ragnar as " + user + "."
    if last_error:
        msg += "\n" + last_error.splitlines()[-1]
    return False, msg + "\n" + install_hint(user)


def open_dashboard(url=DASHBOARD_URL):
    """Open the web UI in the desktop's default browser."""
    if shutil.which("xdg-open"):
        try:
            subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
            return
        except OSError:
            pass
    import webbrowser
    webbrowser.open(url)


# --------------------------------------------------------------------------
# Window
# --------------------------------------------------------------------------

def main_window():
    import tkinter as tk

    # Tk reports this as WM class "Ragnarcontrol" (it lower-cases all but the
    # first letter); the menu entry's StartupWMClass matches that.
    root = tk.Tk(className="RagnarControl")
    root.title("Ragnar")
    root.configure(bg=BG)
    root.resizable(False, False)

    icon = None
    for path in ICON_CANDIDATES:
        if os.path.isfile(path):
            try:
                icon = tk.PhotoImage(file=path)
                root.iconphoto(True, icon)
                break
            except tk.TclError:
                icon = None

    font = ("DejaVu Sans", 11)
    font_small = ("DejaVu Sans", 10)
    font_title = ("DejaVu Sans", 16, "bold")
    font_state = ("DejaVu Sans", 12, "bold")
    font_button = ("DejaVu Sans", 12, "bold")

    outer = tk.Frame(root, bg=BG, padx=16, pady=14)
    outer.pack(fill="both", expand=True)

    head = tk.Frame(outer, bg=BG)
    head.pack(fill="x")
    if icon is not None:
        small = icon.subsample(max(1, icon.width() // 56))
        logo = tk.Label(head, image=small, bg=BG)
        logo.image = small
        logo.pack(side="left", padx=(0, 12))
    text_col = tk.Frame(head, bg=BG)
    text_col.pack(side="left", fill="x", expand=True)
    tk.Label(text_col, text="Ragnar", font=font_title, fg=FG, bg=BG,
             anchor="w").pack(fill="x")
    state_row = tk.Frame(text_col, bg=BG)
    state_row.pack(fill="x", pady=(2, 0))
    dot = tk.Canvas(state_row, width=14, height=14, bg=BG, highlightthickness=0)
    dot_id = dot.create_oval(2, 2, 12, 12, fill=GREY, outline="")
    dot.pack(side="left", padx=(0, 6))
    state_lbl = tk.Label(state_row, text="Checking…", font=font_state, fg=FG, bg=BG, anchor="w")
    state_lbl.pack(side="left")
    detail_lbl = tk.Label(text_col, text="", font=font_small, fg=MUTED, bg=BG,
                          anchor="w", justify="left", wraplength=230)
    detail_lbl.pack(fill="x")

    def make_button(parent, text, bg, active_bg, command, disabled_fg="#d0d0d0"):
        return tk.Button(parent, text=text, command=command, font=font_button,
                         bg=bg, fg="white", activebackground=active_bg,
                         activeforeground="white", disabledforeground=disabled_fg,
                         relief="flat", bd=0, highlightthickness=0,
                         padx=12, pady=10, cursor="hand2")

    buttons = tk.Frame(outer, bg=BG)
    buttons.pack(fill="x", pady=(14, 0))

    state = {"current": "", "busy": False, "action": None, "boot": False, "message": ""}

    def set_message(text, colour=MUTED):
        state["message"] = text
        msg_lbl.config(text=text, fg=colour)

    def finish(verb, ok, message):
        state["busy"] = False
        state["action"] = None
        if ok:
            set_message("")
        else:
            set_message(message, RED_ACTIVE)
        refresh(schedule=False)

    def run_in_background(verb, busy_text):
        if state["busy"]:
            return
        state["busy"] = True
        state["action"] = verb
        set_message(busy_text)
        refresh(schedule=False)     # disable the controls and relabel at once

        def worker():
            ok, message = run_action(verb)
            root.after(0, finish, verb, ok, message)

        threading.Thread(target=worker, daemon=True).start()

    def on_main():
        if state["current"] in ("running", "starting"):
            run_in_background("stop", "Stopping Ragnar…")
        else:
            run_in_background("start", "Starting Ragnar…")

    main_btn = make_button(buttons, "Start Ragnar", GREEN, GREEN_ACTIVE, on_main,
                           disabled_fg=MUTED)
    main_btn.pack(fill="x")

    dash_btn = make_button(buttons, "Open dashboard", BUTTON, BUTTON_ACTIVE,
                           lambda: open_dashboard(), disabled_fg=GREY)
    dash_btn.pack(fill="x", pady=(8, 0))

    boot_var = tk.BooleanVar(value=False)

    def on_boot_toggle():
        wanted = boot_var.get()
        boot_var.set(state["boot"])      # show the real state until it changes
        run_in_background("enable" if wanted else "disable",
                          "Turning start-at-boot " + ("on" if wanted else "off") + "…")

    boot_chk = tk.Checkbutton(
        outer, text="Start Ragnar at boot", variable=boot_var, command=on_boot_toggle,
        font=font, fg=FG, bg=BG, activebackground=BG, activeforeground=FG,
        selectcolor=PANEL, highlightthickness=0, bd=0, anchor="w",
        disabledforeground=MUTED,
    )
    boot_chk.pack(fill="x", pady=(12, 0))

    msg_lbl = tk.Label(outer, text="", font=font_small, fg=MUTED, bg=BG,
                       anchor="w", justify="left", wraplength=320)
    msg_lbl.pack(fill="x", pady=(8, 0))

    def refresh(schedule=True):
        status = read_status()
        headline, colour, detail, current = describe(status)
        state["current"] = current
        dot.itemconfig(dot_id, fill=colour)
        state_lbl.config(text=headline)

        detail_lbl.config(text=detail)
        # systemd says "running" well before the web UI answers (~15 s on a
        # Pi 5), so the button waits for the port instead of opening an error.
        ready = current == "running" and dashboard_ready()
        loading = current in ("running", "starting") and not ready
        dash_btn.config(text="Dashboard loading…" if loading else "Open dashboard")

        state["boot"] = status.get("UnitFileState") == "enabled"
        if not state["busy"]:
            boot_var.set(state["boot"])

        # The button says what is happening while Ragnar starts or stops, and
        # goes neutral whenever it can't be pressed, so a disabled "Start
        # Ragnar" never looks like a green light.
        action = state["action"]
        if action == "stop" or current == "stopping":
            label, bg, active_bg = "Stopping…", BUTTON, BUTTON_ACTIVE
        elif action == "start":
            label, bg, active_bg = "Starting…", BUTTON, BUTTON_ACTIVE
        elif current in ("running", "starting"):
            label, bg, active_bg = "Stop Ragnar", RED, RED_ACTIVE
        else:
            label, bg, active_bg = "Start Ragnar", GREEN, GREEN_ACTIVE
        usable = current not in ("missing", "error", "stopping") and not state["busy"]
        if not usable:
            bg = active_bg = BUTTON
        main_btn.config(text=label, bg=bg, activebackground=active_bg,
                        state="normal" if usable else "disabled")
        can_boot = current not in ("missing", "error") and not state["busy"] \
            and status.get("UnitFileState") != "masked"
        boot_chk.config(state="normal" if can_boot else "disabled")
        dash_btn.config(state="normal" if ready else "disabled")

        if schedule:
            root.after(POLL_MS, refresh)

    refresh()
    root.update_idletasks()
    width = max(root.winfo_reqwidth(), 340)
    root.minsize(width, root.winfo_reqheight())
    msg_lbl.config(wraplength=width - 32)
    root.mainloop()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv and argv[0] == "--status":
        headline, _colour, detail, current = describe(read_status())
        print(headline + (" - " + detail if detail else ""))
        return 0 if current in ("running", "stopped", "starting", "stopping") else 1
    if argv:
        print("Unknown argument: " + argv[0] + " (try --help)", file=sys.stderr)
        return 2
    main_window()
    return 0


if __name__ == "__main__":
    sys.exit(main())
