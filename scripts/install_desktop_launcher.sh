#!/bin/bash
# Ragnar desktop launcher installer.
#
# For a Pi that is also a desktop computer (a Hackberry Pi cyberdeck, a Pi 4/5
# on a monitor): puts "Ragnar" in the desktop application menu and turns Ragnar
# off at boot. The menu entry opens a small window that shows whether
# ragnar.service is running and starts or stops it with one click, so the Pi
# works as a normal computer until Ragnar is wanted.
#
# What it installs:
#   /usr/local/bin/ragnar-control               the control window (a copy)
#   /usr/share/applications/ragnar-control.desktop   the menu entry
#   /usr/share/icons/hicolor/<size>/apps/ragnar.png  the menu icon
#   /etc/sudoers.d/ragnar-control-<user>        lets <user> start, stop, enable
#                                               and disable ragnar.service only
#
# Boot: the FIRST install runs `systemctl disable ragnar.service` (Ragnar keeps
# running now; it just doesn't start at the next boot). Later runs leave the
# start-at-boot setting alone, so a choice made in the window's "Start Ragnar at
# boot" checkbox survives re-installs and updates.
#
# Needs a desktop environment and, like the on-screen kiosk, a 2GB+ / 2-core
# board (Ragnar shares the Pi with the desktop). --force skips both checks.
#
# Usage: sudo bash scripts/install_desktop_launcher.sh [options]
#   --user NAME            desktop account that gets the start/stop rule
#                          (default: the account that ran sudo, else the
#                          logged-in desktop user). Re-run with another --user
#                          to add a second account.
#   --force                install without a detected desktop / below 2GB RAM
#   --refresh              updaters: if the launcher is installed, refresh the
#                          window, menu entry and icon; otherwise do nothing.
#                          Never changes the start-at-boot setting.
#   --check                exit 0 if this box qualifies, else print why, exit 3
#   --print-desktop-entry  print the menu entry this would write, then exit
#   --print-sudoers NAME   print the sudoers rule this would write, then exit
#
# Undo with scripts/uninstall_desktop_launcher.sh.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
UNIT="ragnar.service"
CONTROL_SRC="$REPO_ROOT/scripts/ragnar_desktop_control.py"
CONTROL_DST="/usr/local/bin/ragnar-control"
DESKTOP_FILE="/usr/share/applications/ragnar-control.desktop"
ICON_DIR="/usr/share/icons/hicolor"
ICON_SIZES="96 128 192 512"
SUDOERS_PREFIX="/etc/sudoers.d/ragnar-control-"

log()  { echo "[desktop-launcher] $*"; }
warn() { echo "[desktop-launcher] WARN: $*" >&2; }
die()  { echo "[desktop-launcher] ERROR: $*" >&2; exit "${2:-1}"; }

ORIG_ARGS="$*"
MODE="install"
FORCE=0
TARGET_USER=""
PRINT_USER=""
while [ $# -gt 0 ]; do
    case "$1" in
        --user) shift; TARGET_USER="${1:-}"; [ -n "$TARGET_USER" ] || die "--user needs a name" 2 ;;
        --user=*) TARGET_USER="${1#--user=}" ;;
        --force|-f) FORCE=1 ;;
        --refresh) MODE="refresh" ;;
        --check) MODE="check" ;;
        --print-desktop-entry) MODE="print-desktop" ;;
        --print-sudoers) MODE="print-sudoers"; shift; PRINT_USER="${1:-}"; [ -n "$PRINT_USER" ] || die "--print-sudoers needs a name" 2 ;;
        -h|--help) sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1 (try --help)" 2 ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# What gets written (also printable with --print-*, for review and tests)
# ---------------------------------------------------------------------------
desktop_entry() {
    cat <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=Ragnar
GenericName=Ragnar control
Comment=Start or stop Ragnar and open its dashboard
Exec=env RAGNAR_REPO=$REPO_ROOT $CONTROL_DST
Icon=ragnar
Terminal=false
Categories=Network;Monitor;
Keywords=ragnar;network;security;scanner;start;stop;
StartupNotify=true
StartupWMClass=Ragnarcontrol
EOF
}

# Exactly four commands, for both systemctl paths (/bin is /usr/bin on merged-usr
# systems, but sudo matches the path it resolved, so list both).
sudoers_rule() {
    local user="$1" cmds="" verb bin
    for bin in /usr/bin/systemctl /bin/systemctl; do
        for verb in start stop enable disable; do
            cmds="${cmds:+$cmds, }$bin $verb $UNIT"
        done
    done
    printf '# Managed by Ragnar scripts/install_desktop_launcher.sh: lets %s start and\n' "$user"
    printf '# stop Ragnar from the desktop menu. Removed by uninstall_desktop_launcher.sh.\n'
    printf '%s ALL=(root) NOPASSWD: %s\n' "$user" "$cmds"
}

sudoers_file_for() {
    # sudoers.d skips files whose names contain '.', so keep the name plain.
    printf '%s%s' "$SUDOERS_PREFIX" "$(printf '%s' "$1" | tr -c 'A-Za-z0-9_-' '_')"
}

case "$MODE" in
    print-desktop) desktop_entry; exit 0 ;;
    print-sudoers) sudoers_rule "$PRINT_USER"; exit 0 ;;
esac

# ---------------------------------------------------------------------------
# Qualification: a desktop to put the entry in, and a board that can run Ragnar
# next to it. Mirrors the kiosk gate (server_capabilities.KIOSK_MIN_RAM_GB).
# ---------------------------------------------------------------------------
BOARD_MODEL="$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || echo unknown)"
BOARD_RAM_MB="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
BOARD_CORES="$(nproc 2>/dev/null || echo 1)"
MIN_RAM_MB=1800     # a real 2GB Pi 4 reports ~1900MB after firmware reservations
MIN_CORES=2

has_desktop() {
    # A display manager is the normal sign (Pi OS desktop: lightdm). It counts
    # when merely enabled, so this also works over SSH before anyone logs in.
    if systemctl is-enabled --quiet display-manager.service 2>/dev/null; then
        return 0
    fi
    local dm
    for dm in lightdm gdm gdm3 sddm greetd lxdm; do
        if systemctl is-active --quiet "$dm" 2>/dev/null \
           || systemctl is-enabled --quiet "$dm" 2>/dev/null; then
            return 0
        fi
    done
    # A running desktop session. A bare Xorg/openbox is NOT counted: on Pi OS
    # Lite that is the kiosk's own X server, not a desktop with a menu.
    local proc
    for proc in labwc wayfire Xwayland lxsession lxpanel wf-panel-pi xfce4-session gnome-shell plasmashell; do
        pgrep -x "$proc" >/dev/null 2>&1 && return 0
    done
    return 1
}

block_reason() {
    if ! has_desktop; then
        echo "No desktop environment found on this system; the launcher lives in the desktop's application menu."
        return
    fi
    case "${BOARD_MODEL,,}" in
        *zero*) echo "This is a Pi Zero class board (${BOARD_RAM_MB}MB RAM); a desktop plus Ragnar needs a 2GB board or better."; return ;;
    esac
    if [ "$BOARD_RAM_MB" -lt "$MIN_RAM_MB" ]; then
        echo "This board has ${BOARD_RAM_MB}MB RAM; a desktop plus Ragnar needs a 2GB board or better."
        return
    fi
    if [ "$BOARD_CORES" -lt "$MIN_CORES" ]; then
        echo "This board has ${BOARD_CORES} CPU core(s); a desktop plus Ragnar needs at least ${MIN_CORES}."
        return
    fi
    echo ""
}

REASON="$(block_reason)"
if [ "$MODE" = "check" ]; then
    if [ -n "$REASON" ]; then echo "$REASON"; exit 3; fi
    echo "OK: desktop found | board: ${BOARD_MODEL} | RAM: ${BOARD_RAM_MB}MB | cores: ${BOARD_CORES}"
    exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash $0 $ORIG_ARGS"

if [ "$MODE" = "refresh" ] && [ ! -f "$DESKTOP_FILE" ]; then
    exit 0      # not installed here; nothing to refresh
fi

# ---------------------------------------------------------------------------
# Files shared by install and refresh
# ---------------------------------------------------------------------------
install_files() {
    [ -f "$CONTROL_SRC" ] || die "missing $CONTROL_SRC"
    install -m 0755 "$CONTROL_SRC" "$CONTROL_DST"

    local size src
    for size in $ICON_SIZES; do
        src="$REPO_ROOT/web/images/icon-${size}x${size}.png"
        if [ -f "$src" ]; then
            install -D -m 0644 "$src" "$ICON_DIR/${size}x${size}/apps/ragnar.png"
        fi
    done
    command -v gtk-update-icon-cache >/dev/null 2>&1 \
        && gtk-update-icon-cache -q -t "$ICON_DIR" >/dev/null 2>&1 || true

    local tmp
    tmp="$(mktemp)"
    desktop_entry > "$tmp"
    install -m 0644 "$tmp" "$DESKTOP_FILE"
    rm -f "$tmp"
    command -v update-desktop-database >/dev/null 2>&1 \
        && update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
}

if [ "$MODE" = "refresh" ]; then
    install_files
    log "refreshed control window, menu entry and icon"
    exit 0
fi

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
log "board: ${BOARD_MODEL} | RAM: ${BOARD_RAM_MB}MB | cores: ${BOARD_CORES}"
if [ -n "$REASON" ]; then
    if [ "$FORCE" -eq 1 ]; then
        warn "$REASON"
        log "--force given; installing anyway"
    else
        log "REFUSING: $REASON"
        log "Re-run with --force to install anyway."
        exit 3
    fi
fi

if ! systemctl cat "$UNIT" >/dev/null 2>&1; then
    die "$UNIT is not installed here. Install Ragnar first (sudo ./install_ragnar.sh)."
fi

# The desktop account that gets the start/stop rule.
detect_desktop_user() {
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        echo "$SUDO_USER"; return
    fi
    if command -v loginctl >/dev/null 2>&1; then
        local sid user stype
        while read -r sid; do
            [ -z "$sid" ] && continue
            user="$(loginctl show-session "$sid" -p Name --value 2>/dev/null || true)"
            stype="$(loginctl show-session "$sid" -p Type --value 2>/dev/null || true)"
            case "$user" in lightdm|gdm|gdm3|sddm|greeter|root|'') continue ;; esac
            case "$stype" in wayland|x11|mir) echo "$user"; return ;; esac
        done < <(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}')
    fi
}
if [ -z "$TARGET_USER" ]; then
    TARGET_USER="$(detect_desktop_user || true)"
fi
[ -n "$TARGET_USER" ] || die "could not tell which desktop account to set up; re-run with --user NAME" 2
id -u "$TARGET_USER" >/dev/null 2>&1 || die "no such user: $TARGET_USER" 2
log "desktop user: $TARGET_USER"

# tkinter draws the window (Pi OS desktop usually has it already; Thonny needs it).
if ! python3 -c 'import tkinter' >/dev/null 2>&1; then
    log "installing python3-tk (draws the control window)"
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-tk \
        || { DEBIAN_FRONTEND=noninteractive apt-get update -qq || true; \
             DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-tk; } \
        || die "could not install python3-tk"
fi
command -v xdg-open >/dev/null 2>&1 || {
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends xdg-utils >/dev/null 2>&1 \
        || warn "xdg-utils not installed; 'Open dashboard' falls back to Python's browser lookup"
}

FIRST_INSTALL=0
[ -f "$DESKTOP_FILE" ] || FIRST_INSTALL=1

install_files
log "control window  -> $CONTROL_DST"
log "menu entry      -> $DESKTOP_FILE"

# Start/stop rule for the desktop user. root needs none. Validated before it is
# installed so a malformed rule can never break sudo.
if [ "$TARGET_USER" != "root" ]; then
    SUDOERS_FILE="$(sudoers_file_for "$TARGET_USER")"
    tmp="$(mktemp)"
    sudoers_rule "$TARGET_USER" > "$tmp"
    if visudo -c -f "$tmp" >/dev/null 2>&1; then
        install -m 0440 "$tmp" "$SUDOERS_FILE"
        log "start/stop rule -> $SUDOERS_FILE"
    else
        rm -f "$tmp"
        die "sudoers rule failed validation; nothing written to /etc/sudoers.d"
    fi
    rm -f "$tmp"
fi

if [ "$FIRST_INSTALL" -eq 1 ]; then
    systemctl disable "$UNIT" >/dev/null 2>&1 || warn "could not turn off start-at-boot for $UNIT"
    log "Ragnar is now off at boot (it keeps running until you stop it or reboot)."
else
    log "start-at-boot left as it was: $(systemctl is-enabled "$UNIT" 2>/dev/null || echo unknown)"
fi

# The on-screen kiosk opens at login only while Ragnar is running or set to
# start at boot (ragnar_kiosk_run.sh checks), so it stays out of the way here.
if ls /home/*/.config/autostart/ragnar-kiosk.desktop >/dev/null 2>&1; then
    log "note: the on-screen kiosk is installed; it now opens at login only when Ragnar starts at boot."
fi

log "done. Open it from the application menu: Internet > Ragnar (or run: ragnar-control)."
