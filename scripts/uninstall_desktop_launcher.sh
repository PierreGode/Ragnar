#!/bin/bash
# Ragnar desktop launcher uninstaller.
#
# Removes the "Ragnar" menu entry, the control window, its icon and every
# desktop user's start/stop sudoers rule, then turns start-at-boot back on for
# ragnar.service, which is Ragnar's normal setup. It does not start Ragnar now.
#
# Usage: sudo bash scripts/uninstall_desktop_launcher.sh [--keep-boot]
#   --keep-boot   leave the start-at-boot setting as it is
#                 (uninstall_ragnar.sh uses this; it removes the service anyway)

set -euo pipefail

UNIT="ragnar.service"
KEEP_BOOT=0
for arg in "$@"; do
    case "$arg" in
        --keep-boot) KEEP_BOOT=1 ;;
        -h|--help) sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "[desktop-launcher] unknown argument: $arg (try --help)" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "[desktop-launcher] run as root: sudo bash $0 $*" >&2; exit 1; }

WAS_INSTALLED=0
[ -f /usr/share/applications/ragnar-control.desktop ] && WAS_INSTALLED=1

# Close any open control windows (the menu entry is about to disappear).
pkill -f '^(/usr/bin/)?python3 /usr/local/bin/ragnar-control' 2>/dev/null || true

rm -f /usr/share/applications/ragnar-control.desktop
rm -f /usr/local/bin/ragnar-control
rm -f /etc/sudoers.d/ragnar-control-*
for size in 96 128 192 512; do
    rm -f "/usr/share/icons/hicolor/${size}x${size}/apps/ragnar.png"
done
command -v gtk-update-icon-cache >/dev/null 2>&1 \
    && gtk-update-icon-cache -q -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
command -v update-desktop-database >/dev/null 2>&1 \
    && update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
echo "[desktop-launcher] removed menu entry, control window, icon and start/stop rules"

if [ "$KEEP_BOOT" -eq 0 ] && [ "$WAS_INSTALLED" -eq 1 ] && systemctl cat "$UNIT" >/dev/null 2>&1; then
    if systemctl enable "$UNIT" >/dev/null 2>&1; then
        echo "[desktop-launcher] Ragnar starts at boot again"
        systemctl is-active --quiet "$UNIT" 2>/dev/null \
            || echo "[desktop-launcher] it is stopped right now; start it with: sudo systemctl start $UNIT"
    else
        echo "[desktop-launcher] WARN: could not turn start-at-boot back on: sudo systemctl enable $UNIT" >&2
    fi
fi

echo "[desktop-launcher] done"
