#!/bin/bash
#
# install_forseti.sh — install or upgrade Forseti (PyPI: forseti-rf) on every Ragnar update.
#
# Forseti catches evil-twin access points by the radio's crystal, with a HackRF (docs/forseti.md).
# It lives in its own venv (/opt/forseti) so its numpy/scipy pins never touch Ragnar's system Python.
# The venv sees the system site-packages, so anything Ragnar already has (numpy, …) is reused and
# only what is missing or too old is downloaded.
#
# Called by update_ragnar.sh (terminal update) and scripts/post_update.sh (in-app Update button).
# Idempotent: a box that is already current costs one index lookup. It NEVER fails the caller: any
# problem is reported and the script still exits 0, so an update can't be stopped by Forseti.
#
# When the version changes, running forseti-monitor / forseti-events services are restarted so they
# pick it up (the monitor recovers its in-flight segments on start).
#
# Opt out: RAGNAR_SKIP_FORSETI=1, or create /etc/ragnar/no-forseti.
#
# Usage: sudo bash scripts/install_forseti.sh

set -u

VENV="${FORSETI_VENV:-/opt/forseti}"
LINK="${FORSETI_LINK:-/usr/local/bin/forseti}"
PKG="forseti-rf"
# Alpha releases (0.1.0aN) are only installed with --pre; drop it once there is a stable release.
PIP_PRE="--pre"

say()  { echo "  [forseti] $*"; }

if [ "${RAGNAR_SKIP_FORSETI:-0}" = "1" ] || [ -e /etc/ragnar/no-forseti ]; then
    say "skipped (opted out)"
    exit 0
fi
if [ "$(id -u)" -ne 0 ]; then
    say "needs root to install into $VENV - skipped"
    exit 0
fi

version() {
    "$VENV/bin/python" -c 'import forseti_rf; print(forseti_rf.__version__)' 2>/dev/null
}

# 1) The venv. python3-venv is a separate package on Debian / Pi OS / Kali.
if [ ! -x "$VENV/bin/python" ] || ! "$VENV/bin/python" -m pip --version >/dev/null 2>&1; then
    if ! python3 -m venv --system-site-packages "$VENV" >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-venv >/dev/null 2>&1
        rm -rf "$VENV"
        if ! python3 -m venv --system-site-packages "$VENV" >/dev/null 2>&1; then
            say "WARNING: could not create the venv $VENV (python3-venv missing?) - Forseti not installed"
            exit 0
        fi
    fi
fi

# 2) Install or upgrade. Only forseti-rf itself is upgraded when it is already satisfied
#    (pip's default only-if-needed strategy), so an update doesn't re-download scipy.
before="$(version)"
log="$(mktemp)"
if timeout 1200 "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check $PIP_PRE --upgrade "$PKG" >"$log" 2>&1 \
   && after="$(version)" && [ -n "$after" ]; then
    ln -sf "$VENV/bin/forseti" "$LINK"
    if [ "$before" = "$after" ]; then
        say "forseti-rf $after (up to date)"
    else
        say "forseti-rf ${before:-not installed} -> $after"
        for unit in forseti-monitor forseti-events; do
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                systemctl try-restart "$unit" && say "restarted $unit"
            fi
        done
    fi
else
    say "WARNING: could not install/upgrade $PKG - the rest of the update continues. pip said:"
    tail -n 5 "$log" | sed 's/^/  [forseti]   /'
fi
rm -f "$log"
exit 0
