#!/usr/bin/env bash
# install_ragnar_command.sh: puts the `ragnar` command in /usr/local/bin, so
# `sudo ragnar stop`, `sudo ragnar start` and `ragnar status` work from any
# folder. The command runs ragnar_service.sh from this checkout, so updates to
# the script reach it without reinstalling.
#
#   sudo scripts/install_ragnar_command.sh            install, or refresh the path
#   sudo scripts/install_ragnar_command.sh --remove   remove it (only if Ragnar put it there)
#   scripts/install_ragnar_command.sh --check         exit 0 if it is installed and current
#
# Called by install_ragnar.sh, both update_ragnar.sh copies and
# scripts/post_update.sh. It never fails them: a problem is reported and the
# script exits 0. It never replaces a `ragnar` file that it did not write, and
# it does not install over another program called `ragnar`.

set -u

REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
TARGET=${RAGNAR_COMMAND_PATH:-/usr/local/bin/ragnar}
# Where another program called `ragnar` would live; /usr/local/bin comes first
# in PATH, so installing there would hide it.
SHADOW_DIRS=${RAGNAR_COMMAND_SHADOW_DIRS:-/usr/sbin /usr/bin /sbin /bin}
# The uninstallers and ragnar_service.sh look for TOKEN too: keep them in step.
TOKEN="ragnar-command: installed by Ragnar"
MARK="# $TOKEN (scripts/install_ragnar_command.sh)"

wrapper() {
    cat <<EOF
#!/bin/sh
$MARK
# Starts, stops and checks Ragnar. 'ragnar --help' lists the commands.
S='$REPO/ragnar_service.sh'
if [ -x "\$S" ]; then
    exec "\$S" "\$@"
fi
# The Ragnar folder may not be readable by this user: try again as root.
if [ "\$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo test -x "\$S"; then
    exec sudo "\$S" "\$@"
fi
echo "ragnar: \$S was not found. Is Ragnar installed there?" >&2
exit 1
EOF
}

ours() { [ -f "$TARGET" ] && grep -qF "$TOKEN" "$TARGET" 2>/dev/null; }

current() { [ -f "$TARGET" ] && [ "$(cat "$TARGET")" = "$(wrapper)" ]; }

do_install() {
    local other tmp dir
    if [ ! -f "$REPO/ragnar_service.sh" ]; then
        echo "ragnar command: $REPO/ragnar_service.sh is missing, skipped."
        return 0
    fi
    case $REPO in *"'"*)
        echo "ragnar command: the Ragnar folder's path contains a quote, skipped."
        return 0 ;;
    esac
    if [ -e "$TARGET" ] && ! ours; then
        echo "ragnar command: $TARGET exists and Ragnar did not write it, so it is left alone."
        return 0
    fi
    for dir in $SHADOW_DIRS; do
        other="$dir/ragnar"
        if [ -e "$other" ] && [ "$(readlink -f "$other")" != "$(readlink -f "$TARGET" 2>/dev/null)" ]; then
            echo "ragnar command: another program is already called 'ragnar' ($other), so it is not installed."
            echo "  Use $REPO/ragnar_service.sh instead."
            return 0
        fi
    done
    if current; then
        echo "ragnar command: already installed ($TARGET)."
        return 0
    fi
    dir=$(dirname "$TARGET")
    mkdir -p "$dir" 2>/dev/null
    if [ ! -w "$dir" ]; then
        echo "ragnar command: cannot write $dir. Run this script with sudo."
        return 0
    fi
    tmp=$(mktemp "$dir/.ragnar.XXXXXX") || { echo "ragnar command: cannot write $dir."; return 0; }
    if wrapper > "$tmp" && chmod 755 "$tmp" && mv -f "$tmp" "$TARGET"; then
        echo "ragnar command: installed $TARGET (try: sudo ragnar status)."
    else
        rm -f "$tmp"
        echo "ragnar command: could not install $TARGET."
    fi
    return 0
}

do_remove() {
    if ours; then
        rm -f "$TARGET" && echo "ragnar command: removed $TARGET."
    elif [ -e "$TARGET" ]; then
        echo "ragnar command: $TARGET was not written by Ragnar, so it is left alone."
    fi
    return 0
}

case ${1:-} in
    '') do_install ;;
    --remove) do_remove ;;
    --check) current ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
esac
