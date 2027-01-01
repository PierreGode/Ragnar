#!/bin/bash
# Python packages that whole features depend on and that an install can end up
# without. Run by install_ragnar.sh, update_ragnar.sh and scripts/post_update.sh:
# one list, so the three cannot drift apart. (The installer used to keep a list of
# its own that lacked scapy and paho-mqtt, and a unit installed that way stayed
# without them: an update only reads requirements.txt when that file changed.)
#
# Installs only what does not import, and checks the import afterwards, not pip's
# word for it. Prints what is still missing; exits 1 if anything is.
#
#   --build   also compile a package that has no ready-made build for this board
#             (slow on a small Pi; the web update leaves it out)

BUILD=0
[ "${1:-}" = "--build" ] && BUILD=1

PIP=(pip3 install --prefer-binary --retries 2 --timeout 30)
# Older pip (bookworm and earlier) does not know --break-system-packages.
pip3 install --help 2>/dev/null | grep -q -- '--break-system-packages' && PIP+=(--break-system-packages)

missing=()
ensure() {   # <import name> <pip requirement> <feature> [package that may need compiling]
    python3 -c "import $1" 2>/dev/null && return 0
    local opts=()
    [ -n "${4:-}" ] && [ "$BUILD" = 0 ] && opts=(--only-binary "$4")
    echo "  Installing $2 ($3)..."
    "${PIP[@]}" "${opts[@]}" "$2" >/dev/null 2>&1
    if ! python3 -c "import $1" 2>/dev/null; then
        # pip will not replace a package that came from apt (no RECORD file), and
        # then installs nothing at all. Put the newer one beside it in /usr/local,
        # which comes first on the import path.
        "${PIP[@]}" "${opts[@]}" --ignore-installed "$2" >/dev/null 2>&1
    fi
    if python3 -c "import $1" 2>/dev/null; then
        echo "  Installed $2"
    else
        missing+=("$2 ($3)")
    fi
}

ensure scapy            "scapy>=2.5.0"      "WiFi Defense and the network watchers"
ensure paho.mqtt.client "paho-mqtt>=1.6.0"  "Meshtastic over MQTT"
ensure sslyze           "sslyze"            "TLS audit scans" nassl

if [ ${#missing[@]} -gt 0 ]; then
    for m in "${missing[@]}"; do echo "  Not installed: $m"; done
    exit 1
fi
exit 0
