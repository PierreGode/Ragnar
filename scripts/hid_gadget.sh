#!/bin/bash
# On-demand control of the Rubber Ducky USB HID keyboard + mouse gadget.
#
#   hid_gadget.sh status   # report gadget/UDC/keyboard+mouse HID state as JSON
#   hid_gadget.sh up        # add the HID keyboard + mouse functions -> /dev/hidg{0,1}
#   hid_gadget.sh down      # remove the HID functions (keep ECM networking)
#
# Operates on the composite gadget `g1` created by usb-gadget.sh. Runtime only:
# it does NOT edit boot config. The dwc2 peripheral controller (the UDC) must
# already exist — that part is enabled by the installer/updater HID option and
# a reboot. Must run as root (configfs writes). Emits one line of JSON.
set -uo pipefail

GDIR=/sys/kernel/config/usb_gadget/g1
CFG="$GDIR/configs/c.1"
HIDF="$GDIR/functions/hid.usb0"
MOUSEF="$GDIR/functions/hid.usb1"
# Standard US boot-keyboard HID report descriptor (63 bytes).
HID_DESC='\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x05\x75\x01\x05\x08\x19\x01\x29\x05\x91\x02\x95\x01\x75\x03\x91\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0'
# Boot-mouse HID report descriptor (52 bytes): 3 buttons + 5 pad bits,
# signed X/Y, signed wheel. Matches rubber_ducky.py's 4-byte mouse reports.
MOUSE_DESC='\x05\x01\x09\x02\xa1\x01\x09\x01\xa1\x00\x05\x09\x19\x01\x29\x03\x15\x00\x25\x01\x95\x03\x75\x01\x81\x02\x95\x01\x75\x05\x81\x03\x05\x01\x09\x30\x09\x31\x09\x38\x15\x81\x25\x7f\x75\x08\x95\x03\x81\x06\xc0\xc0'

udc_name() { ls /sys/class/udc 2>/dev/null | head -1; }

emit_status() {
    local udc bound hid node mouse mouse_node rndis state
    [ -n "$(udc_name)" ] && udc=true || udc=false
    { [ -d "$GDIR" ] && [ -n "$(cat "$GDIR/UDC" 2>/dev/null)" ]; } && bound=true || bound=false
    [ -L "$CFG/hid.usb0" ] && hid=true || hid=false
    [ -L "$CFG/hid.usb1" ] && mouse=true || mouse=false
    [ -e /dev/hidg0 ] && node=true || node=false
    [ -e /dev/hidg1 ] && mouse_node=true || mouse_node=false
    [ -L "$CFG/rndis.usb1" ] && rndis=true || rndis=false
    state=$(cat /sys/class/udc/*/state 2>/dev/null | head -1)
    printf '{"ok":true,"udc":%s,"bound":%s,"hid_linked":%s,"hidg0":%s,"mouse_linked":%s,"hidg1":%s,"rndis_linked":%s,"state":"%s"}\n' \
        "$udc" "$bound" "$hid" "$node" "$mouse" "$mouse_node" "$rndis" "${state:-unknown}"
}

fail() { printf '{"ok":false,"error":"%s"}\n' "$1"; exit 1; }

unbind() { echo "" > "$GDIR/UDC" 2>/dev/null || true; }
rebind() { local u; u=$(udc_name); [ -n "$u" ] || return 1; echo "$u" > "$GDIR/UDC" 2>/dev/null; }

ensure_hid_function() {
    [ -d "$HIDF" ] && return 0
    mkdir -p "$HIDF" || return 1
    echo 1 > "$HIDF/protocol"
    echo 1 > "$HIDF/subclass"
    echo 8 > "$HIDF/report_length"
    printf "$HID_DESC" > "$HIDF/report_desc"
}

# RNDIS (phase-2 OS detection): linked live only when the opt-in marker
# exists, so default boxes keep the plain ECM gadget untouched.
RNDISF="$GDIR/functions/rndis.usb1"
ensure_rndis_function() {
    [ -f /etc/ragnar/rndis_gadget.enabled ] || return 1
    [ -d "$RNDISF" ] || mkdir -p "$RNDISF" || return 1
    [ -L "$CFG/rndis.usb1" ] || ln -s "$RNDISF" "$CFG/" || return 1
    return 0
}

ensure_mouse_function() {
    [ -d "$MOUSEF" ] && return 0
    mkdir -p "$MOUSEF" || return 1
    echo 2 > "$MOUSEF/protocol"
    echo 1 > "$MOUSEF/subclass"
    echo 4 > "$MOUSEF/report_length"
    printf "$MOUSE_DESC" > "$MOUSEF/report_desc"
}

case "${1:-status}" in
    status)
        emit_status
        ;;
    up)
        [ "$(id -u)" = "0" ] || fail "must run as root"
        [ -d "$GDIR" ] || fail "gadget g1 not present (run the installer)"
        [ -n "$(udc_name)" ] || fail "no USB device controller; enable the HID gadget option in the installer/updater and reboot"
        # Legacy g_ether holds the UDC on some boxes; free it.
        modprobe -r g_ether 2>/dev/null || true
        unbind
        ensure_hid_function || fail "could not create keyboard HID function"
        ensure_mouse_function || fail "could not create mouse HID function"
        [ -L "$CFG/hid.usb0" ] || ln -s "$HIDF" "$CFG/" || fail "could not link keyboard HID function"
        [ -L "$CFG/hid.usb1" ] || ln -s "$MOUSEF" "$CFG/" || fail "could not link mouse HID function"
        # Phase-2 opt-in: also link RNDIS so a Windows host gets networking
        # (and its DHCPDISCOVER can be fingerprinted) without a reboot.
        if [ -f /etc/ragnar/rndis_gadget.enabled ]; then
            ensure_rndis_function || fail "could not link RNDIS function"
        fi
        rebind || fail "bind failed (UDC busy?)"
        emit_status
        ;;
    down)
        [ "$(id -u)" = "0" ] || fail "must run as root"
        [ -d "$GDIR" ] || { emit_status; exit 0; }
        unbind
        [ -L "$CFG/hid.usb0" ] && rm "$CFG/hid.usb0"
        [ -L "$CFG/hid.usb1" ] && rm "$CFG/hid.usb1"
        # Rebind so ECM (usb0) networking returns if it is still configured.
        if [ -L "$CFG/ecm.usb0" ] && [ -n "$(udc_name)" ]; then rebind || true; fi
        emit_status
        ;;
    *)
        fail "unknown command: ${1:-}"
        ;;
esac
