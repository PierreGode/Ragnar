#!/usr/bin/env bash
# ragnar_service.sh: start, stop and check the Ragnar service (ragnar.service).
#
#   ./ragnar_service.sh              menu (in a terminal)
#   ./ragnar_service.sh start        start Ragnar and wait for the web UI
#   ./ragnar_service.sh stop         stop Ragnar
#   ./ragnar_service.sh status       is it running, does it start at boot, web UI address
#   ./ragnar_service.sh --help       every command
#
# The installer and updates also put this in PATH as the `ragnar` command
# (scripts/install_ragnar_command.sh): `sudo ragnar stop` works from any folder.
#
# Commands that change the service ask for sudo when run as a normal user.
# status works without root.

set -u

UNIT="ragnar.service"
WAIT_SECS=180
NO_WAIT=0

# How hints name this script: `ragnar` when that command (installed by
# scripts/install_ragnar_command.sh) runs this very copy, else ./ragnar_service.sh.
self_name() {
    local cmd here
    cmd=$(command -v ragnar 2>/dev/null) || cmd=
    here="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)/ragnar_service.sh"
    if [ -n "$cmd" ] && grep -qF "ragnar-command: installed by Ragnar" "$cmd" 2>/dev/null \
        && grep -qF "S='$here'" "$cmd" 2>/dev/null; then
        echo "ragnar"
    else
        echo "./$(basename "$0")"
    fi
}
SELF=$(self_name)

if [ -t 1 ]; then
    B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'
else
    B=; G=; Y=; R=; N=
fi

usage() {
    cat <<EOF
Start, stop and check Ragnar ($UNIT).

Usage: $SELF [command] [options]

Commands:
  start      Start Ragnar and wait until the web UI answers
  stop       Stop Ragnar
  restart    Restart Ragnar and wait until the web UI answers
  status     Show whether Ragnar runs, whether it starts at boot, and the
             web UI address (exit code 0 = running, 3 = not running)
  logs       Follow Ragnar's log live (Ctrl+C to leave)
  enable     Start Ragnar at every boot
  disable    Keep Ragnar off at boot (a running Ragnar keeps running)
  menu       Pick the above from a menu (the default in a terminal)

Options:
  --no-wait     start/restart return as soon as the service is started
  --wait SECS   how long start/restart wait for the web UI (default $WAIT_SECS)
  -h, --help    this help

Commands that change the service ask for sudo when you are not root.
EOF
}

die() { echo "${R}$*${N}" >&2; exit 1; }

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        die "This needs root: run it again as root."
    fi
}

# Reads the unit's state into the U_* variables.
read_state() {
    U_LOAD=; U_ACTIVE=; U_SUB=; U_RESULT=; U_BOOT=; U_SINCE=; U_PID=; U_ENV=
    local line key val
    while IFS= read -r line; do
        key=${line%%=*}
        val=${line#*=}
        case $key in
            LoadState) U_LOAD=$val ;;
            ActiveState) U_ACTIVE=$val ;;
            SubState) U_SUB=$val ;;
            Result) U_RESULT=$val ;;
            UnitFileState) U_BOOT=$val ;;
            ActiveEnterTimestamp) U_SINCE=$val ;;
            MainPID) U_PID=$val ;;
            Environment) U_ENV=$val ;;
        esac
    done < <(systemctl show "$UNIT" -p LoadState -p ActiveState -p SubState \
                 -p Result -p UnitFileState -p ActiveEnterTimestamp -p MainPID \
                 -p Environment 2>/dev/null)
}

require_unit() {
    command -v systemctl >/dev/null 2>&1 \
        || die "systemctl was not found: this script works on systemd installs of Ragnar."
    read_state
    case $U_LOAD in
        loaded) return 0 ;;
        masked) die "$UNIT is masked. Unmask it first: sudo systemctl unmask $UNIT" ;;
    esac
    echo "${R}$UNIT is not installed on this machine.${N}" >&2
    if command -v docker >/dev/null 2>&1; then
        echo "If Ragnar runs in Docker here, use: docker start ragnar / docker stop ragnar / docker logs -f ragnar" >&2
    else
        echo "Install Ragnar with: sudo ./install_ragnar.sh" >&2
    fi
    exit 1
}

is_running() { [ "$U_ACTIVE" = active ] || [ "$U_ACTIVE" = reloading ]; }

boot_on() { case $U_BOOT in enabled|enabled-runtime) return 0 ;; esac; return 1; }

state_word() {
    case $U_ACTIVE in
        active|reloading) echo "${G}running${N}" ;;
        activating)
            if [ "$U_SUB" = auto-restart ]; then
                echo "${Y}restarting after a crash${N}"
            else
                echo "${Y}starting${N}"
            fi ;;
        deactivating) echo "${Y}stopping${N}" ;;
        failed)
            # ragnar.service has TimeoutStopSec=5: a stop that takes longer ends
            # with SIGKILL, which systemd records as failed/timeout. That is an
            # ordinary stop, not a fault.
            if [ "$U_RESULT" = timeout ]; then
                echo "stopped"
            else
                echo "${R}failed${N} ($U_RESULT)"
            fi ;;
        *) echo "stopped" ;;
    esac
}

boot_word() {
    if boot_on; then echo "yes"; elif [ "$U_BOOT" = disabled ]; then echo "no"; else echo "$U_BOOT"; fi
}

web_port() {
    local p=8000 kv
    for kv in $U_ENV; do
        case $kv in RAGNAR_WEB_PORT=*) p=${kv#RAGNAR_WEB_PORT=} ;; esac
    done
    case $p in ''|*[!0-9]*) p=8000 ;; esac
    echo "$p"
}

# The local address Ragnar's web server listens on for port $1; empty if none.
web_listen_addr() {
    ss -ltn "sport = :$1" 2>/dev/null | awk 'NR > 1 { print $4; exit }'
}

# Prints the web UI addresses for port $1, listening on address $2.
web_urls() {
    local port=$1 listen=$2 host scheme=http code ip n=0
    host=${listen%:*}
    host=${host#[}; host=${host%]}
    case $host in ''|'*'|0.0.0.0|::) host= ;; esac
    if command -v curl >/dev/null 2>&1; then
        code=$(curl -sk -o /dev/null -m 3 -w '%{http_code}' "https://${host:-127.0.0.1}:$port/" 2>/dev/null)
        case $code in ''|000) ;; *) scheme=https ;; esac
    fi
    if [ -n "$host" ]; then
        echo "  $scheme://$host:$port"
        return
    fi
    for ip in $(host_ips); do
        echo "  $scheme://$ip:$port"
        n=$((n + 1))
        [ "$n" -ge 4 ] && break
    done
    [ "$n" -eq 0 ] && echo "  $scheme://$(hostname).local:$port"
}

# This machine's IPv4 addresses, without Docker and VM bridges.
host_ips() {
    if command -v ip >/dev/null 2>&1; then
        ip -4 -o addr show scope global 2>/dev/null | awk '
            $2 ~ /^(docker|br-|veth|virbr|lxc|cni|flannel)/ { next }
            { sub(/\/.*/, "", $4); print $4 }'
    else
        for ip in $(hostname -I 2>/dev/null); do
            case $ip in *:*) ;; *) echo "$ip" ;; esac
        done
    fi
}

show_log_tail() {
    echo "Last log lines:"
    as_root journalctl -u "$UNIT" -n "${1:-20}" --no-pager 2>/dev/null | sed 's/^/  /'
}

wait_for_web() {
    local port t=0 listen
    if [ "$NO_WAIT" -eq 1 ]; then
        echo "${G}Ragnar started.${N}"
        return 0
    fi
    read_state
    port=$(web_port)
    while :; do
        read_state
        case $U_ACTIVE in
            failed|inactive)
                [ -t 1 ] && echo
                echo "${R}Ragnar stopped while starting ($(state_word)).${N}"
                show_log_tail 20
                return 1 ;;
        esac
        if [ "$U_SUB" = auto-restart ]; then
            [ -t 1 ] && echo
            echo "${R}Ragnar crashed while starting; systemd keeps restarting it.${N}"
            show_log_tail 20
            return 1
        fi
        listen=$(web_listen_addr "$port")
        if [ -n "$listen" ]; then
            [ -t 1 ] && echo
            echo "${G}Ragnar is running.${N} Web UI:"
            web_urls "$port" "$listen"
            return 0
        fi
        if [ "$t" -ge "$WAIT_SECS" ]; then
            [ -t 1 ] && echo
            echo "${Y}Ragnar is running, but the web UI on port $port is not answering after ${WAIT_SECS}s.${N}"
            echo "A Pi Zero can take a few minutes to start. Check again with: $SELF status"
            return 0
        fi
        if [ -t 1 ]; then
            printf '\rWaiting for the web UI on port %s... %ss ' "$port" "$t"
        elif [ "$t" -eq 0 ]; then
            echo "Waiting for the web UI on port $port..."
        fi
        sleep 2
        t=$((t + 2))
    done
}

cmd_status() {
    local port listen
    read_state
    printf '%sRagnar:%s %s' "$B" "$N" "$(state_word)"
    if is_running && [ -n "$U_SINCE" ]; then
        printf ' since %s' "$U_SINCE"
        [ "${U_PID:-0}" != 0 ] && printf ' (PID %s)' "$U_PID"
    fi
    echo
    echo "${B}Start at boot:${N} $(boot_word)"
    if is_running; then
        port=$(web_port)
        listen=$(web_listen_addr "$port")
        if [ -n "$listen" ]; then
            echo "${B}Web UI:${N}"
            web_urls "$port" "$listen"
        else
            echo "${B}Web UI:${N} not answering on port $port yet"
        fi
        return 0
    fi
    if [ "$U_ACTIVE" = failed ] && [ "$U_RESULT" != timeout ]; then
        echo "See why: $SELF logs"
    fi
    case $U_ACTIVE in activating|deactivating) return 0 ;; esac
    return 3
}

cmd_start() {
    read_state
    if is_running; then
        echo "Ragnar is already running."
        cmd_status
        return 0
    fi
    echo "Starting Ragnar..."
    if ! as_root systemctl start "$UNIT"; then
        echo "${R}systemctl could not start $UNIT.${N}"
        show_log_tail 20
        return 1
    fi
    wait_for_web
}

cmd_stop() {
    read_state
    case $U_ACTIVE in
        active|reloading|activating|deactivating) ;;
        *)
            echo "Ragnar is already stopped."
            boot_on && echo "It starts at the next boot. To keep it off: $SELF disable"
            return 0 ;;
    esac
    echo "Stopping Ragnar..."
    if ! as_root systemctl stop "$UNIT"; then
        echo "${R}systemctl could not stop $UNIT.${N}"
        return 1
    fi
    read_state
    if [ "$U_ACTIVE" = failed ] && [ "$U_RESULT" = timeout ]; then
        # Clear the failed/timeout mark the forced stop leaves (see state_word).
        as_root systemctl reset-failed "$UNIT" 2>/dev/null
    fi
    echo "${G}Ragnar stopped.${N}"
    boot_on && echo "It starts again at the next boot. To keep it off: $SELF disable"
    return 0
}

cmd_restart() {
    echo "Restarting Ragnar..."
    if ! as_root systemctl restart "$UNIT"; then
        echo "${R}systemctl could not restart $UNIT.${N}"
        show_log_tail 20
        return 1
    fi
    wait_for_web
}

cmd_logs() {
    echo "Ragnar's log, live. Press Ctrl+C to leave."
    as_root journalctl -u "$UNIT" -n 100 -f
}

cmd_enable() {
    as_root systemctl -q enable "$UNIT" || return 1
    echo "${G}Ragnar now starts at every boot.${N}"
    read_state
    is_running || echo "It is not running now. Start it with: $SELF start"
    return 0
}

cmd_disable() {
    as_root systemctl -q disable "$UNIT" || return 1
    echo "${G}Ragnar no longer starts at boot.${N}"
    read_state
    is_running && echo "It is still running now. Stop it with: $SELF stop"
    return 0
}

cmd_menu() {
    local choice
    while :; do
        read_state
        echo
        echo "${B}Ragnar${N}: $(state_word)    start at boot: $(boot_word)"
        echo "  1) Start"
        echo "  2) Stop"
        echo "  3) Restart"
        echo "  4) Status"
        echo "  5) Recent log"
        if boot_on; then
            echo "  6) Keep Ragnar off at boot"
        else
            echo "  6) Start Ragnar at every boot"
        fi
        echo "  q) Quit"
        read -r -p "Choose: " choice || { echo; return 0; }
        echo
        case $choice in
            1) cmd_start ;;
            2) cmd_stop ;;
            3) cmd_restart ;;
            4) cmd_status ;;
            5) show_log_tail 40
               echo "For the live log: $SELF logs" ;;
            6) if boot_on; then cmd_disable; else cmd_enable; fi ;;
            q|Q|0) return 0 ;;
            '') ;;
            *) echo "Pick 1-6 or q." ;;
        esac
    done
}

cmd=
while [ $# -gt 0 ]; do
    case $1 in
        --no-wait) NO_WAIT=1 ;;
        --wait)
            [ $# -ge 2 ] || die "--wait needs a number of seconds."
            WAIT_SECS=$2
            shift ;;
        --wait=*) WAIT_SECS=${1#--wait=} ;;
        -h|--help|help) usage; exit 0 ;;
        -*) die "Unknown option: $1 (see $SELF --help)" ;;
        *)
            [ -z "$cmd" ] || die "One command at a time (got '$cmd' and '$1')."
            cmd=$1 ;;
    esac
    shift
done
case $WAIT_SECS in ''|*[!0-9]*) die "--wait needs a whole number of seconds." ;; esac

if [ -z "$cmd" ]; then
    if [ -t 0 ] && [ -t 1 ]; then
        cmd=menu
    else
        usage >&2
        exit 2
    fi
fi

case $cmd in
    start|stop|restart|status|logs|enable|disable|menu) ;;
    *) echo "${R}Unknown command: $cmd${N} (see $SELF --help)" >&2; exit 2 ;;
esac

require_unit
"cmd_$cmd"
exit $?
