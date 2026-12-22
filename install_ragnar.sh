#!/bin/bash

# ragnar Installation Script
# This script handles the complete installation of ragnar
# Author: infinition
# Version: 1.0 - 071124 - 0954

if [ -z "$BASH_VERSION" ]; then
    exec /bin/bash "$0" "$@"
fi

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'

# Logging configuration
LOG_DIR="/var/log/ragnar_install"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/ragnar_install_$(date +%Y%m%d_%H%M%S).log"
VERBOSE=false

# Global variables
ragnar_USER="ragnar"
ragnar_PATH="/home/${ragnar_USER}/Ragnar"
CURRENT_STEP=0
TOTAL_STEPS=11
HEADLESS_MODE=false
HEADLESS_VARIANT=""
HEADLESS_VARIANT_LABEL=""
RAGNAR_ENTRYPOINT="Ragnar.py"
SERVER_INSTALL=false
TFT_MODE=false
CARDPUTER_MODE=false
GIT_WORKS=true

# Platform detection variables
OS_ID=""
OS_VERSION_ID=""
OS_PRETTY=""
PKG_MGR=""
UPDATE_CMD=""
INSTALL_CMD=""
PKG_PRESENT_CMD=""
ARCH=""
IS_ARM=false

# ── Unattended / image-build mode ─────────────────────────────────────────────
# The installer is interactive by default (menus + y/n prompts). Two flags turn
# that off so it can run with no human at the console:
#
#   --unattended   Answer every prompt from environment variables instead of
#                  reading stdin. Used by the "Ragnar OS" image build and by
#                  anyone scripting a fresh install.
#   --image-build  Implies --unattended, and additionally assumes we are running
#                  inside a pi-gen/chroot while an SD-card image is being built:
#                  never start/restart a service, never touch a running kernel
#                  (sysctl -p), never reboot, never probe localhost. Only enable
#                  units so they come up on the target device's first boot.
#
# Environment variables consulted in unattended mode (all optional):
#   RAGNAR_PROFILE           epaper | tft | server-display | headless |
#                            hbp0 | docker  (default: headless)
#   RAGNAR_DISPLAY           display driver id for epaper/tft profiles, e.g.
#                            epd2in13_V4, gc9a01, ili9486, ssd1306, lcd1602 …
#                            (default for tft: gc9a01; for epaper: epd2in13_V4)
#   RAGNAR_INSTALL_ALL_DISPLAYS  1 = install every display driver even on a
#                            headless profile (so a screen can be enabled later
#                            from Config → Advanced → Display without reinstalling). The OS
#                            image sets this.
#   RAGNAR_INSTALL_PISUGAR   y/n  (default: n)
#   RAGNAR_INSTALL_ADVANCED  auto | yes | no  (default: auto = RAM-gated)
#   RAGNAR_REBOOT            y/n  (default: n)
#   RAGNAR_MESH_AUTHKEY …    see setup_ragnar_mesh (already unattended-aware)
UNATTENDED=false
IMAGE_BUILD=false

for arg in "$@"; do
    case "$arg" in
        --unattended|--non-interactive) UNATTENDED=true ;;
        --image-build) UNATTENDED=true; IMAGE_BUILD=true ;;
    esac
done
# Allow the environment to request unattended mode too (handy from pi-gen).
[ "${RAGNAR_UNATTENDED:-0}" = "1" ] && UNATTENDED=true
[ "${RAGNAR_IMAGE_BUILD:-0}" = "1" ] && { UNATTENDED=true; IMAGE_BUILD=true; }

if [[ "$1" == "--help" ]]; then
    echo "Usage: sudo ./install_ragnar.sh [--unattended|--image-build]"
    echo ""
    echo "  (no flag)      Interactive install with menus (default)."
    echo "  --unattended   Answer all prompts from RAGNAR_* environment variables."
    echo "  --image-build  Unattended, and build-safe (enable units only, never"
    echo "                 start services or reboot). Used to bake the Ragnar OS image."
    echo ""
    echo "Unattended env vars: RAGNAR_PROFILE, RAGNAR_DISPLAY, RAGNAR_INSTALL_PISUGAR,"
    echo "  RAGNAR_INSTALL_ADVANCED, RAGNAR_INSTALL_ALL_DISPLAYS, RAGNAR_REBOOT,"
    echo "  RAGNAR_MESH_AUTHKEY (see comments at the top of this script)."
    echo ""
    echo "Make sure you have the necessary permissions and that all dependencies are met."
    exit 0
fi

# Function to display progress
show_progress() {
    echo -e "${BLUE}Step $CURRENT_STEP of $TOTAL_STEPS: $1${NC}"
    install_splash "$1" $(( CURRENT_STEP * 100 / TOTAL_STEPS ))
}

# ── "Installing Ragnar" on the CardputerZero's LCD ──────────────────────────
# A first install takes a long time, and until Ragnar itself runs nothing
# draws on the built-in screen: it stays blank and looks dead. ragnar_splash.py
# draws straight to the panel and needs nothing from Ragnar but a few files, so
# it can run from the first minute. Every step here is best effort: a failure
# only means the screen stays blank, as it did before.
SPLASH_STATE=""          # "" = not tried yet, "yes" = usable, "no" = give up
SPLASH_DIR=""
SPLASH_RAW="https://raw.githubusercontent.com/PierreGode/Ragnar/main"
SPLASH_FILES="ragnar_splash.py m5ioe1.py resources/waveshare_epd/st7789v2.py resources/fonts/Viking.TTF resources/fonts/Arial.ttf resources/fonts/ArialB.TTF resources/images/status/IDLE/IDLE1.bmp"

# The built-in screen exists on this board only: the menu choice says so, or
# (before the menu) the board's own model string does.
splash_board() {
    [ "$CARDPUTER_MODE" = true ] && return 0
    grep -aq "Compute Module 0" "${SPLASH_MODEL_FILE:-/proc/device-tree/model}" 2>/dev/null
}

splash_prepare() {
    [ -n "$SPLASH_STATE" ] && return 0
    # An image is built on some other machine: its screen is not ours to draw on.
    [ "${IMAGE_BUILD:-false}" = true ] && { SPLASH_STATE="no"; return 0; }
    splash_board || return 0                  # asked again once the menu is answered
    SPLASH_STATE="no"
    command -v python3 >/dev/null 2>&1 || return 0
    # The files: this checkout, an existing install, or a small download.
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
    if [ -f "$here/ragnar_splash.py" ] && [ -f "$here/resources/waveshare_epd/st7789v2.py" ]; then
        SPLASH_DIR="$here"
    elif [ -f "$ragnar_PATH/ragnar_splash.py" ]; then
        SPLASH_DIR="$ragnar_PATH"
    else
        SPLASH_DIR="$(mktemp -d /tmp/ragnar-splash.XXXXXX)" || return 0
        local f
        for f in $SPLASH_FILES; do
            mkdir -p "$SPLASH_DIR/$(dirname "$f")"
            # Give up at the first file that does not arrive: with no network
            # yet, seven timeouts in a row would hold the installer up.
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL --connect-timeout 5 --max-time 20 -o "$SPLASH_DIR/$f" "$SPLASH_RAW/$f" 2>/dev/null || break
            else
                wget -q -T 10 -t 1 -O "$SPLASH_DIR/$f" "$SPLASH_RAW/$f" 2>/dev/null || break
            fi
        done
        [ -s "$SPLASH_DIR/ragnar_splash.py" ] && [ -s "$SPLASH_DIR/resources/waveshare_epd/st7789v2.py" ] || return 0
    fi
    # The panel is on SPI and its reset and backlight on I2C: switch both on
    # now, without a reboot (the interfaces step makes it permanent later).
    if [ -z "$SPLASH_DRY_RUN" ]; then
        if command -v dtparam >/dev/null 2>&1; then
            dtparam spi=on >/dev/null 2>&1 || true
            dtparam i2c_arm=on >/dev/null 2>&1 || true
        fi
        modprobe i2c-dev >/dev/null 2>&1 || true
        modprobe spidev >/dev/null 2>&1 || true
        # A fresh Raspberry Pi OS Lite has no Pillow, and no package lists to
        # install it from yet: fetch the lists once if the first try fails.
        if ! python3 -c "import PIL, spidev, gpiozero, smbus2" >/dev/null 2>&1; then
            echo "Preparing the CardputerZero screen (one moment)..."
            local splash_pkgs="python3-pil python3-spidev python3-gpiozero python3-lgpio python3-smbus2"
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $splash_pkgs >/dev/null 2>&1 || {
                apt-get update >/dev/null 2>&1
                DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $splash_pkgs >/dev/null 2>&1 || true
            }
        fi
    fi
    SPLASH_STATE="yes"
}

# install_splash "what is happening" [percent]
install_splash() {
    splash_prepare
    [ "$SPLASH_STATE" = "yes" ] || return 0
    local args=(--install "$1")
    [ -n "${2:-}" ] && args+=(--progress "$2")
    if [ -n "$SPLASH_DRY_RUN" ]; then
        echo "splash: $SPLASH_DIR ${args[*]}" >> "$SPLASH_DRY_RUN"
        return 0
    fi
    splash_run "${args[@]}"
}

# The menu choice settles which board this is; before it, the script checks
# the hardware itself.
splash_run() {
    local known=""
    [ "$CARDPUTER_MODE" = true ] && known=1
    RAGNAR_SPLASH_BOARD="$known" timeout 30 python3 "$SPLASH_DIR/ragnar_splash.py" "$@" >/dev/null 2>&1 || true
}
# ── end of the install splash ──

# Logging function
log() {
    local level=$1
    shift
    local message="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $*"
    echo -e "$message" >> "$LOG_FILE"
    if [ "$VERBOSE" = true ] || [ "$level" != "DEBUG" ]; then
        case $level in
            "ERROR") echo -e "${RED}$message${NC}" ;;
            "SUCCESS") echo -e "${GREEN}$message${NC}" ;;
            "WARNING") echo -e "${YELLOW}$message${NC}" ;;
            "INFO") echo -e "${BLUE}$message${NC}" ;;
            *) echo -e "$message" ;;
        esac
    fi
}

# Error handling function
handle_error() {
    local error_code=$?
    local error_message=$1
    log "ERROR" "An error occurred during: $error_message (Error code: $error_code)"
    log "ERROR" "Check the log file for details: $LOG_FILE"

    # Unattended runs have no console to answer; skip the failed step and press
    # on rather than block forever on a read that never returns.
    if [ "$UNATTENDED" = true ]; then
        log "WARNING" "Unattended mode — skipping failed step: $error_message"
        return 0
    fi

    echo -e "\n${RED}Would you like to:"
    echo "1. Retry this step"
    echo "2. Skip this step (not recommended)"
    echo "3. Exit installation${NC}"
    read -r choice

    case $choice in
        1) return 1 ;; # Retry
        2) return 0 ;; # Skip
        3) clean_exit 1 ;; # Exit
        *) handle_error "$error_message" ;; # Invalid choice
    esac
}

# Function to check command success
check_success() {
    if [ $? -eq 0 ]; then
        log "SUCCESS" "$1"
        return 0
    else
        handle_error "$1"
        return $?
    fi
}

# Check if git is functional (Debian Trixie arm64 can ship git compiled with
# ARMv8.1+ atomics that crash with SIGILL on Cortex-A53 / Pi Zero 2 W).
check_git() {
    if git --version >/dev/null 2>&1; then
        GIT_WORKS=true
    else
        GIT_WORKS=false
        log "WARNING" "git crashes or is missing — will use wget tarball downloads as fallback"
    fi
}

# Re-probe git immediately before a clone, installing it when it is merely
# absent. check_git runs early (it has to: the display menu clones the e-Paper
# repo before the dependency step), so by the time Ragnar itself is cloned its
# verdict can be stale in the one way that matters — a stock Raspberry Pi OS
# Lite / Debian image ships without git, so GIT_WORKS was latched to false, the
# clone fell back to a tarball, and the resulting install had no .git at all.
# That install works fine but can never update itself, and the Updates card on a
# brand-new box reported "Needs attention" instead of "Up to Date".
#
# A git that is installed but crashes (SIGILL on Cortex-A53, Debian Trixie
# arm64) is left alone — reinstalling the same broken binary does not help, and
# the tarball fallback exists precisely for it.
ensure_git() {
    if git --version >/dev/null 2>&1; then
        GIT_WORKS=true
        return 0
    fi
    if command -v git >/dev/null 2>&1; then
        GIT_WORKS=false
        return 1
    fi

    log "INFO" "git is not installed — installing it so this install stays a real clone"
    [ -z "$PKG_MGR" ] && detect_platform
    install_package git >/dev/null 2>&1 || true

    # A never-updated package index is the usual reason that first attempt
    # fails on a freshly imaged box. Refresh once and retry before giving up on
    # a real clone.
    if ! git --version >/dev/null 2>&1 && [ -n "$UPDATE_CMD" ]; then
        eval "$UPDATE_CMD" >/dev/null 2>&1 || true
        install_package git >/dev/null 2>&1 || true
    fi

    if git --version >/dev/null 2>&1; then
        GIT_WORKS=true
        log "SUCCESS" "git installed — cloning instead of downloading a tarball"
        return 0
    fi
    GIT_WORKS=false
    log "WARNING" "git still unavailable — falling back to tarball download"
    return 1
}

# Clone a repository, falling back to a wget tarball download when git is broken.
# Usage: clone_or_download <repo_url> [target_dir] [branch]
# repo_url must be a GitHub https URL (https://github.com/owner/repo.git or without .git).
clone_or_download() {
    local repo_url=$1
    local target_dir=${2:-}
    local branch=${3:-main}

    # Derive target_dir from the repo name if not supplied
    if [ -z "$target_dir" ]; then
        target_dir=$(basename "${repo_url%.git}")
    fi

    # Try git first, re-probing rather than trusting the early check_git verdict.
    ensure_git
    if [ "$GIT_WORKS" = true ]; then
        if git clone "$repo_url" "$target_dir" 2>/dev/null; then
            return 0
        fi
        # A corrupt tag on the remote (a force-pushed/GC'd os-v* release tag)
        # aborts a normal clone. Retry without tags: the install never needs a
        # tag, and a real git clone keeps updates working — a tarball fallback
        # leaves no .git, so every later update has to reattach first.
        log "WARNING" "git clone failed — retrying without tags (a corrupt remote tag can block it)"
        rm -rf "$target_dir" 2>/dev/null || true
        if git clone --no-tags "$repo_url" "$target_dir" 2>/dev/null; then
            return 0
        fi
        log "WARNING" "git clone failed — falling back to wget tarball download"
    fi

    # Fallback: download tarball from GitHub
    local repo_path="${repo_url#https://github.com/}"
    repo_path="${repo_path%.git}"
    local tarball_url="https://github.com/${repo_path}/archive/refs/heads/${branch}.tar.gz"
    local temp_tar
    temp_tar=$(mktemp /tmp/ragnar-dl-XXXXXX.tar.gz)

    log "INFO" "Downloading ${repo_path} tarball (branch: ${branch})..."
    if wget -q --timeout=60 -O "$temp_tar" "$tarball_url" 2>/dev/null \
       || curl -fsSL --connect-timeout 30 -o "$temp_tar" "$tarball_url" 2>/dev/null; then
        mkdir -p "$target_dir"
        tar xzf "$temp_tar" -C "$target_dir" --strip-components=1
        rm -f "$temp_tar"
        log "SUCCESS" "Downloaded and extracted ${repo_path}"
        return 0
    fi

    rm -f "$temp_tar"
    log "ERROR" "Failed to download ${repo_path} via both git and wget/curl"
    return 1
}

# Detect OS, package manager, and hardware architecture
detect_platform() {
    if [ -f "/etc/os-release" ]; then
        # shellcheck source=/dev/null
        . /etc/os-release
        OS_ID=${ID:-unknown}
        OS_VERSION_ID=${VERSION_ID:-unknown}
        OS_PRETTY=${PRETTY_NAME:-$OS_ID}
    else
        OS_ID="unknown"
        OS_VERSION_ID="unknown"
        OS_PRETTY="unknown"
    fi

    ARCH=$(uname -m 2>/dev/null || echo "unknown")
    case "$ARCH" in
        arm*|aarch64) IS_ARM=true ;;
        *) IS_ARM=false ;;
    esac

    # Distinguish real Raspberry Pi hardware from any other Linux host (a generic
    # Ubuntu/Debian server, an x86 box, a VM). Only a Pi has the SPI/I2C/GPIO
    # peripherals the display drivers, raspi-config, and the spi/gpio/i2c groups
    # depend on — everything gated on IS_PI is a no-op / hard error elsewhere.
    IS_PI=false
    if grep -qi "Raspberry Pi" /proc/cpuinfo 2>/dev/null \
       || grep -qi "Raspberry Pi" /proc/device-tree/model 2>/dev/null; then
        IS_PI=true
    fi
    # Image builds run in a chroot whose /proc belongs to the build host (often
    # an x86 CI runner), so the detection above sees the wrong machine. The
    # target is a Pi by construction, so let the build force it on.
    [ "${RAGNAR_FORCE_PI:-0}" = "1" ] && IS_PI=true

    case "$OS_ID" in
        debian|ubuntu|raspbian|kali)
            # kali: the Ragnar OS "Ulfberht" edition is built on a Kali base.
            # It is Debian-family (apt), so it shares this branch.
            PKG_MGR="apt"
            UPDATE_CMD="apt-get update -y"
            # noninteractive: packages like iperf3 ask debconf questions that
            # block forever when output is redirected (-y does not answer them)
            INSTALL_CMD="DEBIAN_FRONTEND=noninteractive apt-get install -y"
            PKG_PRESENT_CMD="dpkg -s"
            ;;
        fedora|rhel|centos|rocky|almalinux)
            PKG_MGR="dnf"
            UPDATE_CMD="dnf makecache -y"
            INSTALL_CMD="dnf install -y"
            PKG_PRESENT_CMD="rpm -q"
            ;;
        arch|manjaro|endeavouros)
            PKG_MGR="pacman"
            UPDATE_CMD="pacman -Sy --noconfirm"
            INSTALL_CMD="pacman -S --noconfirm"
            PKG_PRESENT_CMD="pacman -Qi"
            ;;
        opensuse*|sles)
            PKG_MGR="zypper"
            UPDATE_CMD="zypper refresh"
            INSTALL_CMD="zypper install -y"
            PKG_PRESENT_CMD="rpm -q"
            ;;
        *)
            PKG_MGR="apt"
            UPDATE_CMD="apt-get update -y"
            INSTALL_CMD="DEBIAN_FRONTEND=noninteractive apt-get install -y"
            PKG_PRESENT_CMD="dpkg -s"
            log "WARNING" "Unknown distro; defaulting to apt commands"
            ;;
    esac

    log "INFO" "Detected platform: ${OS_PRETTY} (id=${OS_ID}, version=${OS_VERSION_ID}), arch=${ARCH}, pkg_mgr=${PKG_MGR}"
}

# Print a concise system summary for visibility
log_system_summary() {
    local cpu_model ram_mb disk_mb

    cpu_model=$(grep -m1 "model name" /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//')
    ram_mb=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')
    disk_mb=$(df -m /home 2>/dev/null | awk 'NR==2 {print $4}')

    log "INFO" "System summary:" \
        " OS=${OS_PRETTY:-unknown}" \
        " Arch=${ARCH:-unknown}" \
        " CPU=${cpu_model:-unknown}" \
        " RAM=${ram_mb:-?}MB" \
        " FreeDisk=${disk_mb:-?}MB (/home)"
}

# Provide package-name fallbacks across distros
package_candidates() {
    local pkg=$1
    case "$pkg" in
        libopenjp2-7) echo "libopenjp2-7 openjpeg2 openjpeg" ;;
        libopenblas-dev) echo "libopenblas-dev openblas-devel openblas" ;;
        bluez-tools) echo "bluez-tools bluez-utils bluez-utils-compat" ;;
        dhcpcd5) echo "dhcpcd5 dhcpcd" ;;
        python3-pil) echo "python3-pil python3-pillow python-pillow pillow" ;;
        libjpeg-dev) echo "libjpeg-dev libjpeg-turbo-devel libjpeg-turbo" ;;
        libpng-dev) echo "libpng-dev libpng-devel" ;;
        python3-dev) echo "python3-dev python3-devel" ;;
        libffi-dev) echo "libffi-dev libffi-devel" ;;
        libssl-dev) echo "libssl-dev openssl-devel" ;;
        libgpiod-dev) echo "libgpiod-dev libgpiod-devel libgpiod" ;;
        libi2c-dev) echo "libi2c-dev i2c-tools i2c-tools-devel" ;;
        build-essential) echo "build-essential base-devel" ;;
        python3-sqlalchemy) echo "python3-sqlalchemy python-sqlalchemy sqlalchemy" ;;
        python3-pandas) echo "python3-pandas python-pandas pandas" ;;
        python3-numpy) echo "python3-numpy python-numpy numpy" ;;
        python3-yaml) echo "python3-yaml python3-pyyaml python-yaml PyYAML" ;;
        network-manager) echo "network-manager NetworkManager networkmanager" ;;
        iproute2) echo "iproute2 iproute" ;;
        iputils-ping) echo "iputils-ping iputils" ;;
        # ATLAS was dropped from Debian Trixie, so libatlas-base-dev resolves to
        # nothing there and warned on every install. OpenBLAS is its replacement
        # and is already a required package, so it is normally "already present"
        # and this becomes a silent no-op instead of a scary double warning.
        libatlas-base-dev) echo "libatlas-base-dev atlas-devel libopenblas-dev openblas-devel" ;;
        arp-scan) echo "arp-scan arpscan" ;;
        mtr-tiny) echo "mtr-tiny mtr" ;;
        whois) echo "whois jwhois" ;;
        speedtest-cli) echo "speedtest-cli python3-speedtest-cli python-speedtest-cli" ;;
        lldpd) echo "lldpd" ;;
        traceroute) echo "traceroute" ;;
        ethtool) echo "ethtool" ;;
        bluez) echo "bluez" ;;
        hostapd) echo "hostapd" ;;
        dnsmasq) echo "dnsmasq" ;;
        wireless-tools) echo "wireless-tools" ;;
        bridge-utils) echo "bridge-utils" ;;
        # Debian and Raspberry Pi OS ship the browser as firefox-esr (plain
        # "firefox" is not a package there); Ubuntu and others use "firefox".
        # Try ESR first, then fall back so one entry works across suites.
        firefox) echo "firefox-esr firefox" ;;
        *) echo "$pkg" ;;
    esac
}

# Repair an interrupted dpkg transaction before touching apt.
#
# apt refuses every operation while a previous dpkg run is unfinished:
#   "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'"
# A low-memory Pi reaches that state easily — an install killed by the OOM
# killer, a power loss, or a Ctrl-C during one of the long silent steps — and
# from then on nothing installs, including re-running this script or the
# Pwnagotchi installer. Repairing is idempotent and a no-op when healthy, so it
# runs unconditionally rather than making the user find the command themselves.
ensure_dpkg_healthy() {
    [ "$PKG_MGR" = "apt" ] || return 0
    local interrupted=false
    # Files here mean a transaction was cut off mid-write; --audit catches
    # packages left half-installed or half-configured.
    [ -n "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ] && interrupted=true
    [ -n "$(dpkg --audit 2>/dev/null)" ] && interrupted=true
    [ "$interrupted" = false ] && return 0

    log "WARNING" "dpkg is in an interrupted state — repairing before installing"
    DEBIAN_FRONTEND=noninteractive dpkg --configure -a >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -f -y >/dev/null 2>&1 || true

    if [ -n "$(dpkg --audit 2>/dev/null)" ]; then
        log "WARNING" "dpkg still reports problems — package installs may fail"
        log "WARNING" "Inspect manually with: sudo dpkg --audit && sudo dpkg --configure -a"
    else
        log "SUCCESS" "dpkg state repaired"
    fi
}

# Install a package using detected package manager with fallbacks
install_package() {
    local pkg=$1
    local candidates
    candidates=$(package_candidates "$pkg")

    for candidate in $candidates; do
        if [ -n "$PKG_PRESENT_CMD" ] && eval "$PKG_PRESENT_CMD $candidate" >/dev/null 2>&1; then
            log "INFO" "${candidate} already present"
            return 0
        fi
    done

    # Only announce a fallback when there actually is one — a single-candidate
    # package was otherwise logged as "trying next fallback" with nothing left
    # to try, which reads as a broken installer rather than a missing package.
    local remaining
    remaining=$(echo "$candidates" | wc -w)
    for candidate in $candidates; do
        if eval "$INSTALL_CMD $candidate" >/dev/null 2>&1; then
            log "SUCCESS" "Installed ${candidate}"
            return 0
        fi
        remaining=$((remaining - 1))
        [ "$remaining" -gt 0 ] && log "INFO" "${candidate} unavailable, trying next fallback"
    done

    log "WARNING" "Could not install package ${pkg} on ${PKG_MGR}"
    return 1
}

# # Check system compatibility
# check_system_compatibility() {
#     log "INFO" "Checking system compatibility..."
    
#     # Check if running on Raspberry Pi
#     if ! grep -q "Raspberry Pi" /proc/cpuinfo; then
#         log "WARNING" "This system might not be a Raspberry Pi. Continue anyway? (y/n)"
#         read -r response
#         if [[ ! "$response" =~ ^[Yy]$ ]]; then
#             clean_exit 1
#         fi
#     fi
    
#     check_success "System compatibility check completed"
# }
# Check system compatibility
check_system_compatibility() {
    log "INFO" "Checking system compatibility..."
    local should_ask_confirmation=false
    
    # Skip hardware gating - Ragnar now supports all tested platforms

    # Check RAM (Raspberry Pi Zero has 512MB RAM)
    total_ram=$(free -m | awk '/^Mem:/{print $2}')
    if [ -n "$total_ram" ] && [ "$total_ram" -lt 410 ]; then
        log "WARNING" "Low RAM detected. Required: 512MB (410 With OS Running), Found: ${total_ram}MB"
        echo -e "${YELLOW}Your system has less RAM than recommended. This might affect performance, but you can continue.${NC}"
        should_ask_confirmation=true
    elif [ -n "$total_ram" ]; then
        log "SUCCESS" "RAM check passed: ${total_ram}MB available"
    fi

    # Check available disk space
    available_space=$(df -m /home | awk 'NR==2 {print $4}')
    if [ -n "$available_space" ] && [ "$available_space" -lt 2048 ]; then
        log "WARNING" "Low disk space. Recommended: 1GB, Found: ${available_space}MB"
        echo -e "${YELLOW}Your system has less free space than recommended. This might affect installation.${NC}"
        should_ask_confirmation=true
    else
        log "SUCCESS" "Disk space check passed: ${available_space}MB available"
    fi

    # OS/version is now accepted broadly; log for visibility only
    if [ -f "/etc/os-release" ]; then
        source /etc/os-release
        log "INFO" "OS detected: ${PRETTY_NAME} (${VERSION_ID})"
    else
        log "INFO" "OS detected: unknown (no /etc/os-release)"
    fi

    # Architecture compatibility: supported across tested platforms, log for visibility only
    if command -v dpkg >/dev/null 2>&1; then
        architecture=$(dpkg --print-architecture)
    else
        architecture=${ARCH:-$(uname -m 2>/dev/null)}
    fi
    log "INFO" "Architecture detected: ${architecture} (proceeding without compatibility warnings)"

    if [ "$should_ask_confirmation" = true ] && [ "$UNATTENDED" = true ]; then
        log "WARNING" "Unattended mode — continuing despite compatibility warnings"
        should_ask_confirmation=false
    fi

    if [ "$should_ask_confirmation" = true ]; then
        echo -e "\n${YELLOW}Some system compatibility warnings were detected (see above).${NC}"
        echo -e "${YELLOW}The installation might not work as expected.${NC}"
        echo -e "${YELLOW}Do you want to continue anyway? (y/n)${NC}"
        read -r response
        if [[ ! "$response" =~ ^[Yy]$ ]]; then
            log "INFO" "Installation aborted by user after compatibility warnings"
            clean_exit 1
        fi
    else
        log "SUCCESS" "All compatibility checks passed"
    fi

    log "INFO" "System compatibility check completed"
    return 0
}

check_internet() {
    log "INFO" "Checking internet connectivity..."
    
    # Try to ping common servers
    if ping -c 2 8.8.8.8 > /dev/null 2>&1 || ping -c 2 1.1.1.1 > /dev/null 2>&1; then
        log "SUCCESS" "Internet connectivity confirmed"
        
        # Test DNS resolution
        if ping -c 1 pypi.org > /dev/null 2>&1; then
            log "SUCCESS" "DNS resolution working"
        else
            log "WARNING" "DNS resolution issues detected. Package installation may be slow."
            log "INFO" "Consider checking /etc/resolv.conf or your network settings"
        fi
        return 0
    else
        log "WARNING" "No internet connectivity detected!"
        echo -e "${YELLOW}Internet connection is required to download Python packages.${NC}"
        echo -e "${YELLOW}Please check your network connection and try again.${NC}"
        if [ "$UNATTENDED" = true ]; then
            log "WARNING" "Unattended mode — continuing without verified internet connection"
            return 0
        fi

        echo -e "\nDo you want to:"
        echo "1. Continue anyway (installation may fail)"
        echo "2. Exit and fix network issues first (recommended)"
        read -r choice
        case $choice in
            1) 
                log "WARNING" "Continuing without verified internet connection"
                return 0
                ;;
            *)
                log "INFO" "Installation aborted - please fix network issues first"
                clean_exit 1
                ;;
        esac
    fi
}


# Install system dependencies
install_dependencies() {
    log "INFO" "Installing system dependencies..."

    [ -z "$PKG_MGR" ] && detect_platform

    # Must run before the first apt command, or every install below fails.
    ensure_dpkg_healthy

    eval "$UPDATE_CMD"
    check_success "Package index updated via ${PKG_MGR}"

    packages=(
        "python3-pip"
        "wget"
        "lsof"
        "git"
        "sudo"
        "libopenjp2-7"
        "nmap"
        "libopenblas-dev"
        "bluez"
        "python3-dbus"
        "python3-gi"
        "python3-pil"
        "libjpeg-dev"
        "zlib1g-dev"
        "libpng-dev"
        "python3-dev"
        "libffi-dev"
        "libssl-dev"
        "build-essential"
        "python3-sqlalchemy"
        "python3-pandas"
        "python3-numpy"
        "python3-flask"
        "python3-flask-socketio"
        "python3-flask-cors"
        "hostapd"
        "dnsmasq"
        "network-manager"
        "wireless-tools"
        "iw"
        "iproute2"
        "iputils-ping"
        "iperf3"
        "rfkill"
        "sqlite3"
        "arp-scan"
        "tcpdump"
        "dnsutils"
        "traceroute"
        "mtr-tiny"
        "whois"
        "lldpd"
        "ethtool"
        "speedtest-cli"
        # Firefox powers the ZAP AJAX-spider browser crawl (advanced_vuln_scanner
        # looks up firefox/firefox-esr at runtime). Resolves to firefox-esr on
        # Debian/Pi OS via package_candidates.
        "firefox"
    )

    if [ "$IS_ARM" = true ]; then
        packages+=("libgpiod-dev" "libi2c-dev" "dhcpcd5")
    fi

    # Nice-to-have, never required. Ragnar resolves each of these at runtime and
    # simply disables the feature that uses it (server_capabilities.py marks the
    # scanners 'critical': False; recon_engine looks ffuf up in _tool_paths; the
    # Waterfall button stays greyed without hackrf). Several are also genuinely
    # absent from some suites — ffuf only entered Debian in trixie, and the
    # 32-bit Raspbian builds for a Pi Zero 2 W carry a smaller set than arm64 —
    # so a miss here must not read as a broken install.
    optional_packages=(
        "libatlas-base-dev"
        "hackrf"
        # hackrf → hackrf_sweep for the 2.4/5/6 GHz Wi-Fi bands of the RF
        # Waterfall (network_diagnostics.py). The RTL-SDR sub-GHz tools
        # (rtl-sdr + rtl-433) get their own self-healing install + DVB-T
        # blacklist block later in this script, so they're not listed here.
        "nikto"
        "sqlmap"
        "whatweb"
        "ffuf"
        # tshark powers the Traffic Analysis JA3/IRC sidecars (and is granted in
        # sudoers). Optional/best-effort — the sidecars are RAM-gated anyway, so
        # a miss just leaves them off. Preseeded below so its debconf question
        # can't stall a noninteractive install.
        "tshark"
    )

    # tshark (wireshark-common) asks whether non-root users may capture; a
    # noninteractive apt would otherwise pick a default silently or, on some
    # suites, prompt. Ragnar runs tshark via sudo, so the setuid helper isn't
    # needed — answer no, deterministically, before installing.
    echo "wireshark-common wireshark-common/install-setuid boolean false" \
        | debconf-set-selections 2>/dev/null || true

    # Collect misses instead of letting them scroll past in a 2000-line log, so
    # the end of the install answers "which packages didn't make it?" directly.
    local failed_required=()
    local failed_optional=()

    for package in "${packages[@]}"; do
        install_package "$package" || failed_required+=("$package")
    done

    for package in "${optional_packages[@]}"; do
        install_package "$package" || failed_optional+=("$package")
    done

    if [ ${#failed_optional[@]} -gt 0 ]; then
        log "INFO" "Optional packages unavailable on ${PKG_MGR} (features that use them stay disabled): ${failed_optional[*]}"
    fi
    if [ ${#failed_required[@]} -gt 0 ]; then
        log "WARNING" "These required packages did not install: ${failed_required[*]}"
        log "WARNING" "Install continues, but fix them with: sudo ${INSTALL_CMD#DEBIAN_FRONTEND=noninteractive } ${failed_required[*]}"
    else
        log "SUCCESS" "All required system packages installed"
    fi

    # Ensure vulners.nse script is available for vulnerability scanning
    local vulners_path="/usr/share/nmap/scripts/vulners.nse"
    if [ ! -f "$vulners_path" ]; then
        log "INFO" "Downloading vulners.nse script for nmap..."
        mkdir -p "$(dirname "$vulners_path")"
        if wget -q -O "$vulners_path" "https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse"; then
            chmod 644 "$vulners_path"
            log "SUCCESS" "Installed vulners.nse vulnerability script"
        else
            log "WARNING" "Failed to download vulners.nse script automatically. Vulnerability scans may be limited."
        fi
    else
        log "INFO" "vulners.nse script already present"
    fi

    # Update nmap scripts (may fail with SIGILL on some ARM builds)
    nmap --script-updatedb >/dev/null 2>&1 || log "WARNING" "nmap --script-updatedb failed — vulnerability scripts may be stale"

    # Recon engine Python deps (TLS audit + DNS recon). Installed one at a time
    # and never as a single pip command: they back independent features, and
    # sslyze is the only one that can realistically fail — it pulls nassl, a
    # compiled extension with no wheel for every Pi platform. Bundled together,
    # a failed sslyze build also took out dnspython and tldextract, which are
    # pure Python and ship in apt. Prefer apt for those two (no build at all),
    # fall back to pip, and report per-package so the log says which feature is
    # actually degraded.
    log "INFO" "Installing recon engine Python dependencies..."
    _recon_missing=()

    # dnspython — DNS recon (recon_engine.py resolves via dns.resolver)
    if python3 -c "import dns.resolver" 2>/dev/null; then
        log "INFO" "dnspython already available"
    elif install_package python3-dnspython 2>/dev/null && python3 -c "import dns.resolver" 2>/dev/null; then
        log "SUCCESS" "Installed dnspython (apt)"
    elif pip3 install --break-system-packages dnspython >/dev/null 2>&1 && python3 -c "import dns.resolver" 2>/dev/null; then
        log "SUCCESS" "Installed dnspython (pip)"
    else
        _recon_missing+=("dnspython → DNS recon")
    fi

    # tldextract — domain parsing for the recon engine
    if python3 -c "import tldextract" 2>/dev/null; then
        log "INFO" "tldextract already available"
    elif install_package python3-tldextract 2>/dev/null && python3 -c "import tldextract" 2>/dev/null; then
        log "SUCCESS" "Installed tldextract (apt)"
    elif pip3 install --break-system-packages tldextract >/dev/null 2>&1 && python3 -c "import tldextract" 2>/dev/null; then
        log "SUCCESS" "Installed tldextract (pip)"
    else
        _recon_missing+=("tldextract → domain parsing")
    fi

    # sslyze — TLS audit. No apt package; needs to build nassl on some platforms.
    if python3 -c "import sslyze" 2>/dev/null; then
        log "INFO" "sslyze already available"
    elif pip3 install --break-system-packages sslyze >/dev/null 2>&1 && python3 -c "import sslyze" 2>/dev/null; then
        log "SUCCESS" "Installed sslyze (pip)"
    else
        _recon_missing+=("sslyze → TLS audit scans")
    fi

    if [ ${#_recon_missing[@]} -gt 0 ]; then
        log "WARNING" "Recon engine features unavailable: ${_recon_missing[*]}"
        log "WARNING" "The rest of Ragnar is unaffected; retry later with: sudo pip3 install --break-system-packages <name>"
    else
        log "SUCCESS" "Recon engine dependencies installed"
    fi

    # PyYAML: RMM Watch reads its 13 data-file tools (Quick Assist, NinjaOne, Datto
    # RMM, Kaseya VSA, Splashtop, ...) from python/rmm_vendors.yaml. Kept out of
    # requirements.txt on purpose: apt's python3-yaml has no pip RECORD, so the
    # updater's batch `pip --upgrade -r requirements.txt` would fail trying to replace
    # it. apt first, pip as the fallback; an importable module is left alone.
    if python3 -c "import yaml" 2>/dev/null; then
        log "INFO" "PyYAML already available"
    elif install_package python3-yaml 2>/dev/null && python3 -c "import yaml" 2>/dev/null; then
        log "SUCCESS" "Installed PyYAML (apt)"
    elif pip3 install --break-system-packages PyYAML >/dev/null 2>&1 && python3 -c "import yaml" 2>/dev/null; then
        log "SUCCESS" "Installed PyYAML (pip)"
    else
        log "WARNING" "PyYAML unavailable: RMM Watch's 13 data-file tools stay inactive (its card says so)"
    fi

    # Recon engine wordlist for content discovery
    local wordlist_dir="/opt/ragnar/wordlists"
    local wordlist_path="$wordlist_dir/common.txt"
    if [ ! -f "$wordlist_path" ]; then
        log "INFO" "Fetching SecLists common.txt wordlist for content discovery..."
        mkdir -p "$wordlist_dir"
        if wget -q -O "$wordlist_path" "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt"; then
            chmod 644 "$wordlist_path"
            log "SUCCESS" "Installed content discovery wordlist at $wordlist_path"
        else
            log "WARNING" "Failed to download wordlist — content discovery will report errors until $wordlist_path is provided"
        fi
    else
        log "INFO" "Content discovery wordlist already present"
    fi

    # Configure WiFi interfaces
    log "INFO" "Configuring WiFi interfaces..."

    # Ensure no radios are soft-blocked by rfkill. New USB dongles (Bluetooth,
    # and extra WiFi adapters used for monitor mode / packet injection) come up
    # soft-blocked and stay dead until unblocked, so we unblock *all* radios,
    # not just the built-in WiFi.
    if command -v rfkill >/dev/null 2>&1; then
        rfkill unblock all
        log "SUCCESS" "All radios unblocked via rfkill"

        # Make it persistent: a one-time unblock does not survive reboots or
        # cover dongles hot-plugged later. This udev rule re-runs the unblock
        # whenever any radio device appears (at boot and on hot-plug), so a
        # fresh clone/install "just works" without manual `rfkill unblock all`.
        local rfkill_bin
        rfkill_bin="$(command -v rfkill)"
        cat > /etc/udev/rules.d/99-ragnar-rfkill.rules << EOF
# Ragnar: auto-unblock every radio when it appears (boot + hot-plug).
# USB Bluetooth and monitor-mode/injection WiFi dongles are soft-blocked by
# default and stay dead until unblocked.
SUBSYSTEM=="rfkill", ACTION=="add", RUN+="$rfkill_bin unblock all"
EOF
        chmod 644 /etc/udev/rules.d/99-ragnar-rfkill.rules
        if command -v udevadm >/dev/null 2>&1; then
            udevadm control --reload-rules 2>/dev/null || true
            udevadm trigger --subsystem-match=rfkill 2>/dev/null || true
        fi
        log "SUCCESS" "Installed persistent rfkill-unblock udev rule (survives reboot + hot-plug)"
    else
        log "WARNING" "rfkill not available - WiFi blocking status unknown"
    fi

    # Keep ModemManager off Espressif USB serial/JTAG devices (VID 303a): the
    # ESP-SDR node (RF Waterfall) and ESP32 GPS/wardrive nodes all enumerate as
    # a ttyACM "USB JTAG/serial debug unit", which MM mistakes for a cellular
    # modem and probes with AT commands + DTR/RTS toggles — that resets the chip
    # and wedges a running SDR capture. Tag them ID_MM_DEVICE_IGNORE so MM leaves
    # them alone (real LTE modems for the cellular-uplink feature keep working).
    cat > /etc/udev/rules.d/99-ragnar-espsdr.rules << 'EOF'
# Ragnar: ModemManager must not probe Espressif USB serial/JTAG devices
# (ESP-SDR, ESP32 GPS/wardrive nodes). AT-command probing wedges them.
SUBSYSTEM=="tty", ACTION=="add", ATTRS{idVendor}=="303a", ENV{ID_MM_DEVICE_IGNORE}="1"
# usb-device match too, so MM skips the whole device, not just the tty.
SUBSYSTEM=="usb", ATTRS{idVendor}=="303a", ENV{ID_MM_DEVICE_IGNORE}="1"
EOF
    chmod 644 /etc/udev/rules.d/99-ragnar-espsdr.rules
    if command -v udevadm >/dev/null 2>&1; then
        udevadm control --reload-rules 2>/dev/null || true
        udevadm trigger --subsystem-match=tty 2>/dev/null || true
    fi
    log "SUCCESS" "ModemManager set to ignore Espressif serial devices (ESP-SDR / ESP32 nodes)"

    # RTL-SDR dongles (RTL-SDR Blog V3/V4, Nooelec NESDR, RTL-SDR.com, and any
    # generic RTL2832U stick) drive the sub-GHz half of the RF Waterfall and the
    # ISM decoder in rtl_sdr.py. Two things stop a freshly-plugged dongle from
    # ever opening:
    #   1) The kernel's DVB-T driver (dvb_usb_rtl28xxu) claims the device first,
    #      so rtl_power / rtl_433 / rtl_test can't. Blacklist it + unload now.
    #   2) The RTL-SDR Blog V4 uses an R828D tuner the stock distro librtlsdr
    #      mis-tunes; it needs the RTL-SDR Blog librtlsdr fork. V3/Nooelec/
    #      generic (R820T2) dongles work with the stock driver as-is.
    # Self-healing: ensure the rtl-sdr + rtl-433 tools are installed here too, so
    # this one block fully enables SDR even if the optional-package pass missed.
    if ! command -v rtl_test >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends rtl-sdr rtl-433 >/dev/null 2>&1 \
            && log "SUCCESS" "Installed rtl-sdr + rtl-433 (RTL-SDR sub-GHz / ISM)" \
            || log "WARNING" "Could not install rtl-sdr/rtl-433 - RTL-SDR features stay disabled until they're present"
    fi
    # uhubctl lets the SDR self-healer cut a USB port's 5 V for a few seconds —
    # the software equivalent of replugging a dongle that is stuck on the bus.
    if ! command -v uhubctl >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends uhubctl >/dev/null 2>&1 \
            && log "SUCCESS" "Installed uhubctl (SDR self-healing: USB port power-cycle)" \
            || log "WARNING" "Could not install uhubctl - SDR recovery falls back to a USB controller reset"
    fi
    if command -v rtl_test >/dev/null 2>&1 || dpkg -s rtl-sdr >/dev/null 2>&1; then
        cat > /etc/modprobe.d/blacklist-rtl-sdr.conf << 'EOF'
# Ragnar: keep the DVB-T kernel drivers off RTL-SDR dongles so rtl_power /
# rtl_433 / rtl_test can claim them (RTL-SDR Blog V3/V4, Nooelec NESDR, generic).
blacklist dvb_usb_rtl28xxu
blacklist rtl2832
blacklist rtl2830
blacklist rtl2838
EOF
        chmod 644 /etc/modprobe.d/blacklist-rtl-sdr.conf
        # Unload it now if bound, so a plugged-in dongle works without a reboot.
        rmmod dvb_usb_rtl28xxu 2>/dev/null || true
        log "SUCCESS" "Blacklisted DVB-T kernel driver so RTL-SDR dongles are usable"
        command -v rtl_test >/dev/null 2>&1 \
            && log "SUCCESS" "RTL-SDR tools ready (rtl_test / rtl_power / rtl_433)"
        log "INFO" "RTL-SDR ready (Blog V3 / Nooelec / RTL-SDR.com / generic). The RTL-SDR Blog V4 (R828D tuner) additionally needs the RTL-SDR Blog librtlsdr fork - see docs/sdr-subghz.md"
        # dump1090 powers the ADS-B radar (1090 MHz aircraft). Not in standard
        # Debian/Pi OS apt repos, so the helper tries apt then builds it from
        # source. Best-effort — a miss just leaves the radar disabled.
        if ! command -v dump1090-fa >/dev/null 2>&1 && ! command -v dump1090-mutability >/dev/null 2>&1 && ! command -v dump1090 >/dev/null 2>&1; then
            if [ -x "$ragnar_PATH/scripts/install_dump1090.sh" ] \
               && bash "$ragnar_PATH/scripts/install_dump1090.sh" >/dev/null 2>&1; then
                log "SUCCESS" "Installed dump1090 (ADS-B radar, 1090 MHz)"
            else
                log "INFO" "dump1090 not installed - ADS-B radar stays disabled (needs internet to build; use the in-app Install button later)"
            fi
        fi
        # acarsdec powers the ADS-B ACARS panel (VHF ~131 MHz datalink). Not in
        # apt either, so build from source best-effort.
        if ! command -v acarsdec >/dev/null 2>&1; then
            if [ -x "$ragnar_PATH/scripts/install_acarsdec.sh" ] \
               && bash "$ragnar_PATH/scripts/install_acarsdec.sh" >/dev/null 2>&1; then
                log "SUCCESS" "Installed acarsdec (ADS-B ACARS datalink)"
            else
                log "INFO" "acarsdec not installed - ACARS panel stays disabled (use the in-app Install button later)"
            fi
        fi
        # dumpvdl2 (+ libacars) powers the VDL Mode 2 / ATN panel (CPDLC + ADS-C
        # on ~136 MHz). Not in apt, so build from source best-effort.
        if ! command -v dumpvdl2 >/dev/null 2>&1; then
            if [ -x "$ragnar_PATH/scripts/install_dumpvdl2.sh" ] \
               && bash "$ragnar_PATH/scripts/install_dumpvdl2.sh" >/dev/null 2>&1; then
                log "SUCCESS" "Installed dumpvdl2 + libacars (VDL Mode 2 / ATN datalink)"
            else
                log "INFO" "dumpvdl2 not installed - VDL Mode 2 panel stays disabled (use the in-app Install button later)"
            fi
        fi
    fi

    # meshtastic Python package powers the Mesh Nodes page (real enumeration of a
    # LoRa mesh via a USB Meshtastic companion node). Optional/best-effort.
    if ! python3 -c "import meshtastic" >/dev/null 2>&1; then
        if pip3 install --break-system-packages meshtastic >/dev/null 2>&1 \
           || pip3 install meshtastic >/dev/null 2>&1; then
            log "SUCCESS" "Installed meshtastic (Mesh Nodes companion)"
        else
            log "INFO" "meshtastic not installed - Mesh Nodes stays disabled (pip install meshtastic to enable)"
        fi
    fi

    # multimon-ng powers the Pager Decode page (POCSAG/FLEX) — in the apt repos.
    if ! command -v multimon-ng >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends multimon-ng >/dev/null 2>&1 \
            && log "SUCCESS" "Installed multimon-ng (Pager Decode)" \
            || log "INFO" "multimon-ng not installed - Pager Decode stays disabled (apt install multimon-ng to enable)"
    fi

    # ffmpeg lets Local Radio stream MP3 (audio/mpeg), which plays on iOS/mobile;
    # without it the audio falls back to streaming WAV (desktop browsers only).
    if ! command -v ffmpeg >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ffmpeg >/dev/null 2>&1 \
            && log "SUCCESS" "Installed ffmpeg (Local Radio MP3 for phones)" \
            || log "INFO" "ffmpeg not installed - Local Radio uses WAV (desktop only; apt install ffmpeg for phone audio)"
    fi

    # Configure lldpd for switch discovery (Network > Switch & L2 tab).
    # Enable decoding of CDP (Cisco), EDP (Extreme), FDP (Foundry) and SONMP
    # (Nortel) in addition to LLDP so non-LLDP switches are discovered too.
    if command -v lldpd >/dev/null 2>&1 || command -v lldpctl >/dev/null 2>&1; then
        mkdir -p /etc/default
        cat > /etc/default/lldpd << 'EOF'
# Ragnar: decode CDP (Cisco), EDP (Extreme), FDP (Foundry), SONMP (Nortel)
# neighbours in addition to LLDP, so switch discovery covers non-LLDP gear.
DAEMON_ARGS="-c -e -f -s"
EOF
        systemctl enable lldpd 2>/dev/null || true
        [ "$IMAGE_BUILD" = true ] || systemctl restart lldpd 2>/dev/null || true
        log "SUCCESS" "Configured lldpd (LLDP/CDP/EDP/FDP/SONMP) for switch discovery"
    else
        log "WARNING" "lldpd not available - switch discovery (Switch & L2 tab) will be limited"
    fi

    # Raspberry Pi Connect (backup remote access, surfaced in the Mesh tab).
    # Idempotent, ARM-only, never fails the install (see install_pi_connect.sh).
    if [ -f "$ragnar_PATH/scripts/install_pi_connect.sh" ]; then
        log "INFO" "Installing Raspberry Pi Connect (rpi-connect)..."
        bash "$ragnar_PATH/scripts/install_pi_connect.sh" || \
            log "WARNING" "Raspberry Pi Connect install reported a problem (optional feature)"
    fi

    # Bake the on-screen kiosk packages into the IMAGE so a capable board (>2 GiB
    # RAM) can enable the kiosk on first boot (ragnar-firstboot.sh) with NO
    # network. We only install the packages here; the kiosk is enabled at first
    # boot, RAM-gated. (On a normal install the kiosk pulls these when enabled,
    # so this bake is image-build-only.) openbox is the WM chromium --kiosk needs
    # to go full-screen; without it the dashboard fills only part of the screen.
    if [ "$IMAGE_BUILD" = true ]; then
        log "INFO" "Baking on-screen kiosk packages (openbox + Xorg + Chromium) for first-boot enable..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            openbox xserver-xorg xinit x11-xserver-utils xserver-xorg-legacy xauth kbd \
            matchbox-keyboard unclutter >/dev/null 2>&1 \
            || log "WARNING" "Kiosk package bake incomplete (first-boot kiosk may need network)"
        # Chromium package name differs: 'chromium' (Debian 13/trixie, Kali),
        # 'chromium-browser' (older Raspberry Pi OS).
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium >/dev/null 2>&1 \
            || DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium-browser >/dev/null 2>&1 \
            || log "WARNING" "Chromium not baked (first-boot kiosk may need network)"
        log "SUCCESS" "Kiosk packages baked (enabled at first boot on boards with >2 GiB RAM)"
    fi

    # The speedtest diagnostic probes `speedtest-cli` first, then a bare
    # `speedtest`. The apt speedtest-cli package usually ships both, but on
    # distros where it only provides speedtest-cli, guarantee a `speedtest`
    # alias too so neither lookup can miss. Mirrors provision_network_tools.sh.
    if command -v speedtest-cli >/dev/null 2>&1 && ! command -v speedtest >/dev/null 2>&1; then
        ln -sf "$(command -v speedtest-cli)" /usr/local/bin/speedtest \
            && log "SUCCESS" "Linked speedtest -> speedtest-cli"
    fi

    # Create basic wpa_supplicant configuration if it doesn't exist
    if [ ! -f "/etc/wpa_supplicant/wpa_supplicant.conf" ]; then
        log "INFO" "Creating basic wpa_supplicant configuration..."
        mkdir -p /etc/wpa_supplicant
        cat > /etc/wpa_supplicant/wpa_supplicant.conf << EOF
country=US
ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev
update_config=1

# This file will be managed by NetworkManager and Ragnar WiFi Manager
# Networks will be added dynamically
EOF
        chmod 600 /etc/wpa_supplicant/wpa_supplicant.conf
        log "SUCCESS" "Created basic wpa_supplicant configuration"
    fi

    check_success "Dependencies installation completed"
}

# Configure system limits
configure_system_limits() {
    log "INFO" "Configuring system limits..."

    # Configure /etc/security/limits.conf for file descriptors AND process limits
    cat >> /etc/security/limits.conf << EOF

# Ragnar system limits - File descriptors
* soft nofile 65535
* hard nofile 65535
root soft nofile 65535
root hard nofile 65535

# Ragnar system limits - Process limits (critical for threading and OpenBLAS)
* soft nproc 4096
* hard nproc 8192
root soft nproc 4096
root hard nproc 8192
$ragnar_USER soft nproc 4096
$ragnar_USER hard nproc 8192
EOF

    # Configure systemd limits
    sed -i '/^#DefaultLimitNOFILE=/d' /etc/systemd/system.conf
    echo "DefaultLimitNOFILE=65535" >> /etc/systemd/system.conf
    sed -i '/^#DefaultLimitNOFILE=/d' /etc/systemd/user.conf
    echo "DefaultLimitNOFILE=65535" >> /etc/systemd/user.conf
    
    # Add process limit to systemd
    sed -i '/^#DefaultLimitNPROC=/d' /etc/systemd/system.conf
    echo "DefaultLimitNPROC=4096" >> /etc/systemd/system.conf
    sed -i '/^#DefaultLimitNPROC=/d' /etc/systemd/user.conf
    echo "DefaultLimitNPROC=4096" >> /etc/systemd/user.conf

    # --- Hardware watchdog (auto-reboot on a hard hang) --------------------
    # Sensible for an unattended / inline device: if the Pi wedges, the
    # hardware watchdog reboots it fast instead of sitting there black-holing
    # the link. Enable the BCM watchdog in config.txt and have systemd pet it.
    # Idempotent; the config.txt bit takes effect on the next reboot.
    local boot_cfg=""
    for c in /boot/firmware/config.txt /boot/config.txt; do
        [ -f "$c" ] && { boot_cfg="$c"; break; }
    done
    if [ -n "$boot_cfg" ] && ! grep -q '^dtparam=watchdog=on' "$boot_cfg"; then
        echo 'dtparam=watchdog=on' >> "$boot_cfg"
        log "INFO" "Enabled hardware watchdog in $boot_cfg (applies after reboot)"
    fi
    # --- Pi 5 USB current limit -------------------------------------------
    # The Pi 5 firmware caps all USB ports together at 600 mA unless it sees a
    # 5 V/5 A USB-PD supply, which almost no charger or power bank offers. A USB
    # Wi-Fi adapter plus an SDR or GPS exceeds that and the adapter drops off
    # USB in a reconnect loop. Raise it to 1.6 A. An existing setting (=0 or =1)
    # is the operator's choice and is left alone. Opt out: RAGNAR_USB_MAX_CURRENT=0.
    if [ -n "$boot_cfg" ] && grep -qaE 'Raspberry Pi 5|Raspberry Pi 500' /proc/device-tree/model 2>/dev/null; then
        if grep -qE '^[[:space:]]*usb_max_current_enable[[:space:]]*=' "$boot_cfg"; then
            log "INFO" "usb_max_current_enable already set in $boot_cfg; leaving it"
        elif [ "${RAGNAR_USB_MAX_CURRENT:-1}" != "0" ]; then
            cp "$boot_cfg" "${boot_cfg}.ragnar-$(date +%Y%m%d-%H%M%S)"
            printf '\n[all]\n# Ragnar: Pi 5 USB current limit (600 mA default, 1.6 A when =1)\nusb_max_current_enable=1\n' >> "$boot_cfg"
            log "INFO" "Pi 5: raised USB current limit to 1.6 A in $boot_cfg (applies after reboot)"
        fi
    fi
    # systemd opens /dev/watchdog and resets the box if it (or the kernel) hangs.
    sed -i '/^#\?RuntimeWatchdogSec=/d;/^#\?RebootWatchdogSec=/d' /etc/systemd/system.conf
    printf 'RuntimeWatchdogSec=15\nRebootWatchdogSec=2min\n' >> /etc/systemd/system.conf

    # Create /etc/security/limits.d/90-ragnar-limits.conf with both file and process limits
    cat > /etc/security/limits.d/90-ragnar-limits.conf << EOF
# Ragnar System Limits Configuration
# File descriptor limits
root soft nofile 65535
root hard nofile 65535
$ragnar_USER soft nofile 65535
$ragnar_USER hard nofile 65535

# Process/thread limits (prevents OpenBLAS pthread_create errors)
root soft nproc 4096
root hard nproc 8192
$ragnar_USER soft nproc 4096
$ragnar_USER hard nproc 8192
EOF

    # Configure sysctl for file handles and process limits
    cat >> /etc/sysctl.conf << EOF

# Ragnar system tuning
fs.file-max = 2097152
kernel.pid_max = 32768
kernel.threads-max = 65536
EOF
    # No live kernel to tune inside an image-build chroot; the file is written
    # and takes effect on the target device's first boot.
    if [ "$IMAGE_BUILD" = true ]; then
        log "INFO" "Image build — wrote sysctl.conf, skipping live 'sysctl -p'"
    else
        sysctl -p
    fi

    # Ensure PAM limits are applied
    if ! grep -q "session required pam_limits.so" /etc/pam.d/common-session; then
        echo "session required pam_limits.so" >> /etc/pam.d/common-session
    fi
    if ! grep -q "session required pam_limits.so" /etc/pam.d/common-session-noninteractive; then
        echo "session required pam_limits.so" >> /etc/pam.d/common-session-noninteractive
    fi

    log "SUCCESS" "System limits configured: nofile=65535, nproc=4096/8192"
    check_success "System limits configuration completed"
}

# Configure SPI and I2C
# Install PiSugar power manager server (required for PiSugar UPS battery/button support)
install_pisugar_server() {
    # Only relevant on ARM / Raspberry Pi hardware
    if [ "$IS_ARM" != true ]; then
        log "INFO" "Skipping PiSugar server install (not ARM hardware)"
        return 0
    fi

    # The CardputerZero has its own battery and fuel gauge (read by
    # sysfs_battery.py), so there is nothing to ask.
    if [ "$CARDPUTER_MODE" = true ]; then
        log "INFO" "Skipping PiSugar server install (CardputerZero has a built-in battery)"
        echo -e "${GREEN}✓ CardputerZero: built-in battery, PiSugar not needed${NC}"
        return 0
    fi

    # Check if pisugar-server is already installed
    if command -v pisugar-server >/dev/null 2>&1 || systemctl list-unit-files pisugar-server.service >/dev/null 2>&1; then
        log "INFO" "PiSugar server is already installed"
        echo -e "${GREEN}✓ PiSugar server already installed${NC}"
        return 0
    fi

    echo -e "\n${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}  PiSugar UPS Support${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}PiSugar provides battery power, battery monitoring, and a${NC}"
    echo -e "${BLUE}hardware button for Ragnar. If you have a PiSugar UPS${NC}"
    echo -e "${BLUE}attached, the pisugar-server daemon is required.${NC}"
    echo ""
    local install_pisugar
    if [ "$UNATTENDED" = true ]; then
        install_pisugar="${RAGNAR_INSTALL_PISUGAR:-n}"
        log "INFO" "Unattended PiSugar choice: $install_pisugar"
    else
        read -p "Do you have a PiSugar UPS? Install pisugar-server? (y/n): " install_pisugar
    fi

    if [ "$install_pisugar" != "y" ] && [ "$install_pisugar" != "Y" ]; then
        log "INFO" "User opted out of PiSugar server installation"
        echo -e "${YELLOW}Skipping PiSugar server installation${NC}"
        return 0
    fi

    log "INFO" "Installing PiSugar power manager server..."
    echo -e "${BLUE}Downloading and installing PiSugar power manager...${NC}"

    if curl -sSL http://cdn.pisugar.com/release/pisugar-power-manager.sh | sudo bash; then
        log "SUCCESS" "PiSugar server installed successfully"
        echo -e "${GREEN}✓ PiSugar server installed${NC}"

        # Enable and start the service
        if systemctl enable pisugar-server 2>/dev/null; then
            log "SUCCESS" "PiSugar server service enabled"
        fi
        if systemctl start pisugar-server 2>/dev/null; then
            log "SUCCESS" "PiSugar server service started"
        fi
    else
        log "WARNING" "PiSugar server installation failed"
        echo -e "${YELLOW}⚠ PiSugar server installation failed${NC}"
        echo -e "${YELLOW}  You can install it manually later:${NC}"
        echo -e "${YELLOW}  curl http://cdn.pisugar.com/release/pisugar-power-manager.sh | sudo bash${NC}"
    fi
}

configure_interfaces() {
    log "INFO" "Configuring SPI and I2C interfaces..."

    if command -v raspi-config >/dev/null 2>&1; then
        raspi-config nonint do_spi 0
        raspi-config nonint do_i2c 0
        check_success "Interface configuration completed"
    elif [ "$IS_PI" = true ]; then
        # A Pi without raspi-config (Kali base — the Ulfberht edition):
        # ensure_pi_gpio_displays switches SPI/I2C on in config.txt instead.
        log "INFO" "raspi-config not available on this Pi; SPI/I2C are enabled in config.txt by the display setup step"
    else
        log "WARNING" "raspi-config not available; skipping SPI/I2C configuration (non-Raspberry Pi hardware)"
    fi
}

# Everything a GPIO display needs that Raspberry Pi OS ships and other Pi
# distros (Kali / the Ulfberht edition) do not: SPI/I2C in config.txt, the
# spidev/smbus2/gpiozero modules, lgpio (the only gpiozero backend that works
# on a Pi 5, built from source where unpackaged) and the gpiochip4 alias
# gpiozero opens on a Pi 5. A no-op on Raspberry Pi OS. See
# scripts/pi_gpio_displays.sh; update_ragnar.sh runs the same script.
ensure_pi_gpio_displays() {
    if [ "$IS_PI" != true ]; then
        return 0
    fi
    if [ "$HEADLESS_MODE" = true ] && [ "${RAGNAR_INSTALL_ALL_DISPLAYS:-0}" != "1" ]; then
        log "INFO" "Headless mode - skipping GPIO display platform setup"
        return 0
    fi
    local script="$ragnar_PATH/scripts/pi_gpio_displays.sh"
    if [ ! -f "$script" ]; then
        log "WARNING" "scripts/pi_gpio_displays.sh not found - GPIO display platform setup skipped"
        return 0
    fi
    log "INFO" "Preparing GPIO display support (SPI/I2C, gpiozero, lgpio, Pi 5 gpiochip alias)..."
    local out args=()
    [ "$IMAGE_BUILD" = true ] && args+=(--image-build)
    out="$(RAGNAR_FORCE_PI=1 bash "$script" "${args[@]}" 2>&1)"
    echo "$out" | grep -v '^REBOOT_REQUIRED$' | tee -a "$LOG_FILE"
    if echo "$out" | grep -q '\[!!\]'; then
        log "WARNING" "GPIO display setup reported problems (see above) - a GPIO screen may stay dark"
    else
        log "SUCCESS" "GPIO display support ready"
    fi
    if echo "$out" | grep -q '^REBOOT_REQUIRED$'; then
        log "WARNING" "SPI/I2C were enabled in config.txt - the display works after the reboot"
    fi
    return 0
}

# Setup ragnar
setup_ragnar() {
    log "INFO" "Setting up ragnar..."

    # Use PiWheels for faster installs on Raspberry Pi architectures
    local machine_arch
    machine_arch=$(uname -m 2>/dev/null || echo "")
    if [[ "$machine_arch" == "armv7l" || "$machine_arch" == "armv6l" || "$machine_arch" == "aarch64" || "$machine_arch" == "arm64" ]]; then
        if [ -z "${PIP_EXTRA_INDEX_URL:-}" ]; then
            export PIP_EXTRA_INDEX_URL="https://www.piwheels.org/simple"
        else
            export PIP_EXTRA_INDEX_URL="$PIP_EXTRA_INDEX_URL https://www.piwheels.org/simple"
        fi
        log "INFO" "Using PiWheels Python package index for ${machine_arch}"
    fi

    # Create ragnar user if it doesn't exist
    if ! id -u $ragnar_USER >/dev/null 2>&1; then
        adduser --disabled-password --gecos "" $ragnar_USER
        check_success "Created ragnar user"
    fi

    # The home directory must exist before anything below can land in it. This
    # cd used to be unguarded, and every path after it is relative ("Ragnar"),
    # so a failure here silently installed the whole tree into whatever
    # directory the installer happened to be run from — e.g. /home/Ragnar when
    # started from /home. Fail loudly instead of scattering files.
    if [ ! -d "/home/$ragnar_USER" ]; then
        log "WARNING" "/home/$ragnar_USER does not exist — creating it"
        mkdir -p "/home/$ragnar_USER" || {
            log "ERROR" "Cannot create /home/$ragnar_USER — installation cannot continue"
            clean_exit 1
        }
        chown "$ragnar_USER:$ragnar_USER" "/home/$ragnar_USER" 2>/dev/null || true
    fi
    cd "/home/$ragnar_USER" || {
        log "ERROR" "Cannot enter /home/$ragnar_USER — installation cannot continue"
        log "ERROR" "Refusing to continue, as Ragnar would be installed into $(pwd) instead"
        clean_exit 1
    }

    # Check for existing ragnar directory with a valid git clone
    if [ -d "Ragnar/.git" ] || [ -d "Ragnar/actions" ]; then
        log "INFO" "Using existing ragnar directory"
        echo -e "${GREEN}Using existing ragnar directory${NC}"
        # A tree with actions/ but no .git is a tarball install (what this
        # script produces when git is unusable at install time). It counts as
        # "existing" above, so re-running the installer would skip the clone and
        # leave it un-updatable forever — the one thing a user re-runs the
        # installer to fix. Reattach it here instead. Deliberately NOT a
        # re-clone: the else branch below does rm -rf, which would take the
        # user's data/ with it.
        if [ ! -d "Ragnar/.git" ] && ensure_git; then
            log "WARNING" "Existing install has no .git (tarball install) — reattaching to upstream"
            echo -e "${YELLOW}Reattaching this install to the git repository (your files are kept)...${NC}"
            if git init -q Ragnar 2>/dev/null \
               && git -C Ragnar remote add origin https://github.com/PierreGode/Ragnar.git 2>/dev/null \
               && git -C Ragnar fetch --depth=1 origin main 2>/dev/null; then
                # Mixed reset only: the working tree on disk is left untouched,
                # so local edits and data files survive as ordinary changes.
                git -C Ragnar reset -q --mixed FETCH_HEAD 2>/dev/null || true
                git -C Ragnar branch -q -f main FETCH_HEAD 2>/dev/null || true
                git -C Ragnar symbolic-ref HEAD refs/heads/main 2>/dev/null || true
                git -C Ragnar branch -q --set-upstream-to=origin/main main 2>/dev/null || true
                # Restore only files upstream has that the tarball lacked.
                git -C Ragnar ls-files -d -z 2>/dev/null \
                    | xargs -0 -r git -C Ragnar checkout -- 2>/dev/null || true
                log "SUCCESS" "Reattached existing install to the git repository"
                echo -e "${GREEN}Reattached — future updates will work.${NC}"
            else
                rm -rf Ragnar/.git
                log "WARNING" "Could not reattach to upstream (network?) — install continues, but updates will not work"
            fi
        fi
    else
        # Remove empty/invalid directory if it exists
        if [ -d "Ragnar" ]; then
            log "WARNING" "Ragnar directory exists but is not a valid clone, removing..."
            rm -rf Ragnar
        fi
        # Proceed with clone (falls back to wget tarball if git is broken)
        log "INFO" "Cloning ragnar repository"
        if ! clone_or_download https://github.com/PierreGode/Ragnar.git Ragnar main; then
            log "ERROR" "Cannot obtain Ragnar repository — installation cannot continue"
            log "ERROR" "If git crashes with 'Illegal instruction', your git binary may be"
            log "ERROR" "compiled for a newer ARM architecture. Try: sudo apt reinstall git"
            log "ERROR" "or download manually: wget https://github.com/PierreGode/Ragnar/archive/refs/heads/main.tar.gz"
            clean_exit 1
        fi
    fi

    cd Ragnar

    # Update the default display type in shared.py with the detected/selected version
    log "INFO" "Updating display default configuration in shared.py..."
    if [ -z "${EPD_VERSION:-}" ]; then
        if [ "$HEADLESS_MODE" = true ]; then
            log "INFO" "Headless mode selected - skipping shared.py default display configuration"
        else
            log "WARNING" "Display version not detected - skipping shared.py update"
        fi
    elif [ -f "$ragnar_PATH/shared.py" ]; then
        # Replace whatever epd_type default is currently in shared.py with the user's selection.
        # Using a wildcard pattern instead of hardcoding "epd2in13_V4" so this works correctly
        # on reinstalls where a previous run already changed the default to a different version.
        sed -i "s/\"epd_type\": \"[^\"]*\"/\"epd_type\": \"$EPD_VERSION\"/" "$ragnar_PATH/shared.py"
        check_success "Updated shared.py default EPD configuration to $EPD_VERSION"
        log "INFO" "Modified: $ragnar_PATH/shared.py"

        # Always write the selected epd_type into shared_config.json so the running service
        # uses the right driver immediately — even on a fresh install where the file doesn't
        # exist yet (previous code skipped this, leaving Ragnar to regenerate config from
        # shared.py defaults, which could be stale if sed failed for any reason).
        local config_json="$ragnar_PATH/config/shared_config.json"
        mkdir -p "$(dirname "$config_json")"
        python3 -c "
import json, os
config_path = '$config_json'
cfg = {}
if os.path.exists(config_path):
    try:
        with open(config_path, 'r') as f:
            cfg = json.load(f)
    except Exception:
        cfg = {}
cfg['epd_type'] = '$EPD_VERSION'
with open(config_path, 'w') as f:
    json.dump(cfg, f, indent=4)
print('SUCCESS: Set shared_config.json epd_type to $EPD_VERSION')
" && log "INFO" "Config JSON epd_type set to $EPD_VERSION" \
  || log "WARNING" "Could not write shared_config.json — epd_type will be read from shared.py on first run"
    else
        log "WARNING" "shared.py not found at $ragnar_PATH/shared.py - skipping E-Paper configuration update"
    fi

    # Install requirements with --break-system-packages flag
    log "INFO" "Installing Python requirements..."
    
    # Install packages that can fail separately to handle errors
    log "INFO" "Installing core Python packages..."
    
    # Function to check if a Python package is installed
    # Runs import in a subshell to suppress the shell's "Illegal instruction"
    # message that appears when python3/numpy crash with SIGILL on some ARM builds.
    check_python_package() {
        (python3 -c "import $1" >/dev/null 2>&1) 2>/dev/null
        return $?
    }
    
    # RPi.GPIO + spidev drive the GPIO-attached displays, so they are only
    # meaningful on real Raspberry Pi hardware. On a generic Ubuntu/Debian server
    # RPi.GPIO fails to build (or installs but crashes on import, since there is
    # no /dev/gpiomem), which showed up as alarming errors on headless installs
    # where no display is used at all. Skip it off-Pi.
    if [ "$IS_PI" != true ]; then
        log "INFO" "Non-Raspberry Pi host — skipping RPi.GPIO/spidev (no GPIO displays)"
    elif ! check_python_package "RPi.GPIO"; then
        log "INFO" "Installing RPi.GPIO and spidev..."
        pip3 install --break-system-packages RPi.GPIO==0.7.1 spidev==3.5 || {
            log "WARNING" "Failed to install RPi.GPIO or spidev, trying without version pinning..."
            pip3 install --break-system-packages RPi.GPIO spidev
        }
    else
        log "INFO" "RPi.GPIO already installed, skipping"
    fi
    
    # Install Pillow - use system package if pip fails
    if ! check_python_package "PIL"; then
        log "INFO" "Installing Pillow..."
        pip3 install --break-system-packages "Pillow>=10.0.0" || {
            log "WARNING" "Pillow pip install failed, using system package python3-pil"
            install_package "python3-pil"
        }
    else
        log "INFO" "Pillow already installed, skipping"
    fi
    
    # Install numpy and pandas - prefer system packages but fallback to pip
    log "INFO" "Checking numpy and pandas..."
    if ! check_python_package "numpy" || ! check_python_package "pandas"; then
        log "INFO" "Installing numpy and pandas (this may take a while)..."
        pip3 install --break-system-packages --retries 5 --timeout 300 "numpy>=1.24.0" "pandas>=2.0.0" || {
            log "WARNING" "Pandas/numpy pip install failed, relying on system packages"
        }
    else
        log "INFO" "numpy and pandas already installed, skipping"
    fi
    
    # Install remaining packages from requirements.txt with retry logic
    # This includes all dependencies for full Ragnar functionality:
    # - netifaces: Network interface detection for NetworkScanner
    # - smbprotocol/pysmb: SMB protocol support for StealFilesSMB and SMBBruteforce
    # - sqlalchemy: SQL database operations for StealDataSQL
    # - openai: AI-powered network analysis and vulnerability insights
    log "INFO" "Installing remaining Python packages..."
    
    # Array of packages to install with their import names
    declare -A packages=(
        ["rich>=13.0.0"]="rich"
        ["netifaces==0.11.0"]="netifaces"
        ["ping3>=4.0.0"]="ping3"
        ["get-mac>=0.9.0"]="get_mac"
        ["paramiko>=3.0.0"]="paramiko"
        ["smbprotocol>=1.10.0"]="smbprotocol"
        ["pysmb>=1.2.0"]="smb"
        ["pymysql>=1.0.0"]="pymysql"
        ["sqlalchemy>=1.4.0"]="sqlalchemy"
        ["python-nmap>=0.7.0"]="nmap"
        ["flask>=3.0.0"]="flask"
        ["flask-socketio>=5.6.1"]="flask_socketio"
        ["flask-cors>=4.0.0"]="flask_cors"
        ["psutil>=5.9.0"]="psutil"
        ["logger>=1.4"]="logger"
        ["pyserial>=3.5"]="serial"
    )
    
    # Install each package individually with retries if not already installed
    for package in "${!packages[@]}"; do
        import_name="${packages[$package]}"
        if check_python_package "$import_name"; then
            log "INFO" "$package already installed, skipping"
        else
            log "INFO" "Installing $package..."
            pip3 install --break-system-packages --retries 3 --timeout 180 "$package" || {
                log "WARNING" "Failed to install $package after retries. Continuing..."
            }
        fi
    done
    
    # flask-socketio: the Debian/Kali apt package (python3-flask-socketio,
    # installed above) is 5.6.0, which crashes the web terminal's /terminal
    # Socket.IO namespace on Flask 3.1+ with "AttributeError: property 'session'
    # of 'RequestContext' object has no setter" — the connect handler reads the
    # session and flask-socketio 5.6.0 tries to write it back to a now-read-only
    # property. 5.6.1 fixes it. The apt package carries no dist-info RECORD, so
    # pip cannot upgrade it in place (the plain pip loop above skips it on a mere
    # presence check); install 5.6.1 alongside with --ignore-installed (it lands
    # in /usr/local, which precedes /usr/lib on the import path, so it wins).
    if ! python3 -c 'import sys,importlib.metadata as m; v=tuple(int(x) for x in m.version("flask-socketio").split(".")[:3]); sys.exit(0 if v>=(5,6,1) else 1)' 2>/dev/null; then
        log "INFO" "Ensuring flask-socketio >= 5.6.1 (apt ships a build that breaks the web terminal)..."
        pip3 install --break-system-packages --ignore-installed "flask-socketio>=5.6.1" || \
            log "WARNING" "Could not upgrade flask-socketio to >=5.6.1 — the web terminal may not work until it is."
    fi

    # Install OpenAI package separately for root (since service runs as root)
    log "INFO" "Installing OpenAI package for root user..."
    sudo pip3 install --break-system-packages --ignore-installed "openai>=2.0.0,<3" || {
        log "WARNING" "Failed to install openai package for root. AI features may not work."
        log "WARNING" "You can install it manually later with: sudo pip3 install --break-system-packages --ignore-installed 'openai>=2.0.0,<3'"
    }

    # Install cryptography package for authentication and database encryption
    log "INFO" "Installing cryptography package for authentication..."
    sudo pip3 install --break-system-packages "cryptography>=41.0.0" || {
        log "WARNING" "Failed to install cryptography package. Authentication features may not work."
        log "WARNING" "You can install it manually later with: sudo pip3 install --break-system-packages cryptography>=41.0.0"
    }

    # Display drivers — install support for EVERY screen, not just the one
    # picked during install. Config → Advanced → Display in the web UI can switch to any
    # profile in shared.py's DISPLAY_PROFILES at any time, and that switch has
    # to just work. Previously this was an if/elif chain that installed only the
    # selected driver's dependency, so picking e-Paper at install and later
    # selecting the SSD1306 OLED in the web UI gave a dead screen (no smbus2),
    # and vice versa (no Waveshare library). SPI and I2C are already enabled by
    # configure_interfaces. Every dependency is small; installing all of them
    # costs far less than a reinstall to change screens.
    if [ "$HEADLESS_MODE" = true ] && [ "${RAGNAR_INSTALL_ALL_DISPLAYS:-0}" != "1" ]; then
        log "INFO" "Headless mode - skipping display driver installation"
    else
        [ "$HEADLESS_MODE" = true ] && log "INFO" "Headless profile, but RAGNAR_INSTALL_ALL_DISPLAYS=1 — installing every display driver so a screen can be enabled later"
        log "INFO" "Installing display driver support for all screen types..."

        # Platform layer first (SPI/I2C on, gpiozero + lgpio, Pi 5 gpiochip
        # alias) — it prefers distro packages, so the pip installs below only
        # fill in what is still missing.
        ensure_pi_gpio_displays

        # SPI transport: e-Paper, GC9A01 / ST7735S / ILI9486 3.5" / Whisplay TFT, MAX7219.
        python3 -c "import spidev" 2>/dev/null || pip3 install spidev --break-system-packages >/dev/null 2>&1 \
            && log "SUCCESS" "spidev installed (SPI displays)" \
            || log "WARNING" "spidev failed to install — SPI displays will not work"

        # I2C transport: SSD1306 OLED, LCD1602 character LCD.
        { python3 -c "import smbus2" 2>/dev/null || pip3 install smbus2 --break-system-packages >/dev/null 2>&1; } \
            && log "SUCCESS" "smbus2 installed (I2C displays)" \
            || log "WARNING" "smbus2 failed to install — I2C displays will not work"

        # MAX7219 LED matrix panels.
        pip3 install --break-system-packages luma.led_matrix luma.core >/dev/null 2>&1 \
            && log "SUCCESS" "luma.led_matrix installed (MAX7219 LED matrix)" \
            || log "WARNING" "luma.led_matrix failed to install — MAX7219 panels will not work"

        # Waveshare library — backs every epd* profile. The interactive EPD
        # menu clones this repo; an unattended / image build never visits that
        # menu, so fetch it here if it is missing and we actually intend to
        # support e-Paper screens.
        if [ ! -d "/home/$ragnar_USER/e-Paper/RaspberryPi_JetsonNano/python" ]; then
            log "INFO" "Fetching Waveshare e-Paper library source (needed for e-Paper screens)..."
            ( cd "/home/$ragnar_USER" && clone_or_download https://github.com/waveshareteam/e-Paper.git e-Paper main ) \
                >/dev/null 2>&1 || log "WARNING" "Could not fetch Waveshare e-Paper source — e-Paper screens stay unavailable until it is present"
        fi

        # Waveshare library — backs every epd* profile.
        if [ -d "/home/$ragnar_USER/e-Paper/RaspberryPi_JetsonNano/python" ]; then
            (cd "/home/$ragnar_USER/e-Paper/RaspberryPi_JetsonNano/python" \
                && pip3 install . --break-system-packages >/dev/null 2>&1) \
                && log "SUCCESS" "Waveshare e-Paper library installed (all e-Paper models)" \
                || log "WARNING" "Waveshare e-Paper library failed to install — e-Paper screens will not work"
        else
            log "WARNING" "Waveshare e-Paper source not found — e-Paper screens will not work"
        fi

        # Report what is actually usable, so a bad screen choice later is easy
        # to trace back to a missing dependency rather than a wiring fault.
        local unusable=()
        python3 -c "import spidev" 2>/dev/null || unusable+=("SPI displays (spidev)")
        python3 -c "import smbus2" 2>/dev/null || unusable+=("I2C displays (smbus2)")
        python3 -c "import luma.led_matrix" 2>/dev/null || unusable+=("MAX7219 (luma.led_matrix)")
        python3 -c "from waveshare_epd import epd2in13_V4" 2>/dev/null || unusable+=("e-Paper (waveshare_epd)")
        if [ "$IS_PI" = true ]; then
            # The e-Paper and SPI TFT drivers toggle their pins through gpiozero,
            # which on a Pi 5 can only use the lgpio backend.
            python3 -c "import gpiozero" 2>/dev/null || unusable+=("e-Paper / SPI TFTs (gpiozero)")
            python3 -c "import lgpio" 2>/dev/null || unusable+=("GPIO displays on a Pi 5 (lgpio)")
        fi
        for drv in gc9a01 st7735s st7789v2 ili9486 whisplay ssd1306 lcd1602 max7219; do
            [ -f "$ragnar_PATH/resources/waveshare_epd/${drv}.py" ] \
                || unusable+=("${drv} (driver file missing)")
        done
        if [ ${#unusable[@]} -eq 0 ]; then
            log "SUCCESS" "All display types supported — any screen can be selected in Config → Advanced → Display"
        else
            log "WARNING" "These display types will NOT work until fixed: ${unusable[*]}"
        fi
    fi

    check_success "Installed Python requirements"

    # Configure Ragnar entrypoint according to the selected mode
    log "INFO" "Configuring Ragnar entrypoint ($RAGNAR_ENTRYPOINT)..."
    local entrypoint_path="$ragnar_PATH/$RAGNAR_ENTRYPOINT"

    if [ -f "$entrypoint_path" ]; then
        if [ "$RAGNAR_ENTRYPOINT" = "Ragnar.py" ]; then
            if [ -f "$ragnar_PATH/webapp_modern.py" ]; then
                # Backup original Ragnar.py if not already backed up
                if [ ! -f "${entrypoint_path}.original" ]; then
                    cp "$entrypoint_path" "${entrypoint_path}.original"
                fi

                # Update Ragnar.py to use modern webapp
                if grep -q "from webapp import web_thread" "$entrypoint_path"; then
                    sed -i 's/from webapp import web_thread/# Old webapp - replaced with modern\n# from webapp import web_thread\nfrom webapp_modern import run_server as web_thread/' "$entrypoint_path"
                    log "SUCCESS" "Configured to use modern web interface"
                else
                    log "INFO" "Modern webapp already configured or different setup detected"
                fi
            else
                log "WARNING" "Modern webapp files not found, using default configuration"
            fi
        else
            log "INFO" "Headless variant selected (${HEADLESS_VARIANT_LABEL:-headless}); skipping display configuration"
        fi
    else
        log "WARNING" "Entrypoint $entrypoint_path not found, using default configuration"
    fi

    # Set correct permissions and ownership
    chown -R $ragnar_USER:$ragnar_USER /home/$ragnar_USER/Ragnar
    chmod -R 755 /home/$ragnar_USER/Ragnar

    # Whitelist the checkout for root's git. The ragnar service runs as root
    # while the files belong to the ragnar user; newer git refuses that mix
    # ("detected dubious ownership"), which made the in-app updater fail on
    # fresh installs until the path is added to root's global git config.
    git config --global --get-all safe.directory 2>/dev/null | grep -qxF "/home/$ragnar_USER/Ragnar" \
        || git config --global --add safe.directory "/home/$ragnar_USER/Ragnar"
    
    # Make utility scripts executable with proper ownership
    chmod +x $ragnar_PATH/kill_port_8000.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/scripts/update_ragnar.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/scripts/quick_update.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/scripts/uninstall_ragnar.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/scripts/wifi_fix.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/scripts/init_data_files.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/scripts/preserve_local_data.sh 2>/dev/null || true
    chmod +x $ragnar_PATH/wipe_epd.py 2>/dev/null || true

    # Ensure ragnar user owns all script files
    chown $ragnar_USER:$ragnar_USER $ragnar_PATH/*.sh 2>/dev/null || true
    chown $ragnar_USER:$ragnar_USER $ragnar_PATH/scripts/*.sh 2>/dev/null || true

    # Initialize data files from templates
    log "INFO" "Initializing data files from templates..."
    bash $ragnar_PATH/scripts/init_data_files.sh
    chown -R $ragnar_USER:$ragnar_USER $ragnar_PATH/data
    
    # Create missing directories and files that are needed for proper operation
    log "INFO" "Creating missing directories and files..."
    
    # Create dictionary directory and files
    mkdir -p $ragnar_PATH/data/input/dictionary
    if [ ! -f "$ragnar_PATH/data/input/dictionary/users.txt" ]; then
        cat > $ragnar_PATH/data/input/dictionary/users.txt << EOF
admin
root
user
administrator
test
guest
EOF
        log "SUCCESS" "Created users.txt dictionary file"
    fi
    
    if [ ! -f "$ragnar_PATH/data/input/dictionary/passwords.txt" ]; then
        cat > $ragnar_PATH/data/input/dictionary/passwords.txt << EOF
password
123456
admin
root
password123
123
test
guest
EOF
        log "SUCCESS" "Created passwords.txt dictionary file"
    fi
    
    # Create comments.json file if missing
    if [ ! -f "$ragnar_PATH/resources/comments/comments.json" ]; then
        mkdir -p $ragnar_PATH/resources/comments
        echo "[]" > $ragnar_PATH/resources/comments/comments.json
        log "SUCCESS" "Created comments.json file"
    fi
    
    # Create missing ragnar1.bmp placeholder if needed (optional since we handle this gracefully now)
    if [ ! -f "$ragnar_PATH/resources/images/static/ragnar1.bmp" ] && [ -f "$ragnar_PATH/resources/images/static/bjorn1.bmp" ]; then
        cp "$ragnar_PATH/resources/images/static/bjorn1.bmp" "$ragnar_PATH/resources/images/static/ragnar1.bmp"
        log "SUCCESS" "Created ragnar1.bmp from bjorn1.bmp"
    fi
    
    # Set proper ownership for all created files
    chown -R $ragnar_USER:$ragnar_USER $ragnar_PATH/data/
    chown -R $ragnar_USER:$ragnar_USER $ragnar_PATH/resources/
    
    # Validate and fix actions.json file
    log "INFO" "Validating actions.json configuration..."
    python3 << 'PYTHON_EOF'
import json
import os

actions_file = "/home/ragnar/Ragnar/config/actions.json"

# Check if scanning module exists in actions.json
try:
    with open(actions_file, 'r') as f:
        actions = json.load(f)
    
    # Check if scanning module is present
    has_scanning = any(action.get('b_module') == 'scanning' for action in actions)
    
    if not has_scanning:
        print("WARNING: scanning module missing from actions.json, adding it...")
        scanning_action = {
            "b_module": "scanning",
            "b_class": "NetworkScanner",
            "b_port": None,
            "b_status": "network_scanner",
            "b_parent": None
        }
        actions.insert(0, scanning_action)
        
        with open(actions_file, 'w') as f:
            json.dump(actions, f, indent=4)
        print("SUCCESS: Added scanning module to actions.json")
    else:
        print("SUCCESS: scanning module found in actions.json")
        
except Exception as e:
    print(f"ERROR validating actions.json: {e}")
PYTHON_EOF
    
    # Add ragnar user to necessary groups (including sudo for WiFi management).
    #
    # usermod is all-or-nothing: naming a single non-existent group makes it fail
    # and add the user to NONE of the listed groups. The spi/gpio/i2c groups only
    # exist on Raspberry Pi OS, so on a generic Ubuntu/Debian server the old
    # `-G spi,gpio,i2c,sudo,netdev` aborted with "group 'spi' does not exist" and
    # the user silently never got sudo/netdev — breaking WiFi management. Add only
    # the groups that actually exist on this host.
    local target_groups=()
    for grp in spi gpio i2c sudo netdev; do
        if getent group "$grp" >/dev/null 2>&1; then
            target_groups+=("$grp")
        fi
    done
    if [ ${#target_groups[@]} -gt 0 ]; then
        local joined_groups
        joined_groups=$(IFS=,; echo "${target_groups[*]}")
        usermod -a -G "$joined_groups" "$ragnar_USER"
        log "INFO" "Added $ragnar_USER to groups: $joined_groups"
    fi
    
    # Configure sudo for WiFi management commands without password
    log "INFO" "Configuring sudo permissions for WiFi management..."
    cat > /etc/sudoers.d/ragnar-wifi << EOF
# Allow ragnar user to run WiFi management commands without password
ragnar ALL=(ALL) NOPASSWD: /usr/bin/nmcli, /sbin/iwlist, /sbin/ip, /bin/systemctl start hostapd, /bin/systemctl stop hostapd, /bin/systemctl start dnsmasq, /bin/systemctl stop dnsmasq, /usr/sbin/hostapd, /usr/sbin/dnsmasq
EOF
    chmod 440 /etc/sudoers.d/ragnar-wifi
    
    # Configure sudo for nmap port scanning without password
    log "INFO" "Configuring sudo permissions for nmap..."
    cat > /etc/sudoers.d/ragnar-nmap << EOF
# Allow ragnar user to run nmap without password for port scanning
ragnar ALL=(ALL) NOPASSWD: /usr/bin/nmap
EOF
    chmod 440 /etc/sudoers.d/ragnar-nmap
    
    # Configure sudo for traffic analysis tools without password
    log "INFO" "Configuring sudo permissions for traffic analysis..."
    cat > /etc/sudoers.d/ragnar-traffic << EOF
# Allow ragnar user to run traffic analysis tools without password
ragnar ALL=(ALL) NOPASSWD: /usr/bin/tcpdump
ragnar ALL=(ALL) NOPASSWD: /usr/bin/tshark
ragnar ALL=(ALL) NOPASSWD: /usr/sbin/iftop
ragnar ALL=(ALL) NOPASSWD: /usr/sbin/nethogs
EOF
    chmod 440 /etc/sudoers.d/ragnar-traffic
    
    check_success "Added ragnar user to required groups and configured sudo permissions"
}


# Configure services
setup_services() {
    log "INFO" "Setting up system services..."

    local entrypoint_file="$RAGNAR_ENTRYPOINT"
    local wipe_exec=""
    if [ "$HEADLESS_MODE" != true ]; then
        wipe_exec="yes"
    fi
    
    # Create kill_port_8000.sh script
    cat > $ragnar_PATH/kill_port_8000.sh << 'EOF'
#!/bin/bash
PORT=8000
PIDS=$(lsof -w -t -i:$PORT 2>/dev/null)
if [ -n "$PIDS" ]; then
    echo "Killing PIDs using port $PORT: $PIDS"
    kill -9 $PIDS
fi
EOF
    chmod +x $ragnar_PATH/kill_port_8000.sh
    chown ragnar:ragnar $ragnar_PATH/kill_port_8000.sh

    # Persistent journal — so a crash leaves evidence behind.
    #
    # Default Raspberry Pi OS ships Storage=auto, which means journald only
    # writes to disk if /var/log/journal exists; otherwise logs live in RAM and
    # are wiped on every boot. On a field device that is exactly backwards: a
    # board reset (e.g. a USB WiFi adapter browning out the 5V rail) erases the
    # log that would have explained it, and `journalctl -b -1` answers
    # "no persistent journal was found". Capped so it can't fill the SD card.
    setup_persistent_journal() {
        if [ ! -d /var/log/journal ]; then
            log "INFO" "Enabling persistent journald logging (survives reboots)"
            mkdir -p /var/log/journal
            systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
        fi
        # Cap total journal size; SD cards are small and wear out.
        if ! grep -qE '^SystemMaxUse=' /etc/systemd/journald.conf 2>/dev/null; then
            sed -i 's/^#\?SystemMaxUse=.*/SystemMaxUse=200M/' /etc/systemd/journald.conf 2>/dev/null || true
            grep -qE '^SystemMaxUse=' /etc/systemd/journald.conf 2>/dev/null \
                || echo 'SystemMaxUse=200M' >> /etc/systemd/journald.conf
        fi
        [ "$IMAGE_BUILD" = true ] || systemctl restart systemd-journald >/dev/null 2>&1 || true
    }
    setup_persistent_journal

    # Create ragnar service
    cat > /etc/systemd/system/ragnar.service << EOF
[Unit]
Description=ragnar Service
After=network.target

[Service]
ExecStartPre=-/bin/bash -c '/home/ragnar/Ragnar/kill_port_8000.sh; ip link set mon0 down >/dev/null 2>&1; iw dev mon0 del >/dev/null 2>&1; systemctl stop pwnagotchi 2>/dev/null; systemctl stop bettercap 2>/dev/null; true'
ExecStartPre=-/bin/sh -c 'rfkill unblock all >/dev/null 2>&1 || true'
EOF

    if [ -n "$wipe_exec" ]; then
        # Prefix with - so wipe_epd failure does not block service start
        # Must run as separate process: GPIO pins conflict if shared with Display's EPDHelper
        cat >> /etc/systemd/system/ragnar.service << EOF
ExecStartPre=-/usr/bin/python3 -OO /home/ragnar/Ragnar/wipe_epd.py
EOF
    fi

    if [ "$HEADLESS_MODE" = true ]; then
        # Never initialize the EPD on headless (web-only) installs. SharedData()
        # inits the display at import time, which seizes SPI0 + GPIO and blanks a
        # DPI/HDMI panel on shared-pin boards (HackBerry Pi). The headless
        # entrypoint also sets this itself; this makes it explicit in the unit.
        cat >> /etc/systemd/system/ragnar.service << EOF
Environment=RAGNAR_HEADLESS=1
EOF
    fi

    cat >> /etc/systemd/system/ragnar.service << EOF
ExecStart=/usr/bin/python3 -OO /home/ragnar/Ragnar/${entrypoint_file}
WorkingDirectory=/home/ragnar/Ragnar
StandardOutput=inherit
StandardError=inherit
Restart=always
RestartSec=3
User=root
TimeoutStopSec=5
KillMode=mixed

# Check open files and restart if it reached the limit (ulimit -n buffer of 10000)
# ExecStartPost=/bin/bash -c 'FILE_LIMIT=\$(ulimit -n); THRESHOLD=\$(( FILE_LIMIT - 10000 )); while :; do TOTAL_OPEN_FILES=\$(lsof -w 2>/dev/null | wc -l); if [ "\$TOTAL_OPEN_FILES" -ge "\$THRESHOLD" ]; then echo "File descriptor threshold reached: \$TOTAL_OPEN_FILES (threshold: \$THRESHOLD). Restarting service."; systemctl restart ragnar.service; exit 0; fi; sleep 10; done &'

[Install]
WantedBy=multi-user.target
EOF

    # Configure NetworkManager for WiFi management
    log "INFO" "Configuring NetworkManager for WiFi management..."
    
    # Enable and start NetworkManager
    systemctl enable NetworkManager
    [ "$IMAGE_BUILD" = true ] || systemctl start NetworkManager

    # Let NetworkManager own wlan0. The legacy wlan stack (dhcpcd, the
    # standalone wpa_supplicant.service, hostapd, dnsmasq) is enabled by its
    # Debian package defaults, and on a NetworkManager system every one of them
    # fights NM for wlan0. On a live box NM has usually already won, so this is
    # a no-op; but on a fresh image they all start at boot, hostapd/dhcpcd seize
    # wlan0 for the AP, and the portal's hand-off to client mode leaves the
    # interface administratively down ("wlan0 down"). Disable them so only NM
    # drives the radio. hostapd/dnsmasq are started on demand by Ragnar's WiFi
    # manager for AP mode, so they are only unmasked, never left enabled.
    if systemctl list-unit-files NetworkManager.service >/dev/null 2>&1; then
        for _unit in dhcpcd wpa_supplicant hostapd dnsmasq; do
            [ "$IMAGE_BUILD" = true ] || systemctl stop "$_unit" 2>/dev/null || true
            systemctl disable "$_unit" 2>/dev/null || true
        done
        systemctl unmask hostapd 2>/dev/null || true
        log "INFO" "Legacy wlan services disabled — NetworkManager owns wlan0 (hostapd/dnsmasq start on demand for AP mode)"
    fi

    # Configure NetworkManager for WiFi management priority + a STABLE uplink IP.
    # Keep this content byte-for-byte in sync with scripts/provision_network_tools.sh
    # (the update paths re-assert the same file); tests/test_nm_uplink_stable_mac.py
    # guards against drift and against 'preserve' ever coming back.
    cat > /etc/NetworkManager/conf.d/99-ragnar-wifi.conf << EOF
[main]
# Ragnar network management
dns=default

[device]
# Keep the Wi-Fi radio predictable: no per-scan MAC randomisation.
wifi.scan-rand-mac-address=no

[connection]
# Pin Ragnar's management uplink to the burned-in hardware MAC. On the offensive
# (Ulfberht / Red Team) edition, monitor mode, macchanger and Nexmon change an
# interface's MAC; NetworkManager's default of 'preserve' carries that changed
# MAC into the managed connection, so the router hands out a new DHCP lease and
# the box's IP keeps moving — on both Wi-Fi and Ethernet. 'permanent' keeps the
# uplink on the real MAC so the lease stays put.
wifi.cloned-mac-address=permanent
ethernet.cloned-mac-address=permanent
# Key the DHCP lease on the hardware MAC (option 61) so a recreated or renamed
# connection profile (new UUID) can't change the client-id and pull a fresh
# lease. A per-connection cloned-mac-address still overrides this default when
# an engagement deliberately needs a spoofed uplink.
ipv4.dhcp-client-id=mac
EOF

    # Ensure NetworkManager manages wlan0 (no live interface in a chroot)
    if [ "$IMAGE_BUILD" != true ]; then
        nmcli dev set wlan0 managed yes 2>/dev/null || log "WARNING" "Could not set wlan0 to managed (interface may not exist yet)"
    fi

    # Enable and start services
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable ragnar.service 2>/dev/null || true
    if [ "$IMAGE_BUILD" = true ]; then
        log "INFO" "Image build — ragnar.service enabled; it will start on the device's first boot"
    elif systemctl start ragnar.service; then
        log "SUCCESS" "Started ragnar.service"
    else
        log "WARNING" "Failed to start ragnar.service (it will start on next boot); check logs"
    fi

    check_success "Services setup completed"
}

# Configure compressed swap in RAM (zram0 = twice the RAM) and make sure it is
# actually active. The config file alone does nothing without the
# systemd-zram-generator package: Raspberry Pi OS trixie ships it, Kali/Ulfberht
# and plain Debian do not, so a Pi Zero 2 W there ran with no swap, stalled under
# memory pressure and was reset by the hardware watchdog every few minutes.
# scripts/ensure_zram_swap.sh does config + package + start, idempotently; the
# CLI and in-app updaters run the same script. Opt out: RAGNAR_ZRAM=0 or
# /etc/ragnar/zram.disabled.
configure_zram_swap() {
    log "INFO" "Configuring ZRAM swap (ram * 2)..."

    local zram_script="$ragnar_PATH/scripts/ensure_zram_swap.sh"
    if [ -f "$zram_script" ]; then
        if [ "$IMAGE_BUILD" = true ]; then
            bash "$zram_script" --no-start
        else
            bash "$zram_script"
        fi
        log "SUCCESS" "ZRAM swap step finished"
        return 0
    fi

    # Fallback for a checkout without the script: write the config only.
    local zram_conf_dir="/etc/systemd/zram-generator.conf.d"
    mkdir -p "$zram_conf_dir"
    printf '[zram0]\nzram-size = ram * 2\n' > "$zram_conf_dir/override.conf"
    [ "$IMAGE_BUILD" = true ] || systemctl daemon-reload >/dev/null 2>&1 || true
    log "WARNING" "ensure_zram_swap.sh not found - wrote the zram config only"
}

# Configure USB Gadget
configure_usb_gadget() {
    log "INFO" "Configuring USB Gadget..."

    # Skip on systems without Pi-style boot firmware layout
    if [ ! -d "/boot/firmware" ] || [ ! -f "/boot/firmware/cmdline.txt" ]; then
        log "INFO" "USB Gadget configuration skipped: /boot/firmware not present on this platform"
        return 0
    fi

    # Modify cmdline.txt (idempotent — avoid appending duplicates on re-runs)
    if ! grep -q 'modules-load=dwc2' /boot/firmware/cmdline.txt; then
        sed -i 's/rootwait/rootwait modules-load=dwc2,g_ether/' /boot/firmware/cmdline.txt
    fi

    # Opt-in HID keyboard gadget (Rubber Ducky). OFF by default, so the plain
    # ECM gadget — and boards such as the Cardputer — are left untouched. Enable
    # with RAGNAR_HID_GADGET=1. This adds the dwc2 peripheral controller and
    # drops the legacy g_ether module, which otherwise claims the UDC and blocks
    # the composite gadget from binding (/dev/hidg0 never appears).
    if [ "${RAGNAR_HID_GADGET:-0}" = "1" ]; then
        log "INFO" "USB HID keyboard gadget (Rubber Ducky) enabled"
        mkdir -p /etc/ragnar
        touch /etc/ragnar/hid_gadget.enabled
        if ! grep -qE '^[[:space:]]*dtoverlay=dwc2' /boot/firmware/config.txt; then
            printf '\n[all]\n# Ragnar: dwc2 USB peripheral controller for HID gadget\ndtoverlay=dwc2,dr_mode=peripheral\n' >> /boot/firmware/config.txt
        fi
        sed -i 's/modules-load=dwc2,g_ether/modules-load=dwc2/g' /boot/firmware/cmdline.txt
        echo "blacklist g_ether" > /etc/modprobe.d/ragnar-no-g_ether.conf
    fi

    # Opt-in RNDIS gadget function (Phase 2 host OS detection). OFF by default:
    # macOS/Linux bind the ECM function above; Windows needs RNDIS. With both
    # present the host binds whichever driver it has. Also enables a dedicated
    # DHCP-only dnsmasq on the gadget interfaces (see below) so the host's
    # DHCPDISCOVER can be fingerprinted. Enable with RAGNAR_RNDIS_GADGET=1.
    if [ "${RAGNAR_RNDIS_GADGET:-0}" = "1" ]; then
        log "INFO" "RNDIS USB gadget (host OS detection phase 2) enabled"
        mkdir -p /etc/ragnar
        touch /etc/ragnar/rndis_gadget.enabled
    fi

    # Modify config.txt
    # echo "dtoverlay=dwc2" >> /boot/firmware/config.txt

    # Create USB gadget script
    cat > /usr/local/bin/usb-gadget.sh << 'EOF'
#!/bin/bash
set -e

modprobe libcomposite
cd /sys/kernel/config/usb_gadget/
mkdir -p g1
cd g1

echo 0x1d6b > idVendor
echo 0x0104 > idProduct
echo 0x0100 > bcdDevice
echo 0x0200 > bcdUSB

mkdir -p strings/0x409
echo "fedcba9876543210" > strings/0x409/serialnumber
echo "Raspberry Pi" > strings/0x409/manufacturer
echo "Pi Zero USB" > strings/0x409/product

mkdir -p configs/c.1/strings/0x409
echo "Config 1: ECM network" > configs/c.1/strings/0x409/configuration
echo 250 > configs/c.1/MaxPower

mkdir -p functions/ecm.usb0

if [ -L configs/c.1/ecm.usb0 ]; then
    rm configs/c.1/ecm.usb0
fi
ln -s functions/ecm.usb0 configs/c.1/

# HID keyboard function (Rubber Ducky) — only when opted in. The marker file is
# written by the installer/updater HID-gadget option (RAGNAR_HID_GADGET=1), so
# default boxes (and the Cardputer) keep the plain ECM gadget untouched.
if [ -f /etc/ragnar/hid_gadget.enabled ]; then
    if [ ! -d functions/hid.usb0 ]; then
        mkdir -p functions/hid.usb0
        echo 1 > functions/hid.usb0/protocol
        echo 1 > functions/hid.usb0/subclass
        echo 8 > functions/hid.usb0/report_length
        printf '\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x05\x75\x01\x05\x08\x19\x01\x29\x05\x91\x02\x95\x01\x75\x03\x91\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0' > functions/hid.usb0/report_desc
    fi
    if [ -L configs/c.1/hid.usb0 ]; then
        rm configs/c.1/hid.usb0
    fi
    ln -s functions/hid.usb0 configs/c.1/
fi

# RNDIS network function — only when opted in (host OS detection phase 2).
# Windows hosts bind this; macOS/Linux keep using ECM above. Instance usb1 so
# the ECM netdev keeps the usb0 name existing setups rely on.
if [ -f /etc/ragnar/rndis_gadget.enabled ]; then
    if [ ! -d functions/rndis.usb1 ]; then
        mkdir -p functions/rndis.usb1
    fi
    if [ -L configs/c.1/rndis.usb1 ]; then
        rm configs/c.1/rndis.usb1
    fi
    ln -s functions/rndis.usb1 configs/c.1/
fi

max_retries=10
retry_count=0

while ! ls /sys/class/udc > UDC 2>/dev/null; do
    if [ $retry_count -ge $max_retries ]; then
        echo "Error: Device or resource busy after $max_retries attempts."
        exit 1
    fi
    retry_count=$((retry_count + 1))
    sleep 1
done

if ! ip addr show usb0 | grep -q "172.20.2.1"; then
    ifconfig usb0 172.20.2.1 netmask 255.255.255.0
else
    echo "Interface usb0 already configured."
fi

# RNDIS usb1 address (dedicated subnet; its DHCP range is separate from ECM).
if [ -f /etc/ragnar/rndis_gadget.enabled ] && [ -d /sys/class/net/usb1 ]; then
    if ! ip addr show usb1 | grep -q "172.20.3.1"; then
        ifconfig usb1 172.20.3.1 netmask 255.255.255.0 up
    else
        echo "Interface usb1 already configured."
    fi
fi
EOF

    chmod +x /usr/local/bin/usb-gadget.sh

    # Create USB gadget service
    cat > /etc/systemd/system/usb-gadget.service << EOF
[Unit]
Description=USB Gadget Service
After=network.target

[Service]
ExecStartPre=/sbin/modprobe libcomposite
ExecStart=/usr/local/bin/usb-gadget.sh
Type=simple
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

    # Gadget DHCP (only with the RNDIS opt-in): a dedicated dnsmasq instance
    # bound to the gadget interfaces, DHCP-only (port=0 disables its DNS so it
    # never clashes with the system/AP dnsmasq on UDP 53). ECM usb0 serves
    # 172.20.2.0/24; RNDIS usb1 gets its own 172.20.3.0/24 subnet so dnsmasq
    # has an address on usb1 to match its range.
    if [ -f /etc/ragnar/rndis_gadget.enabled ]; then
        mkdir -p /etc/ragnar
        cat > /etc/ragnar/dnsmasq-gadget.conf << 'GADGETDHCP'
# Ragnar gadget DHCP (host OS detection phase 2) — dedicated instance below.
bind-interfaces
interface=usb0
interface=usb1
dhcp-range=172.20.2.50,172.20.2.200,255.255.255.0,12h
dhcp-range=172.20.3.50,172.20.3.200,255.255.255.0,12h
# Do not advertise the Pi as the host's default router or DNS server.
# Without this, a Mac plugged into the USB gadget prefers 172.20.2.1
# over the home router and loses internet.
dhcp-option=3
dhcp-option=6
dhcp-leasefile=/var/lib/misc/dnsmasq-gadget.leases
log-dhcp
GADGETDHCP
        cat > /etc/systemd/system/ragnar-gadget-dhcp.service << 'GADGETSVC'
[Unit]
Description=Ragnar gadget DHCP (usb0/usb1, host OS detection)
After=network.target usb-gadget.service
Requires=usb-gadget.service

[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ragnar/dnsmasq-gadget.conf --port=0
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
GADGETSVC
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable ragnar-gadget-dhcp.service >/dev/null 2>&1 || true
        systemctl start ragnar-gadget-dhcp.service >/dev/null 2>&1 || true
    fi

    # Configure network interface
    cat >> /etc/network/interfaces << EOF

allow-hotplug usb0
iface usb0 inet static
    address 172.20.2.1
    netmask 255.255.255.0
EOF

    # Enable and start services
    systemctl daemon-reload
    systemctl enable systemd-networkd
    systemctl enable usb-gadget
    systemctl start systemd-networkd
    systemctl start usb-gadget

    check_success "USB Gadget configuration completed"
}

# Prompt for which headless variant to install when no e-paper is selected
select_headless_variant() {
    echo -e "\n${BLUE}Headless Installation Options${NC}"
    echo "1. Install on Raspberry Pi (no e-paper display)"
    echo "2. Install hbp0_ragnar by DezusAZ"

    while true; do
        read -p "Choose an option (1/2): " headless_choice
        case $headless_choice in
            1)
                HEADLESS_MODE=true
                HEADLESS_VARIANT="raspberry_pi"
                HEADLESS_VARIANT_LABEL="Raspberry Pi headless"
                RAGNAR_ENTRYPOINT="headlessRagnar.py"
                log "INFO" "Selected headless installation for Raspberry Pi"
                break
                ;;
            2)
                HEADLESS_MODE=true
                HEADLESS_VARIANT="hbp0_ragnar"
                HEADLESS_VARIANT_LABEL="hbp0_ragnar by DezusAZ"
                RAGNAR_ENTRYPOINT="headlessRagnar.py"
                log "INFO" "Selected headless installation: hbp0_ragnar by DezusAZ"
                break
                ;;
            *)
                echo -e "${RED}Invalid choice. Please select 1 or 2.${NC}"
                ;;
        esac
    done
}

# Resolve the install profile from RAGNAR_PROFILE in unattended mode, setting
# exactly the same globals the interactive menu cases set. Keeps the menu as the
# single source of truth for what each profile means while letting an image
# build (or any script) pick one without a TTY.
resolve_profile_unattended() {
    local profile="${RAGNAR_PROFILE:-headless}"
    log "INFO" "Unattended install — profile: $profile"

    case "$profile" in
        epaper|epd|e-paper)
            SERVER_INSTALL=false; HEADLESS_MODE=false; TFT_MODE=false
            HEADLESS_VARIANT=""; HEADLESS_VARIANT_LABEL=""
            RAGNAR_ENTRYPOINT="Ragnar.py"
            EPD_VERSION="${RAGNAR_DISPLAY:-epd2in13_V4}"
            ;;
        tft|lcd)
            SERVER_INSTALL=false; HEADLESS_MODE=false; TFT_MODE=true
            HEADLESS_VARIANT=""; HEADLESS_VARIANT_LABEL=""
            RAGNAR_ENTRYPOINT="Ragnar.py"
            EPD_VERSION="${RAGNAR_DISPLAY:-gc9a01}"
            ;;
        cardputer|cardputerzero)
            SERVER_INSTALL=false; HEADLESS_MODE=false; TFT_MODE=true; CARDPUTER_MODE=true
            HEADLESS_VARIANT=""; HEADLESS_VARIANT_LABEL=""
            RAGNAR_ENTRYPOINT="Ragnar.py"
            EPD_VERSION="st7789v2"
            ;;
        server-display|display)
            SERVER_INSTALL=true; HEADLESS_MODE=false; TFT_MODE=false
            HEADLESS_VARIANT=""; HEADLESS_VARIANT_LABEL="Server install with display"
            RAGNAR_ENTRYPOINT="Ragnar.py"
            EPD_VERSION="${RAGNAR_DISPLAY:-}"
            ;;
        headless|server)
            SERVER_INSTALL=true; HEADLESS_MODE=true; TFT_MODE=false
            HEADLESS_VARIANT="server"; HEADLESS_VARIANT_LABEL="Server install"
            RAGNAR_ENTRYPOINT="headlessRagnar.py"
            ;;
        hbp0|hbp0_ragnar)
            SERVER_INSTALL=false; HEADLESS_MODE=true; TFT_MODE=false
            HEADLESS_VARIANT="hbp0_ragnar"; HEADLESS_VARIANT_LABEL="hbp0_ragnar by DezusAZ"
            RAGNAR_ENTRYPOINT="headlessRagnar.py"
            ;;
        docker)
            log "INFO" "Unattended docker profile selected"
            local rc=0
            deploy_docker || rc=$?
            clean_exit $rc
            ;;
        *)
            log "WARNING" "Unknown RAGNAR_PROFILE='$profile' — falling back to headless"
            SERVER_INSTALL=true; HEADLESS_MODE=true; TFT_MODE=false
            HEADLESS_VARIANT="server"; HEADLESS_VARIANT_LABEL="Server install"
            RAGNAR_ENTRYPOINT="headlessRagnar.py"
            ;;
    esac

    log "INFO" "Resolved: entrypoint=$RAGNAR_ENTRYPOINT headless=$HEADLESS_MODE tft=$TFT_MODE display=${EPD_VERSION:-none}"
}

# Verify installation
verify_installation() {
    log "INFO" "Verifying installation..."

    # In an image-build chroot nothing is running (no systemd, no network, no
    # web server), so the "is it up?" checks below are all meaningless and would
    # log scary warnings. Confirm the tools and Python modules are present
    # instead, and leave the runtime verification to the device's first boot.
    if [ "$IMAGE_BUILD" = true ]; then
        for c in nmcli hostapd dnsmasq; do
            command -v "$c" >/dev/null 2>&1 \
                && log "SUCCESS" "$c present" \
                || log "WARNING" "$c missing"
        done
        python3 -c "import flask, flask_socketio, psutil, netifaces" 2>/dev/null \
            && log "SUCCESS" "Core Python modules present" \
            || log "WARNING" "Some core Python modules missing (check the pip step)"
        log "INFO" "Image build — skipping running-service / web-interface checks"
        return 0
    fi

    # Check WiFi management dependencies
    log "INFO" "Verifying WiFi management dependencies..."

    # Check NetworkManager
    if systemctl is-active --quiet NetworkManager; then
        log "SUCCESS" "NetworkManager is running"
    else
        log "WARNING" "NetworkManager is not running - WiFi management may not work"
    fi
    
    # Check nmcli command
    if command -v nmcli >/dev/null 2>&1; then
        log "SUCCESS" "nmcli command available"
    else
        log "ERROR" "nmcli command not found - critical for WiFi management"
    fi
    
    # Check iwlist command
    if command -v iwlist >/dev/null 2>&1; then
        log "SUCCESS" "iwlist command available"
    else
        log "WARNING" "iwlist command not found - AP mode scanning may be limited"
    fi
    
    # Check hostapd and dnsmasq
    if command -v hostapd >/dev/null 2>&1 && command -v dnsmasq >/dev/null 2>&1; then
        log "SUCCESS" "hostapd and dnsmasq available"
    else
        log "ERROR" "hostapd or dnsmasq not found - AP mode will not work"
    fi
    
    # Check Python WiFi dependencies
    log "INFO" "Verifying Python dependencies..."
    python3 -c "
import sys
failed = []
required_modules = ['flask', 'flask_socketio', 'psutil', 'netifaces']
for module in required_modules:
    try:
        __import__(module)
        print(f'✓ {module}')
    except ImportError:
        failed.append(module)
        print(f'✗ {module}')

if failed:
    print(f'ERROR: Missing Python modules: {failed}')
    sys.exit(1)
else:
    print('SUCCESS: All critical Python modules available')
" && log "SUCCESS" "Python dependencies verified" || log "ERROR" "Some Python dependencies missing"
    
    # Check if services are running
    if ! systemctl is-active --quiet ragnar.service; then
        log "WARNING" "ragnar service is not running"
    else
        log "SUCCESS" "ragnar service is running"
    fi
    
    # Check web interface
    sleep 5
    if curl -s http://localhost:8000 > /dev/null; then
        log "SUCCESS" "Web interface is accessible"
    else
        log "WARNING" "Web interface is not responding"
    fi
    
    log "INFO" "WiFi timer functionality will be available when AP mode is active"
}

# Clean exit function
clean_exit() {
    local exit_code=$1
    if [ $exit_code -eq 0 ]; then
        log "SUCCESS" "ragnar installation completed successfully!"
        log "INFO" "Log file available at: $LOG_FILE"
    else
        log "ERROR" "ragnar installation failed!"
        log "ERROR" "Check the log file for details: $LOG_FILE"
    fi
    exit $exit_code
}

# Display the installation menu with banner
# ── Docker deployment ────────────────────────────────────────────────────────
# Alternative to the native install: run the headless web UI in a container.
# Terminal action (like the Pineapple path) — it does not fall through into the
# pip/systemd install. Full guide: docs/DOCKER.md.
deploy_docker() {
    log "INFO" "Docker container deployment selected"
    local repo_dir="$ragnar_PATH"
    if [ ! -f "$repo_dir/Dockerfile" ]; then
        log "ERROR" "Dockerfile not found in $repo_dir — is this a full clone?"
        return 1
    fi

    # 1. Ensure the Docker engine is present (official convenience script covers
    #    Raspberry Pi OS, Debian and Ubuntu).
    if ! command -v docker >/dev/null 2>&1; then
        log "INFO" "Docker not installed — installing via get.docker.com ..."
        if curl -fsSL https://get.docker.com | sh; then
            log "SUCCESS" "Docker engine installed"
        else
            log "ERROR" "Docker install failed. Install Docker yourself, then run:"
            log "INFO" "  cd $repo_dir && docker compose up -d --build"
            return 1
        fi
    fi
    systemctl enable --now docker >/dev/null 2>&1 || true

    # 2. Pick the compose command (v2 plugin preferred, v1 fallback).
    local compose_cmd=""
    if docker compose version >/dev/null 2>&1; then
        compose_cmd="docker compose"
    elif command -v docker-compose >/dev/null 2>&1; then
        compose_cmd="docker-compose"
    else
        log "ERROR" "Docker Compose not available (need the 'docker compose' plugin)"
        log "INFO" "Install docker-compose-plugin, then: cd $repo_dir && docker compose up -d --build"
        return 1
    fi

    # 3. Let the invoking user drive docker without sudo next time.
    if [ -n "${SUDO_USER:-}" ]; then
        usermod -aG docker "$SUDO_USER" 2>/dev/null             && log "INFO" "Added $SUDO_USER to the 'docker' group (re-login to take effect)" || true
    fi

    # 4. Avoid colliding with a native ragnar.service already on :8000.
    local web_port=8000
    if systemctl is-active --quiet ragnar 2>/dev/null; then
        web_port=8010
        log "WARNING" "A native ragnar.service is active on :8000 — the container will use :$web_port"
    fi

    # 5. Build the image and start the container (host networking is set in the
    #    compose file, so the container sees the real LAN; RAGNAR_WEB_PORT drives
    #    the bind port). The build pulls Python/network deps and can take a while.
    log "INFO" "Building image and starting container (this can take several minutes)..."
    if ( cd "$repo_dir" && RAGNAR_WEB_PORT="$web_port" $compose_cmd up -d --build ); then
        local ip
        ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
        log "SUCCESS" "Ragnar container is up"
        echo ""
        echo -e "   ${GREEN}Web UI:${NC} http://${ip:-<host-ip>}:$web_port"
        echo -e "   ${CYAN}Logs:${NC}   cd $repo_dir && $compose_cmd logs -f"
        echo -e "   ${CYAN}Update:${NC} cd $repo_dir && git pull && $compose_cmd up -d --build"
        echo -e "   ${YELLOW}Note:${NC} radios (Wi-Fi monitor/SDR/GPS/BT) need hardware passthrough — see docs/DOCKER.md"
        return 0
    else
        log "ERROR" "docker compose failed. Inspect with: cd $repo_dir && $compose_cmd logs"
        return 1
    fi
}

show_install_menu() {
    local is_pi=$1
    clear
    echo ""
    echo -e "${GREEN}"
    cat << 'BANNER'
    ____
   |  _ \ __ _  __ _ _ __   __ _ _ __
   | |_) / _` |/ _` | '_ \ / _` | '__|
   |  _ < (_| | (_| | | | | (_| | |
   |_| \_\__,_|\__, |_| |_|\__,_|_|
                |___/
BANNER
    echo -e "${NC}"
    echo -e "${CYAN}  ══════════════════════════════════════════════════════════${NC}"
    echo -e "${WHITE}     Network Security & Pentesting Toolkit                ${NC}"
    echo -e "${GREEN}     Created by Pierre Gode                               ${NC}"
    echo -e "${CYAN}  ──────────────────────────────────────────────────────────${NC}"
    echo -e "${RED}     For authorized penetration testing only.              ${NC}"
    echo -e "${RED}     Unauthorized access to networks is illegal.           ${NC}"
    echo -e "${CYAN}  ══════════════════════════════════════════════════════════${NC}"
    echo ""
    echo -e "${BLUE}   Select installation profile:${NC}"
    echo ""
    if [ "$is_pi" = true ]; then
        echo -e "   ${CYAN}*${YELLOW} 1)${CYAN} Raspberry Pi with e-Paper display              ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 2)${CYAN} Raspberry Pi with TFT LCD display              ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 3)${CYAN} Server install with display                    ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 4)${CYAN} Server install (headless, no display)           ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 5)${CYAN} WiFi Pineapple Pager ${RED}(beta)                    ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 6)${CYAN} Docker container (headless web UI)             ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 7)${CYAN} M5Stack CardputerZero ${RED}(built-in LCD + keyboard)${NC}"
    else
        echo -e "   ${CYAN}*${YELLOW} 1)${CYAN} Server install with display                    ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 2)${CYAN} Server install (headless, no display)           ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 3)${CYAN} WiFi Pineapple Pager                            ${NC}"
        echo -e "   ${CYAN}*${YELLOW} 4)${CYAN} Docker container (headless web UI)             ${NC}"
    fi
    echo ""
    echo -e "${CYAN}  ══════════════════════════════════════════════════════════${NC}"
    echo -e "   Enter your choice or ${RED}ctrl+c${NC} to exit."
    echo ""
    echo -ne "   ${YELLOW}> ${NC}"
}

# Main installation process
# Cellular uplink fallback: a USB-tethered hotspot / phone / LTE modem (rndis_host,
# cdc_ether, cdc_ncm, ipheth, qmi_wwan, cdc_mbim — all in the stock Pi kernel)
# must be a BACKUP path. dhcpcd/NetworkManager would otherwise give it a lower
# route metric than Wi-Fi and silently make it the primary uplink. Installs a
# NetworkManager conf.d drop-in + a dhcpcd hook (cellular_uplink.py install).
setup_cellular_fallback() {
    if [ -f "$ragnar_PATH/cellular_uplink.py" ]; then
        if python3 "$ragnar_PATH/cellular_uplink.py" install >/dev/null 2>&1; then
            log "INFO" "Cellular uplink fallback hooks installed"
        else
            log "WARNING" "Cellular uplink fallback hook install failed (the service retries at start)"
        fi
    fi
}

# Install Tailscale and optionally join this unit to the Ragnar mesh.
# Three entry paths, all handled by scripts/setup_mesh.sh:
#   * unattended  — RAGNAR_MESH_AUTHKEY set, or /boot/ragnar-mesh.conf present
#   * interactive — the prompt below
#   * later       — the web UI's Ragnar Mesh tab, which only needs the binary
setup_ragnar_mesh() {
    local script="$ragnar_PATH/scripts/setup_mesh.sh"
    if [ ! -f "$script" ]; then
        log "WARNING" "scripts/setup_mesh.sh not found — skipping mesh setup"
        return 0
    fi
    chmod +x "$script" 2>/dev/null

    # Unattended: a key is already present, so never block on a prompt. This is
    # the imaging path, where there is no human at the console by definition.
    if [ -n "${RAGNAR_MESH_AUTHKEY:-}" ] || [ -f /boot/ragnar-mesh.conf ] \
       || [ -f /boot/firmware/ragnar-mesh.conf ]; then
        log "INFO" "Mesh provisioning data found — joining unattended"
        bash "$script" provision || log "WARNING" "Mesh provisioning reported a problem"
        return 0
    fi

    echo -e "\n${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}  Ragnar Mesh (optional)${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "Link this unit to other Ragnars over Tailscale, so you can reach it"
    echo -e "from anywhere without port forwarding — and so the units share alerts."
    echo -e "${YELLOW}You can also do this later from the web UI (Ragnar Mesh tab).${NC}"
    echo ""

    # Unattended with no provisioning data: never prompt — leave the mesh off,
    # exactly as declining the prompt would. The web UI can join later.
    if [ "$UNATTENDED" = true ]; then
        log "INFO" "Unattended, no mesh key supplied — skipping Tailscale/mesh setup"
        return 0
    fi

    read -p "Install Tailscale for mesh networking now? (y/n): " mesh_choice

    if [[ ! "$mesh_choice" =~ ^[Yy]$ ]]; then
        log "INFO" "Mesh setup declined — Tailscale not installed"
        return 0
    fi

    if ! bash "$script" install; then
        log "WARNING" "Tailscale installation failed — the Mesh tab will show how to retry"
        return 0
    fi

    echo ""
    echo -e "Paste a ${GREEN}tagged, pre-authorized${NC} auth key to join now, or press"
    echo -e "Enter to skip and join later from the web UI."
    read -r -p "Tailscale auth key (tskey-...): " mesh_key

    if [ -n "$mesh_key" ]; then
        read -p "Unit number for this box (1-99, blank to set later): " mesh_unit
        read -p "Site label (e.g. Jersey DC, blank to skip): " mesh_label
        echo -e "Mesh name: ${YELLOW}blank${NC} joins the main mesh. A short name (e.g. ${GREEN}2${NC} or"
        echo -e "${GREEN}lab${NC}) puts this box in a separate, isolated mesh (tag:ragnar-mesh-<name>)"
        echo -e "on the same Tailscale account — meshes never see or trust each other."
        read -p "Mesh name (blank = main mesh): " mesh_suffix
        RAGNAR_MESH_AUTHKEY="$mesh_key" \
        RAGNAR_MESH_UNIT_ID="$mesh_unit" \
        RAGNAR_MESH_LABEL="$mesh_label" \
        RAGNAR_MESH_SUFFIX="$mesh_suffix" \
            bash "$script" provision \
            || log "WARNING" "Joining the mesh failed — retry from the web UI"
    else
        log "INFO" "Tailscale installed; join deferred to the web UI"
    fi
}

main() {
    log "INFO" "Starting ragnar installation..."

    detect_platform
    log_system_summary

    # Early check: ensure git works (Debian Trixie arm64 may ship git compiled
    # with ARMv8.1+ instructions that crash with SIGILL on Cortex-A53 / Pi Zero 2 W).
    # Must run before the display-selection menu which clones the e-Paper repo.
    check_git

    # Check if script is run as root
    if [ "$(id -u)" -ne 0 ]; then
        echo "This script must be run as root. Please use 'sudo'."
        exit 1
    fi

    # CardputerZero: something on the built-in screen from the first minute.
    install_splash "Answer the questions in your terminal"

    # IS_PI is set by detect_platform (called above); reuse it for the menu.
    local is_pi=$IS_PI

    # Unattended: pick the profile from RAGNAR_PROFILE and skip the whole menu.
    local profile_choice=""
    if [ "$UNATTENDED" = true ]; then
        resolve_profile_unattended
    else
    # Display menu and handle selection (loops on invalid input)
    while true; do
        show_install_menu "$is_pi"
        read -r profile_choice

        if [ "$is_pi" = true ]; then
            case $profile_choice in
                1)
                    SERVER_INSTALL=false
                    HEADLESS_MODE=false
                    TFT_MODE=false
                    HEADLESS_VARIANT=""
                    HEADLESS_VARIANT_LABEL=""
                    RAGNAR_ENTRYPOINT="Ragnar.py"
                    log "INFO" "Raspberry Pi with e-Paper installation selected"
                    break
                    ;;
                2)
                    SERVER_INSTALL=false
                    HEADLESS_MODE=false
                    TFT_MODE=true
                    HEADLESS_VARIANT=""
                    HEADLESS_VARIANT_LABEL=""
                    RAGNAR_ENTRYPOINT="Ragnar.py"
                    log "INFO" "Raspberry Pi with TFT LCD installation selected"
                    break
                    ;;
                3)
                    SERVER_INSTALL=true
                    HEADLESS_MODE=false
                    TFT_MODE=false
                    HEADLESS_VARIANT=""
                    HEADLESS_VARIANT_LABEL="Server install with display"
                    RAGNAR_ENTRYPOINT="Ragnar.py"
                    log "INFO" "Server install with display selected on Raspberry Pi hardware"
                    break
                    ;;
                4)
                    SERVER_INSTALL=true
                    HEADLESS_MODE=true
                    TFT_MODE=false
                    HEADLESS_VARIANT="server"
                    HEADLESS_VARIANT_LABEL="Server install"
                    RAGNAR_ENTRYPOINT="headlessRagnar.py"
                    log "INFO" "Server install (headless) selected on Raspberry Pi hardware"
                    break
                    ;;
                7)
                    # M5Stack CardputerZero — a Raspberry Pi CM0 (BCM2837) box,
                    # so this is a normal Pi install pinned to its built-in 1.9"
                    # ST7789V2 LCD + TCA8418 keyboard. TFT_MODE routes through the
                    # SPI-display path; CARDPUTER_MODE short-circuits the panel
                    # sub-menu to st7789v2 and prints the keyboard note.
                    SERVER_INSTALL=false
                    HEADLESS_MODE=false
                    TFT_MODE=true
                    CARDPUTER_MODE=true
                    HEADLESS_VARIANT=""
                    HEADLESS_VARIANT_LABEL=""
                    RAGNAR_ENTRYPOINT="Ragnar.py"
                    log "INFO" "M5Stack CardputerZero installation selected"
                    break
                    ;;
                5)
                    log "INFO" "WiFi Pineapple Pager installation selected"
                    echo ""
                    echo -e "${BLUE}   This will package and deploy Ragnar to your Pineapple Pager.${NC}"
                    echo -e "${YELLOW}   Make sure your Pager is connected and accessible via SSH.${NC}"
                    echo ""
                    read -p "   Enter Pager IP address [172.16.42.1]: " pager_ip
                    pager_ip="${pager_ip:-172.16.42.1}"

                    pager_exit_code=0
                    if [ -f "$ragnar_PATH/scripts/install_pineapple_pager.sh" ]; then
                        chmod +x "$ragnar_PATH/scripts/install_pineapple_pager.sh"
                        bash "$ragnar_PATH/scripts/install_pineapple_pager.sh" "$pager_ip" || pager_exit_code=$?
                    elif [ -f "$(dirname "$0")/scripts/install_pineapple_pager.sh" ]; then
                        chmod +x "$(dirname "$0")/scripts/install_pineapple_pager.sh"
                        bash "$(dirname "$0")/scripts/install_pineapple_pager.sh" "$pager_ip" || pager_exit_code=$?
                    else
                        log "ERROR" "install_pineapple_pager.sh not found"
                        log "INFO" "Run it directly: ./scripts/install_pineapple_pager.sh $pager_ip"
                        pager_exit_code=1
                    fi
                    clean_exit $pager_exit_code
                    ;;
                6)
                    docker_exit_code=0
                    deploy_docker || docker_exit_code=$?
                    clean_exit $docker_exit_code
                    ;;
                *)
                    echo -e "\n   ${RED}Invalid option. Please select 1, 2, 3, 4, 5, 6, or 7.${NC}"
                    sleep 1
                    ;;
            esac
        else
            case $profile_choice in
                1)
                    SERVER_INSTALL=true
                    HEADLESS_MODE=false
                    HEADLESS_VARIANT=""
                    HEADLESS_VARIANT_LABEL="Server install with e-Paper"
                    RAGNAR_ENTRYPOINT="Ragnar.py"
                    log "INFO" "Server install with e-Paper selected"
                    break
                    ;;
                2)
                    SERVER_INSTALL=true
                    HEADLESS_MODE=true
                    HEADLESS_VARIANT="server"
                    HEADLESS_VARIANT_LABEL="Server install"
                    RAGNAR_ENTRYPOINT="headlessRagnar.py"
                    log "INFO" "Server install (headless) profile selected"
                    break
                    ;;
                3)
                    log "INFO" "WiFi Pineapple Pager installation selected"
                    echo ""
                    echo -e "${BLUE}   This will package and deploy Ragnar to your Pineapple Pager.${NC}"
                    echo -e "${YELLOW}   Make sure your Pager is connected and accessible via SSH.${NC}"
                    echo ""
                    read -p "   Enter Pager IP address [172.16.42.1]: " pager_ip
                    pager_ip="${pager_ip:-172.16.42.1}"

                    pager_exit_code=0
                    if [ -f "$(dirname "$0")/scripts/install_pineapple_pager.sh" ]; then
                        chmod +x "$(dirname "$0")/scripts/install_pineapple_pager.sh"
                        bash "$(dirname "$0")/scripts/install_pineapple_pager.sh" "$pager_ip" || pager_exit_code=$?
                    else
                        log "ERROR" "install_pineapple_pager.sh not found"
                        pager_exit_code=1
                    fi
                    clean_exit $pager_exit_code
                    ;;
                4)
                    docker_exit_code=0
                    deploy_docker || docker_exit_code=$?
                    clean_exit $docker_exit_code
                    ;;
                *)
                    echo -e "\n   ${RED}Invalid option. Please select 1, 2, 3, or 4.${NC}"
                    sleep 1
                    ;;
            esac
        fi
    done
    fi  # end: interactive menu (skipped when UNATTENDED)

    # Only attempt e-paper setup when not in server/headless profile.
    # In unattended mode EPD_VERSION is already set by resolve_profile_unattended,
    # so skip the interactive display-selection prompts entirely.
    if [ "$HEADLESS_MODE" != true ] && [ "$UNATTENDED" != true ]; then

        # ── TFT LCD display path ──────────────────────────────────────────────
        if [ "$TFT_MODE" = true ]; then
            echo -e "\n${BLUE}TFT LCD Display Setup${NC}"
            echo -e "${YELLOW}Installing SPI dependencies for TFT display...${NC}"
            pip3 install spidev --break-system-packages >/dev/null 2>&1
            log "SUCCESS" "SPI dependencies installed for TFT display"

            # M5Stack CardputerZero: display is fixed (built-in 1.9" ST7789V3),
            # so skip the panel picker and go straight to its driver. The stock
            # image exposes the LCD and keyboard through kernel drivers; smbus2
            # and spidev are only for the fallback on a plain kernel.
            if [ "$CARDPUTER_MODE" = true ]; then
                EPD_VERSION="st7789v2"
                pip3 install smbus2 --break-system-packages >/dev/null 2>&1
                echo -e "${GREEN}✓ M5Stack CardputerZero: built-in 1.9\" ST7789 V3 LCD (320x170)${NC}"
                echo -e "${CYAN}  Keyboard: F/X/Z/C or arrows navigate, Enter selects, Space/Backspace/Tab = KEY1-3.${NC}"
                echo -e "${YELLOW}  This replaces the stock launcher on the LCD and keyboard; undo it with:${NC}"
                echo -e "${YELLOW}  sudo $ragnar_PATH/scripts/cardputer_takeover.sh revert${NC}"
                log "INFO" "Display selected: st7789v2 (CardputerZero)"
            else

            echo -e "\n${BLUE}Select your TFT/OLED display:${NC}"
            echo "1. GC9A01      (1.28\" Round 240x240)"
            echo "2. ST7735S     (1.44\" LCD HAT + joystick 128x128)"
            echo "3. ILI9486/9488 (3.5\" SPI TFT 320x480)"
            echo "4. Whisplay    (1.69\" ST7789 240x280, PiSugar HAT)"
            echo "5. SSD1306     (0.96\" OLED 128x64)"
            echo "6. LCD1602     (16x2 I2C Character LCD)"
            echo "7. No display  (headless install)"
            echo ""
            echo -e "${YELLOW}You can change this later in the web UI under Config → Advanced → Display.${NC}"
            echo -e "${YELLOW}The 3.5\" TFT targets pure-SPI ILI9486/9488 boards (Waveshare 3.5\" C, MHS-3.5);${NC}"
            echo -e "${YELLOW}the older Waveshare 3.5\" (A/B) needs the vendor LCD-show/fbtft overlay instead.${NC}"

            # ST7735S was missing here, so the 1.44" LCD HAT could not be
            # selected on the TFT install path at all.
            while true; do
                read -p "Enter your choice (1-7): " tft_choice
                case $tft_choice in
                    1) EPD_VERSION="gc9a01"; break;;
                    2) EPD_VERSION="st7735s"; break;;
                    3) EPD_VERSION="ili9486"; break;;
                    4) EPD_VERSION="whisplay"; break;;
                    5) EPD_VERSION="ssd1306"; break;;
                    6) EPD_VERSION="lcd1602"; break;;
                    7)
                        select_headless_variant
                        EPD_VERSION=""
                        break
                        ;;
                    *) echo -e "${RED}Invalid choice. Please select 1-7.${NC}";;
                esac
            done

            if [ -n "$EPD_VERSION" ]; then
                echo -e "${GREEN}✓ Selected display: $EPD_VERSION${NC}"
                log "INFO" "Display selected: $EPD_VERSION"
            fi
            fi  # end CARDPUTER_MODE else (TFT panel picker)

        # ── E-Paper display path ──────────────────────────────────────────────
        else
        echo -e "\n${BLUE}Installing Waveshare e-Paper library...${NC}"
        log "INFO" "Installing Waveshare e-Paper library for auto-detection"
        
        cd /home/$ragnar_USER 2>/dev/null || mkdir -p /home/$ragnar_USER
        if [ ! -d "e-Paper" ]; then
            local epd_cloned=false
            # Try git sparse-checkout first (smallest download)
            if ensure_git; then
                if git clone --depth=1 --filter=blob:none --sparse https://github.com/waveshareteam/e-Paper.git 2>/dev/null \
                   && cd e-Paper \
                   && git sparse-checkout set RaspberryPi_JetsonNano 2>/dev/null; then
                    epd_cloned=true
                else
                    log "WARNING" "git sparse-checkout failed for e-Paper repo"
                    cd /home/$ragnar_USER
                    rm -rf e-Paper 2>/dev/null
                fi
            fi
            # Fallback: download full tarball with wget/curl
            if [ "$epd_cloned" = false ]; then
                log "INFO" "Downloading e-Paper library via tarball..."
                if clone_or_download https://github.com/waveshareteam/e-Paper.git e-Paper main; then
                    cd e-Paper
                    epd_cloned=true
                else
                    log "ERROR" "Failed to download Waveshare e-Paper library"
                    cd /home/$ragnar_USER
                fi
            fi
            if [ "$epd_cloned" = true ] && [ -d "RaspberryPi_JetsonNano/python" ]; then
                cd RaspberryPi_JetsonNano/python
                pip3 install . --break-system-packages >/dev/null 2>&1
                log "SUCCESS" "Installed Waveshare e-Paper library"
            else
                log "ERROR" "Waveshare e-Paper library could not be installed — display auto-detection will fail"
                log "ERROR" "You can install it manually later from: https://github.com/waveshareteam/e-Paper"
            fi
            cd /home/$ragnar_USER
        else
            log "INFO" "Waveshare e-Paper repository already exists"
            if [ -d "e-Paper/RaspberryPi_JetsonNano/python" ]; then
                cd e-Paper/RaspberryPi_JetsonNano/python
                pip3 install . --break-system-packages >/dev/null 2>&1
                cd /home/$ragnar_USER
            else
                log "WARNING" "e-Paper directory exists but missing RaspberryPi_JetsonNano/python — try removing e-Paper/ and re-running"
            fi
        fi

        echo -e "\n${BLUE}E-Paper Display Auto-Detection${NC}"
        echo -e "${YELLOW}I will now attempt to detect your e-Paper display.${NC}"
        echo -e "${YELLOW}This requires the display to be properly connected via SPI.${NC}"
        read -p "Is your e-Paper display connected? (y/n): " epd_connected
        
        if [[ "$epd_connected" =~ ^[Yy]$ ]]; then
            echo -e "\n${BLUE}Detecting E-Paper Display...${NC}"
            log "INFO" "Attempting to auto-detect E-Paper display"
            
            EPD_VERSION=""
            # A probe only checks that init() runs; the panels never answer
            # with a model ID. So the first 2.13" driver tried "detects" every
            # 2.13" panel. The three-colour B V4 is left out of the probe and
            # asked about below instead: with it first, every black/white
            # 2.13" panel was set up with the three-colour driver.
            EPD_VERSIONS=("epd2in13_V4" "epd2in13_V3" "epd2in13_V2" "epd2in7_V2" "epd2in7" "epd2in13" "epd2in9_V2" "epd3in7" "epd4in26")
            
            for version in "${EPD_VERSIONS[@]}"; do
                echo -e "${BLUE}Testing ${version}...${NC}"
                # Create a test script that properly cleans up GPIO
                TEST_RESULT=$(python3 -c "
import sys
import time
try:
    from waveshare_epd import ${version}
    epd = ${version}.EPD()
    epd.init()
    time.sleep(0.1)
    epd.sleep()
    # Attempt to cleanup GPIO
    try:
        epd.module_exit()
    except:
        pass
    print('SUCCESS')
    sys.exit(0)
except Exception as e:
    # Attempt to cleanup GPIO even on error
    try:
        import gpiozero
        gpiozero.Device.pin_factory.reset()
    except:
        pass
    print(f'FAILED: {e}', file=sys.stderr)
    sys.exit(1)
" 2>&1)
                
                if echo "$TEST_RESULT" | grep -q "SUCCESS"; then
                    EPD_VERSION="$version"
                    echo -e "${GREEN}✓ Detected E-Paper display: $EPD_VERSION${NC}"
                    log "SUCCESS" "Auto-detected E-Paper display: $EPD_VERSION"
                    if [[ "$EPD_VERSION" == epd2in13* ]]; then
                        echo -e "${YELLOW}A 2.13\" panel answered. Ragnar cannot tell its version from the wiring alone.${NC}"
                        echo -e "${YELLOW}The three-colour \"B\" model shows red as well as black and white, and has a B on the sticker on its back.${NC}"
                        read -p "Is it the three-colour B model (black/white/red)? (y/N): " epd_is_b
                        if [[ "$epd_is_b" =~ ^[Yy]$ ]]; then
                            EPD_VERSION="epd2in13b_V4"
                            log "INFO" "Three-colour 2.13\" B panel confirmed: $EPD_VERSION"
                        fi
                    fi
                    break
                else
                    # If GPIO busy, try to reset it before next attempt
                    if echo "$TEST_RESULT" | grep -qi "GPIO busy"; then
                        log "DEBUG" "GPIO busy, attempting reset before next detection attempt"
                        python3 -c "
try:
    import gpiozero
    gpiozero.Device.pin_factory.reset()
except:
    pass
" 2>/dev/null || true
                        sleep 0.5
                    fi
                fi
            done
            
            if [ -z "$EPD_VERSION" ]; then
                echo -e "${YELLOW}⚠ Could not auto-detect E-Paper display${NC}"
                echo -e "${YELLOW}This might be due to:${NC}"
                echo -e "${YELLOW}  - SPI interface not enabled${NC}"
                echo -e "${YELLOW}  - Incorrect wiring${NC}"
                echo -e "${YELLOW}  - Unsupported display model${NC}"
                echo -e "${YELLOW}  - GPIO pins in use by another process${NC}"
                log "WARNING" "E-Paper auto-detection failed despite user confirmation"
            fi
        else
            echo -e "${YELLOW}Skipping auto-detection${NC}"
            log "INFO" "User indicated e-Paper display is not connected, skipping auto-detection"
        fi
        
        if [ -z "$EPD_VERSION" ]; then
            echo -e "\n${BLUE}Please select your display:${NC}"
            echo ""
            echo -e "${CYAN}  E-Paper displays:${NC}"
            echo "1.  epd2in13     (2.13\" 122x250)"
            echo "2.  epd2in13_V2  (2.13\" V2 122x250)"
            echo "3.  epd2in13_V3  (2.13\" V3 122x250)"
            echo "4.  epd2in13_V4  (2.13\" V4 black/white 122x250)"
            echo "5.  epd2in13b_V4 (2.13\" B V4 black/white/RED 122x250)"
            echo "6.  epd2in7_V2   (2.7\"  V2 176x264)"
            echo "7.  epd2in7      (2.7\"  V1 176x264)"
            echo "8.  epd2in9_V2   (2.9\"  128x296)"
            echo "9.  epd3in7      (3.7\"  280x480)"
            echo "10.  epd4in26     (4.26\" 800x480)"
            echo ""
            echo -e "${CYAN}  TFT LCD displays:${NC}"
            echo "11. GC9A01       (1.28\" Round 240x240)"
            echo "12. ST7735S      (1.44\" LCD HAT + joystick 128x128)"
            echo "13. ILI9486/9488 (3.5\" SPI TFT 320x480)"
            echo "14. Whisplay     (1.69\" ST7789 240x280, PiSugar HAT)"
            echo ""
            echo -e "${CYAN}  OLED displays:${NC}"
            echo "15. SSD1306      (0.96\" OLED 128x64)"
            echo ""
            echo -e "${CYAN}  Character LCD:${NC}"
            echo "16. LCD1602      (16x2 I2C Character LCD)"
            echo ""
            echo -e "${CYAN}  LED Matrix displays:${NC}"
            echo "17. MAX7219  (8 panels 64×8 LED matrix)"
            echo "18. MAX7219  (4 panels 32×8 LED matrix)"
            echo ""
            echo "19. No display (headless install)"
            echo ""
            echo -e "${YELLOW}e-Paper: pick the version printed on the sticker on the back of the panel.${NC}"
            echo -e "${YELLOW}4 and 5 are different panels: 5 is only for the three-colour B model (it shows red).${NC}"
            echo -e "${YELLOW}A driver for another version can leave faint ghost images on the panel.${NC}"
            echo -e "${YELLOW}You can change this later in the web UI under Config → Advanced → Display.${NC}"
            echo -e "${YELLOW}The 3.5\" TFT targets pure-SPI ILI9486/9488 boards (Waveshare 3.5\" C, MHS-3.5);${NC}"
            echo -e "${YELLOW}the older Waveshare 3.5\" (A/B) needs the vendor LCD-show/fbtft overlay instead.${NC}"

            # Every profile in shared.py's DISPLAY_PROFILES is offered here.
            # ST7735S and Whisplay used to be missing, so owners of those two
            # screens had no way to pick them during install.
            while true; do
                read -p "Enter your choice (1-19): " epd_choice
                case $epd_choice in
                    1) EPD_VERSION="epd2in13"; break;;
                    2) EPD_VERSION="epd2in13_V2"; break;;
                    3) EPD_VERSION="epd2in13_V3"; break;;
                    4) EPD_VERSION="epd2in13_V4"; break;;
                    5) EPD_VERSION="epd2in13b_V4"; break;;
                    6) EPD_VERSION="epd2in7_V2"; break;;
                    7) EPD_VERSION="epd2in7"; break;;
                    8) EPD_VERSION="epd2in9_V2"; break;;
                    9) EPD_VERSION="epd3in7"; break;;
                    10) EPD_VERSION="epd4in26"; break;;
                    11) EPD_VERSION="gc9a01"; break;;
                    12) EPD_VERSION="st7735s"; break;;
                    13) EPD_VERSION="ili9486"; break;;
                    14) EPD_VERSION="whisplay"; break;;
                    15) EPD_VERSION="ssd1306"; break;;
                    16) EPD_VERSION="lcd1602"; break;;
                    17) EPD_VERSION="max7219_8panel"; break;;
                    18) EPD_VERSION="max7219_4panel"; break;;
                    19)
                        select_headless_variant
                        EPD_VERSION=""
                        break
                        ;;
                    *) echo -e "${RED}Invalid choice. Please select 1-19.${NC}";;
                esac
            done

            if [ "$HEADLESS_MODE" = true ]; then
                log "INFO" "No display selected. Headless mode enabled (${HEADLESS_VARIANT_LABEL:-unspecified})."
            else
                log "INFO" "Manually selected display: $EPD_VERSION"
            fi
        fi
        fi  # end TFT_MODE else
    else
        log "INFO" "Headless/server profile selected; skipping e-Paper detection"
    fi

    CURRENT_STEP=1; show_progress "Checking system compatibility"
    check_system_compatibility
    
    CURRENT_STEP=2; show_progress "Checking internet connectivity"
    check_internet

    CURRENT_STEP=3; show_progress "Installing system dependencies"
    install_dependencies

    CURRENT_STEP=4; show_progress "Configuring system limits"
    configure_system_limits

    CURRENT_STEP=5; show_progress "Configuring interfaces"
    configure_interfaces

    CURRENT_STEP=6; show_progress "Installing PiSugar server (if applicable)"
    install_pisugar_server

    CURRENT_STEP=7; show_progress "Setting up ragnar"
    setup_ragnar

    CURRENT_STEP=8; show_progress "Configuring USB Gadget"
    configure_usb_gadget
    setup_cellular_fallback

    CURRENT_STEP=9; show_progress "Setting up services"
    setup_services

    # A stock CardputerZero keeps the LCD and keyboard with its own launcher.
    if [ "$CARDPUTER_MODE" = true ] && [ "$IMAGE_BUILD" = true ]; then
        # Building the CardputerZero image: there is no board to ask, so
        # everything the board needs is written into the image.
        bash "$ragnar_PATH/scripts/cardputer_hardware.sh" image
    elif [ "$CARDPUTER_MODE" = true ]; then
        bash "$ragnar_PATH/scripts/cardputer_takeover.sh" apply
        # Camera tools + expansion-header checks
        bash "$ragnar_PATH/scripts/cardputer_hardware.sh" setup
    fi

    CURRENT_STEP=9; show_progress "Verifying installation"
    verify_installation

    # Check if system qualifies for advanced tools (8GB+ RAM, not Pi Zero)
    CURRENT_STEP=10; show_progress "Checking for advanced security tools eligibility"
    
    # Detect if this is a Pi Zero (insufficient resources for advanced tools)
    IS_PI_ZERO=false
    if grep -qi "Raspberry Pi Zero" /proc/cpuinfo 2>/dev/null; then
        IS_PI_ZERO=true
        log "INFO" "Raspberry Pi Zero detected - skipping advanced tools installation"
    fi
    
    # Check available RAM (7.5GB threshold for 8GB systems with overhead)
    # Read from /proc/meminfo — always English, works under sudo, no locale issues
    TOTAL_RAM_KB=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
    TOTAL_RAM_MB=$(( ${TOTAL_RAM_KB:-0} / 1024 ))
    TOTAL_RAM_GB=$(awk "BEGIN{printf \"%.2f\", ${TOTAL_RAM_MB}/1024}")
    MIN_RAM_MB=7680
    HAS_ENOUGH_RAM=0
    [ "$TOTAL_RAM_MB" -ge "$MIN_RAM_MB" ] 2>/dev/null && HAS_ENOUGH_RAM=1
    
    log "INFO" "System RAM: ${TOTAL_RAM_GB}GB / ${TOTAL_RAM_MB}MB (minimum: 7.5GB)"
    
    # RAGNAR_INSTALL_ADVANCED overrides the RAM gate in unattended mode:
    #   no   → never install (image default — keeps the image small; a capable
    #          device installs these from the web UI). Also the right choice for
    #          an image build, where the build host's RAM is not the target's.
    #   yes  → install regardless of the RAM gate.
    #   auto → keep the RAM/Pi-Zero gate below (interactive default).
    local _adv="${RAGNAR_INSTALL_ADVANCED:-auto}"
    [ "$IMAGE_BUILD" = true ] && [ "$_adv" = "auto" ] && _adv="no"
    if [ "$_adv" = "no" ]; then
        log "INFO" "Advanced security tools skipped (RAGNAR_INSTALL_ADVANCED=no / image build). Install later from the web UI."
    elif [ "$_adv" = "yes" ] || { [ "$IS_PI_ZERO" = false ] && [ "$HAS_ENOUGH_RAM" = "1" ]; }; then
        log "INFO" "Installing advanced security tools (choice=$_adv, ${TOTAL_RAM_GB}GB RAM)"
        echo -e "\n${CYAN}═══════════════════════════════════════════════════════════════${NC}"
        echo -e "${CYAN}  Installing Advanced Security Tools${NC}"
        echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
        echo -e "${GREEN}Your system has sufficient resources for advanced features:${NC}"
        echo -e "  ${BLUE}•${NC} Deep traffic analysis extras (tshark JA3/IRC sidecars, ngrep)"
        echo -e "  ${BLUE}•${NC} Advanced vulnerability scanning (Nuclei, Nikto, SQLMap)"
        echo -e "  ${BLUE}•${NC} Web application security testing (OWASP ZAP)"
        echo -e "  ${BLUE}•${NC} Enhanced Nmap vulnerability scripts"
        echo ""
        
        log "INFO" "Automatically installing advanced security tools..."
        echo -e "${BLUE}Running advanced tools installer...${NC}"
        
        # Check if install_advanced_tools.sh exists
        if [ -f "$ragnar_PATH/scripts/install_advanced_tools.sh" ]; then
            chmod +x "$ragnar_PATH/scripts/install_advanced_tools.sh"
            cd "$ragnar_PATH"

            # Run the advanced tools installer
            if bash "$ragnar_PATH/scripts/install_advanced_tools.sh"; then
                log "SUCCESS" "Advanced security tools installed successfully"
                echo -e "${GREEN}✓ Advanced security tools installed${NC}"
            else
                log "WARNING" "Advanced tools installation encountered issues"
                echo -e "${YELLOW}⚠ Some advanced tools may not have installed correctly${NC}"
                echo -e "${YELLOW}  You can run the installer manually later:${NC}"
                echo -e "${YELLOW}  cd /home/ragnar/Ragnar && sudo ./scripts/install_advanced_tools.sh${NC}"
            fi
        else
            log "ERROR" "install_advanced_tools.sh not found at $ragnar_PATH/scripts"
            echo -e "${RED}Advanced tools installer script not found${NC}"
            echo -e "${YELLOW}You can install advanced tools manually later if needed${NC}"
        fi
    else
        if [ "$IS_PI_ZERO" = true ]; then
            log "INFO" "Raspberry Pi Zero detected - advanced tools not recommended due to limited resources"
        else
            log "INFO" "System has ${TOTAL_RAM_GB}GB RAM (minimum 7.5GB required for advanced tools)"
            echo -e "\n${YELLOW}Note: Advanced security tools require at least 8GB RAM${NC}"
            echo -e "${YELLOW}Your system: ${TOTAL_RAM_GB}GB RAM${NC}"
            echo -e "${YELLOW}Advanced tools can be manually installed later if upgraded${NC}"
        fi
    fi

    # ── Ragnar Mesh (Tailscale) ───────────────────────────────────────────
    # Optional. Skipped entirely unless the operator asks for it or an
    # unattended deployment supplies a key, so a stock single-box install never
    # gains a network dependency it did not ask for.
    setup_ragnar_mesh

    # Git repository is preserved for updates
    # Use .gitignore to protect runtime data and configurations
    log "INFO" "Git repository preserved for future updates"

            # Apply the Simple Guide: Increase ZRAM Swap instructions before reboot prompt
            configure_zram_swap

    # HackerGadgets Pwnagotchi HAT: RTC overlay + power-off hook, only when the
    # HAT answers on I2C. On a fresh image I2C only comes up after the reboot,
    # so Ragnar runs the same script the first time it sees the HAT.
    if [ "$IMAGE_BUILD" != true ] && [ -f "$ragnar_PATH/scripts/hg_hat_setup.sh" ]; then
        bash "$ragnar_PATH/scripts/hg_hat_setup.sh" || true
    fi

    log "SUCCESS" "ragnar installation completed!"
    log "INFO" "Please reboot your system to apply all changes."
    if [ "$SPLASH_STATE" = "yes" ] && [ -z "$SPLASH_DRY_RUN" ]; then
        splash_run --message "Ragnar is installed" --detail "Restart the CardputerZero to start it." --progress 100
    fi
    echo -e "\n${GREEN}Installation completed successfully!${NC}"
    echo -e "${YELLOW}Important notes:${NC}"
    echo "1. If configuring Windows PC for USB gadget connection:"
    echo "   - Set static IP: 172.20.2.2"
    echo "   - Subnet Mask: 255.255.255.0"
    echo "   - Default Gateway: 172.20.2.1"
    echo "   - DNS Servers: 8.8.8.8, 8.8.4.4"
    echo "2. Web interface will be available at: http://[device-ip]:8000"
    if [ "$SERVER_INSTALL" != true ]; then
        echo "3. Make sure your e-Paper HAT (2.13-inch) is properly connected"
    fi
    echo -e "\n${BLUE}To update ragnar in the future:${NC}"
    echo "   cd /home/ragnar/Ragnar"
    echo "   sudo git stash  # Save any local changes"
    echo "   sudo git pull   # Get latest updates"
    echo "   sudo systemctl restart ragnar"

    # Never reboot while baking an image (there is no "system" to reboot — we
    # are in a chroot). In other unattended runs, honour RAGNAR_REBOOT.
    local reboot_now
    if [ "$IMAGE_BUILD" = true ]; then
        log "INFO" "Image build complete — Ragnar baked in, services enabled for first boot"
        clean_exit 0
    elif [ "$UNATTENDED" = true ]; then
        reboot_now="${RAGNAR_REBOOT:-n}"
        log "INFO" "Unattended reboot choice: $reboot_now"
    else
        read -p "Would you like to reboot now? (y/n): " reboot_now
    fi

    if [ "$reboot_now" = "y" ] || [ "$reboot_now" = "Y" ]; then
        if reboot; then
            log "INFO" "System reboot initiated."
        else
            log "ERROR" "Failed to initiate reboot."
            exit 1
        fi
    else
        echo -e "${YELLOW}Reboot your system to apply all changes & run ragnar service.${NC}"
    fi
}

main
